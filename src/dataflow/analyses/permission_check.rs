// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Permission-object field-check analysis (intraprocedural, forward).
//!
//! For every function that takes a permission object (capability or hot
//! potato) as a parameter, every non-excluded field of that type should be
//! read and the read value should flow into the condition of an `assert!`
//! abort on at least one path. Excluded fields: any field named `id` or
//! `dummy_field`.
//!
//! May-semantics: if at least one execution path reads a field and flows
//! its value into an abort-gating condition, the field is considered
//! checked.
//!
//! Calls drop tags — this analysis is purely intraprocedural, and does not
//! reason about helper functions that may internally assert.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use move_binary_format::CompiledModule;
use move_binary_format::file_format::StructFieldInformation;
use move_binary_format::normalized as norm;
use move_model_2::normalized::SymbolPool;
use move_stackless_bytecode_2::ast::{
    DataOp, Function, Instruction, Label, LocalId, RValue, Register, StacklessBytecode, Trivial,
};
use move_symbol_pool::Symbol;

use crate::call_graph::FunctionId;
use crate::dataflow::analysis::{
    DataflowAnalysis, TransferFunctions, block_successors, compute_fallthrough_map,
};
use crate::dataflow::domains::{AbstractDomain, JoinResult, MapDomain, SetDomain};
use crate::permission_objects::{PermissionObjectTable, PermissionTypeId};

/// Field names that are excluded from the "must be read + asserted" rule.
pub const EXCLUDED_FIELDS: &[&str] = &["id", "dummy_field"];

// ── Report ──────────────────────────────────────────────────────────────────

/// `(param_idx, field_name)` — identifies a specific field of a specific
/// permission-object formal parameter.
pub type FieldTag = (usize, Symbol);

/// Per-function, per-parameter report of which permission-object fields
/// were not verified to flow to an assert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamReport {
    pub param_idx: usize,
    pub perm_type: PermissionTypeId,
    /// Non-excluded fields that were *not* asserted on any path.
    pub missing_fields: Vec<Symbol>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FunctionReport {
    pub params: Vec<ParamReport>,
}

impl FunctionReport {
    /// True if every permission-object parameter has every non-excluded
    /// field asserted on at least one path.
    pub fn is_clean(&self) -> bool {
        self.params.iter().all(|p| p.missing_fields.is_empty())
    }
}

// ── Permission-field enumeration ────────────────────────────────────────────

/// Enumerate the non-excluded fields of each permission type from the
/// compiled modules. Permission types whose defining module isn't in
/// `modules` are absent from the result.
pub fn collect_permission_fields(
    modules: &[CompiledModule],
    perm_table: &PermissionObjectTable,
) -> BTreeMap<PermissionTypeId, Vec<Symbol>> {
    let mut result = BTreeMap::new();
    for module in modules {
        let self_id = module.self_id();
        let module_id = norm::ModuleId {
            address: *self_id.address(),
            name: Symbol::from(self_id.name().as_str()),
        };
        for sdef in module.struct_defs() {
            let handle = module.datatype_handle_at(sdef.struct_handle);
            let type_name = Symbol::from(module.identifier_at(handle.name).as_str());
            let type_id = PermissionTypeId {
                module_id,
                type_name,
            };
            if !perm_table.contains_key(&type_id) {
                continue;
            }
            let fields = match &sdef.field_information {
                StructFieldInformation::Native => Vec::new(),
                StructFieldInformation::Declared(fields) => fields
                    .iter()
                    .map(|f| Symbol::from(module.identifier_at(f.name).as_str()))
                    .filter(|n| !EXCLUDED_FIELDS.contains(&n.as_str()))
                    .collect(),
            };
            result.insert(type_id, fields);
        }
    }
    result
}

// ── Type helpers ────────────────────────────────────────────────────────────

/// Resolve a (possibly reference-wrapped) type to its `PermissionTypeId`,
/// if the table has that type.
fn permission_type_of(
    ty: &norm::Type<Symbol>,
    table: &PermissionObjectTable,
) -> Option<PermissionTypeId> {
    match ty {
        norm::Type::Datatype(dt) => {
            let id = PermissionTypeId {
                module_id: dt.module.clone(),
                type_name: dt.name,
            };
            if table.contains_key(&id) {
                Some(id)
            } else {
                None
            }
        }
        norm::Type::Reference(_, inner) => permission_type_of(inner, table),
        _ => None,
    }
}

// ── Abstract state ──────────────────────────────────────────────────────────

/// Per-register, per-local tracking of which permission-object formals are
/// aliased, which fields have been read, and which field tags have flowed
/// into an abort-gating condition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermCheckState {
    /// Registers aliasing a permission-object formal (by reference or value).
    pub reg_from_formal: MapDomain<usize, SetDomain<usize>>,
    /// Locals aliasing a permission-object formal.
    pub loc_from_formal: MapDomain<LocalId, SetDomain<usize>>,
    /// Tags carried by each register: `(param_idx, field_name)` records
    /// which permission-object fields contributed to this register's value.
    pub reg_tags: MapDomain<usize, SetDomain<FieldTag>>,
    /// Same for locals — set when tagged values are stored via `StoreLoc`.
    pub loc_tags: MapDomain<LocalId, SetDomain<FieldTag>>,
    /// Field tags that have flowed into an abort-gating condition on at
    /// least one path reaching this program point.
    pub asserted: SetDomain<FieldTag>,
}

impl AbstractDomain for PermCheckState {
    fn join(&mut self, other: &Self) -> JoinResult {
        let a = self.reg_from_formal.join(&other.reg_from_formal);
        let b = self.loc_from_formal.join(&other.loc_from_formal);
        let c = self.reg_tags.join(&other.reg_tags);
        let d = self.loc_tags.join(&other.loc_tags);
        let e = self.asserted.join(&other.asserted);
        a.combine(b).combine(c).combine(d).combine(e)
    }
}

fn resolve_trivial(state: &PermCheckState, t: &Trivial) -> (SetDomain<usize>, SetDomain<FieldTag>) {
    match t {
        Trivial::Register(r) => {
            let f = state
                .reg_from_formal
                .get(&r.name)
                .cloned()
                .unwrap_or_default();
            let g = state.reg_tags.get(&r.name).cloned().unwrap_or_default();
            (f, g)
        }
        Trivial::Immediate(_) => (SetDomain::default(), SetDomain::default()),
    }
}

// ── Transfer function ───────────────────────────────────────────────────────

struct PermCheck {
    /// For each block label, `true` iff some path from that block reaches
    /// `Abort` and no path reaches `Return` (i.e. every terminating path
    /// aborts; paths that diverge without returning are ignored).
    aborts_always: BTreeMap<Label, bool>,
    /// For each permission-object formal index, the set of non-excluded
    /// fields of its type that must be read-and-asserted.
    required: BTreeMap<usize, BTreeSet<Symbol>>,
}

impl PermCheck {
    fn handle_data_op(
        &self,
        state: &mut PermCheckState,
        lhs: &[Register],
        op: &DataOp,
        args: &[Trivial],
    ) {
        match op {
            DataOp::ImmBorrowField(fr) | DataOp::MutBorrowField(fr) => {
                let Some(lhs_reg) = lhs.first() else { return };
                let base_formals = match args.first() {
                    Some(Trivial::Register(r)) => state
                        .reg_from_formal
                        .get(&r.name)
                        .cloned()
                        .unwrap_or_default(),
                    _ => SetDomain::default(),
                };
                let field_name = fr.field.name;
                let mut new_tags: SetDomain<FieldTag> = SetDomain::default();
                for &p in base_formals.iter() {
                    if let Some(required) = self.required.get(&p) {
                        if required.contains(&field_name) {
                            new_tags.insert((p, field_name));
                        }
                    }
                }
                state.reg_from_formal.insert(lhs_reg.name, base_formals);
                state.reg_tags.insert(lhs_reg.name, new_tags);
            }

            DataOp::ReadRef => {
                let Some(lhs_reg) = lhs.first() else { return };
                let (_, tags) = match args.first() {
                    Some(t) => resolve_trivial(state, t),
                    None => (SetDomain::default(), SetDomain::default()),
                };
                state.reg_from_formal.remove(&lhs_reg.name);
                state.reg_tags.insert(lhs_reg.name, tags);
            }

            DataOp::FreezeRef => {
                let Some(lhs_reg) = lhs.first() else { return };
                let (formals, tags) = match args.first() {
                    Some(t) => resolve_trivial(state, t),
                    None => (SetDomain::default(), SetDomain::default()),
                };
                state.reg_from_formal.insert(lhs_reg.name, formals);
                state.reg_tags.insert(lhs_reg.name, tags);
            }

            DataOp::Unpack(sref) => {
                let base_formals = match args.first() {
                    Some(Trivial::Register(r)) => state
                        .reg_from_formal
                        .get(&r.name)
                        .cloned()
                        .unwrap_or_default(),
                    _ => SetDomain::default(),
                };
                let field_names: Vec<Symbol> = sref.struct_.fields.0.keys().copied().collect();
                for (i, r) in lhs.iter().enumerate() {
                    let mut tags: SetDomain<FieldTag> = SetDomain::default();
                    if let Some(fname) = field_names.get(i).copied() {
                        for &p in base_formals.iter() {
                            if let Some(req) = self.required.get(&p) {
                                if req.contains(&fname) {
                                    tags.insert((p, fname));
                                }
                            }
                        }
                    }
                    state.reg_from_formal.remove(&r.name);
                    state.reg_tags.insert(r.name, tags);
                }
            }

            // Pack, Vec*, variant ops: conservatively untagged output.
            _ => {
                for r in lhs {
                    state.reg_from_formal.remove(&r.name);
                    state.reg_tags.remove(&r.name);
                }
            }
        }
    }
}

impl TransferFunctions for PermCheck {
    type State = PermCheckState;
    const BACKWARD: bool = false;

    fn execute(&self, state: &mut Self::State, instr: &Instruction, _idx: usize) {
        match instr {
            Instruction::StoreLoc { loc, value } => {
                let (formals, tags) = resolve_trivial(state, value);
                state.loc_from_formal.insert(*loc, formals);
                state.loc_tags.insert(*loc, tags);
            }

            Instruction::AssignReg { lhs, rhs } => match rhs {
                RValue::Local { op: _, arg } => {
                    let formals = state.loc_from_formal.get(arg).cloned().unwrap_or_default();
                    let tags = state.loc_tags.get(arg).cloned().unwrap_or_default();
                    for r in lhs {
                        state.reg_from_formal.insert(r.name, formals.clone());
                        state.reg_tags.insert(r.name, tags.clone());
                    }
                }

                RValue::Trivial(t) => {
                    let (formals, tags) = resolve_trivial(state, t);
                    for r in lhs {
                        state.reg_from_formal.insert(r.name, formals.clone());
                        state.reg_tags.insert(r.name, tags.clone());
                    }
                }

                RValue::Constant(_) => {
                    for r in lhs {
                        state.reg_from_formal.remove(&r.name);
                        state.reg_tags.remove(&r.name);
                    }
                }

                RValue::Data { op, args } => {
                    self.handle_data_op(state, lhs, op, args);
                }

                RValue::Primitive { op: _, args } => {
                    let mut combined: SetDomain<FieldTag> = SetDomain::default();
                    for a in args {
                        let (_, tags) = resolve_trivial(state, a);
                        combined.join(&tags);
                    }
                    for r in lhs {
                        state.reg_from_formal.remove(&r.name);
                        state.reg_tags.insert(r.name, combined.clone());
                    }
                }

                RValue::Call { .. } => {
                    for r in lhs {
                        state.reg_from_formal.remove(&r.name);
                        state.reg_tags.remove(&r.name);
                    }
                }
            },

            Instruction::Drop(reg) => {
                state.reg_from_formal.remove(&reg.name);
                state.reg_tags.remove(&reg.name);
            }

            Instruction::JumpIf {
                condition,
                then_label,
                else_label,
            } => {
                let then_a = self.aborts_always.get(then_label).copied().unwrap_or(false);
                let else_a = self.aborts_always.get(else_label).copied().unwrap_or(false);
                if then_a || else_a {
                    let (_, tags) = resolve_trivial(state, condition);
                    state.asserted.join(&tags);
                }
            }

            _ => {}
        }
    }
}

// ── Abort-sink precomputation ───────────────────────────────────────────────

/// For each block, decide whether some path from that block reaches `Abort`
/// while no path reaches `Return`. This treats a block as an abort sink if
/// every *terminating* path aborts; a block that can also diverge (e.g. an
/// infinite loop with no `Return`) is still classified as aborting.
fn compute_aborts_always(func: &Function) -> BTreeMap<Label, bool> {
    let fallthrough = compute_fallthrough_map(func);
    let labels: Vec<Label> = func.basic_blocks.keys().copied().collect();

    let mut succs: BTreeMap<Label, Vec<Label>> = BTreeMap::new();
    for (&l, b) in &func.basic_blocks {
        succs.insert(l, block_successors(b, fallthrough.get(&l).copied()));
    }

    // reaches_return[l] = some path from l reaches Return.
    let mut reaches_return: BTreeMap<Label, bool> = BTreeMap::new();
    for (&l, b) in &func.basic_blocks {
        let is_ret = matches!(b.instructions.last(), Some(Instruction::Return(_)));
        reaches_return.insert(l, is_ret);
    }
    loop {
        let mut changed = false;
        for &l in &labels {
            if reaches_return[&l] {
                continue;
            }
            if succs[&l]
                .iter()
                .any(|s| reaches_return.get(s).copied().unwrap_or(false))
            {
                reaches_return.insert(l, true);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // reaches_abort[l] = some path from l reaches Abort.
    let mut reaches_abort: BTreeMap<Label, bool> = BTreeMap::new();
    for (&l, b) in &func.basic_blocks {
        let is_abort = matches!(b.instructions.last(), Some(Instruction::Abort(_)));
        reaches_abort.insert(l, is_abort);
    }
    loop {
        let mut changed = false;
        for &l in &labels {
            if reaches_abort[&l] {
                continue;
            }
            if succs[&l]
                .iter()
                .any(|s| reaches_abort.get(s).copied().unwrap_or(false))
            {
                reaches_abort.insert(l, true);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    labels
        .into_iter()
        .map(|l| (l, reaches_abort[&l] && !reaches_return[&l]))
        .collect()
}

// ── Public entry point ──────────────────────────────────────────────────────

/// Run the permission-check analysis on a single function.
///
/// `param_types` must match the function's signature (one entry per formal).
pub fn analyze(
    func: &Function,
    param_types: &[norm::Type<Symbol>],
    perm_table: &PermissionObjectTable,
    perm_fields: &BTreeMap<PermissionTypeId, Vec<Symbol>>,
) -> FunctionReport {
    // Identify permission-object formals.
    let mut perm_params: Vec<(usize, PermissionTypeId, Vec<Symbol>)> = Vec::new();
    for (idx, ty) in param_types.iter().enumerate() {
        if let Some(id) = permission_type_of(ty, perm_table) {
            if let Some(fields) = perm_fields.get(&id) {
                perm_params.push((idx, id, fields.clone()));
            }
        }
    }
    if perm_params.is_empty() {
        return FunctionReport::default();
    }

    let required: BTreeMap<usize, BTreeSet<Symbol>> = perm_params
        .iter()
        .map(|(idx, _, fields)| (*idx, fields.iter().copied().collect()))
        .collect();

    let aborts_always = compute_aborts_always(func);

    // Initial state: each permission-object formal's local aliases itself.
    let mut initial = PermCheckState::default();
    for (idx, _, _) in &perm_params {
        initial
            .loc_from_formal
            .insert(*idx, SetDomain::singleton(*idx));
    }

    let transfer = PermCheck {
        aborts_always,
        required,
    };
    let state_map = transfer.analyze(initial, func);

    // May-semantics: union the asserted set over every program point.
    let mut final_asserted: SetDomain<FieldTag> = SetDomain::default();
    for state in state_map.values() {
        final_asserted.join(&state.post.asserted);
        final_asserted.join(&state.pre.asserted);
    }

    let params = perm_params
        .into_iter()
        .map(|(idx, id, fields)| {
            let missing: Vec<Symbol> = fields
                .into_iter()
                .filter(|f| !final_asserted.contains(&(idx, *f)))
                .collect();
            ParamReport {
                param_idx: idx,
                perm_type: id,
                missing_fields: missing,
            }
        })
        .collect();
    FunctionReport { params }
}

// ── Package-level driver (entrypoints only) ─────────────────────────────────

/// Resolve a function's parameter types as normalized `Type<Symbol>`s from a
/// `CompiledModule`. Returns `None` if the function is not defined in the module.
fn resolve_param_types(
    module: &CompiledModule,
    func_name: &str,
) -> Option<Vec<norm::Type<Symbol>>> {
    let mut pool = SymbolPool;
    for fdef in module.function_defs() {
        let handle = module.function_handle_at(fdef.function);
        if module.identifier_at(handle.name).as_str() == func_name {
            let sig = module.signature_at(handle.parameters);
            return Some(
                sig.0
                    .iter()
                    .map(|tok| norm::Type::new(&mut pool, module, tok))
                    .collect(),
            );
        }
    }
    None
}

fn find_compiled_module<'a>(
    modules: &'a [CompiledModule],
    module_id: &norm::ModuleId<Symbol>,
) -> Option<&'a CompiledModule> {
    modules.iter().find(|m| {
        let sid = m.self_id();
        sid.address() == &module_id.address && sid.name().as_str() == module_id.name.as_str()
    })
}

fn find_stackless_function<'a>(
    bytecode: &'a StacklessBytecode,
    func_id: &FunctionId,
) -> Option<&'a Function> {
    for pkg in &bytecode.packages {
        if pkg.address != func_id.0.address {
            continue;
        }
        for (module_name, module) in &pkg.modules {
            if module_name.as_str() != func_id.0.name.as_str() {
                continue;
            }
            for (func_name, func) in &module.functions {
                if func_name.as_str() == func_id.1.as_str() {
                    return Some(func);
                }
            }
        }
    }
    None
}

/// Run the permission-check analysis on every entrypoint (public or `entry`)
/// that takes at least one permission-object parameter.
///
/// Non-entrypoints (private, `public(package)` / friend) are skipped — the
/// assumption is that callers from within the same package have already
/// established whatever invariants the function relies on. Functions with no
/// permission-object parameter are skipped (absent from the result).
pub fn analyze_entrypoints(
    modules: &[CompiledModule],
    bytecode: &StacklessBytecode,
    perm_table: &PermissionObjectTable,
) -> Result<BTreeMap<FunctionId, FunctionReport>> {
    let perm_fields = collect_permission_fields(modules, perm_table);
    let entrypoint_map = crate::entrypoints::analyze(modules)?;
    let entrypoints = crate::entrypoints::all_entrypoints(&entrypoint_map);

    let mut reports = BTreeMap::new();
    for func_id in entrypoints {
        let Some(compiled) = find_compiled_module(modules, &func_id.0) else {
            continue;
        };
        let Some(param_types) = resolve_param_types(compiled, func_id.1.as_str()) else {
            continue;
        };
        if !param_types
            .iter()
            .any(|ty| permission_type_of(ty, perm_table).is_some())
        {
            continue;
        }
        let Some(func) = find_stackless_function(bytecode, &func_id) else {
            continue;
        };
        let report = analyze(func, &param_types, perm_table, &perm_fields);
        reports.insert(func_id, report);
    }
    Ok(reports)
}

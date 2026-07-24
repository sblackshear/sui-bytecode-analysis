// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Permission-object field-check analysis (interprocedural, forward).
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
//! ## Interprocedural reasoning
//!
//! The analysis tracks the *provenance* of every value back to the formal
//! parameter (and field) it derives from, using a selector: whole-object or
//! a named field. When a value flows into an abort-gating condition, its
//! provenance is recorded as "asserted".
//!
//! Each function gets a [`PermSummary`] recording, per parameter, which
//! selectors (whole-object or named field) flow into an abort. Summaries are
//! computed bottom-up over the call graph, so that when a caller forwards a
//! permission object (or one of its fields) to a helper that asserts on it,
//! the caller sees the field as checked. This eliminates the large class of
//! false positives where the actual `assert!` lives in a helper (versioned
//! wrappers, `assert_valid`-style checks, config-table lookups, script
//! wrappers that delegate to a core function, etc.).
//!
//! Summaries also record whether a function *diverges* (never returns). This
//! recognises the common `if (cond) { err_helper() }` idiom, where the abort is
//! factored into a no-return helper so the branch block ends in a call rather
//! than an `Abort` terminator.
//!
//! The single-function [`analyze`] entry point still runs purely
//! intraprocedurally (no summaries); [`analyze_entrypoints`] runs the full
//! interprocedural pipeline.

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

use crate::call_graph::{CallGraph, FunctionId, TopologicalItem};
use crate::dataflow::analysis::{
    DataflowAnalysis, TransferFunctions, block_successors, compute_fallthrough_map,
};
use crate::dataflow::domains::{AbstractDomain, JoinResult, MapDomain, SetDomain};
use crate::permission_objects::{PermissionKind, PermissionObjectTable, PermissionTypeId};

/// Field names that are excluded from the "must be read + asserted" rule.
pub const EXCLUDED_FIELDS: &[&str] = &["id", "dummy_field"];

// ── Report ──────────────────────────────────────────────────────────────────

/// Selector into a formal parameter: either the whole parameter value, or one
/// of its named fields.
type Sel = Option<Symbol>;

/// Provenance of a value: `(formal_index, selector)`. `(p, None)` means the
/// value is (an alias of) the whole permission-object formal `p`; `(p,
/// Some(f))` means it is the value of field `f` read out of formal `p`.
type Prov = (usize, Sel);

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

// ── Summary ───────────────────────────────────────────────────────────────

/// Per-function summary recording, for each parameter, which selectors flow
/// into an abort-gating condition (directly or transitively via callees).
///
/// `param_asserts[j]` containing `None` means the *whole* value passed as
/// parameter `j` reaches an abort condition (e.g. an `assert_eq`-style
/// helper `fn check(a, b) { assert!(a == b) }`). Containing `Some(f)` means
/// field `f` of the object passed as parameter `j` reaches an abort
/// condition (e.g. `fn check(cap) { assert!(cap.scope == ...) }`).
#[derive(Debug, Clone, Default)]
pub struct PermSummary {
    param_asserts: BTreeMap<usize, BTreeSet<Sel>>,
    /// Provenance of each return position, expressed in terms of the callee's
    /// own formals. Lets a caller that asserts on a value returned by this
    /// function (e.g. `assert!(get_id(cap) == x)`) see the underlying field as
    /// checked.
    returns: Vec<SetDomain<Prov>>,
    /// True if the function never returns normally: it can reach an `Abort` and
    /// no path reaches a `Return`.
    ///
    /// Move packages very commonly factor error raising into a no-return helper
    /// (`fun err_bad_version() { abort EBadVersion }`) and write checks as
    /// `if (cond) { err_bad_version() }`. The branch block then ends in a *call*
    /// rather than an `Abort` terminator, and control formally falls through to
    /// the join block, so without this flag the branch is not recognised as an
    /// abort sink and the condition's provenance is never marked asserted.
    diverges: bool,
}

// ── Abstract state ──────────────────────────────────────────────────────────

/// Provenance tracking: for each register/local, the set of formal-parameter
/// selectors its value derives from, plus the set of selectors that have
/// flowed into an abort-gating condition on some path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermCheckState {
    /// Provenance carried by each register.
    pub reg_prov: MapDomain<usize, SetDomain<Prov>>,
    /// Provenance carried by each local.
    pub loc_prov: MapDomain<LocalId, SetDomain<Prov>>,
    /// Provenance that has flowed into an abort-gating condition on at least
    /// one path reaching this program point.
    pub asserted: SetDomain<Prov>,
    /// Formal-parameter indices whose *whole-object* value flowed into an
    /// `Unpack` (i.e. the object was destructured) on some path. Used to
    /// recognise capability destructors, which need not assert their fields.
    pub unpacked: SetDomain<usize>,
}

impl AbstractDomain for PermCheckState {
    fn join(&mut self, other: &Self) -> JoinResult {
        let a = self.reg_prov.join(&other.reg_prov);
        let b = self.loc_prov.join(&other.loc_prov);
        let c = self.asserted.join(&other.asserted);
        let d = self.unpacked.join(&other.unpacked);
        a.combine(b).combine(c).combine(d)
    }
}

/// Provenance carried by a trivial operand (empty for immediates).
fn resolve_prov(state: &PermCheckState, t: &Trivial) -> SetDomain<Prov> {
    match t {
        Trivial::Register(r) => state.reg_prov.get(&r.name).cloned().unwrap_or_default(),
        Trivial::Immediate(_) => SetDomain::default(),
    }
}

/// Project `base` provenance through a read of field `fname`. Whole-object
/// provenance `(p, None)` becomes the field projection `(p, Some(fname))`.
/// Provenance that is already a field projection is dropped (we do not track
/// nested field paths).
fn project_field(base: &SetDomain<Prov>, fname: Symbol) -> SetDomain<Prov> {
    base.iter()
        .filter(|(_, sel)| sel.is_none())
        .map(|(p, _)| (*p, Some(fname)))
        .collect()
}

// ── Transfer function ───────────────────────────────────────────────────────

struct PermCheck<'a> {
    /// For each block label, `true` iff some path from that block reaches
    /// `Abort` and no path reaches `Return` (i.e. every terminating path
    /// aborts; paths that diverge without returning are ignored).
    aborts_always: BTreeMap<Label, bool>,
    /// Callee summaries for interprocedural assert propagation. `None` for the
    /// intraprocedural single-function entry point.
    summaries: Option<&'a BTreeMap<FunctionId, PermSummary>>,
}

impl PermCheck<'_> {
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
                let base = match args.first() {
                    Some(t) => resolve_prov(state, t),
                    None => SetDomain::default(),
                };
                let out = project_field(&base, fr.field.name);
                state.reg_prov.insert(lhs_reg.name, out);
            }

            DataOp::ReadRef | DataOp::FreezeRef => {
                let Some(lhs_reg) = lhs.first() else { return };
                let prov = match args.first() {
                    Some(t) => resolve_prov(state, t),
                    None => SetDomain::default(),
                };
                state.reg_prov.insert(lhs_reg.name, prov);
            }

            DataOp::Unpack(sref) => {
                let base = match args.first() {
                    Some(t) => resolve_prov(state, t),
                    None => SetDomain::default(),
                };
                // A whole permission-object formal flowing into an unpack means
                // the object is being destructured (destroyed). Record it so a
                // pure capability destructor can be exempted from the field rule.
                for (p, sel) in base.iter() {
                    if sel.is_none() {
                        state.unpacked.insert(*p);
                    }
                }
                let field_names: Vec<Symbol> = sref.struct_.fields.0.keys().copied().collect();
                for (i, r) in lhs.iter().enumerate() {
                    let out = match field_names.get(i).copied() {
                        Some(fname) => project_field(&base, fname),
                        None => SetDomain::default(),
                    };
                    state.reg_prov.insert(r.name, out);
                }
            }

            // Pack, Vec*, variant ops: conservatively untracked output.
            _ => {
                for r in lhs {
                    state.reg_prov.remove(&r.name);
                }
            }
        }
    }

    /// Apply a callee summary's asserted selectors at a call site, given the
    /// provenance of each argument.
    fn apply_summary(
        &self,
        asserted: &mut SetDomain<Prov>,
        summary: &PermSummary,
        arg_provs: &[SetDomain<Prov>],
    ) {
        for (j, sels) in &summary.param_asserts {
            let Some(arg_prov) = arg_provs.get(*j) else {
                continue;
            };
            for sel in sels {
                match sel {
                    // Whole arg value flows to an assert in the callee: every
                    // provenance element of the argument is asserted.
                    None => {
                        for pv in arg_prov.iter() {
                            asserted.insert(*pv);
                        }
                    }
                    // Field `fname` of the object passed as arg `j` is
                    // asserted in the callee: mark it for each whole-object
                    // formal the argument aliases.
                    Some(fname) => {
                        for (p, s) in arg_prov.iter() {
                            if s.is_none() {
                                asserted.insert((*p, Some(*fname)));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Translate a callee's return-position provenance into caller provenance,
/// using the provenance of the call's arguments. A callee return of whole
/// formal `j` becomes whatever the caller passed as arg `j`; a return of field
/// `f` of formal `j` becomes that field projected out of arg `j`.
fn translate_return(
    callee_ret: &SetDomain<Prov>,
    arg_provs: &[SetDomain<Prov>],
) -> SetDomain<Prov> {
    let mut out: SetDomain<Prov> = SetDomain::default();
    for (j, sel) in callee_ret.iter() {
        let Some(arg_prov) = arg_provs.get(*j) else {
            continue;
        };
        match sel {
            None => {
                for pv in arg_prov.iter() {
                    out.insert(*pv);
                }
            }
            Some(f) => {
                out.join(&project_field(arg_prov, *f));
            }
        }
    }
    out
}

impl TransferFunctions for PermCheck<'_> {
    type State = PermCheckState;
    const BACKWARD: bool = false;

    fn execute(&self, state: &mut Self::State, instr: &Instruction, _idx: usize) {
        match instr {
            Instruction::StoreLoc { loc, value } => {
                let prov = resolve_prov(state, value);
                state.loc_prov.insert(*loc, prov);
            }

            Instruction::AssignReg { lhs, rhs } => match rhs {
                RValue::Local { op: _, arg } => {
                    let prov = state.loc_prov.get(arg).cloned().unwrap_or_default();
                    for r in lhs {
                        state.reg_prov.insert(r.name, prov.clone());
                    }
                }

                RValue::Trivial(t) => {
                    let prov = resolve_prov(state, t);
                    for r in lhs {
                        state.reg_prov.insert(r.name, prov.clone());
                    }
                }

                RValue::Constant(_) => {
                    for r in lhs {
                        state.reg_prov.remove(&r.name);
                    }
                }

                RValue::Data { op, args } => {
                    self.handle_data_op(state, lhs, op, args);
                }

                RValue::Primitive { op: _, args } => {
                    let mut combined: SetDomain<Prov> = SetDomain::default();
                    for a in args {
                        combined.join(&resolve_prov(state, a));
                    }
                    for r in lhs {
                        state.reg_prov.insert(r.name, combined.clone());
                    }
                }

                RValue::Call { target, args } => {
                    // Interprocedural: propagate the callee's asserted selectors
                    // and translate its return provenance back to the caller.
                    let mut handled = false;
                    if let Some(summaries) = self.summaries {
                        let callee_id: FunctionId = (target.0.clone(), target.1);
                        if let Some(summary) = summaries.get(&callee_id) {
                            let arg_provs: Vec<SetDomain<Prov>> =
                                args.iter().map(|a| resolve_prov(state, a)).collect();
                            self.apply_summary(&mut state.asserted, summary, &arg_provs);
                            for (k, r) in lhs.iter().enumerate() {
                                let out = summary
                                    .returns
                                    .get(k)
                                    .map(|rp| translate_return(rp, &arg_provs))
                                    .unwrap_or_default();
                                state.reg_prov.insert(r.name, out);
                            }
                            handled = true;
                        }
                    }
                    if !handled {
                        // Native/unknown callee: return values untracked.
                        for r in lhs {
                            state.reg_prov.remove(&r.name);
                        }
                    }
                }
            },

            Instruction::Drop(reg) => {
                state.reg_prov.remove(&reg.name);
            }

            Instruction::JumpIf {
                condition,
                then_label,
                else_label,
            } => {
                let then_a = self.aborts_always.get(then_label).copied().unwrap_or(false);
                let else_a = self.aborts_always.get(else_label).copied().unwrap_or(false);
                if then_a || else_a {
                    let cond_prov = resolve_prov(state, condition);
                    state.asserted.join(&cond_prov);
                }
            }

            _ => {}
        }
    }
}

// ── Abort-sink precomputation ───────────────────────────────────────────────

/// True if `instructions` contains a call to a callee whose summary says it
/// never returns. Control cannot flow past such a call, so the enclosing block
/// is an abort sink regardless of how it is terminated.
fn calls_diverging_callee(
    instructions: &[Instruction],
    summaries: Option<&BTreeMap<FunctionId, PermSummary>>,
) -> bool {
    let Some(summaries) = summaries else {
        return false;
    };
    instructions.iter().any(|instr| {
        let Instruction::AssignReg {
            rhs: RValue::Call { target, .. },
            ..
        } = instr
        else {
            return false;
        };
        summaries
            .get(&(target.0, target.1))
            .is_some_and(|s| s.diverges)
    })
}

/// For each block, decide whether some path from that block reaches `Abort`
/// while no path reaches `Return`. This treats a block as an abort sink if
/// every *terminating* path aborts; a block that can also diverge (e.g. an
/// infinite loop with no `Return`) is still classified as aborting.
///
/// A block containing a call to a diverging callee (see [`PermSummary::diverges`])
/// is itself treated as an abort sink with no successors: the instructions after
/// the call, and the block's nominal successors, are unreachable.
fn compute_aborts_always(
    func: &Function,
    summaries: Option<&BTreeMap<FunctionId, PermSummary>>,
) -> BTreeMap<Label, bool> {
    let fallthrough = compute_fallthrough_map(func);
    let labels: Vec<Label> = func.basic_blocks.keys().copied().collect();

    let diverging: BTreeSet<Label> = func
        .basic_blocks
        .iter()
        .filter(|(_, b)| calls_diverging_callee(&b.instructions, summaries))
        .map(|(&l, _)| l)
        .collect();

    let mut succs: BTreeMap<Label, Vec<Label>> = BTreeMap::new();
    for (&l, b) in &func.basic_blocks {
        let s = if diverging.contains(&l) {
            Vec::new()
        } else {
            block_successors(b, fallthrough.get(&l).copied())
        };
        succs.insert(l, s);
    }

    // reaches_return[l] = some path from l reaches Return.
    let mut reaches_return: BTreeMap<Label, bool> = BTreeMap::new();
    for (&l, b) in &func.basic_blocks {
        let is_ret = matches!(b.instructions.last(), Some(Instruction::Return(_)))
            && !diverging.contains(&l);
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
        let is_abort =
            matches!(b.instructions.last(), Some(Instruction::Abort(_))) || diverging.contains(&l);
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
    let perm_params = perm_object_formals(param_types, perm_table, perm_fields);
    if perm_params.is_empty() {
        return FunctionReport::default();
    }
    let (state_map, _) = run(func, param_types.len(), None);
    let asserted = asserted_union(&state_map);
    let unpacked = unpacked_union(&state_map);
    build_report(perm_params, &asserted, perm_table, &unpacked)
}

/// Identify permission-object formals from a function's parameter types,
/// returning `(param_idx, perm_type, required_fields)` for each.
fn perm_object_formals(
    param_types: &[norm::Type<Symbol>],
    perm_table: &PermissionObjectTable,
    perm_fields: &BTreeMap<PermissionTypeId, Vec<Symbol>>,
) -> Vec<(usize, PermissionTypeId, Vec<Symbol>)> {
    let mut perm_params = Vec::new();
    for (idx, ty) in param_types.iter().enumerate() {
        if let Some(id) = permission_type_of(ty, perm_table) {
            // A hot potato enforces its invariant when it is *consumed*
            // (passed by value and unpacked). A function that takes it by
            // reference (`&Potato` / `&mut Potato`) is reading or mutating it,
            // not discharging it — accessor and parsing helpers are not check
            // sites. Capabilities are the opposite: they authorize precisely by
            // being held by immutable reference, so they are always in scope.
            let by_ref = matches!(ty, norm::Type::Reference(..));
            if by_ref && perm_table.get(&id).copied() == Some(PermissionKind::HotPotato) {
                continue;
            }
            if let Some(fields) = perm_fields.get(&id) {
                perm_params.push((idx, id, fields.clone()));
            }
        }
    }
    perm_params
}

/// Run the forward provenance analysis over `func`, returning the per-block
/// state map and whether `func` itself never returns normally.
///
/// `num_params` seeds each formal's local with whole-object provenance.
/// `summaries`, when present, enables interprocedural propagation.
fn run(
    func: &Function,
    num_params: usize,
    summaries: Option<&BTreeMap<FunctionId, PermSummary>>,
) -> (crate::dataflow::analysis::StateMap<PermCheckState>, bool) {
    let aborts_always = compute_aborts_always(func, summaries);
    // The function diverges iff its entry block is an abort sink.
    let diverges = aborts_always
        .get(&func.entry_label)
        .copied()
        .unwrap_or(false);

    // Initial state: every formal's local aliases the whole formal value.
    let mut initial = PermCheckState::default();
    for j in 0..num_params {
        initial.loc_prov.insert(j, SetDomain::singleton((j, None)));
    }

    let transfer = PermCheck {
        aborts_always,
        summaries,
    };
    (transfer.analyze(initial, func), diverges)
}

/// May-semantics union of the `asserted` provenance set over all program points.
fn asserted_union(
    state_map: &crate::dataflow::analysis::StateMap<PermCheckState>,
) -> SetDomain<Prov> {
    let mut asserted: SetDomain<Prov> = SetDomain::default();
    for state in state_map.values() {
        asserted.join(&state.post.asserted);
        asserted.join(&state.pre.asserted);
    }
    asserted
}

/// May-semantics union of the set of formals destructured by an `Unpack` over
/// all program points.
fn unpacked_union(
    state_map: &crate::dataflow::analysis::StateMap<PermCheckState>,
) -> SetDomain<usize> {
    let mut unpacked: SetDomain<usize> = SetDomain::default();
    for state in state_map.values() {
        unpacked.join(&state.post.unpacked);
        unpacked.join(&state.pre.unpacked);
    }
    unpacked
}

/// Compute the [`PermSummary`] for a function: which parameter selectors reach
/// an abort, the provenance of each return position, and whether the function
/// ever returns.
fn compute_summary(
    func: &Function,
    num_params: usize,
    summaries: Option<&BTreeMap<FunctionId, PermSummary>>,
) -> PermSummary {
    let (state_map, diverges) = run(func, num_params, summaries);

    let asserted = asserted_union(&state_map);
    let mut param_asserts: BTreeMap<usize, BTreeSet<Sel>> = BTreeMap::new();
    for (p, sel) in asserted.iter() {
        param_asserts.entry(*p).or_default().insert(*sel);
    }

    // Return-position provenance: at each block that ends in `Return`, resolve
    // the provenance of each returned operand from that block's post-state.
    let mut returns: Vec<SetDomain<Prov>> = Vec::new();
    for (label, block) in &func.basic_blocks {
        let Some(Instruction::Return(operands)) = block.instructions.last() else {
            continue;
        };
        let Some(bs) = state_map.get(label) else {
            continue;
        };
        for (k, t) in operands.iter().enumerate() {
            if returns.len() <= k {
                returns.resize(k + 1, SetDomain::default());
            }
            let p = resolve_prov(&bs.post, t);
            returns[k].join(&p);
        }
    }

    PermSummary {
        param_asserts,
        returns,
        diverges,
    }
}

/// Build a report: for each permission-object formal, the required fields whose
/// value never flowed into an abort-gating condition.
///
/// Capability-destructor exemption: a capability passed by value and torn apart
/// by `Unpack`, that plays no role in any abort condition, is being *destroyed*.
/// Destruction is unconditional, so its fields need not be asserted — reporting
/// them is a false positive. The exemption is deliberately narrow. It requires
/// all of:
/// - the formal is a `Capability` (hot potatoes enforce their invariant exactly
///   at by-value consumption, so they are never exempted);
/// - its whole-object value flowed into an `Unpack` (it is destructured);
/// - it contributes nothing to any abort condition — if any provenance derived
///   from the formal (a field *or* the whole object) reaches an assert, the
///   capability is being used for authorization, so the normal field rule
///   applies and unchecked fields are still flagged.
///
/// There is deliberately no "excludes unpack-then-repack" clause: a capability
/// has the `key` ability, and the Sui verifier forbids reconstructing a `key`
/// object from an unpacked `UID` (E01001, "invalid object construction"). The
/// only reachable "unpack + pack the same type" shape is destroy-old + mint-fresh
/// rotation, where the *input* is genuinely destroyed and must stay exempt.
fn build_report(
    perm_params: Vec<(usize, PermissionTypeId, Vec<Symbol>)>,
    asserted: &SetDomain<Prov>,
    perm_table: &PermissionObjectTable,
    unpacked: &SetDomain<usize>,
) -> FunctionReport {
    let params = perm_params
        .into_iter()
        .map(|(idx, id, fields)| {
            let is_cap = perm_table.get(&id).copied() == Some(PermissionKind::Capability);
            let destroyed = unpacked.contains(&idx);
            let used_for_auth = asserted.iter().any(|(p, _)| *p == idx);
            let missing: Vec<Symbol> = if is_cap && destroyed && !used_for_auth {
                Vec::new()
            } else {
                fields
                    .into_iter()
                    .filter(|f| !asserted.contains(&(idx, Some(*f))))
                    .collect()
            };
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

/// Build a map from `FunctionId` to parameter count for every function in the
/// given compiled modules (own package plus dependencies).
///
/// Framework modules are included because `build_model` injects them, so the
/// call graph and stackless bytecode contain framework functions too; without
/// their param counts those functions would seed zero formals and produce empty
/// summaries, missing asserts delegated to a framework helper.
fn param_counts(modules: &[CompiledModule]) -> BTreeMap<FunctionId, usize> {
    let mut counts = BTreeMap::new();
    for module in modules.iter().chain(crate::dependency::framework_modules()) {
        let self_handle = module.self_handle();
        let addr = *module.address_identifier_at(self_handle.address);
        let module_name = Symbol::from(module.self_id().name().as_str());
        for fdef in module.function_defs() {
            let handle = module.function_handle_at(fdef.function);
            let func_name = Symbol::from(module.identifier_at(handle.name).as_str());
            let sig = module.signature_at(handle.parameters);
            let module_id = norm::ModuleId {
                address: addr,
                name: module_name,
            };
            counts.insert((module_id, func_name), sig.0.len());
        }
    }
    counts
}

/// Compute interprocedural summaries for every function with a body, in
/// bottom-up (topological) call-graph order, so a callee's summary is
/// available when its callers are analyzed.
///
/// For mutually recursive SCCs, intra-SCC calls fall back to conservative
/// handling (the callee summary isn't available yet). This is a known
/// precision limitation shared with the interprocedural write-set analysis.
fn compute_summaries(
    bytecode: &StacklessBytecode,
    call_graph: &CallGraph,
    counts: &BTreeMap<FunctionId, usize>,
) -> BTreeMap<FunctionId, PermSummary> {
    // FunctionId → function body (only functions with basic blocks).
    let mut func_lookup: BTreeMap<FunctionId, &Function> = BTreeMap::new();
    for pkg in &bytecode.packages {
        for (module_name, module) in &pkg.modules {
            for (func_name, func) in &module.functions {
                if func.basic_blocks.is_empty() {
                    continue;
                }
                let module_id = norm::ModuleId {
                    address: pkg.address,
                    name: *module_name,
                };
                func_lookup.insert((module_id, *func_name), func);
            }
        }
    }

    let mut summaries: BTreeMap<FunctionId, PermSummary> = BTreeMap::new();
    for item in call_graph.topological_order() {
        let ids: Vec<FunctionId> = match item {
            TopologicalItem::Single(f) => vec![f],
            TopologicalItem::Recursive(scc) => scc.functions,
        };
        for func_id in ids {
            let Some(func) = func_lookup.get(&func_id) else {
                continue;
            };
            let num_params = counts.get(&func_id).copied().unwrap_or(0);
            let summary = compute_summary(func, num_params, Some(&summaries));
            summaries.insert(func_id, summary);
        }
    }
    summaries
}

/// Run the permission-check analysis on every entrypoint (public or `entry`)
/// that takes at least one permission-object parameter.
///
/// The analysis is interprocedural: callee summaries (computed bottom-up over
/// `call_graph`) let it see `assert!`s performed inside helper functions the
/// entrypoint delegates to.
///
/// Non-entrypoints (private, `public(package)` / friend) are skipped from the
/// *report* — the assumption is that callers from within the same package have
/// already established whatever invariants the function relies on — but their
/// summaries are still computed so entrypoints that call them benefit. Functions
/// with no permission-object parameter are skipped (absent from the result).
pub fn analyze_entrypoints(
    modules: &[CompiledModule],
    bytecode: &StacklessBytecode,
    perm_table: &PermissionObjectTable,
    call_graph: &CallGraph,
) -> Result<BTreeMap<FunctionId, FunctionReport>> {
    let perm_fields = collect_permission_fields(modules, perm_table);
    let counts = param_counts(modules);
    let summaries = compute_summaries(bytecode, call_graph, &counts);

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
        let perm_params = perm_object_formals(&param_types, perm_table, &perm_fields);
        if perm_params.is_empty() {
            continue;
        }
        let Some(func) = find_stackless_function(bytecode, &func_id) else {
            continue;
        };
        let (state_map, _) = run(func, param_types.len(), Some(&summaries));
        let asserted = asserted_union(&state_map);
        let unpacked = unpacked_union(&state_map);
        reports.insert(
            func_id,
            build_report(perm_params, &asserted, perm_table, &unpacked),
        );
    }
    Ok(reports)
}

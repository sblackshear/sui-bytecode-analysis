// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Write-set analysis (intraprocedural and interprocedural).
//!
//! Computes a **function summary** that records:
//! 1. What access paths (relative to formals or call-return roots) are written.
//! 2. What access paths flow into Sui ownership functions (transfer, share,
//!    freeze, etc.).
//! 3. What values are returned (for interprocedural propagation).
//!
//! In intraprocedural mode, calls are handled conservatively: all `&mut` and
//! by-value arguments may be written, and return values get fresh `CallReturn`
//! roots.
//!
//! In interprocedural mode, callee summaries are applied at call sites via
//! `apply_summary`, enabling precise propagation of writes, ownership flows,
//! and values across function boundaries.

use std::collections::BTreeMap;
use std::fmt;

use move_binary_format::normalized;
use move_core_types::account_address::AccountAddress;
use move_symbol_pool::Symbol;

use move_stackless_bytecode_2::ast::{
    DataOp, Function, Instruction, Label, LocalId, LocalOp, RValue, RegId, Register, Trivial,
};

use crate::access_path::{AccessPath, Offset, Root};
use crate::access_path_trie::AccessPathTrie;
use crate::call_graph::FunctionId;
use crate::dataflow::analysis::{StateMap, TransferFunctions};
use crate::dataflow::domains::{AbstractDomain, JoinResult, MapDomain, SetDomain};
use crate::object_metadata::{Ownership, TRANSFER_SPECS, sui_addr};
use crate::value::{BytecodeLoc, Value};

type Type = normalized::Type<Symbol>;

// =============================================================================
// Tracked marker domain

/// Marker that an access path has been observed at a tracked program point.
///
/// Acts as a unit domain: `join` is identity (always `Unchanged`) since the
/// mere presence of a path in the trie is what matters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tracked;

impl AbstractDomain for Tracked {
    fn join(&mut self, _other: &Self) -> JoinResult {
        JoinResult::Unchanged
    }
}

// =============================================================================
// Alias set

/// A set of access paths that a register or local may point to.
pub type AliasSet = SetDomain<AccessPath>;

// =============================================================================
// WriteSetState

/// The abstract state for the write-set analysis.
///
/// Tracks alias sets for locals and registers, accumulated writes, and
/// ownership flows. Also tracks abstract values for constant propagation.
#[derive(Clone, Debug)]
pub struct WriteSetState {
    /// Alias set for each local variable.
    pub local_aliases: MapDomain<LocalId, AliasSet>,
    /// Alias set for each register.
    pub reg_aliases: MapDomain<RegId, AliasSet>,
    /// Abstract value for each register (for constant propagation).
    pub reg_values: MapDomain<RegId, Value>,
    /// Abstract value for each local (for constant propagation).
    pub local_values: MapDomain<LocalId, Value>,
    /// Access paths written so far.
    pub writes: AccessPathTrie<Tracked>,
    /// Access paths with their types flowing into each ownership category.
    pub ownership_flows: BTreeMap<Ownership, SetDomain<(AccessPath, Type)>>,
}

impl Default for WriteSetState {
    fn default() -> Self {
        Self {
            local_aliases: MapDomain::default(),
            reg_aliases: MapDomain::default(),
            reg_values: MapDomain::default(),
            local_values: MapDomain::default(),
            writes: AccessPathTrie::new(),
            ownership_flows: BTreeMap::new(),
        }
    }
}

impl PartialEq for WriteSetState {
    fn eq(&self, other: &Self) -> bool {
        self.local_aliases == other.local_aliases
            && self.reg_aliases == other.reg_aliases
            && self.reg_values == other.reg_values
            && self.local_values == other.local_values
            && self.writes == other.writes
            && self.ownership_flows == other.ownership_flows
    }
}

impl Eq for WriteSetState {}

impl AbstractDomain for WriteSetState {
    fn join(&mut self, other: &Self) -> JoinResult {
        let mut changed = self.local_aliases.join(&other.local_aliases);
        changed = changed.combine(self.reg_aliases.join(&other.reg_aliases));
        changed = changed.combine(self.reg_values.join(&other.reg_values));
        changed = changed.combine(self.local_values.join(&other.local_values));
        changed = changed.combine(self.writes.join(&other.writes));
        // Join ownership flows pointwise.
        for (ownership, other_set) in &other.ownership_flows {
            match self.ownership_flows.get_mut(ownership) {
                Some(my_set) => {
                    changed = changed.combine(my_set.join(other_set));
                }
                None => {
                    self.ownership_flows.insert(*ownership, other_set.clone());
                    changed = JoinResult::Changed;
                }
            }
        }
        changed
    }
}

// =============================================================================
// Initial state

/// Create the initial state for a function with `num_params` parameters.
///
/// Each parameter `i` gets an alias set `{ Formal(i) }`.
pub fn initial_state(num_params: usize) -> WriteSetState {
    let mut state = WriteSetState::default();
    for i in 0..num_params {
        state.local_aliases.insert(
            i,
            SetDomain::singleton(AccessPath::new_root(Root::formal(i))),
        );
        state
            .local_values
            .insert(i, Value::Env(AccessPath::new_root(Root::formal(i))));
    }
    state
}

// =============================================================================
// Resolve helpers

/// Resolve a `Trivial` operand to its alias set.
///
/// - `Trivial::Register(r)` → look up `reg_aliases[r.name]`
/// - `Trivial::Immediate(_)` → empty set (constants don't alias formals)
fn resolve_trivial(state: &WriteSetState, t: &Trivial) -> AliasSet {
    match t {
        Trivial::Register(r) => state.reg_aliases.get(&r.name).cloned().unwrap_or_default(),
        Trivial::Immediate(_) => AliasSet::default(),
    }
}

/// Resolve a `Trivial` operand to its abstract value.
///
/// - `Trivial::Immediate(mv)` → `Value::from_move_value(mv)`
/// - `Trivial::Register(r)` → look up `reg_values[r.name]`, defaulting to Unknown
fn resolve_value(state: &WriteSetState, t: &Trivial) -> Value {
    match t {
        Trivial::Immediate(mv) => Value::from_move_value(mv),
        Trivial::Register(r) => state
            .reg_values
            .get(&r.name)
            .cloned()
            .unwrap_or(Value::Unknown),
    }
}

/// Check if a type is a mutable reference.
fn is_mut_ref(ty: &Type) -> bool {
    matches!(ty, Type::Reference(true, _))
}

/// Check if a type is by-value (not a reference).
fn is_by_value(ty: &Type) -> bool {
    !matches!(ty, Type::Reference(_, _))
}

/// Record writes for a set of access paths into the trie.
fn record_writes(writes: &mut AccessPathTrie<Tracked>, aliases: &AliasSet) {
    for ap in aliases.iter() {
        let strong = ap.is_statically_known();
        writes.update_access_path(ap.clone(), Tracked, strong);
    }
}

/// Record writes for aliases extended by an offset.
fn record_writes_with_offset(
    writes: &mut AccessPathTrie<Tracked>,
    aliases: &AliasSet,
    offset: Offset,
) {
    for ap in aliases.iter() {
        let mut extended = ap.clone();
        extended.add_offset(offset.clone());
        let strong = extended.is_statically_known();
        writes.update_access_path(extended, Tracked, strong);
    }
}

/// Extract the object type from a normalized type.
/// Returns a clone of the type if it's a Datatype, otherwise None.
fn extract_object_type(ty: &Type, unwrap: bool) -> Option<Type> {
    use move_binary_format::normalized::Type as NT;

    let target_ty = if unwrap {
        // For Receiving<T>, extract T
        match ty {
            NT::Datatype(dt) => {
                if let Some(inner) = dt.type_arguments.first() {
                    inner
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    } else {
        ty
    };

    // Return the type if it's a Datatype
    match target_ty {
        NT::Datatype(_) => Some(target_ty.clone()),
        _ => None,
    }
}

/// Record ownership flows with type information.
/// If no type is available, uses a sentinel U8 type as placeholder.
fn record_ownership_flow_with_type(
    ownership_flows: &mut BTreeMap<Ownership, SetDomain<(AccessPath, Type)>>,
    ownership: Ownership,
    aliases: &AliasSet,
    ty: Option<Type>,
) {
    let set = ownership_flows.entry(ownership).or_default();
    for ap in aliases.iter() {
        let actual_ty = ty.clone().unwrap_or(Type::U8);
        set.insert((ap.clone(), actual_ty));
    }
}

// =============================================================================
// Transfer functions

/// Write-set transfer functions (forward analysis).
pub struct WriteSet<'a> {
    /// Current block label — set by the analysis driver before processing
    /// each block.
    current_label: std::cell::Cell<Label>,
    /// The Sui framework address (0x2), cached.
    sui_addr: AccountAddress,
    /// The Move standard library address (0x1), cached.
    std_addr: AccountAddress,
    /// Fully qualified module ID for globally unique bytecode locations.
    func_module: normalized::ModuleId<Symbol>,
    /// Function name for globally unique bytecode locations.
    func_name: Symbol,
    /// Callee summaries for interprocedural analysis. When `Some`, calls to
    /// functions with entries in this map use `apply_summary` instead of
    /// conservative handling.
    summaries: Option<&'a BTreeMap<FunctionId, FunctionSummary>>,
}

impl<'a> WriteSet<'a> {
    pub fn new(func_module: normalized::ModuleId<Symbol>, func_name: Symbol) -> Self {
        Self {
            current_label: std::cell::Cell::new(0),
            sui_addr: sui_addr(),
            std_addr: AccountAddress::from_hex_literal("0x1").unwrap(),
            func_module,
            func_name,
            summaries: None,
        }
    }

    pub fn with_summaries(
        func_module: normalized::ModuleId<Symbol>,
        func_name: Symbol,
        summaries: &'a BTreeMap<FunctionId, FunctionSummary>,
    ) -> Self {
        Self {
            current_label: std::cell::Cell::new(0),
            sui_addr: sui_addr(),
            std_addr: AccountAddress::from_hex_literal("0x1").unwrap(),
            func_module,
            func_name,
            summaries: Some(summaries),
        }
    }
}

impl<'a> TransferFunctions for WriteSet<'a> {
    type State = WriteSetState;
    const BACKWARD: bool = false;

    fn execute(&self, state: &mut Self::State, instr: &Instruction, idx: usize) {
        let label = self.current_label.get();

        match instr {
            // ── StoreLoc { loc, value } ─────────────────────────────────
            // local_aliases[loc] = resolve(value)
            Instruction::StoreLoc { loc, value } => {
                let aliases = resolve_trivial(state, value);
                let val = resolve_value(state, value);
                state.local_aliases.insert(*loc, aliases);
                state.local_values.insert(*loc, val);
            }

            // ── AssignReg { lhs, rhs } ─────────────────────────────────
            Instruction::AssignReg { lhs, rhs } => {
                match rhs {
                    // Load from local: reg_aliases[r] = local_aliases[loc]
                    //
                    // Move / Borrow: the value (or a reference to it)
                    // still corresponds to the same formal, so aliases
                    // propagate.
                    //
                    // Copy on a *reference* type: copying a ref yields
                    // another ref to the same data — aliases propagate.
                    //
                    // Copy on a *by-value* type: Move performs a deep
                    // copy.  The resulting value is independent of the
                    // original, so we break aliasing (empty set).
                    RValue::Local {
                        op: LocalOp::Move | LocalOp::Borrow(_),
                        arg,
                    } => {
                        let aliases = state.local_aliases.get(arg).cloned().unwrap_or_default();
                        let val = state
                            .local_values
                            .get(arg)
                            .cloned()
                            .unwrap_or(Value::Unknown);
                        if let Some(r) = lhs.first() {
                            state.reg_aliases.insert(r.name, aliases);
                            state.reg_values.insert(r.name, val);
                        }
                    }
                    RValue::Local {
                        op: LocalOp::Copy,
                        arg,
                    } => {
                        let val = state
                            .local_values
                            .get(arg)
                            .cloned()
                            .unwrap_or(Value::Unknown);
                        if let Some(r) = lhs.first() {
                            if is_by_value(&r.ty) {
                                // Deep copy — independent value, no aliasing.
                                state.reg_aliases.insert(r.name, AliasSet::default());
                            } else {
                                // Reference copy — still points to the same data.
                                let aliases =
                                    state.local_aliases.get(arg).cloned().unwrap_or_default();
                                state.reg_aliases.insert(r.name, aliases);
                            }
                            state.reg_values.insert(r.name, val);
                        }
                    }

                    // Trivial passthrough
                    RValue::Trivial(t) => {
                        let aliases = resolve_trivial(state, t);
                        let val = resolve_value(state, t);
                        if let Some(r) = lhs.first() {
                            state.reg_aliases.insert(r.name, aliases);
                            state.reg_values.insert(r.name, val);
                        }
                    }

                    // Constant: fresh, no aliases; track value
                    RValue::Constant(c) => {
                        let val = Value::from_normalized_constant(c);
                        if let Some(r) = lhs.first() {
                            state.reg_aliases.insert(r.name, AliasSet::default());
                            state.reg_values.insert(r.name, val);
                        }
                    }

                    // Data operations
                    RValue::Data { op, args } => {
                        self.handle_data_op(state, lhs, op, args, label, idx);
                    }

                    // Call
                    RValue::Call { target, args } => {
                        self.handle_call(state, lhs, target, args, label, idx);
                    }

                    // Primitive arithmetic/logical: fresh values, no aliases
                    RValue::Primitive { .. } => {
                        for r in lhs {
                            state.reg_aliases.insert(r.name, AliasSet::default());
                            state.reg_values.insert(r.name, Value::Unknown);
                        }
                    }
                }
            }

            // ── Drop ────────────────────────────────────────────────────
            Instruction::Drop(reg) => {
                state.reg_aliases.remove(&reg.name);
                state.reg_values.remove(&reg.name);
            }

            // Other instructions (Jump, JumpIf, Return, Abort, Nop,
            // VariantSwitch, NotImplemented) don't affect aliases or writes.
            _ => {}
        }
    }
}

impl<'a> WriteSet<'a> {
    /// Handle `DataOp` instructions.
    fn handle_data_op(
        &self,
        state: &mut WriteSetState,
        lhs: &[Register],
        op: &DataOp,
        args: &[Trivial],
        label: Label,
        idx: usize,
    ) {
        match op {
            // ── Field borrowing ─────────────────────────────────────
            // reg_aliases[r] = { ap + .field | ap in resolve(base) }
            // reg_values[r] = base_record.field (if base is a Record)
            DataOp::MutBorrowField(field_ref) | DataOp::ImmBorrowField(field_ref) => {
                if let (Some(r), Some(base)) = (lhs.first(), args.first()) {
                    let base_aliases = resolve_trivial(state, base);
                    let base_value = resolve_value(state, base);
                    let field_name = field_ref.field.name;
                    let extended: AliasSet = base_aliases
                        .iter()
                        .map(|ap| {
                            match ap.offsets().last() {
                                // If path ends with wildcard, keep it as wildcard.
                                Some(Offset::Wildcard) => ap.clone(),
                                // If path ends with VectorIndex(Unknown), we don't
                                // know which element → wildcard for the field.
                                Some(Offset::VectorIndex(v)) if v.is_unknown() => {
                                    let mut ext = ap.clone();
                                    ext.add_offset(Offset::wildcard());
                                    ext
                                }
                                // Otherwise (including VectorIndex with a constant),
                                // add the specific field offset.
                                _ => {
                                    let mut ext = ap.clone();
                                    ext.add_offset(Offset::field(field_name));
                                    ext
                                }
                            }
                        })
                        .collect();
                    state.reg_aliases.insert(r.name, extended);

                    // Extract field value from Record or propagate Env
                    let field_value = if let Value::Record(ref map) = base_value {
                        map.get(&field_name).cloned().unwrap_or(Value::Unknown)
                    } else if let Value::Env(ref path) = base_value {
                        let mut field_path = path.clone();
                        field_path.add_offset(Offset::field(field_name));
                        Value::Env(field_path)
                    } else {
                        Value::Unknown
                    };
                    state.reg_values.insert(r.name, field_value);
                }
            }

            // ── WriteRef: WRITE target ──────────────────────────────
            DataOp::WriteRef => {
                if let Some(target) = args.first() {
                    let target_aliases = resolve_trivial(state, target);
                    record_writes(&mut state.writes, &target_aliases);
                }
            }

            // ── ReadRef: deep copy, breaks aliasing ──────────────────
            // In Move, `*ref` produces a deep copy of the referent.
            // The resulting value is independent — mutations to the
            // copy are NOT writes to the original.
            // However, if the reference has a known value (e.g., from BorrowField
            // of a Record), we should copy that value.
            DataOp::ReadRef => {
                if let (Some(r), Some(base)) = (lhs.first(), args.first()) {
                    let base_value = resolve_value(state, base);
                    state.reg_aliases.insert(r.name, AliasSet::default());
                    // Copy the value from the reference (for Record field reads)
                    state.reg_values.insert(r.name, base_value);
                }
            }

            // ── FreezeRef: pass through aliases ─────────────────────
            DataOp::FreezeRef => {
                if let (Some(r), Some(base)) = (lhs.first(), args.first()) {
                    let aliases = resolve_trivial(state, base);
                    state.reg_aliases.insert(r.name, aliases);
                    state.reg_values.insert(r.name, Value::Unknown);
                }
            }

            // ── VecMutBorrow: reg = { ap + [v] | ap in resolve(vec) }
            DataOp::VecMutBorrow(_) => {
                if let (Some(r), Some(vec_arg)) = (lhs.first(), args.first()) {
                    let vec_aliases = resolve_trivial(state, vec_arg);
                    let index_value = args
                        .get(1)
                        .map(|idx| resolve_value(state, idx))
                        .unwrap_or(Value::Unknown);
                    let offset = Offset::vector_index(index_value);
                    let extended: AliasSet = vec_aliases
                        .iter()
                        .map(|ap| {
                            let mut ext = ap.clone();
                            ext.add_offset(offset.clone());
                            ext
                        })
                        .collect();
                    state.reg_aliases.insert(r.name, extended);
                    state.reg_values.insert(r.name, Value::Unknown);
                }
            }

            // ── VecImmBorrow: similar but immutable ─────────────────
            DataOp::VecImmBorrow(_) => {
                if let (Some(r), Some(vec_arg)) = (lhs.first(), args.first()) {
                    let vec_aliases = resolve_trivial(state, vec_arg);
                    let index_value = args
                        .get(1)
                        .map(|idx| resolve_value(state, idx))
                        .unwrap_or(Value::Unknown);
                    let offset = Offset::vector_index(index_value);
                    let extended: AliasSet = vec_aliases
                        .iter()
                        .map(|ap| {
                            let mut ext = ap.clone();
                            ext.add_offset(offset.clone());
                            ext
                        })
                        .collect();
                    state.reg_aliases.insert(r.name, extended);
                    state.reg_values.insert(r.name, Value::Unknown);
                }
            }

            // ── VecPushBack / VecPopBack / VecSwap: WRITE vec[_] ───
            DataOp::VecPushBack(_) | DataOp::VecPopBack(_) | DataOp::VecSwap(_) => {
                if let Some(vec_arg) = args.first() {
                    let vec_aliases = resolve_trivial(state, vec_arg);
                    record_writes_with_offset(
                        &mut state.writes,
                        &vec_aliases,
                        Offset::vector_index_unknown(),
                    );
                }
            }

            // ── Pack: fresh value with Pack root + Record tracking ──────
            DataOp::Pack(struct_ref) => {
                if let Some(r) = lhs.first() {
                    let pack_root = Root::pack(label, idx);
                    state.reg_aliases.insert(
                        r.name,
                        SetDomain::singleton(AccessPath::new_root(pack_root)),
                    );

                    // Build a Record from the packed arguments
                    let field_names: Vec<Symbol> =
                        struct_ref.struct_.fields.0.keys().copied().collect();

                    let mut record = std::collections::BTreeMap::new();
                    for (i, arg) in args.iter().enumerate() {
                        if let Some(&field_name) = field_names.get(i) {
                            let value = resolve_value(state, arg);
                            // Only insert deterministic values (not Unknown)
                            if !value.is_unknown() {
                                record.insert(field_name, value);
                            }
                        }
                    }

                    state.reg_values.insert(r.name, Value::Record(record));
                }
                for r in lhs.iter().skip(1) {
                    state.reg_aliases.insert(r.name, AliasSet::default());
                    state.reg_values.insert(r.name, Value::Unknown);
                }
            }

            // ── PackVariant: fresh value with Pack root + Record tracking ──────
            DataOp::PackVariant(variant_ref) => {
                if let Some(r) = lhs.first() {
                    let pack_root = Root::pack(label, idx);
                    state.reg_aliases.insert(
                        r.name,
                        SetDomain::singleton(AccessPath::new_root(pack_root)),
                    );

                    // Build a Record from the packed arguments
                    let field_names: Vec<Symbol> =
                        variant_ref.variant.fields.0.keys().copied().collect();

                    let mut record = std::collections::BTreeMap::new();
                    for (i, arg) in args.iter().enumerate() {
                        if let Some(&field_name) = field_names.get(i) {
                            let value = resolve_value(state, arg);
                            // Only insert deterministic values (not Unknown)
                            if !value.is_unknown() {
                                record.insert(field_name, value);
                            }
                        }
                    }

                    state.reg_values.insert(r.name, Value::Record(record));
                }
                for r in lhs.iter().skip(1) {
                    state.reg_aliases.insert(r.name, AliasSet::default());
                    state.reg_values.insert(r.name, Value::Unknown);
                }
            }

            // ── Unpack: destructure struct → alias each field to base.field + extract values
            DataOp::Unpack(struct_ref) => {
                if let Some(base) = args.first() {
                    let base_aliases = resolve_trivial(state, base);
                    let base_value = resolve_value(state, base);
                    let field_names: Vec<Symbol> =
                        struct_ref.struct_.fields.0.keys().copied().collect();
                    for (i, r) in lhs.iter().enumerate() {
                        if let Some(&fname) = field_names.get(i) {
                            // Alias handling (unchanged)
                            let extended: AliasSet = base_aliases
                                .iter()
                                .map(|ap| {
                                    let mut ext = ap.clone();
                                    ext.add_offset(Offset::field(fname));
                                    ext
                                })
                                .collect();
                            state.reg_aliases.insert(r.name, extended);

                            // Value handling: extract from Record or propagate Env
                            let field_value = if let Value::Record(ref map) = base_value {
                                map.get(&fname).cloned().unwrap_or(Value::Unknown)
                            } else if let Value::Env(ref path) = base_value {
                                let mut field_path = path.clone();
                                field_path.add_offset(Offset::field(fname));
                                Value::Env(field_path)
                            } else {
                                Value::Unknown
                            };
                            state.reg_values.insert(r.name, field_value);
                        } else {
                            state.reg_aliases.insert(r.name, AliasSet::default());
                            state.reg_values.insert(r.name, Value::Unknown);
                        }
                    }
                } else {
                    for r in lhs {
                        state.reg_aliases.insert(r.name, AliasSet::default());
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
            }

            // ── UnpackVariant*: destructures → extract from Record if possible
            DataOp::UnpackVariant(variant_ref) => {
                if let Some(base) = args.first() {
                    let base_value = resolve_value(state, base);
                    let field_names: Vec<Symbol> =
                        variant_ref.variant.fields.0.keys().copied().collect();
                    for (i, r) in lhs.iter().enumerate() {
                        if let Some(&fname) = field_names.get(i) {
                            // Extract value from Record or propagate Env
                            let field_value = if let Value::Record(ref map) = base_value {
                                map.get(&fname).cloned().unwrap_or(Value::Unknown)
                            } else if let Value::Env(ref path) = base_value {
                                let mut field_path = path.clone();
                                field_path.add_offset(Offset::field(fname));
                                Value::Env(field_path)
                            } else {
                                Value::Unknown
                            };
                            state.reg_values.insert(r.name, field_value);
                        } else {
                            state.reg_values.insert(r.name, Value::Unknown);
                        }
                        state.reg_aliases.insert(r.name, AliasSet::default());
                    }
                } else {
                    for r in lhs {
                        state.reg_aliases.insert(r.name, AliasSet::default());
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
            }

            // ── UnpackVariant*Ref: conservative (no Record tracking for refs)
            DataOp::UnpackVariantImmRef(_) | DataOp::UnpackVariantMutRef(_) => {
                for r in lhs {
                    state.reg_aliases.insert(r.name, AliasSet::default());
                    state.reg_values.insert(r.name, Value::Unknown);
                }
            }

            // ── VecPack / VecUnpack / VecLen: fresh values ──────────
            DataOp::VecPack(_) | DataOp::VecUnpack(_) | DataOp::VecLen(_) => {
                for r in lhs {
                    state.reg_aliases.insert(r.name, AliasSet::default());
                    state.reg_values.insert(r.name, Value::Unknown);
                }
            }
        }
    }

    /// Handle call instructions.
    ///
    /// In interprocedural mode, applies callee summaries when available.
    /// Falls back to conservative handling for native/unknown functions.
    fn handle_call(
        &self,
        state: &mut WriteSetState,
        lhs: &[Register],
        target: &(normalized::ModuleId<Symbol>, Symbol),
        args: &[Trivial],
        label: Label,
        idx: usize,
    ) {
        // ── Dynamic field calls are treated as special instructions ────────
        if self.handle_dynamic_field_call(state, lhs, target, args, label, idx) {
            return;
        }

        // ── Option calls are treated as special instructions ────────────
        if self.handle_option_call(state, lhs, target, args, label, idx) {
            return;
        }

        // ── Object module calls ──────────────────────────────────────────
        if self.handle_object_call(state, lhs, target, args, label, idx) {
            return;
        }

        // ── Transfer specs: always checked before summaries ──────────────
        // Transfer functions (transfer, share, freeze, etc.) have special
        // ownership semantics that can't be captured by normal summaries.
        // We check these first so they work correctly even when the
        // framework function has a Move body that gets analyzed.
        if target.0.address == self.sui_addr && target.0.name.as_str() == "transfer" {
            let fn_name = target.1.as_str();
            let mut matched = false;
            for spec in TRANSFER_SPECS {
                if fn_name == spec.name {
                    matched = true;
                    if let Some(arg) = args.get(spec.arg_index) {
                        let aliases = resolve_trivial(state, arg);

                        // Extract type information from register
                        let ty = if let Trivial::Register(reg) = arg {
                            extract_object_type(&reg.ty, spec.unwrap)
                        } else {
                            None
                        };

                        record_ownership_flow_with_type(
                            &mut state.ownership_flows,
                            spec.ownership,
                            &aliases,
                            ty,
                        );
                    }
                }
            }
            if matched {
                // Transfer functions are void-returning, no lhs to bind.
                return;
            }
        }

        // ── Interprocedural: apply callee summary if available ───────────
        let callee_id: FunctionId = (target.0.clone(), target.1);
        if let Some(summaries) = self.summaries {
            if let Some(summary) = summaries.get(&callee_id) {
                apply_summary(state, summary, args, lhs, label, idx);
                return;
            }
        }

        // ── Conservative fallback (intraprocedural or native functions) ──

        // 1. Conservative write handling: for each &mut arg, assume the
        //    callee may write through it.  For by-value args, only record
        //    a write when the callee returns something (lhs is non-empty);
        //    a void-returning callee that consumes a value is almost
        //    certainly destroying it, not writing back to the original
        //    location.
        let void_call = lhs.is_empty();
        for arg in args {
            if let Trivial::Register(r) = arg {
                let ty: &Type = &r.ty;
                if is_mut_ref(ty) || (is_by_value(ty) && !void_call) {
                    let aliases = state.reg_aliases.get(&r.name).cloned().unwrap_or_default();
                    record_writes(&mut state.writes, &aliases);
                }
            }
        }

        // 2. Assign fresh CallReturn roots to each return register.
        for (return_idx, r) in lhs.iter().enumerate() {
            let cr_root = Root::call_return(label, idx, return_idx);
            state
                .reg_aliases
                .insert(r.name, SetDomain::singleton(AccessPath::new_root(cr_root)));
            state.reg_values.insert(r.name, Value::Unknown);
        }
    }

    /// Handle calls to `0x2::object` module functions.
    ///
    /// Models `object::new` (FreshUID allocation) and pure identity accessors
    /// (`uid_to_inner`, `uid_as_inner`, `uid_to_address`, `uid_to_bytes`,
    /// `id_to_address`, `id_to_bytes`) that propagate the abstract value from
    /// their first argument without recording any writes.
    ///
    /// Returns `true` if the call was handled.
    fn handle_object_call(
        &self,
        state: &mut WriteSetState,
        lhs: &[Register],
        target: &(normalized::ModuleId<Symbol>, Symbol),
        args: &[Trivial],
        label: Label,
        idx: usize,
    ) -> bool {
        if target.0.address != self.sui_addr || target.0.name.as_str() != "object" {
            return false;
        }

        match target.1.as_str() {
            // ── object::new(ctx) → FreshUID at this allocation site ──
            "new" => {
                // Conservative write for &mut TxContext arg.
                for arg in args {
                    if let Trivial::Register(r) = arg {
                        if is_mut_ref(&r.ty) {
                            let aliases =
                                state.reg_aliases.get(&r.name).cloned().unwrap_or_default();
                            record_writes(&mut state.writes, &aliases);
                        }
                    }
                }
                // Return register: Pack root (freshly created at this call site)
                // + FreshUID value.
                let loc = BytecodeLoc {
                    module_id: self.func_module.clone(),
                    func_name: self.func_name,
                    label,
                    instr_idx: idx,
                };
                if let Some(r) = lhs.first() {
                    let pack_root = Root::pack(label, idx);
                    state.reg_aliases.insert(
                        r.name,
                        SetDomain::singleton(AccessPath::new_root(pack_root)),
                    );
                    state
                        .reg_values
                        .insert(r.name, Value::FreshUID(loc.clone()));
                }
            }

            // ── Pure identity accessors: propagate aliases from arg[0] ─
            // These are all read-only field accesses in the Sui framework
            // that extract identity information from UID/ID values.
            // None take &mut, none write anything. The return IS the
            // input structurally, so we propagate the alias set.
            "uid_to_inner" | "uid_as_inner" | "uid_to_address" | "uid_to_bytes"
            | "id_to_address" | "id_to_bytes" => {
                let val = args
                    .first()
                    .map(|a| resolve_value(state, a))
                    .unwrap_or(Value::Unknown);
                let aliases = args
                    .first()
                    .map(|a| resolve_trivial(state, a))
                    .unwrap_or_default();
                if let Some(r) = lhs.first() {
                    if aliases.is_empty() {
                        // No aliases to propagate — use Pack root as fallback.
                        let pack_root = Root::pack(label, idx);
                        state.reg_aliases.insert(
                            r.name,
                            SetDomain::singleton(AccessPath::new_root(pack_root)),
                        );
                    } else {
                        state.reg_aliases.insert(r.name, aliases);
                    }
                    state.reg_values.insert(r.name, val);
                }
            }

            _ => return false,
        }
        true
    }

    /// Handle calls to `0x2::dynamic_field` and `0x2::dynamic_object_field`
    /// `{add, remove, remove_if_exists, borrow_mut}` as special instructions
    /// rather than generic calls.
    ///
    /// Returns `true` if the call was handled (caller should not fall through
    /// to conservative handling).
    fn handle_dynamic_field_call(
        &self,
        state: &mut WriteSetState,
        lhs: &[Register],
        target: &(normalized::ModuleId<Symbol>, Symbol),
        args: &[Trivial],
        _label: Label,
        _idx: usize,
    ) -> bool {
        if target.0.address != self.sui_addr {
            return false;
        }

        let is_dynamic_field = match target.0.name.as_str() {
            "dynamic_field" => true,
            "dynamic_object_field" => false,
            _ => return false,
        };

        // Resolve the key argument (arg 1) to get a constant value if possible.
        let key_value = args
            .get(1)
            .map(|k| resolve_value(state, k))
            .unwrap_or(Value::Unknown);
        let key_is_unknown = key_value.is_unknown();

        let child_offset = if is_dynamic_field {
            Offset::dynamic_field(key_value)
        } else {
            Offset::dynamic_object_field(key_value)
        };

        let fn_name = target.1.as_str();
        match fn_name {
            // add(&mut UID, Name, Value)
            // remove(&mut UID, Name) -> Value
            // remove_if_exists(&mut UID, Name) -> Option<Value>
            // internal_add, internal_remove (dynamic_object_field only)
            //   Write: parent/{_} or parent/{_obj}
            "add" | "remove" | "remove_if_exists" | "internal_add" | "internal_remove" => {
                if let Some(uid_arg) = args.first() {
                    let uid_aliases = resolve_trivial(state, uid_arg);
                    let parent_dynamic: AliasSet = uid_aliases
                        .iter()
                        .map(|ap| ap.to_parent_dynamic_child(child_offset.clone()))
                        .collect();
                    record_writes(&mut state.writes, &parent_dynamic);
                    // Alias return values to the dynamic child path
                    // (remove/remove_if_exists return the removed value).
                    if let Some(r) = lhs.first() {
                        state.reg_aliases.insert(r.name, parent_dynamic);
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
                true
            }

            // borrow_mut(&mut UID, Name) -> &mut Value
            // internal_borrow_mut (dynamic_object_field only)
            //   When key is unknown: aliases parent/{_}/* (wildcard prevents
            //     false-precise field paths under an unknown child)
            //   When key is constant: aliases parent/{k} (statically known,
            //     enables strong updates and precise field tracking)
            "borrow_mut" | "internal_borrow_mut" => {
                if let Some(uid_arg) = args.first() {
                    let uid_aliases = resolve_trivial(state, uid_arg);
                    let parent_dynamic: AliasSet = uid_aliases
                        .iter()
                        .map(|ap| {
                            let mut path = ap.to_parent_dynamic_child(child_offset.clone());
                            // Only add wildcard when key is unknown. With a
                            // constant key the offset is statically known, so
                            // field accesses through the ref produce precise
                            // paths that support strong updates.
                            if key_is_unknown {
                                path.add_offset(Offset::wildcard());
                            }
                            path
                        })
                        .collect();
                    if let Some(r) = lhs.first() {
                        state.reg_aliases.insert(r.name, parent_dynamic);
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
                true
            }

            _ => false,
        }
    }

    /// Handle calls to `0x1::option::{fill, extract, swap, swap_or_fill,
    /// borrow_mut}` with precise write semantics.
    ///
    /// Option is internally `{ vec: vector<Element> }` with at most one
    /// element.  We model the content slot as `VectorIndex(Constant(0))`.
    ///
    /// Returns `true` if the call was handled.
    fn handle_option_call(
        &self,
        state: &mut WriteSetState,
        lhs: &[Register],
        target: &(normalized::ModuleId<Symbol>, Symbol),
        args: &[Trivial],
        _label: Label,
        _idx: usize,
    ) -> bool {
        if target.0.address != self.std_addr || target.0.name.as_str() != "option" {
            return false;
        }

        let index_zero = Offset::vector_index(Value::Constant(crate::value::Constant::Num(0)));

        let fn_name = target.1.as_str();
        match fn_name {
            // destroy_some(Option<E>) -> E
            //   Option is consumed by value.  Return value aliases opt[0]
            //   so downstream ownership flows trace back to the original
            //   container.  No write recorded (the option is consumed, not
            //   mutated in place).
            "destroy_some" => {
                if let Some(opt_arg) = args.first() {
                    let opt_aliases = resolve_trivial(state, opt_arg);
                    let extended: AliasSet = opt_aliases
                        .iter()
                        .map(|ap| {
                            let mut ext = ap.clone();
                            ext.add_offset(index_zero.clone());
                            ext
                        })
                        .collect();
                    if let Some(r) = lhs.first() {
                        state.reg_aliases.insert(r.name, extended);
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
                true
            }

            // extract(&mut Option<E>) -> E
            // swap(&mut Option<E>, E) -> E
            //   Write: opt[0].  Return value aliases opt[0] (the element
            //   that was inside the option), so downstream ownership flows
            //   trace back to the original container.
            "extract" | "swap" => {
                if let Some(opt_arg) = args.first() {
                    let opt_aliases = resolve_trivial(state, opt_arg);
                    record_writes_with_offset(&mut state.writes, &opt_aliases, index_zero.clone());
                    // Alias the return value to opt[0].
                    let extended: AliasSet = opt_aliases
                        .iter()
                        .map(|ap| {
                            let mut ext = ap.clone();
                            ext.add_offset(index_zero.clone());
                            ext
                        })
                        .collect();
                    if let Some(r) = lhs.first() {
                        state.reg_aliases.insert(r.name, extended);
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
                true
            }

            // fill(&mut Option<E>, E)
            //   Write: opt[0].  No return value.
            "fill" => {
                if let Some(opt_arg) = args.first() {
                    let opt_aliases = resolve_trivial(state, opt_arg);
                    record_writes_with_offset(&mut state.writes, &opt_aliases, index_zero);
                }
                true
            }

            // swap_or_fill(&mut Option<E>, E) -> Option<E>
            //   Write: opt[0].  Return value aliases the option path
            //   itself (the old Option container).
            "swap_or_fill" => {
                if let Some(opt_arg) = args.first() {
                    let opt_aliases = resolve_trivial(state, opt_arg);
                    record_writes_with_offset(&mut state.writes, &opt_aliases, index_zero);
                    // Alias return to the option path (the old container).
                    if let Some(r) = lhs.first() {
                        state.reg_aliases.insert(r.name, opt_aliases);
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
                true
            }

            // borrow_mut(&mut Option<E>) -> &mut E
            //   No immediate write; alias result to opt[0].
            "borrow_mut" => {
                if let Some(opt_arg) = args.first() {
                    let opt_aliases = resolve_trivial(state, opt_arg);
                    let extended: AliasSet = opt_aliases
                        .iter()
                        .map(|ap| {
                            let mut ext = ap.clone();
                            ext.add_offset(index_zero.clone());
                            ext
                        })
                        .collect();
                    if let Some(r) = lhs.first() {
                        state.reg_aliases.insert(r.name, extended);
                        state.reg_values.insert(r.name, Value::Unknown);
                    }
                }
                true
            }

            _ => false,
        }
    }
}

// =============================================================================
// Summary application (interprocedural)

/// Substitute values inside an offset: replace `Env(Formal(i))` values in
/// `VectorIndex`, `DynamicField`, and `DynamicObjectField` with actual
/// argument values.
fn substitute_offset(offset: &Offset, arg_values: &[Value]) -> Offset {
    match offset {
        Offset::Field(_) | Offset::Wildcard => offset.clone(),
        Offset::VectorIndex(v) => Offset::VectorIndex(v.substitute(arg_values)),
        Offset::DynamicField(v) => Offset::DynamicField(v.substitute(arg_values)),
        Offset::DynamicObjectField(v) => Offset::DynamicObjectField(v.substitute(arg_values)),
    }
}

/// Apply a callee's summary at a call site, substituting formal parameters
/// with actual arguments.
///
/// This replaces conservative call handling: instead of assuming all `&mut`
/// args are written and assigning opaque `CallReturn` roots, we use the
/// callee's precise summary to propagate writes, ownership flows, and
/// return values.
fn apply_summary(
    state: &mut WriteSetState,
    summary: &FunctionSummary,
    args: &[Trivial],
    lhs: &[Register],
    label: Label,
    idx: usize,
) {
    // 1. Build actual mappings: alias sets and values for each argument.
    let arg_aliases: Vec<AliasSet> = args.iter().map(|a| resolve_trivial(state, a)).collect();
    let arg_values: Vec<Value> = args.iter().map(|a| resolve_value(state, a)).collect();

    // 2. Substitute and merge writes.
    for (path, _tracked) in summary.writes.iter_paths() {
        match path.root() {
            Root::Formal(i) => {
                let formal_idx = *i;
                if formal_idx >= arg_aliases.len() {
                    debug_assert!(
                        false,
                        "formal index {} exceeds args.len() {}",
                        formal_idx,
                        arg_aliases.len()
                    );
                    continue;
                }
                let callee_offsets = path.offsets();
                for caller_alias in arg_aliases[formal_idx].iter() {
                    let mut new_path = caller_alias.clone();
                    for offset in callee_offsets {
                        new_path.add_offset(substitute_offset(offset, &arg_values));
                    }
                    let strong = new_path.is_statically_known();
                    state.writes.update_access_path(new_path, Tracked, strong);
                }
            }
            Root::Pack { .. } | Root::Local(_) | Root::Return(_) => {
                // Callee-internal roots — skip
            }
            Root::CallReturn { .. } => {
                // Should not exist in interprocedural summaries (except for
                // native function calls within the callee that weren't resolved).
                // We still merge them as-is since they represent writes through
                // opaque native call results within the callee.
            }
        }
    }

    // 3. Substitute and merge ownership flows.
    for (ownership, set) in &summary.ownership_flows {
        for (path, ty) in set.iter() {
            match path.root() {
                Root::Formal(i) => {
                    let formal_idx = *i;
                    if formal_idx >= arg_aliases.len() {
                        continue;
                    }
                    let callee_offsets = path.offsets();
                    let caller_set = state.ownership_flows.entry(*ownership).or_default();
                    for caller_alias in arg_aliases[formal_idx].iter() {
                        let mut new_path = caller_alias.clone();
                        for offset in callee_offsets {
                            new_path.add_offset(substitute_offset(offset, &arg_values));
                        }
                        caller_set.insert((new_path, ty.clone()));
                    }
                }
                Root::Pack { .. } => {
                    // Pack roots represent callee-created objects. Keep as-is:
                    // the display shows them as "(created)" which is correct.
                    let caller_set = state.ownership_flows.entry(*ownership).or_default();
                    caller_set.insert((path.clone(), ty.clone()));
                }
                _ => {
                    // Local/Return/CallReturn — skip
                }
            }
        }
    }

    // 4. Bind return values.
    for (return_idx, r) in lhs.iter().enumerate() {
        if return_idx < summary.return_values.len() {
            let callee_ret = &summary.return_values[return_idx];
            let substituted = callee_ret.substitute(&arg_values);

            // Derive alias set from the substituted value.
            match &substituted {
                Value::Env(path) => {
                    // The Env carries the formal-rooted identity in the caller's
                    // frame. Use it as the alias set.
                    state
                        .reg_aliases
                        .insert(r.name, SetDomain::singleton(path.clone()));
                    state.reg_values.insert(r.name, substituted);
                }
                _ => {
                    // Non-Env return (Record, Constant, FreshUID, Unknown):
                    // assign a fresh Pack root at this call site to maintain
                    // tracking of newly created objects through the caller.
                    let pack_root = Root::pack(label, idx);
                    state.reg_aliases.insert(
                        r.name,
                        SetDomain::singleton(AccessPath::new_root(pack_root)),
                    );
                    state.reg_values.insert(r.name, substituted);
                }
            }
        } else {
            // No return value info — assign a fresh CallReturn root (conservative).
            let cr_root = Root::call_return(label, idx, return_idx);
            state
                .reg_aliases
                .insert(r.name, SetDomain::singleton(AccessPath::new_root(cr_root)));
            state.reg_values.insert(r.name, Value::Unknown);
        }
    }
}

// =============================================================================
// Function summary

/// The result of analyzing a single function.
#[derive(Clone, Debug)]
pub struct FunctionSummary {
    /// Access paths that the function may write.
    pub writes: AccessPathTrie<Tracked>,
    /// Access paths with their types flowing into each ownership function category.
    pub ownership_flows: BTreeMap<Ownership, SetDomain<(AccessPath, Type)>>,
    /// Per-return-index abstract values. `Env(Formal(i).offsets)` tracks that
    /// the return value is (or contains) the i-th formal with the given offsets.
    /// Used by interprocedural analysis to propagate identity across call sites.
    pub return_values: Vec<Value>,
}

impl fmt::Display for FunctionSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "  writes: {}", self.writes)?;
        if self.ownership_flows.is_empty() {
            writeln!(f, "  ownership_flows: {{}}")?;
        } else {
            writeln!(f, "  ownership_flows:")?;
            for (ownership, set) in &self.ownership_flows {
                writeln!(f, "    {}: {:?}", ownership, set)?;
            }
        }
        Ok(())
    }
}

// =============================================================================
// Analysis entry point

/// Run the write-set analysis on a single function.
///
/// `num_params` is the number of formal parameters (locals 0..num_params are
/// treated as formals). `module_id` and `func_name` identify the function
/// globally for allocation-site abstraction in `Value::FreshUID`.
///
/// When `summaries` is `Some`, calls to functions with entries in the map
/// use interprocedural summary application instead of conservative handling.
pub fn analyze(
    func: &Function,
    num_params: usize,
    module_id: normalized::ModuleId<Symbol>,
    func_name: Symbol,
    summaries: Option<&BTreeMap<FunctionId, FunctionSummary>>,
) -> FunctionSummary {
    let transfer = match summaries {
        Some(s) => WriteSet::with_summaries(module_id, func_name, s),
        None => WriteSet::new(module_id, func_name),
    };
    let init = initial_state(num_params);

    // We need to manually drive the fixpoint because the transfer function
    // needs the current label (for CallReturn roots).
    use crate::dataflow::analysis::{BlockState, block_successors, compute_fallthrough_map};
    use std::collections::VecDeque;

    let fallthrough = compute_fallthrough_map(func);
    let mut state_map: StateMap<WriteSetState> = StateMap::new();
    let mut work_list = VecDeque::new();

    let bottom = WriteSetState::default();
    for &label in func.basic_blocks.keys() {
        let pre = if label == func.entry_label {
            init.clone()
        } else {
            bottom.clone()
        };
        state_map.insert(
            label,
            BlockState {
                pre: pre.clone(),
                post: pre,
            },
        );
    }
    work_list.push_back(func.entry_label);
    for &label in func.basic_blocks.keys() {
        if !work_list.contains(&label) {
            work_list.push_back(label);
        }
    }

    while let Some(label) = work_list.pop_front() {
        transfer.current_label.set(label);
        let pre = state_map[&label].pre.clone();
        let block = &func.basic_blocks[&label];

        let mut state = pre;
        for (idx, instr) in block.instructions.iter().enumerate() {
            transfer.execute(&mut state, instr, idx);
        }
        let post = state;

        for succ in block_successors(block, fallthrough.get(&label).copied()) {
            if let Some(succ_state) = state_map.get_mut(&succ) {
                if succ_state.pre.join(&post) == JoinResult::Changed && !work_list.contains(&succ) {
                    work_list.push_back(succ);
                }
            }
        }
        state_map.get_mut(&label).unwrap().post = post;
    }

    // Extract summary: merge the post-states of all exit blocks.
    let mut writes = AccessPathTrie::new();
    let mut ownership_flows: BTreeMap<Ownership, SetDomain<(AccessPath, Type)>> = BTreeMap::new();
    let mut return_values: Option<Vec<Value>> = None;

    // Actually, writes and ownership_flows accumulate monotonically through
    // the analysis (they only grow). So we can just take them from any
    // post-state of an exit block, or more simply, merge all post-states.
    for (_label, bs) in &state_map {
        writes.join(&bs.post.writes);
        for (ownership, set) in &bs.post.ownership_flows {
            match ownership_flows.get_mut(ownership) {
                Some(my_set) => {
                    my_set.join(set);
                }
                None => {
                    ownership_flows.insert(*ownership, set.clone());
                }
            }
        }
    }

    // Extract return values from Return instructions at exit blocks.
    for (_label, block) in &func.basic_blocks {
        if let Some(Instruction::Return(trivials)) = block.instructions.last() {
            let post = &state_map[_label].post;
            let values: Vec<Value> = trivials.iter().map(|t| resolve_value(post, t)).collect();
            match &mut return_values {
                None => {
                    return_values = Some(values);
                }
                Some(existing) => {
                    // Join across multiple return sites.
                    for (i, val) in values.into_iter().enumerate() {
                        if i < existing.len() {
                            existing[i].join(&val);
                        }
                    }
                }
            }
        }
    }

    FunctionSummary {
        writes,
        ownership_flows,
        return_values: return_values.unwrap_or_default(),
    }
}

/// Like [`analyze`], but additionally tracks the current SCC for the debug
/// assertion on missing summaries.
fn analyze_with_scc(
    func: &Function,
    num_params: usize,
    module_id: normalized::ModuleId<Symbol>,
    func_name: Symbol,
    summaries: &BTreeMap<FunctionId, FunctionSummary>,
    current_scc: &std::collections::BTreeSet<FunctionId>,
) -> FunctionSummary {
    let transfer = WriteSet::with_summaries_and_scc(module_id, func_name, summaries, current_scc);
    let init = initial_state(num_params);

    use crate::dataflow::analysis::{BlockState, block_successors, compute_fallthrough_map};
    use std::collections::VecDeque;

    let fallthrough = compute_fallthrough_map(func);
    let mut state_map: StateMap<WriteSetState> = StateMap::new();
    let mut work_list = VecDeque::new();

    let bottom = WriteSetState::default();
    for &label in func.basic_blocks.keys() {
        let pre = if label == func.entry_label {
            init.clone()
        } else {
            bottom.clone()
        };
        state_map.insert(
            label,
            BlockState {
                pre: pre.clone(),
                post: pre,
            },
        );
    }
    work_list.push_back(func.entry_label);
    for &label in func.basic_blocks.keys() {
        if !work_list.contains(&label) {
            work_list.push_back(label);
        }
    }

    while let Some(label) = work_list.pop_front() {
        transfer.current_label.set(label);
        let pre = state_map[&label].pre.clone();
        let block = &func.basic_blocks[&label];

        let mut state = pre;
        for (idx, instr) in block.instructions.iter().enumerate() {
            transfer.execute(&mut state, instr, idx);
        }
        let post = state;

        for succ in block_successors(block, fallthrough.get(&label).copied()) {
            if let Some(succ_state) = state_map.get_mut(&succ) {
                if succ_state.pre.join(&post) == JoinResult::Changed && !work_list.contains(&succ) {
                    work_list.push_back(succ);
                }
            }
        }
        state_map.get_mut(&label).unwrap().post = post;
    }

    let mut writes = AccessPathTrie::new();
    let mut ownership_flows: BTreeMap<Ownership, SetDomain<(AccessPath, Type)>> = BTreeMap::new();
    let mut return_values: Option<Vec<Value>> = None;

    for (_label, bs) in &state_map {
        writes.join(&bs.post.writes);
        for (ownership, set) in &bs.post.ownership_flows {
            match ownership_flows.get_mut(ownership) {
                Some(my_set) => {
                    my_set.join(set);
                }
                None => {
                    ownership_flows.insert(*ownership, set.clone());
                }
            }
        }
    }

    for (_label, block) in &func.basic_blocks {
        if let Some(Instruction::Return(trivials)) = block.instructions.last() {
            let post = &state_map[_label].post;
            let values: Vec<Value> = trivials.iter().map(|t| resolve_value(post, t)).collect();
            match &mut return_values {
                None => {
                    return_values = Some(values);
                }
                Some(existing) => {
                    for (i, val) in values.into_iter().enumerate() {
                        if i < existing.len() {
                            existing[i].join(&val);
                        }
                    }
                }
            }
        }
    }

    FunctionSummary {
        writes,
        ownership_flows,
        return_values: return_values.unwrap_or_default(),
    }
}

// =============================================================================
// Interprocedural analysis driver

use crate::call_graph::{CallGraph, TopologicalItem};
use move_stackless_bytecode_2::ast::StacklessBytecode;

/// Run interprocedural write-set analysis on all functions in the package.
///
/// Builds a lookup map from `FunctionId` to function bodies, iterates the
/// call graph in topological (bottom-up) order, and applies callee summaries
/// at each call site. Returns the complete summary map.
///
/// `native_summaries` provides hand-crafted summaries for native functions
/// (those without Move bodies). These are used as seed summaries so that
/// calls to native functions produce precise results.
///
/// For functions in mutually recursive SCCs, intra-SCC calls use conservative
/// fallback since the callee summaries aren't yet available. This is a known
/// precision limitation.
pub fn analyze_interprocedural(
    stackless: &StacklessBytecode,
    call_graph: &CallGraph,
    param_counts: &BTreeMap<(String, String), usize>,
    native_summaries: BTreeMap<FunctionId, FunctionSummary>,
) -> BTreeMap<FunctionId, FunctionSummary> {
    // Build a lookup map from FunctionId → (&Function, num_params, module_id, func_name).
    let mut func_lookup: BTreeMap<
        FunctionId,
        (&Function, usize, normalized::ModuleId<Symbol>, Symbol),
    > = BTreeMap::new();

    for package in &stackless.packages {
        for (module_name, module) in &package.modules {
            for (func_name, func) in &module.functions {
                if func.basic_blocks.is_empty() {
                    continue;
                }
                let module_id = normalized::ModuleId {
                    address: package.address,
                    name: *module_name,
                };
                let func_id: FunctionId = (module_id.clone(), *func_name);
                let num_params = *param_counts
                    .get(&(module_name.to_string(), func_name.to_string()))
                    .unwrap_or_else(|| {
                        panic!("param count not found for {}::{}", module_name, func_name)
                    });
                func_lookup.insert(func_id, (func, num_params, module_id, *func_name));
            }
        }
    }

    let mut summaries: BTreeMap<FunctionId, FunctionSummary> = native_summaries;

    for item in call_graph.topological_order() {
        match item {
            TopologicalItem::Single(func_id) => {
                if let Some(&(func, num_params, ref module_id, func_name)) =
                    func_lookup.get(&func_id)
                {
                    let summary = analyze(
                        func,
                        num_params,
                        module_id.clone(),
                        func_name,
                        Some(&summaries),
                    );
                    summaries.insert(func_id, summary);
                }
            }
            TopologicalItem::Recursive(scc) => {
                // For mutually recursive functions, analyze each with the
                // summaries computed so far. Intra-SCC calls to functions
                // not yet analyzed will use conservative fallback.
                let scc_set: std::collections::BTreeSet<FunctionId> =
                    scc.functions.iter().cloned().collect();
                for func_id in &scc.functions {
                    if let Some(&(func, num_params, ref module_id, func_name)) =
                        func_lookup.get(func_id)
                    {
                        let summary = analyze_with_scc(
                            func,
                            num_params,
                            module_id.clone(),
                            func_name,
                            &summaries,
                            &scc_set,
                        );
                        summaries.insert(func_id.clone(), summary);
                    }
                }
            }
        }
    }

    summaries
}

// =============================================================================
// Interprocedural analysis driver

use crate::call_graph::{CallGraph, TopologicalItem};
use move_stackless_bytecode_2::ast::StacklessBytecode;

/// Run interprocedural write-set analysis on all functions in the package.
///
/// Builds a lookup map from `FunctionId` to function bodies, iterates the
/// call graph in topological (bottom-up) order, and applies callee summaries
/// at each call site. Returns the complete summary map.
///
/// For functions in mutually recursive SCCs, intra-SCC calls use conservative
/// fallback since the callee summaries aren't yet available. This is a known
/// precision limitation.
pub fn analyze_interprocedural(
    stackless: &StacklessBytecode,
    call_graph: &CallGraph,
    param_counts: &BTreeMap<(String, String), usize>,
) -> BTreeMap<FunctionId, FunctionSummary> {
    // Build a lookup map from FunctionId → (&Function, num_params, module_id, func_name).
    let mut func_lookup: BTreeMap<
        FunctionId,
        (&Function, usize, normalized::ModuleId<Symbol>, Symbol),
    > = BTreeMap::new();

    for package in &stackless.packages {
        for (module_name, module) in &package.modules {
            for (func_name, func) in &module.functions {
                if func.basic_blocks.is_empty() {
                    continue;
                }
                let module_id = normalized::ModuleId {
                    address: package.address,
                    name: *module_name,
                };
                let func_id: FunctionId = (module_id.clone(), *func_name);
                let num_params = *param_counts
                    .get(&(module_name.to_string(), func_name.to_string()))
                    .unwrap_or_else(|| {
                        panic!("param count not found for {}::{}", module_name, func_name)
                    });
                func_lookup.insert(func_id, (func, num_params, module_id, *func_name));
            }
        }
    }

    let mut summaries: BTreeMap<FunctionId, FunctionSummary> = BTreeMap::new();

    for item in call_graph.topological_order() {
        match item {
            TopologicalItem::Single(func_id) => {
                if let Some(&(func, num_params, ref module_id, func_name)) =
                    func_lookup.get(&func_id)
                {
                    let summary = analyze(
                        func,
                        num_params,
                        module_id.clone(),
                        func_name,
                        Some(&summaries),
                    );
                    summaries.insert(func_id, summary);
                }
            }
            TopologicalItem::Recursive(scc) => {
                // For mutually recursive functions, analyze each with the
                // summaries computed so far. Intra-SCC calls to functions
                // not yet analyzed will use conservative fallback.
                for func_id in &scc.functions {
                    if let Some(&(func, num_params, ref module_id, func_name)) =
                        func_lookup.get(func_id)
                    {
                        let summary = analyze(
                            func,
                            num_params,
                            module_id.clone(),
                            func_name,
                            Some(&summaries),
                        );
                        summaries.insert(func_id.clone(), summary);
                    }
                }
            }
        }
    }

    summaries
}

// =============================================================================
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use move_stackless_bytecode_2::ast::*;
    use std::rc::Rc;

    fn sym(s: &str) -> Symbol {
        Symbol::from(s)
    }

    fn u64_type() -> Rc<Type> {
        Rc::new(Type::U64)
    }

    fn mut_ref_type() -> Rc<Type> {
        Rc::new(Type::Reference(true, Box::new(Type::U64)))
    }

    fn imm_ref_type() -> Rc<Type> {
        Rc::new(Type::Reference(false, Box::new(Type::U64)))
    }

    fn make_reg(id: RegId) -> Register {
        Register {
            name: id,
            ty: u64_type(),
        }
    }

    fn make_mut_ref_reg(id: RegId) -> Register {
        Register {
            name: id,
            ty: mut_ref_type(),
        }
    }

    fn make_imm_ref_reg(id: RegId) -> Register {
        Register {
            name: id,
            ty: imm_ref_type(),
        }
    }

    fn trivial_imm() -> Trivial {
        Trivial::Immediate(move_core_types::runtime_value::MoveValue::U64(0))
    }

    fn trivial_reg(id: RegId) -> Trivial {
        Trivial::Register(Register {
            name: id,
            ty: u64_type(),
        })
    }

    fn trivial_mut_ref_reg(id: RegId) -> Trivial {
        Trivial::Register(Register {
            name: id,
            ty: mut_ref_type(),
        })
    }

    fn make_function(blocks: Vec<(Label, Vec<Instruction>)>, entry: Label) -> Function {
        let basic_blocks = blocks
            .into_iter()
            .map(|(label, instrs)| (label, BasicBlock::from_instructions(label, instrs)))
            .collect();
        Function {
            name: sym("test"),
            entry_label: entry,
            basic_blocks,
        }
    }

    fn make_field_ref(struct_name: &str, field_name: &str) -> Box<normalized::FieldRef<Symbol>> {
        let addr = AccountAddress::from_hex_literal("0xabc").unwrap();
        let struct_ = Rc::new(normalized::Struct {
            defining_module: normalized::ModuleId {
                address: addr,
                name: sym("test_module"),
            },
            name: sym(struct_name),
            abilities: move_binary_format::file_format::AbilitySet::EMPTY,
            type_parameters: vec![],
            fields: normalized::Fields(Default::default()),
        });
        let field = Rc::new(normalized::Field {
            name: sym(field_name),
            type_: Type::U64,
        });
        Box::new(normalized::FieldRef {
            struct_,
            field,
            instantiation: Rc::new(vec![]),
        })
    }

    fn sui_module_id() -> normalized::ModuleId<Symbol> {
        normalized::ModuleId {
            address: sui_addr(),
            name: sym("transfer"),
        }
    }

    fn test_module_id() -> normalized::ModuleId<Symbol> {
        normalized::ModuleId {
            address: AccountAddress::from_hex_literal("0xcafe").unwrap(),
            name: sym("test_module"),
        }
    }

    /// Local wrapper so existing tests don't need to pass module_id/func_name.
    fn analyze(func: &Function, num_params: usize) -> FunctionSummary {
        super::analyze(func, num_params, test_module_id(), sym("test"), None)
    }

    // ─── Tests ───────────────────────────────────────────────────────────

    #[test]
    fn test_initial_state() {
        let state = initial_state(3);
        assert_eq!(state.local_aliases.len(), 3);
        let a0 = state.local_aliases.get(&0).unwrap();
        assert!(a0.contains(&AccessPath::new_root(Root::formal(0))));
    }

    #[test]
    fn test_store_loc_aliases() {
        // StoreLoc { loc: 1, value: reg(0) }
        // where reg(0) aliases Formal(0)
        let func = make_function(
            vec![(
                0,
                vec![
                    // Load local 0 (Formal(0)) into reg 0
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // Store reg 0 into local 1
                    Instruction::StoreLoc {
                        loc: 1,
                        value: trivial_reg(0),
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        // No writes expected (just copies).
        assert!(summary.writes.is_empty());
    }

    #[test]
    fn test_write_ref_through_mut_borrow_field() {
        // fun test(s: &mut MyStruct) { s.x = 42; }
        //
        // Block 0:
        //   r0 = Local { Copy, 0 }          // r0 aliases Formal(0)
        //   r1 = MutBorrowField(x, [r0])     // r1 aliases Formal(0).x
        //   _ = WriteRef([r1, r2])            // WRITE Formal(0).x
        //   Return
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(1)],
                        rhs: RValue::Data {
                            op: DataOp::MutBorrowField(make_field_ref("MyStruct", "x")),
                            args: vec![trivial_mut_ref_reg(0)],
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Data {
                            op: DataOp::WriteRef,
                            args: vec![trivial_mut_ref_reg(1), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        let write_path = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        assert!(summary.writes.get_access_path(&write_path).is_some());
    }

    #[test]
    fn test_conservative_call_by_value() {
        // fun test(obj: Coin) { consume(obj); }
        // By-value arg to void-returning call → no write (likely consumed)
        let target = (
            normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: sym("mod"),
            },
            sym("consume"),
        );
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target,
                            args: vec![trivial_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(
            summary.writes.get_access_path(&formal0).is_none(),
            "by-value arg to void call should not be written"
        );
    }

    #[test]
    fn test_conservative_call_mut_ref() {
        // fun test(x: &mut u64) { modify(x); }
        // &mut arg → conservative write on Formal(0)
        let target = (
            normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: sym("mod"),
            },
            sym("modify"),
        );
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target,
                            args: vec![trivial_mut_ref_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(summary.writes.get_access_path(&formal0).is_some());
    }

    #[test]
    fn test_call_immutable_ref_no_write() {
        // fun test(x: &u64) { read_only(x); }
        // &imm arg → no write
        let target = (
            normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: sym("mod"),
            },
            sym("read_only"),
        );
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_imm_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target,
                            args: vec![Trivial::Register(Register {
                                name: 0,
                                ty: imm_ref_type(),
                            })],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        assert!(summary.writes.is_empty());
    }

    #[test]
    fn test_call_return_root_tracking() {
        // fun test() { let x = create(); use(x); }
        // x gets CallReturn{B0,0,0} root
        let target = (
            normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: sym("factory"),
            },
            sym("create"),
        );
        let consume_target = (
            normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: sym("mod"),
            },
            sym("consume"),
        );
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = create()
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Call {
                            target,
                            args: vec![],
                        },
                    },
                    // transform(r0) -> r1 — by-value to non-void call,
                    // so writes CallReturn{B0,0,0}
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Call {
                            target: consume_target,
                            args: vec![trivial_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 0);
        let cr_path = AccessPath::new_root(Root::call_return(0, 0, 0));
        assert!(summary.writes.get_access_path(&cr_path).is_some());
    }

    #[test]
    fn test_ownership_flow_transfer() {
        // fun test(obj: Coin) { transfer::transfer(obj, @0x1); }
        // Formal(0) flows into Owned
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("transfer")),
                            args: vec![trivial_reg(0), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        let owned_set = summary.ownership_flows.get(&Ownership::Owned).unwrap();
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(owned_set.iter().any(|(ap, _)| ap == &formal0));
    }

    #[test]
    fn test_ownership_flow_share() {
        // fun test(obj: Pool) { transfer::share_object(obj); }
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("share_object")),
                            args: vec![trivial_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        let shared_set = summary.ownership_flows.get(&Ownership::Shared).unwrap();
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(shared_set.iter().any(|(ap, _)| ap == &formal0));
    }

    #[test]
    fn test_ownership_flow_freeze() {
        // fun test(obj: Config) { transfer::freeze_object(obj); }
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("freeze_object")),
                            args: vec![trivial_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        let imm_set = summary.ownership_flows.get(&Ownership::Immutable).unwrap();
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(imm_set.iter().any(|(ap, _)| ap == &formal0));
    }

    #[test]
    fn test_call_return_into_share() {
        // fun test() {
        //   let pool = create_pool();    // CallReturn{B0,0,0}
        //   transfer::share_object(pool);
        // }
        // CallReturn{B0,0,0} should appear in ownership_flows[Shared]
        let create_target = (
            normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: sym("factory"),
            },
            sym("create_pool"),
        );
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = create_pool()
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Call {
                            target: create_target,
                            args: vec![],
                        },
                    },
                    // store to local so we can pass to share
                    Instruction::StoreLoc {
                        loc: 0,
                        value: trivial_reg(0),
                    },
                    // r1 = load local 0
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 0,
                        },
                    },
                    // transfer::share_object(r1)
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("share_object")),
                            args: vec![trivial_reg(1)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 0);
        let shared_set = summary.ownership_flows.get(&Ownership::Shared).unwrap();
        let cr_path = AccessPath::new_root(Root::call_return(0, 0, 0));
        assert!(shared_set.iter().any(|(ap, _)| ap == &cr_path));
    }

    #[test]
    fn test_cross_block_alias_tracking() {
        // Block 0: r0 = Copy local 0; StoreLoc 1, r0; Jump(1)
        // Block 1: r1 = Move local 1; WriteRef([r1, ...]); Return
        // Should write Formal(0)
        let func = make_function(
            vec![
                (
                    0,
                    vec![
                        Instruction::AssignReg {
                            lhs: vec![make_mut_ref_reg(0)],
                            rhs: RValue::Local {
                                op: LocalOp::Copy,
                                arg: 0,
                            },
                        },
                        Instruction::StoreLoc {
                            loc: 1,
                            value: trivial_mut_ref_reg(0),
                        },
                        Instruction::Jump(1),
                    ],
                ),
                (
                    1,
                    vec![
                        Instruction::AssignReg {
                            lhs: vec![make_mut_ref_reg(1)],
                            rhs: RValue::Local {
                                op: LocalOp::Move,
                                arg: 1,
                            },
                        },
                        Instruction::AssignReg {
                            lhs: vec![],
                            rhs: RValue::Data {
                                op: DataOp::WriteRef,
                                args: vec![trivial_mut_ref_reg(1), trivial_imm()],
                            },
                        },
                        Instruction::Return(vec![]),
                    ],
                ),
            ],
            0,
        );
        let summary = analyze(&func, 1);
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(summary.writes.get_access_path(&formal0).is_some());
    }

    #[test]
    fn test_pack_produces_fresh_value() {
        // fun test() { let s = Pack(MyStruct, [...]); }
        // Pack result should get a Pack root, not alias any formal.
        let struct_ref = Box::new(normalized::StructRef {
            struct_: Rc::new(normalized::Struct {
                defining_module: normalized::ModuleId {
                    address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                    name: sym("mod"),
                },
                name: sym("MyStruct"),
                abilities: move_binary_format::file_format::AbilitySet::EMPTY,
                type_parameters: vec![],
                fields: normalized::Fields(Default::default()),
            }),
            type_arguments: Rc::new(vec![]),
        });
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Data {
                            op: DataOp::Pack(struct_ref),
                            args: vec![trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 0);
        // No writes (the packed value is never passed by-value to a call)
        assert!(summary.writes.is_empty());
    }

    #[test]
    fn test_pack_then_share() {
        // fun test() {
        //   let obj = Pack(MyStruct, [...]);     // Pack{B0,0}
        //   transfer::share_object(obj);
        // }
        // Pack{B0,0} should appear in ownership_flows[Shared]
        let struct_ref = Box::new(normalized::StructRef {
            struct_: Rc::new(normalized::Struct {
                defining_module: normalized::ModuleId {
                    address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                    name: sym("mod"),
                },
                name: sym("MyStruct"),
                abilities: move_binary_format::file_format::AbilitySet::EMPTY,
                type_parameters: vec![],
                fields: normalized::Fields(Default::default()),
            }),
            type_arguments: Rc::new(vec![]),
        });
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = Pack(MyStruct, [...])
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Data {
                            op: DataOp::Pack(struct_ref),
                            args: vec![trivial_imm()],
                        },
                    },
                    // store to local so we can pass to share
                    Instruction::StoreLoc {
                        loc: 0,
                        value: trivial_reg(0),
                    },
                    // r1 = load local 0
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 0,
                        },
                    },
                    // transfer::share_object(r1)
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("share_object")),
                            args: vec![trivial_reg(1)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 0);
        let shared_set = summary.ownership_flows.get(&Ownership::Shared).unwrap();
        let pack_path = AccessPath::new_root(Root::pack(0, 0));
        assert!(shared_set.iter().any(|(ap, _)| ap == &pack_path));
    }

    #[test]
    fn test_vec_push_back_writes() {
        // fun test(v: &mut vector<u64>) { vector::push_back(v, 42); }
        // Should write Formal(0)[_]
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Data {
                            op: DataOp::VecPushBack(Rc::new(Type::U64)),
                            args: vec![trivial_mut_ref_reg(0), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        let write_path = AccessPath::new(Root::formal(0), vec![Offset::vector_index_unknown()]);
        assert!(summary.writes.get_access_path(&write_path).is_some());
    }

    #[test]
    fn test_empty_function() {
        let func = make_function(vec![(0, vec![Instruction::Return(vec![])])], 0);
        let summary = analyze(&func, 0);
        assert!(summary.writes.is_empty());
        assert!(summary.ownership_flows.is_empty());
    }

    // ─── Value-tracking tests ─────────────────────────────────────────

    fn make_u64_constant(val: u64) -> Rc<normalized::Constant<Symbol>> {
        Rc::new(normalized::Constant {
            type_: Type::U64,
            data: bcs::to_bytes(&val).unwrap(),
        })
    }

    #[test]
    fn test_constant_vector_index_strong_update() {
        // fun test(v: &mut vector<u64>) {
        //   r0 = Copy local 0          // r0 aliases Formal(0)
        //   r1 = Constant(2u64)        // r1 = Num(2)
        //   r2 = VecMutBorrow(r0, r1)  // r2 aliases Formal(0)[2]
        //   WriteRef(r2, ...)          // WRITE Formal(0)[2]
        //   Return
        // }
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = Copy local 0
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // r1 = Constant(2u64)
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Constant(make_u64_constant(2)),
                    },
                    // r2 = VecMutBorrow(r0, r1)
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(2)],
                        rhs: RValue::Data {
                            op: DataOp::VecMutBorrow(Rc::new(Type::U64)),
                            args: vec![trivial_mut_ref_reg(0), trivial_reg(1)],
                        },
                    },
                    // WriteRef(r2, ...)
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Data {
                            op: DataOp::WriteRef,
                            args: vec![trivial_mut_ref_reg(2), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);

        // Should write Formal(0)[2] with constant index.
        use crate::value::Constant as C;
        let write_path = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index(Value::Constant(C::Num(2)))],
        );
        assert!(
            summary.writes.get_access_path(&write_path).is_some(),
            "Expected write at Formal(0)[2], writes: {}",
            summary.writes
        );

        // Verify it is statically known (enables strong updates).
        assert!(write_path.is_statically_known());
    }

    #[test]
    fn test_constant_dynamic_field_key() {
        // fun test(uid: &mut UID) {
        //   r0 = Copy local 0            // r0 aliases Formal(0)
        //   r1 = Constant(5u64)           // r1 = Num(5)
        //   r2 = Trivial(imm)             // value arg
        //   Call dynamic_field::add(r0, r1, r2)
        //   Return
        // }
        let df_module = normalized::ModuleId {
            address: sui_addr(),
            name: sym("dynamic_field"),
        };
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = Copy local 0
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // r1 = Constant(5u64)
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Constant(make_u64_constant(5)),
                    },
                    // r2 = value
                    Instruction::AssignReg {
                        lhs: vec![make_reg(2)],
                        rhs: RValue::Trivial(trivial_imm()),
                    },
                    // dynamic_field::add(r0, r1, r2)
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (df_module, sym("add")),
                            args: vec![trivial_mut_ref_reg(0), trivial_reg(1), trivial_reg(2)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);

        use crate::value::Constant as C;
        // Should write parent/{5} (dynamic field with constant key 5).
        // The uid aliases Formal(0), and the dynamic field handler strips the
        // last offset (there is none) and adds the dynamic field child, so
        // the path is Formal(0)/{5}.
        let write_path = AccessPath::new(
            Root::formal(0),
            vec![Offset::dynamic_field(Value::Constant(C::Num(5)))],
        );
        assert!(
            summary.writes.get_access_path(&write_path).is_some(),
            "Expected write at Formal(0)/{{5}}, writes: {}",
            summary.writes
        );
    }

    #[test]
    fn test_param_index_env_update() {
        // When the index comes from a parameter, it should be tracked as
        // Env(Formal(1)) — deterministic per call, enabling strong updates.
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = Copy local 0  (the vector)
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // r1 = Copy local 1  (the index, a parameter → Env(Formal(1)))
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 1,
                        },
                    },
                    // r2 = VecMutBorrow(r0, r1)
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(2)],
                        rhs: RValue::Data {
                            op: DataOp::VecMutBorrow(Rc::new(Type::U64)),
                            args: vec![trivial_mut_ref_reg(0), trivial_reg(1)],
                        },
                    },
                    // WriteRef(r2, ...)
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Data {
                            op: DataOp::WriteRef,
                            args: vec![trivial_mut_ref_reg(2), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 2);

        // Should write Formal(0)[Formal(1)] with Env-tracked index.
        let env_val = Value::Env(AccessPath::new_root(Root::formal(1)));
        let write_path = AccessPath::new(Root::formal(0), vec![Offset::vector_index(env_val)]);
        assert!(
            summary.writes.get_access_path(&write_path).is_some(),
            "Expected write at Formal(0)[Env(Formal(1))], writes: {}",
            summary.writes
        );

        // The path should be statically known (Env values are deterministic).
        assert!(write_path.is_statically_known());
    }

    #[test]
    fn test_value_propagation_through_store_load() {
        // fun test(v: &mut vector<u64>) {
        //   r0 = Copy local 0
        //   r1 = Constant(3u64)
        //   StoreLoc 1, r1           // local 1 = 3
        //   r2 = Copy local 1        // r2 = 3 (propagated)
        //   r3 = VecMutBorrow(r0, r2)
        //   WriteRef(r3, ...)
        //   Return
        // }
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Constant(make_u64_constant(3)),
                    },
                    Instruction::StoreLoc {
                        loc: 1,
                        value: trivial_reg(1),
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_reg(2)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 1,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(3)],
                        rhs: RValue::Data {
                            op: DataOp::VecMutBorrow(Rc::new(Type::U64)),
                            args: vec![trivial_mut_ref_reg(0), trivial_reg(2)],
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Data {
                            op: DataOp::WriteRef,
                            args: vec![trivial_mut_ref_reg(3), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);

        use crate::value::Constant as C;
        let write_path = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index(Value::Constant(C::Num(3)))],
        );
        assert!(
            summary.writes.get_access_path(&write_path).is_some(),
            "Expected write at Formal(0)[3], writes: {}",
            summary.writes
        );
    }

    // ─── Option model tests ─────────────────────────────────────────

    fn option_module_id() -> normalized::ModuleId<Symbol> {
        normalized::ModuleId {
            address: AccountAddress::from_hex_literal("0x1").unwrap(),
            name: sym("option"),
        }
    }

    /// Helper: build a call to `0x1::option::<fn_name>(args) -> lhs`.
    fn option_call(fn_name: &str, lhs: Vec<Register>, args: Vec<Trivial>) -> Instruction {
        Instruction::AssignReg {
            lhs,
            rhs: RValue::Call {
                target: (option_module_id(), sym(fn_name)),
                args,
            },
        }
    }

    /// Access path for Formal(i)[0] — the option content slot.
    fn opt_content(formal: usize) -> AccessPath {
        use crate::value::Constant as C;
        AccessPath::new(
            Root::formal(formal),
            vec![Offset::vector_index(Value::Constant(C::Num(0)))],
        )
    }

    #[test]
    fn test_option_fill_writes_content() {
        // fun test(opt: &mut Option<u64>, val: u64) { option::fill(opt, val); }
        // Should write Formal(0)[0], NOT Formal(0) (conservative).
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 1,
                        },
                    },
                    option_call("fill", vec![], vec![trivial_mut_ref_reg(0), trivial_reg(1)]),
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 2);
        assert!(
            summary.writes.get_access_path(&opt_content(0)).is_some(),
            "Expected write at Formal(0)[0], writes: {}",
            summary.writes
        );
        // Should NOT write Formal(0) itself (precise, not conservative).
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(
            summary.writes.get_access_path(&formal0).is_none(),
            "Should not write Formal(0) directly, writes: {}",
            summary.writes
        );
    }

    #[test]
    fn test_option_extract_writes_content() {
        // fun test(opt: &mut Option<u64>): u64 { option::extract(opt) }
        // Should write Formal(0)[0].
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    option_call("extract", vec![make_reg(1)], vec![trivial_mut_ref_reg(0)]),
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        assert!(
            summary.writes.get_access_path(&opt_content(0)).is_some(),
            "Expected write at Formal(0)[0], writes: {}",
            summary.writes
        );
    }

    #[test]
    fn test_option_swap_writes_content() {
        // fun test(opt: &mut Option<u64>, val: u64): u64 { option::swap(opt, val) }
        // Should write Formal(0)[0].
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 1,
                        },
                    },
                    option_call(
                        "swap",
                        vec![make_reg(2)],
                        vec![trivial_mut_ref_reg(0), trivial_reg(1)],
                    ),
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 2);
        assert!(
            summary.writes.get_access_path(&opt_content(0)).is_some(),
            "Expected write at Formal(0)[0], writes: {}",
            summary.writes
        );
    }

    #[test]
    fn test_option_swap_or_fill_writes_content() {
        // fun test(opt: &mut Option<u64>, val: u64): Option<u64> {
        //   option::swap_or_fill(opt, val)
        // }
        // Should write Formal(0)[0].
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 1,
                        },
                    },
                    option_call(
                        "swap_or_fill",
                        vec![make_reg(2)],
                        vec![trivial_mut_ref_reg(0), trivial_reg(1)],
                    ),
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 2);
        assert!(
            summary.writes.get_access_path(&opt_content(0)).is_some(),
            "Expected write at Formal(0)[0], writes: {}",
            summary.writes
        );
    }

    #[test]
    fn test_option_borrow_mut_aliases_content() {
        // fun test(opt: &mut Option<u64>) {
        //   let inner = option::borrow_mut(opt);
        //   *inner = 42;
        // }
        // borrow_mut itself writes nothing; the WriteRef through the result
        // should write Formal(0)[0].
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = Copy local 0
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // r1 = option::borrow_mut(r0) — aliases Formal(0)[0]
                    option_call(
                        "borrow_mut",
                        vec![make_mut_ref_reg(1)],
                        vec![trivial_mut_ref_reg(0)],
                    ),
                    // WriteRef(r1, imm) — writes Formal(0)[0]
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Data {
                            op: DataOp::WriteRef,
                            args: vec![trivial_mut_ref_reg(1), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        assert!(
            summary.writes.get_access_path(&opt_content(0)).is_some(),
            "Expected write at Formal(0)[0], writes: {}",
            summary.writes
        );
        // Should NOT have a conservative write on Formal(0).
        let formal0 = AccessPath::new_root(Root::formal(0));
        assert!(
            summary.writes.get_access_path(&formal0).is_none(),
            "Should not write Formal(0) directly, writes: {}",
            summary.writes
        );
    }

    #[test]
    fn test_option_borrow_mut_field_write_on_inner_struct() {
        // fun test(obj: &mut MyObj) {
        //   // obj has field `opt: Option<Inner>`
        //   // Inner has field `value: u64`
        //   let opt_ref = &mut obj.opt;           // r1 aliases Formal(0).opt
        //   let inner = option::borrow_mut(opt_ref); // r2 aliases Formal(0).opt[0]
        //   inner.value = 42;                     // WRITE Formal(0).opt[0].value
        // }
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = Copy local 0  (obj: &mut MyObj)
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // r1 = MutBorrowField(opt, r0)  — aliases Formal(0).opt
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(1)],
                        rhs: RValue::Data {
                            op: DataOp::MutBorrowField(make_field_ref("MyObj", "opt")),
                            args: vec![trivial_mut_ref_reg(0)],
                        },
                    },
                    // r2 = option::borrow_mut(r1) — aliases Formal(0).opt[0]
                    option_call(
                        "borrow_mut",
                        vec![make_mut_ref_reg(2)],
                        vec![trivial_mut_ref_reg(1)],
                    ),
                    // r3 = MutBorrowField(value, r2) — aliases Formal(0).opt[0].value
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(3)],
                        rhs: RValue::Data {
                            op: DataOp::MutBorrowField(make_field_ref("Inner", "value")),
                            args: vec![trivial_mut_ref_reg(2)],
                        },
                    },
                    // WriteRef(r3, imm)
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Data {
                            op: DataOp::WriteRef,
                            args: vec![trivial_mut_ref_reg(3), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);

        use crate::value::Constant as C;
        // Expected write: Formal(0).opt[0].value
        let write_path = AccessPath::new(
            Root::formal(0),
            vec![
                Offset::field(sym("opt")),
                Offset::vector_index(Value::Constant(C::Num(0))),
                Offset::field(sym("value")),
            ],
        );
        assert!(
            summary.writes.get_access_path(&write_path).is_some(),
            "Expected write at Formal(0).opt[0].value, writes: {}",
            summary.writes
        );
    }

    #[test]
    fn test_option_extract_then_transfer() {
        // fun test(obj: &mut MyObj) {
        //   let opt_ref = &mut obj.opt;
        //   let inner = option::extract(opt_ref);
        //   transfer::transfer(inner, @0x0);
        // }
        // extract aliases its return value to opt[0], so the ownership
        // flow should trace back to Formal(0).opt[0].
        let func = make_function(
            vec![(
                0,
                vec![
                    // r0 = Copy local 0  (obj: &mut MyObj)
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // r1 = MutBorrowField(opt, r0) — aliases Formal(0).opt
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(1)],
                        rhs: RValue::Data {
                            op: DataOp::MutBorrowField(make_field_ref("MyObj", "opt")),
                            args: vec![trivial_mut_ref_reg(0)],
                        },
                    },
                    // r2 = option::extract(r1) — aliases Formal(0).opt[0]
                    option_call("extract", vec![make_reg(2)], vec![trivial_mut_ref_reg(1)]),
                    // transfer::transfer(r2, @0x0)
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("transfer")),
                            args: vec![trivial_reg(2), trivial_imm()],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);

        use crate::value::Constant as C;
        // The extracted value aliases Formal(0).opt[0] and flows into Owned.
        let owned_set = summary
            .ownership_flows
            .get(&Ownership::Owned)
            .expect("Expected Owned ownership flow");
        let expected_path = AccessPath::new(
            Root::formal(0),
            vec![
                Offset::field(sym("opt")),
                Offset::vector_index(Value::Constant(C::Num(0))),
            ],
        );
        assert!(
            owned_set.iter().any(|(ap, _)| ap == &expected_path),
            "Expected Formal(0).opt[0] in Owned flows, got: {:?}",
            owned_set
        );
    }

    #[test]
    fn test_option_read_only_not_intercepted() {
        // fun test(opt: &Option<u64>): bool { option::is_some(opt) }
        // Read-only call — should produce no writes.
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_imm_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    option_call(
                        "is_some",
                        vec![make_reg(1)],
                        vec![Trivial::Register(Register {
                            name: 0,
                            ty: imm_ref_type(),
                        })],
                    ),
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );
        let summary = analyze(&func, 1);
        assert!(
            summary.writes.is_empty(),
            "Read-only option call should produce no writes, writes: {}",
            summary.writes
        );
    }

    // ─── apply_summary tests ──────────────────────────────────────────────

    /// Helper: create a FunctionSummary for testing apply_summary.
    fn make_summary(
        writes: AccessPathTrie<Tracked>,
        ownership_flows: BTreeMap<Ownership, SetDomain<(AccessPath, Type)>>,
        return_values: Vec<Value>,
    ) -> FunctionSummary {
        FunctionSummary {
            writes,
            ownership_flows,
            return_values,
        }
    }

    #[test]
    fn test_apply_summary_identity_function() {
        // Callee: fun id(x: T): T { x }
        // return_values = [Env(Formal(0))]
        let summary = make_summary(
            AccessPathTrie::new(),
            BTreeMap::new(),
            vec![Value::Env(AccessPath::new_root(Root::formal(0)))],
        );

        let mut state = initial_state(2);
        // Load arg from local 1 (Formal(1))
        state.reg_aliases.insert(
            10,
            SetDomain::singleton(AccessPath::new_root(Root::formal(1))),
        );
        state
            .reg_values
            .insert(10, Value::Env(AccessPath::new_root(Root::formal(1))));

        let args = vec![trivial_reg(10)];
        let lhs = vec![make_reg(20)];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Return register should alias Formal(1)
        let aliases = state.reg_aliases.get(&20).unwrap();
        assert!(aliases.contains(&AccessPath::new_root(Root::formal(1))));
    }

    #[test]
    fn test_apply_summary_field_accessor() {
        // Callee: fun get_value(x: &Obj): u64 { x.value }
        // return_values = [Env(Formal(0).value)]
        let ret_path = AccessPath::new(Root::formal(0), vec![Offset::field(sym("value"))]);
        let summary = make_summary(
            AccessPathTrie::new(),
            BTreeMap::new(),
            vec![Value::Env(ret_path)],
        );

        let mut state = initial_state(2);
        // Arg aliases Formal(1)
        state.reg_aliases.insert(
            10,
            SetDomain::singleton(AccessPath::new_root(Root::formal(1))),
        );
        state
            .reg_values
            .insert(10, Value::Env(AccessPath::new_root(Root::formal(1))));

        let args = vec![trivial_reg(10)];
        let lhs = vec![make_reg(20)];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Return register should alias Formal(1).value
        let expected = AccessPath::new(Root::formal(1), vec![Offset::field(sym("value"))]);
        let aliases = state.reg_aliases.get(&20).unwrap();
        assert!(aliases.contains(&expected));
    }

    #[test]
    fn test_apply_summary_mutation_through_mut_ref() {
        // Callee: fun mutate(obj: &mut Obj) { obj.field = 1; }
        // writes: {Formal(0).field: Tracked}
        let mut writes = AccessPathTrie::new();
        let write_path = AccessPath::new(Root::formal(0), vec![Offset::field(sym("field"))]);
        writes.update_access_path(write_path, Tracked, true);

        let summary = make_summary(writes, BTreeMap::new(), vec![]);

        let mut state = initial_state(2);
        // Arg aliases Formal(1)
        state.reg_aliases.insert(
            10,
            SetDomain::singleton(AccessPath::new_root(Root::formal(1))),
        );
        state
            .reg_values
            .insert(10, Value::Env(AccessPath::new_root(Root::formal(1))));

        let args = vec![trivial_mut_ref_reg(10)];
        let lhs: Vec<Register> = vec![];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // State should have write at Formal(1).field
        let expected = AccessPath::new(Root::formal(1), vec![Offset::field(sym("field"))]);
        assert!(
            state.writes.get_access_path(&expected).is_some(),
            "Expected write at Formal(1).field, got: {}",
            state.writes
        );
    }

    #[test]
    fn test_apply_summary_ownership_flow() {
        // Callee: fun send(obj: Obj) { transfer(obj, ...); }
        // ownership_flows: {Owned: {(Formal(0), Type)}}
        let mut ownership_flows = BTreeMap::new();
        let formal_path = AccessPath::new_root(Root::formal(0));
        let mut set = SetDomain::default();
        set.insert((formal_path, Type::U64));
        ownership_flows.insert(Ownership::Owned, set);

        let summary = make_summary(AccessPathTrie::new(), ownership_flows, vec![]);

        let mut state = initial_state(2);
        state.reg_aliases.insert(
            10,
            SetDomain::singleton(AccessPath::new_root(Root::formal(1))),
        );
        state
            .reg_values
            .insert(10, Value::Env(AccessPath::new_root(Root::formal(1))));

        let args = vec![trivial_reg(10)];
        let lhs: Vec<Register> = vec![];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Caller's Owned flows should include Formal(1)
        let owned = state.ownership_flows.get(&Ownership::Owned).unwrap();
        let expected = AccessPath::new_root(Root::formal(1));
        assert!(owned.iter().any(|(path, _)| *path == expected));
    }

    #[test]
    fn test_apply_summary_pack_ownership_preserved() {
        // Callee creates a new object and transfers it.
        // ownership_flows: {Owned: {(Pack{B0,0}, Type)}}
        let pack_root = Root::pack(0, 0);
        let mut ownership_flows = BTreeMap::new();
        let mut set = SetDomain::default();
        set.insert((AccessPath::new_root(pack_root.clone()), Type::U64));
        ownership_flows.insert(Ownership::Owned, set);

        let summary = make_summary(AccessPathTrie::new(), ownership_flows, vec![]);

        let mut state = initial_state(1);
        let args: Vec<Trivial> = vec![];
        let lhs: Vec<Register> = vec![];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Pack root should be preserved in caller
        let owned = state.ownership_flows.get(&Ownership::Owned).unwrap();
        assert!(
            owned
                .iter()
                .any(|(path, _)| *path == AccessPath::new_root(pack_root.clone()))
        );
    }

    #[test]
    fn test_apply_summary_non_env_return_gets_pack() {
        // Callee returns a Record (non-Env value).
        // return_values = [Record({uid: Constant(42)})]
        let mut record = BTreeMap::new();
        record.insert(sym("uid"), Value::Constant(crate::value::Constant::Num(42)));
        let summary = make_summary(
            AccessPathTrie::new(),
            BTreeMap::new(),
            vec![Value::Record(record)],
        );

        let mut state = initial_state(1);
        let args: Vec<Trivial> = vec![];
        let lhs = vec![make_reg(20)];
        apply_summary(&mut state, &summary, &args, &lhs, 5, 3);

        // Return register should get a Pack root (not Env)
        let aliases = state.reg_aliases.get(&20).unwrap();
        let pack_root = Root::pack(5, 3);
        assert!(aliases.contains(&AccessPath::new_root(pack_root)));

        // Value should be the Record
        let val = state.reg_values.get(&20).unwrap();
        assert!(matches!(val, Value::Record(_)));
    }

    #[test]
    fn test_apply_summary_multi_return() {
        // Callee: fun f(a, b): (T, U) { (a, b) }
        // return_values = [Env(Formal(0)), Env(Formal(1))]
        let summary = make_summary(
            AccessPathTrie::new(),
            BTreeMap::new(),
            vec![
                Value::Env(AccessPath::new_root(Root::formal(0))),
                Value::Env(AccessPath::new_root(Root::formal(1))),
            ],
        );

        let mut state = initial_state(2);
        state.reg_aliases.insert(
            10,
            SetDomain::singleton(AccessPath::new_root(Root::formal(0))),
        );
        state.reg_aliases.insert(
            11,
            SetDomain::singleton(AccessPath::new_root(Root::formal(1))),
        );
        state
            .reg_values
            .insert(10, Value::Env(AccessPath::new_root(Root::formal(0))));
        state
            .reg_values
            .insert(11, Value::Env(AccessPath::new_root(Root::formal(1))));

        let args = vec![trivial_reg(10), trivial_reg(11)];
        let lhs = vec![make_reg(20), make_reg(21)];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Return register 0 should alias Formal(0)
        let aliases0 = state.reg_aliases.get(&20).unwrap();
        assert!(aliases0.contains(&AccessPath::new_root(Root::formal(0))));

        // Return register 1 should alias Formal(1)
        let aliases1 = state.reg_aliases.get(&21).unwrap();
        assert!(aliases1.contains(&AccessPath::new_root(Root::formal(1))));
    }

    #[test]
    fn test_apply_summary_constant_return() {
        // Callee returns Env(Formal(0)), caller passes a constant.
        // Return should get the constant value, alias should be a Pack root.
        let summary = make_summary(
            AccessPathTrie::new(),
            BTreeMap::new(),
            vec![Value::Env(AccessPath::new_root(Root::formal(0)))],
        );

        let mut state = initial_state(1);
        state.reg_aliases.insert(10, AliasSet::default());
        state
            .reg_values
            .insert(10, Value::Constant(crate::value::Constant::Num(99)));

        let args = vec![trivial_reg(10)];
        let lhs = vec![make_reg(20)];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Return value should be the constant
        let val = state.reg_values.get(&20).unwrap();
        assert_eq!(*val, Value::Constant(crate::value::Constant::Num(99)));
    }

    #[test]
    fn test_apply_summary_nested_record_substitution() {
        // Callee: return_values = [Record({uid: Env(Formal(0))})]
        let mut record = BTreeMap::new();
        record.insert(
            sym("uid"),
            Value::Env(AccessPath::new_root(Root::formal(0))),
        );
        let summary = make_summary(
            AccessPathTrie::new(),
            BTreeMap::new(),
            vec![Value::Record(record)],
        );

        let mut state = initial_state(1);
        state.reg_aliases.insert(
            10,
            SetDomain::singleton(AccessPath::new_root(Root::formal(0))),
        );
        state
            .reg_values
            .insert(10, Value::Constant(crate::value::Constant::Num(42)));

        let args = vec![trivial_reg(10)];
        let lhs = vec![make_reg(20)];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Return value should be Record({uid: Constant(42)})
        let val = state.reg_values.get(&20).unwrap();
        if let Value::Record(map) = val {
            assert_eq!(
                map.get(&sym("uid")),
                Some(&Value::Constant(crate::value::Constant::Num(42)))
            );
        } else {
            panic!("Expected Record, got {:?}", val);
        }
    }

    #[test]
    fn test_apply_summary_empty() {
        // Empty summary should be a no-op.
        let summary = make_summary(AccessPathTrie::new(), BTreeMap::new(), vec![]);

        let mut state = initial_state(1);
        let writes_before = state.writes.clone();
        let flows_before = state.ownership_flows.clone();

        let args = vec![trivial_reg(0)];
        let lhs: Vec<Register> = vec![];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        assert_eq!(state.writes, writes_before);
        assert_eq!(state.ownership_flows, flows_before);
    }

    #[test]
    fn test_apply_summary_offset_substitution() {
        // Callee writes Formal(0)/{Env(Formal(1))} (dynamic field keyed by param 1).
        let mut writes = AccessPathTrie::new();
        let write_path = AccessPath::new(
            Root::formal(0),
            vec![Offset::dynamic_field(Value::Env(AccessPath::new_root(
                Root::formal(1),
            )))],
        );
        writes.update_access_path(write_path, Tracked, true);

        let summary = make_summary(writes, BTreeMap::new(), vec![]);

        let mut state = initial_state(2);
        // Arg 0 aliases Formal(0)
        state.reg_aliases.insert(
            10,
            SetDomain::singleton(AccessPath::new_root(Root::formal(0))),
        );
        state
            .reg_values
            .insert(10, Value::Env(AccessPath::new_root(Root::formal(0))));
        // Arg 1 is a constant key
        state.reg_aliases.insert(11, AliasSet::default());
        state
            .reg_values
            .insert(11, Value::Constant(crate::value::Constant::Num(7)));

        let args = vec![trivial_reg(10), trivial_reg(11)];
        let lhs: Vec<Register> = vec![];
        apply_summary(&mut state, &summary, &args, &lhs, 0, 0);

        // Should have write at Formal(0)/{Constant(7)}
        let expected = AccessPath::new(
            Root::formal(0),
            vec![Offset::dynamic_field(Value::Constant(
                crate::value::Constant::Num(7),
            ))],
        );
        assert!(
            state.writes.get_access_path(&expected).is_some(),
            "Expected write at Formal(0)/{{Constant(7)}}, got: {}",
            state.writes
        );
    }
}

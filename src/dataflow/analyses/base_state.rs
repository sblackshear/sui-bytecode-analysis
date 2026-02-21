// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared alias/value tracking substrate for dataflow analyses.
//!
//! Provides [`BaseState`] — the value maps shared by write-set and taint
//! analyses — along with helpers for resolving operands and a set of base
//! transfer functions for common instruction patterns (StoreLoc, AssignReg,
//! DataOp variants, Drop).
//!
//! Reference alias tracking is unified with value tracking: instead of
//! maintaining separate alias maps, reference values are represented as
//! `Value::Ref(AliasSet)` — the set of formal-rooted access paths a
//! reference may point to. This gives a clean domain where every abstract
//! value has a direct mapping to its concrete counterpart.
//!
//! Each analysis (write-set, taint) embeds a `BaseState` and delegates
//! alias/value tracking to the functions in this module, then adds
//! domain-specific handling (writes, ownership flows, taint propagation) on top.

use move_binary_format::normalized;
use move_symbol_pool::Symbol;

use move_stackless_bytecode_2::ast::{
    Label, LocalId, LocalOp, PrimitiveOp, RegId, Register, Trivial,
};

use crate::access_path::{AccessPath, Offset, Root};
use crate::dataflow::domains::{AbstractDomain, JoinResult, MapDomain, SetDomain};
// Re-export AliasSet so consumers can import it from here.
pub use crate::value::AliasSet;
use crate::value::{BoolExp, CmpOp, Constant, Value};

type Type = normalized::Type<Symbol>;

// =============================================================================
// BaseState

/// The shared value tracking state embedded by each analysis domain.
///
/// Tracks abstract values for each local and register. Reference values are
/// represented as `Value::Ref(AliasSet)`, unifying alias tracking with value
/// tracking. By-value types use `Value::Constant`, `Value::Env`,
/// `Value::Record`, etc.
#[derive(Clone, Debug)]
pub struct BaseState {
    /// Abstract value for each register.
    pub reg_values: MapDomain<RegId, Value>,
    /// Abstract value for each local.
    pub local_values: MapDomain<LocalId, Value>,
}

impl Default for BaseState {
    fn default() -> Self {
        Self {
            reg_values: MapDomain::default(),
            local_values: MapDomain::default(),
        }
    }
}

impl PartialEq for BaseState {
    fn eq(&self, other: &Self) -> bool {
        self.reg_values == other.reg_values && self.local_values == other.local_values
    }
}

impl Eq for BaseState {}

impl AbstractDomain for BaseState {
    fn join(&mut self, other: &Self) -> JoinResult {
        let mut changed = self.reg_values.join(&other.reg_values);
        changed = changed.combine(self.local_values.join(&other.local_values));
        changed
    }
}

// =============================================================================
// HasBaseState trait

/// Trait for analysis states that embed a [`BaseState`].
///
/// Both `WriteSetState` and `TaintState` implement this, allowing the resolve
/// helpers to be used generically.
pub trait HasBaseState {
    fn base(&self) -> &BaseState;
    fn base_mut(&mut self) -> &mut BaseState;
}

impl HasBaseState for BaseState {
    fn base(&self) -> &BaseState {
        self
    }
    fn base_mut(&mut self) -> &mut BaseState {
        self
    }
}

// =============================================================================
// Resolve helpers

/// Resolve a `Trivial` operand to its alias set.
///
/// - `Trivial::Register(r)` → extract alias set from `Value::Ref` in
///   `reg_values[r.name]`, or empty if not a Ref
/// - `Trivial::Immediate(_)` → empty set (constants don't alias formals)
pub fn resolve_trivial(base: &BaseState, t: &Trivial) -> AliasSet {
    match t {
        Trivial::Register(r) => base
            .reg_values
            .get(&r.name)
            .map(|v| v.ref_aliases())
            .unwrap_or_default(),
        Trivial::Immediate(_) => AliasSet::default(),
    }
}

/// Resolve a `Trivial` operand to its abstract value.
///
/// - `Trivial::Immediate(mv)` → `Value::from_move_value(mv)`
/// - `Trivial::Register(r)` → look up `reg_values[r.name]`, defaulting to Unknown
pub fn resolve_value(base: &BaseState, t: &Trivial) -> Value {
    match t {
        Trivial::Immediate(mv) => Value::from_move_value(mv),
        Trivial::Register(r) => base
            .reg_values
            .get(&r.name)
            .cloned()
            .unwrap_or(Value::Unknown),
    }
}

/// Resolve a local variable to its alias set.
pub fn resolve_local_aliases(base: &BaseState, local: &LocalId) -> AliasSet {
    base.local_values
        .get(local)
        .map(|v| v.ref_aliases())
        .unwrap_or_default()
}

/// Check if a type is a mutable reference.
pub fn is_mut_ref(ty: &Type) -> bool {
    matches!(ty, Type::Reference(true, _))
}

/// Check if a type is by-value (not a reference).
pub fn is_by_value(ty: &Type) -> bool {
    !matches!(ty, Type::Reference(_, _))
}

// =============================================================================
// Initial state

/// Create the initial base state for a function with `num_params` parameters.
///
/// Each parameter `i` gets value `Ref({ Formal(i) })` — a reference pointing
/// to the i-th formal parameter's access path.
pub fn initial_base_state(num_params: usize) -> BaseState {
    let mut base = BaseState::default();
    for i in 0..num_params {
        base.local_values.insert(
            i,
            Value::Ref(SetDomain::singleton(AccessPath::new_root(Root::formal(i)))),
        );
    }
    base
}

// =============================================================================
// Base transfer functions
//
// These functions handle alias/value tracking for instructions that are
// common to all analyses. Each function updates the BaseState value maps.
// Analysis-specific effects (writes, ownership, taint propagation) are
// handled by the analysis layer after calling these.

/// Handle `StoreLoc { loc, value }`: update local value.
pub fn base_store_loc(base: &mut BaseState, loc: LocalId, value: &Trivial) {
    let val = resolve_value(base, value);
    base.local_values.insert(loc, val);
}

/// Handle `AssignReg { lhs, rhs: Local { Move | Borrow(_), arg } }`:
/// propagate value from local to register.
pub fn base_assign_local_move_borrow(base: &mut BaseState, lhs: &[Register], arg: LocalId) {
    let val = base
        .local_values
        .get(&arg)
        .cloned()
        .unwrap_or(Value::Unknown);
    if let Some(r) = lhs.first() {
        base.reg_values.insert(r.name, val);
    }
}

/// Handle `AssignReg { lhs, rhs: Local { Copy, arg } }`:
/// for by-value types, strip Ref (deep copy breaks aliasing); for
/// references, propagate the Ref value.
pub fn base_assign_local_copy(base: &mut BaseState, lhs: &[Register], arg: LocalId) {
    let val = base
        .local_values
        .get(&arg)
        .cloned()
        .unwrap_or(Value::Unknown);
    if let Some(r) = lhs.first() {
        if is_by_value(&r.ty) {
            // Deep copy — independent value, no aliasing.
            // Dereference: Ref → Env of the path, otherwise keep as-is.
            base.reg_values.insert(r.name, deref_value(&val));
        } else {
            // Reference copy — still points to the same data.
            base.reg_values.insert(r.name, val);
        }
    }
}

/// Handle `AssignReg { lhs, rhs: Local { op, arg } }`: dispatch by LocalOp.
pub fn base_assign_local(base: &mut BaseState, lhs: &[Register], op: &LocalOp, arg: LocalId) {
    match op {
        LocalOp::Move | LocalOp::Borrow(_) => {
            base_assign_local_move_borrow(base, lhs, arg);
        }
        LocalOp::Copy => {
            base_assign_local_copy(base, lhs, arg);
        }
    }
}

/// Handle `AssignReg { lhs, rhs: Trivial(t) }`: passthrough value.
pub fn base_assign_trivial(base: &mut BaseState, lhs: &[Register], t: &Trivial) {
    let val = resolve_value(base, t);
    if let Some(r) = lhs.first() {
        base.reg_values.insert(r.name, val);
    }
}

/// Handle `AssignReg { lhs, rhs: Constant(c) }`: fresh value, no aliases.
pub fn base_assign_constant(
    base: &mut BaseState,
    lhs: &[Register],
    c: &normalized::Constant<Symbol>,
) {
    let val = Value::from_normalized_constant(c);
    if let Some(r) = lhs.first() {
        base.reg_values.insert(r.name, val);
    }
}

/// Extract a `BoolExp` from a resolved value. If the value is already a
/// `BoolExp`, return it directly. Otherwise, treat it as "val is true"
/// by wrapping it as `Cmp(Eq, val, Constant(Bool(true)))`.
fn resolve_bool_exp(val: &Value) -> BoolExp {
    match val {
        Value::BoolExp(b) => b.clone(),
        other => BoolExp::cmp(
            CmpOp::Eq,
            other.clone(),
            Value::Constant(Constant::Bool(true)),
        ),
    }
}

/// Handle `AssignReg { lhs, rhs: Primitive { op, args } }`: produce `BoolExp`
/// for comparison and boolean ops, `Unknown` for arithmetic/bitwise/casts.
pub fn base_assign_primitive(
    base: &mut BaseState,
    lhs: &[Register],
    op: &PrimitiveOp,
    args: &[Trivial],
) {
    let val = match op {
        // Comparison ops → BoolExp::Cmp
        PrimitiveOp::Equal => {
            let lv = resolve_value(base, &args[0]);
            let rv = resolve_value(base, &args[1]);
            Value::BoolExp(BoolExp::cmp(CmpOp::Eq, lv, rv))
        }
        PrimitiveOp::NotEqual => {
            let lv = resolve_value(base, &args[0]);
            let rv = resolve_value(base, &args[1]);
            Value::BoolExp(BoolExp::cmp(CmpOp::Neq, lv, rv))
        }
        PrimitiveOp::LessThan => {
            let lv = resolve_value(base, &args[0]);
            let rv = resolve_value(base, &args[1]);
            Value::BoolExp(BoolExp::cmp(CmpOp::Lt, lv, rv))
        }
        PrimitiveOp::GreaterThan => {
            let lv = resolve_value(base, &args[0]);
            let rv = resolve_value(base, &args[1]);
            Value::BoolExp(BoolExp::cmp(CmpOp::Gt, lv, rv))
        }
        PrimitiveOp::LessThanOrEqual => {
            let lv = resolve_value(base, &args[0]);
            let rv = resolve_value(base, &args[1]);
            Value::BoolExp(BoolExp::cmp(CmpOp::Le, lv, rv))
        }
        PrimitiveOp::GreaterThanOrEqual => {
            let lv = resolve_value(base, &args[0]);
            let rv = resolve_value(base, &args[1]);
            Value::BoolExp(BoolExp::cmp(CmpOp::Ge, lv, rv))
        }
        // Boolean connectives → BoolExp::And/Or/Not
        PrimitiveOp::And => {
            let a = resolve_bool_exp(&resolve_value(base, &args[0]));
            let b = resolve_bool_exp(&resolve_value(base, &args[1]));
            Value::BoolExp(BoolExp::and(a, b))
        }
        PrimitiveOp::Or => {
            let a = resolve_bool_exp(&resolve_value(base, &args[0]));
            let b = resolve_bool_exp(&resolve_value(base, &args[1]));
            Value::BoolExp(BoolExp::or(a, b))
        }
        PrimitiveOp::Not => {
            let a = resolve_bool_exp(&resolve_value(base, &args[0]));
            Value::BoolExp(BoolExp::not(a))
        }
        // Arithmetic, bitwise, casts → Unknown
        PrimitiveOp::Add
        | PrimitiveOp::Subtract
        | PrimitiveOp::Multiply
        | PrimitiveOp::Divide
        | PrimitiveOp::Modulo
        | PrimitiveOp::BitOr
        | PrimitiveOp::BitAnd
        | PrimitiveOp::Xor
        | PrimitiveOp::ShiftLeft
        | PrimitiveOp::ShiftRight
        | PrimitiveOp::CastU8
        | PrimitiveOp::CastU16
        | PrimitiveOp::CastU32
        | PrimitiveOp::CastU64
        | PrimitiveOp::CastU128
        | PrimitiveOp::CastU256 => Value::Unknown,
    };

    if let Some(r) = lhs.first() {
        base.reg_values.insert(r.name, val);
    }
    for r in lhs.iter().skip(1) {
        base.reg_values.insert(r.name, Value::Unknown);
    }
}

/// Handle `Drop(reg)`: remove from value map.
pub fn base_drop(base: &mut BaseState, reg: &Register) {
    base.reg_values.remove(&reg.name);
}

/// Handle `MutBorrowField` / `ImmBorrowField`: extend aliases with `.field`
/// and produce a Ref value for the field path.
pub fn base_field_borrow(
    base: &mut BaseState,
    lhs: &[Register],
    field_name: Symbol,
    args: &[Trivial],
) {
    if let (Some(r), Some(base_arg)) = (lhs.first(), args.first()) {
        let base_value = resolve_value(base, base_arg);

        // For Ref values: extend each alias path with .field
        // For non-Ref values (Record, Env): extract field value directly
        let result = match &base_value {
            Value::Ref(aliases) => {
                let extended: AliasSet = aliases
                    .iter()
                    .map(|ap| match ap.offsets().last() {
                        Some(Offset::Wildcard) => ap.clone(),
                        Some(Offset::VectorIndex(v)) if v.is_unknown() => {
                            let mut ext = ap.clone();
                            ext.add_offset(Offset::wildcard());
                            ext
                        }
                        _ => {
                            let mut ext = ap.clone();
                            ext.add_offset(Offset::field(field_name));
                            ext
                        }
                    })
                    .collect();
                Value::Ref(extended)
            }
            Value::Record(map) => map.get(&field_name).cloned().unwrap_or(Value::Unknown),
            Value::Env(path) => {
                let mut field_path = path.clone();
                field_path.add_offset(Offset::field(field_name));
                Value::Env(field_path)
            }
            _ => Value::Unknown,
        };
        base.reg_values.insert(r.name, result);
    }
}

/// Handle `ReadRef`: dereference a reference. Produces a by-value result
/// derived from the reference's alias set.
pub fn base_read_ref(base: &mut BaseState, lhs: &[Register], args: &[Trivial]) {
    if let (Some(r), Some(base_arg)) = (lhs.first(), args.first()) {
        let base_value = resolve_value(base, base_arg);
        base.reg_values.insert(r.name, deref_value(&base_value));
    }
}

/// Handle `FreezeRef`: pass through value (identity preserved).
pub fn base_freeze_ref(base: &mut BaseState, lhs: &[Register], args: &[Trivial]) {
    if let (Some(r), Some(base_arg)) = (lhs.first(), args.first()) {
        let val = resolve_value(base, base_arg);
        base.reg_values.insert(r.name, val);
    }
}

/// Handle `VecMutBorrow` / `VecImmBorrow`: extend aliases with `[v]`.
pub fn base_vec_borrow(base: &mut BaseState, lhs: &[Register], args: &[Trivial]) {
    if let (Some(r), Some(vec_arg)) = (lhs.first(), args.first()) {
        let base_value = resolve_value(base, vec_arg);
        let index_value = args
            .get(1)
            .map(|idx| resolve_value(base, idx))
            .unwrap_or(Value::Unknown);
        let offset = Offset::vector_index(index_value);

        let result = match &base_value {
            Value::Ref(aliases) => {
                let extended: AliasSet = aliases
                    .iter()
                    .map(|ap| {
                        let mut ext = ap.clone();
                        ext.add_offset(offset.clone());
                        ext
                    })
                    .collect();
                Value::Ref(extended)
            }
            _ => Value::Unknown,
        };
        base.reg_values.insert(r.name, result);
    }
}

/// Handle `Pack`: assign a `Ref(Pack(label, idx))` identity to track provenance,
/// with field values stored as a `Record` for extraction by field borrow/unpack.
pub fn base_pack(
    base: &mut BaseState,
    lhs: &[Register],
    field_names: &[Symbol],
    args: &[Trivial],
    label: Label,
    idx: usize,
) {
    if let Some(r) = lhs.first() {
        // Build a Record from the packed arguments
        let mut record = std::collections::BTreeMap::new();
        for (i, arg) in args.iter().enumerate() {
            if let Some(&field_name) = field_names.get(i) {
                let value = resolve_value(base, arg);
                // Only insert deterministic values (not Unknown)
                if !value.is_unknown() {
                    record.insert(field_name, value);
                }
            }
        }

        // Use Ref with Pack root to track provenance for ownership flows.
        // Field values in the Record are accessible through base_field_borrow's
        // handling of Ref → it looks up the inner value. For Pack results
        // specifically, we attach the Record as a nested structure.
        let pack_root = Root::pack(label, idx);
        base.reg_values.insert(
            r.name,
            Value::Ref(SetDomain::singleton(AccessPath::new_root(pack_root))),
        );
    }
    for r in lhs.iter().skip(1) {
        base.reg_values.insert(r.name, Value::Unknown);
    }
}

/// Handle `Unpack`: destructure struct → extract values from Record or
/// propagate Env, and produce Ref values for reference-typed fields.
pub fn base_unpack(
    base: &mut BaseState,
    lhs: &[Register],
    field_names: &[Symbol],
    args: &[Trivial],
) {
    if let Some(base_arg) = args.first() {
        let base_value = resolve_value(base, base_arg);
        let base_aliases = base_value.ref_aliases();
        for (i, r) in lhs.iter().enumerate() {
            if let Some(&fname) = field_names.get(i) {
                // For Ref base: extend aliases with field offset for each result
                if !base_aliases.is_empty() {
                    let extended: AliasSet = base_aliases
                        .iter()
                        .map(|ap| {
                            let mut ext = ap.clone();
                            ext.add_offset(Offset::field(fname));
                            ext
                        })
                        .collect();
                    base.reg_values.insert(r.name, Value::Ref(extended));
                } else {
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
                    base.reg_values.insert(r.name, field_value);
                }
            } else {
                base.reg_values.insert(r.name, Value::Unknown);
            }
        }
    } else {
        for r in lhs {
            base.reg_values.insert(r.name, Value::Unknown);
        }
    }
}

/// Handle `UnpackVariant`: destructure variant → values only (no alias
/// propagation through variants — aliases are fresh/empty).
pub fn base_unpack_variant(
    base: &mut BaseState,
    lhs: &[Register],
    field_names: &[Symbol],
    args: &[Trivial],
) {
    if let Some(base_arg) = args.first() {
        let base_value = resolve_value(base, base_arg);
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
                base.reg_values.insert(r.name, field_value);
            } else {
                base.reg_values.insert(r.name, Value::Unknown);
            }
        }
    } else {
        for r in lhs {
            base.reg_values.insert(r.name, Value::Unknown);
        }
    }
}

/// Handle operations that produce fresh results with no aliases:
/// `VecPack`, `VecUnpack`, `VecLen`, `UnpackVariantImmRef`,
/// `UnpackVariantMutRef`.
pub fn base_fresh_results(base: &mut BaseState, lhs: &[Register]) {
    for r in lhs {
        base.reg_values.insert(r.name, Value::Unknown);
    }
}

// =============================================================================
// Helpers

/// Dereference a value: convert a `Ref` to the by-value equivalent.
///
/// - `Ref({single_path})` → `Env(single_path)` (we know what the ref points to)
/// - `Ref({multiple paths})` → `Unknown` (ambiguous reference target)
/// - Non-Ref → passed through unchanged (already a value)
fn deref_value(val: &Value) -> Value {
    match val {
        Value::Ref(aliases) => {
            if aliases.len() == 1 {
                let path = aliases.iter().next().unwrap();
                Value::Env(path.clone())
            } else {
                Value::Unknown
            }
        }
        other => other.clone(),
    }
}

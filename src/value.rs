// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Abstract value domain for tracking constant values through dataflow.
//!
//! The `Value` domain represents what is known about a register or local
//! variable's value at a particular program point:
//!
//! * `Constant(c)` — the value is the compile-time constant `c`
//! * `Unknown` — nothing is known about the value
//!
//! This is used by the write-set analysis to refine vector index and dynamic
//! field offsets: when an index/key is a known constant, we can use a precise
//! offset (e.g. `v[2]` instead of `v[_]`) and enable strong updates.

use crate::access_path::{AccessPath, Root};
use crate::dataflow::domains::{AbstractDomain, JoinResult};
use move_binary_format::normalized;
use move_core_types::account_address::AccountAddress;
use move_core_types::runtime_value::MoveValue;
use move_stackless_bytecode_2::ast::Label;
use move_symbol_pool::Symbol;
use std::collections::BTreeMap;
use std::fmt;

/// A compile-time constant value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Constant {
    Bool(bool),
    /// Unsigned integer value (u8 through u128).
    Num(u128),
    /// Unsigned 256-bit integer (u256), stored as 32 bytes.
    U256([u8; 32]),
    /// Address value (Sui address type).
    Address(AccountAddress),
}

/// A globally unique bytecode location: fully-qualified function identity +
/// basic block label + instruction index. Used for allocation-site abstraction
/// in `Value::FreshUID`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BytecodeLoc {
    /// Module containing this instruction.
    pub module_id: normalized::ModuleId<Symbol>,
    /// Function containing this instruction.
    pub func_name: Symbol,
    /// Basic block label.
    pub label: Label,
    /// Instruction index within the block.
    pub instr_idx: usize,
}

/// Comparison operator for symbolic boolean expressions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CmpOp {
    Eq,
    Neq,
    Lt,
    Gt,
    Le,
    Ge,
}

impl CmpOp {
    pub fn negate(&self) -> Self {
        match self {
            CmpOp::Eq => CmpOp::Neq,
            CmpOp::Neq => CmpOp::Eq,
            CmpOp::Lt => CmpOp::Ge,
            CmpOp::Ge => CmpOp::Lt,
            CmpOp::Le => CmpOp::Gt,
            CmpOp::Gt => CmpOp::Le,
        }
    }
}

/// A symbolic boolean expression produced by comparison and boolean operations.
///
/// There is intentionally no `Unknown` variant here. When two different
/// BoolExps are joined at a control flow merge, the result is `Value::Unknown`
/// — consistent with how `Constant`, `Env`, and `FreshUID` joins work.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum BoolExp {
    Cmp(CmpOp, Box<Value>, Box<Value>),
    And(Box<BoolExp>, Box<BoolExp>),
    Or(Box<BoolExp>, Box<BoolExp>),
    Not(Box<BoolExp>),
}

impl BoolExp {
    /// Smart constructor for comparisons with normalization:
    /// - `Gt(a, b)` → `Lt(b, a)`, `Ge(a, b)` → `Le(b, a)`
    /// - For commutative ops (`Eq`, `Neq`), operands are sorted by `Ord`
    pub fn cmp(op: CmpOp, lhs: Value, rhs: Value) -> Self {
        match op {
            CmpOp::Gt => BoolExp::Cmp(CmpOp::Lt, Box::new(rhs), Box::new(lhs)),
            CmpOp::Ge => BoolExp::Cmp(CmpOp::Le, Box::new(rhs), Box::new(lhs)),
            CmpOp::Eq | CmpOp::Neq => {
                if lhs <= rhs {
                    BoolExp::Cmp(op, Box::new(lhs), Box::new(rhs))
                } else {
                    BoolExp::Cmp(op, Box::new(rhs), Box::new(lhs))
                }
            }
            CmpOp::Lt | CmpOp::Le => BoolExp::Cmp(op, Box::new(lhs), Box::new(rhs)),
        }
    }

    /// Smart constructor for `And` with commutative normalization.
    pub fn and(a: BoolExp, b: BoolExp) -> Self {
        if a <= b {
            BoolExp::And(Box::new(a), Box::new(b))
        } else {
            BoolExp::And(Box::new(b), Box::new(a))
        }
    }

    /// Smart constructor for `Or` with commutative normalization.
    pub fn or(a: BoolExp, b: BoolExp) -> Self {
        if a <= b {
            BoolExp::Or(Box::new(a), Box::new(b))
        } else {
            BoolExp::Or(Box::new(b), Box::new(a))
        }
    }

    /// Smart constructor for `Not` with double-negation elimination.
    pub fn not(e: BoolExp) -> Self {
        match e {
            BoolExp::Not(inner) => *inner,
            other => BoolExp::Not(Box::new(other)),
        }
    }

    /// Partially evaluate a boolean expression, returning `True`, `False`,
    /// or a simplified `Expr`. Applied bottom-up; see module docs for rules.
    pub fn simplify(&self) -> Simplified {
        match self {
            BoolExp::Cmp(op, lhs, rhs) => {
                // Boolean coercion unwrap: Cmp(Eq, true, BoolExp(inner)) → inner
                if *op == CmpOp::Eq {
                    if let Value::Constant(Constant::Bool(true)) = lhs.as_ref() {
                        if let Value::BoolExp(inner) = rhs.as_ref() {
                            return inner.simplify();
                        }
                    }
                    if let Value::Constant(Constant::Bool(true)) = rhs.as_ref() {
                        if let Value::BoolExp(inner) = lhs.as_ref() {
                            return inner.simplify();
                        }
                    }
                }
                // Neq with true: Cmp(Neq, true, BoolExp(inner)) → Not(inner)
                if *op == CmpOp::Neq {
                    if let Value::Constant(Constant::Bool(true)) = lhs.as_ref() {
                        if let Value::BoolExp(inner) = rhs.as_ref() {
                            return BoolExp::not(inner.clone()).simplify();
                        }
                    }
                    if let Value::Constant(Constant::Bool(true)) = rhs.as_ref() {
                        if let Value::BoolExp(inner) = lhs.as_ref() {
                            return BoolExp::not(inner.clone()).simplify();
                        }
                    }
                }
                // Constant folding
                if let (Value::Constant(a), Value::Constant(b)) = (lhs.as_ref(), rhs.as_ref()) {
                    if let Some(result) = eval_cmp(op, a, b) {
                        return if result {
                            Simplified::True
                        } else {
                            Simplified::False
                        };
                    }
                }
                Simplified::Expr(self.clone())
            }
            BoolExp::And(a, b) => {
                let sa = a.simplify();
                let sb = b.simplify();
                match (sa, sb) {
                    (Simplified::False, _) | (_, Simplified::False) => Simplified::False,
                    (Simplified::True, other) | (other, Simplified::True) => other,
                    (Simplified::Expr(ea), Simplified::Expr(eb)) => {
                        if ea == eb {
                            Simplified::Expr(ea)
                        } else {
                            Simplified::Expr(BoolExp::and(ea, eb))
                        }
                    }
                }
            }
            BoolExp::Or(a, b) => {
                let sa = a.simplify();
                let sb = b.simplify();
                match (sa, sb) {
                    (Simplified::True, _) | (_, Simplified::True) => Simplified::True,
                    (Simplified::False, other) | (other, Simplified::False) => other,
                    (Simplified::Expr(ea), Simplified::Expr(eb)) => {
                        if ea == eb {
                            Simplified::Expr(ea)
                        } else {
                            Simplified::Expr(BoolExp::or(ea, eb))
                        }
                    }
                }
            }
            BoolExp::Not(inner) => match inner.simplify() {
                Simplified::True => Simplified::False,
                Simplified::False => Simplified::True,
                Simplified::Expr(BoolExp::Cmp(op, a, b)) => {
                    BoolExp::cmp(op.negate(), *a, *b).simplify()
                }
                Simplified::Expr(other) => Simplified::Expr(BoolExp::not(other)),
            },
        }
    }

    /// Recursively substitute formal parameters with actual argument values.
    pub fn substitute(&self, arg_values: &[Value]) -> BoolExp {
        match self {
            BoolExp::Cmp(op, lhs, rhs) => {
                let new_lhs = lhs.substitute(arg_values);
                let new_rhs = rhs.substitute(arg_values);
                BoolExp::cmp(op.clone(), new_lhs, new_rhs)
            }
            BoolExp::And(a, b) => BoolExp::and(a.substitute(arg_values), b.substitute(arg_values)),
            BoolExp::Or(a, b) => BoolExp::or(a.substitute(arg_values), b.substitute(arg_values)),
            BoolExp::Not(e) => BoolExp::not(e.substitute(arg_values)),
        }
    }
}

/// Result of `BoolExp::simplify()`: a fully-evaluated boolean or a residual expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Simplified {
    True,
    False,
    Expr(BoolExp),
}

/// Evaluate a comparison between two constants. Returns `None` for ordering
/// comparisons across different constant types (e.g., Bool vs Num).
fn eval_cmp(op: &CmpOp, a: &Constant, b: &Constant) -> Option<bool> {
    match op {
        CmpOp::Eq => Some(a == b),
        CmpOp::Neq => Some(a != b),
        _ => {
            if std::mem::discriminant(a) != std::mem::discriminant(b) {
                return None;
            }
            match op {
                CmpOp::Lt => Some(a < b),
                CmpOp::Le => Some(a <= b),
                CmpOp::Gt => Some(a > b),
                CmpOp::Ge => Some(a >= b),
                _ => unreachable!(),
            }
        }
    }
}

impl fmt::Display for CmpOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CmpOp::Eq => write!(f, "=="),
            CmpOp::Neq => write!(f, "!="),
            CmpOp::Lt => write!(f, "<"),
            CmpOp::Gt => write!(f, ">"),
            CmpOp::Le => write!(f, "<="),
            CmpOp::Ge => write!(f, ">="),
        }
    }
}

impl fmt::Display for BoolExp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BoolExp::Cmp(op, lhs, rhs) => write!(f, "({} {} {})", lhs, op, rhs),
            BoolExp::And(a, b) => write!(f, "({} && {})", a, b),
            BoolExp::Or(a, b) => write!(f, "({} || {})", a, b),
            BoolExp::Not(e) => write!(f, "(!{})", e),
        }
    }
}

/// Abstract value: a known constant, an environment-captured value, a fresh
/// UID, a record of field values, a boolean expression, or unknown.
///
/// `Env(AccessPath)` represents "the value at this access path as it existed at
/// function entry." This is deterministic per call — if a parameter is used as
/// a dynamic field key or vector index without being reassigned, we track it as
/// `Env(Formal(i))` rather than `Unknown`, enabling strong updates and precise
/// field tracking.
///
/// `FreshUID(BytecodeLoc)` represents a fresh UID created by `object::new()` at
/// a specific allocation site. Each call site produces a distinct abstract value,
/// preventing false aliasing between UIDs from different `object::new()` calls.
///
/// `Record(BTreeMap<Symbol, Value>)` represents a structured value (struct or
/// enum variant) with statically known field values. Records track a subset of
/// fields — only those with deterministic values. **INVARIANT**: Records MUST
/// NEVER contain `Unknown` values; if a field becomes unknown, it should be
/// removed from the map. This prevents redundancy and saves space.
///
/// `BoolExp(BoolExp)` represents a symbolic boolean expression produced by
/// comparison or boolean operations (e.g., `x == 5`, `a && b`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Constant(Constant),
    Env(AccessPath),
    FreshUID(BytecodeLoc),
    Record(BTreeMap<Symbol, Value>),
    BoolExp(BoolExp),
    Unknown,
}

impl Value {
    /// Convert a `MoveValue` into a `Value`.
    ///
    /// Integer types (U8..U256) become `Constant(Num(_))` or `Constant(U256(_))`,
    /// booleans become `Constant(Bool(_))`, addresses become `Constant(Address(_))`,
    /// everything else becomes `Unknown`.
    pub fn from_move_value(mv: &MoveValue) -> Self {
        match mv {
            MoveValue::Bool(b) => Value::Constant(Constant::Bool(*b)),
            MoveValue::U8(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U16(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U32(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U64(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U128(n) => Value::Constant(Constant::Num(*n)),
            MoveValue::Address(addr) => Value::Constant(Constant::Address(*addr)),
            MoveValue::Signer(_) => Value::Unknown,
            MoveValue::Vector(_) => Value::Unknown,
            MoveValue::Struct(_) => Value::Unknown,
            MoveValue::U256(u256_val) => {
                // Extract bytes from U256 (stored as big-endian)
                let bytes = u256_val.to_le_bytes();
                Value::Constant(Constant::U256(bytes))
            }
            MoveValue::Variant(_) => Value::Unknown,
        }
    }

    /// Convert a normalized constant (type + BCS data) into a `Value`.
    ///
    /// Handles integer (u8 through u256) and boolean types, as well as address types.
    /// Everything else becomes `Unknown`.
    pub fn from_normalized_constant(c: &normalized::Constant<Symbol>) -> Self {
        match &c.type_ {
            normalized::Type::Bool => {
                if c.data.len() == 1 {
                    Value::Constant(Constant::Bool(c.data[0] != 0))
                } else {
                    Value::Unknown
                }
            }
            normalized::Type::U8 => {
                if c.data.len() == 1 {
                    Value::Constant(Constant::Num(c.data[0] as u128))
                } else {
                    Value::Unknown
                }
            }
            normalized::Type::U16 => bcs::from_bytes::<u16>(&c.data)
                .map(|n| Value::Constant(Constant::Num(n as u128)))
                .unwrap_or(Value::Unknown),
            normalized::Type::U32 => bcs::from_bytes::<u32>(&c.data)
                .map(|n| Value::Constant(Constant::Num(n as u128)))
                .unwrap_or(Value::Unknown),
            normalized::Type::U64 => bcs::from_bytes::<u64>(&c.data)
                .map(|n| Value::Constant(Constant::Num(n as u128)))
                .unwrap_or(Value::Unknown),
            normalized::Type::U128 => bcs::from_bytes::<u128>(&c.data)
                .map(|n| Value::Constant(Constant::Num(n)))
                .unwrap_or(Value::Unknown),
            normalized::Type::U256 => bcs::from_bytes::<move_core_types::u256::U256>(&c.data)
                .map(|n| Value::Constant(Constant::U256(n.to_le_bytes())))
                .unwrap_or(Value::Unknown),
            normalized::Type::Address => bcs::from_bytes::<AccountAddress>(&c.data)
                .map(|addr| Value::Constant(Constant::Address(addr)))
                .unwrap_or(Value::Unknown),
            normalized::Type::Signer => Value::Unknown,
            normalized::Type::Datatype(_) => Value::Unknown,
            normalized::Type::Vector(_) => Value::Unknown,
            normalized::Type::TypeParameter(_) => Value::Unknown,
            normalized::Type::Reference(_, _) => Value::Unknown,
        }
    }

    /// Return `true` if this value is a known constant.
    pub fn is_constant(&self) -> bool {
        matches!(self, Value::Constant(_))
    }

    /// Return `true` if this value is unknown.
    pub fn is_unknown(&self) -> bool {
        matches!(self, Value::Unknown)
    }

    /// Return `true` if this value is deterministic (constant or env-captured).
    pub fn is_deterministic(&self) -> bool {
        !self.is_unknown()
    }

    /// Return `true` if this value is a record.
    pub fn is_record(&self) -> bool {
        matches!(self, Value::Record(_))
    }

    /// Create an empty record.
    pub fn empty_record() -> Self {
        Value::Record(BTreeMap::new())
    }

    /// Create a record with a single field.
    ///
    /// **PANICS** if `value` is `Unknown` — this violates the Record invariant.
    pub fn record_with_field(field: Symbol, value: Value) -> Self {
        assert!(
            !value.is_unknown(),
            "Cannot create Record with Unknown value for field {:?}",
            field
        );
        let mut map = BTreeMap::new();
        map.insert(field, value);
        Value::Record(map)
    }

    /// Get a reference to the record map if this is a Record, otherwise `None`.
    pub fn as_record(&self) -> Option<&BTreeMap<Symbol, Value>> {
        match self {
            Value::Record(map) => Some(map),
            _ => None,
        }
    }

    /// Get a mutable reference to the record map if this is a Record, otherwise `None`.
    pub fn as_record_mut(&mut self) -> Option<&mut BTreeMap<Symbol, Value>> {
        match self {
            Value::Record(map) => Some(map),
            _ => None,
        }
    }

    /// Get the value of a field in a record, or `None` if not a record or field not present.
    pub fn record_get_field(&self, field: Symbol) -> Option<&Value> {
        self.as_record().and_then(|map| map.get(&field))
    }

    /// Insert a field into a record.
    ///
    /// **PANICS** if:
    /// - `self` is not a `Record`
    /// - `value` is `Unknown` (violates Record invariant)
    pub fn record_insert_field(&mut self, field: Symbol, value: Value) {
        assert!(
            !value.is_unknown(),
            "Cannot insert Unknown value into Record for field {:?}. \
             Records must only contain deterministic values (Constant, Env, FreshUID, or Record).",
            field
        );
        match self {
            Value::Record(map) => {
                map.insert(field, value);
            }
            _ => panic!("Cannot insert field into non-Record value"),
        }
    }

    /// Substitute formal parameters with actual argument values.
    ///
    /// Replaces `Env(Formal(i) + offsets)` with the value derived from
    /// `arg_values[i]`:
    /// - If `arg_values[i]` is `Env(arg_path)`, result is
    ///   `Env(arg_path + offsets)` (path concatenation).
    /// - Otherwise, if offsets is empty, result is `arg_values[i]` directly.
    /// - Otherwise (non-Env with offsets), result is `Unknown`.
    ///
    /// `Record(fields)` is recursively substituted; fields that become
    /// `Unknown` are dropped to maintain the Record invariant.
    ///
    /// `Constant`, `FreshUID`, `Unknown` pass through unchanged.
    pub fn substitute(&self, arg_values: &[Value]) -> Value {
        match self {
            Value::Env(path) => {
                if let Root::Formal(i) = path.root() {
                    let idx = *i;
                    if idx >= arg_values.len() {
                        return Value::Unknown;
                    }
                    let offsets = path.offsets();
                    if offsets.is_empty() {
                        return arg_values[idx].clone();
                    }
                    // Concatenate: if arg_values[i] is Env(arg_path), result is Env(arg_path + offsets)
                    if let Value::Env(arg_path) = &arg_values[idx] {
                        let mut result_path = arg_path.clone();
                        for offset in offsets {
                            result_path.add_offset(offset.clone());
                        }
                        Value::Env(result_path)
                    } else {
                        // Non-Env with offsets → Unknown
                        Value::Unknown
                    }
                } else {
                    // Non-Formal Env → pass through
                    self.clone()
                }
            }
            Value::Record(map) => {
                let mut result = BTreeMap::new();
                for (field, val) in map {
                    let substituted = val.substitute(arg_values);
                    if !substituted.is_unknown() {
                        result.insert(*field, substituted);
                    }
                }
                Value::Record(result)
            }
            Value::BoolExp(b) => Value::BoolExp(b.substitute(arg_values)),
            Value::Constant(_) | Value::FreshUID(_) | Value::Unknown => self.clone(),
        }
    }

    /// Remove a field from a record.
    ///
    /// Returns `true` if the field was present, `false` otherwise.
    /// **PANICS** if `self` is not a `Record`.
    pub fn record_remove_field(&mut self, field: Symbol) -> bool {
        match self {
            Value::Record(map) => map.remove(&field).is_some(),
            _ => panic!("Cannot remove field from non-Record value"),
        }
    }
}

impl AbstractDomain for Value {
    fn join(&mut self, other: &Self) -> JoinResult {
        match (&*self, other) {
            // Already unknown — absorbs everything.
            (Value::Unknown, _) => JoinResult::Unchanged,
            // Same constant — no change.
            (Value::Constant(a), Value::Constant(b)) if a == b => JoinResult::Unchanged,
            // Same env — no change.
            (Value::Env(a), Value::Env(b)) if a == b => JoinResult::Unchanged,
            // Same fresh UID — no change.
            (Value::FreshUID(a), Value::FreshUID(b)) if a == b => JoinResult::Unchanged,
            // Same boolean expression — no change.
            (Value::BoolExp(a), Value::BoolExp(b)) if a == b => JoinResult::Unchanged,
            // Record ⊔ Record: keep only fields with matching values.
            // Fields with different values are dropped (not widened to Unknown,
            // which would violate the Record invariant).
            (Value::Record(map1), Value::Record(map2)) => {
                let mut result = BTreeMap::new();
                // Iterate over fields in both records
                for (field, val1) in map1.iter() {
                    if let Some(val2) = map2.get(field) {
                        // Field exists in both records - try to join the values
                        let mut joined = val1.clone();
                        if joined.join(val2) == JoinResult::Unchanged {
                            // Values are the same - keep the field
                            result.insert(*field, joined);
                        }
                        // If values differ, don't insert (drop the field)
                    }
                    // If field only in left, don't insert (not on right path)
                }
                // Check if result is unchanged from map1
                if result.len() == map1.len() && result.iter().all(|(k, v)| map1.get(k) == Some(v))
                {
                    JoinResult::Unchanged
                } else {
                    *self = Value::Record(result);
                    JoinResult::Changed
                }
            }
            // Different values or cross-kind — widen.
            _ => {
                *self = Value::Unknown;
                JoinResult::Changed
            }
        }
    }
}

impl fmt::Display for Constant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Constant::Bool(b) => write!(f, "{}", b),
            Constant::Num(n) => write!(f, "{}", n),
            Constant::U256(bytes) => {
                // Display as hex string with u256 suffix
                write!(f, "0x")?;
                for byte in bytes.iter().rev() {
                    write!(f, "{:02x}", byte)?;
                }
                write!(f, "u256")
            }
            Constant::Address(addr) => write!(f, "@{}", addr.to_hex_literal()),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Constant(c) => write!(f, "{}", c),
            Value::Env(ap) => write!(f, "Env({})", ap),
            Value::FreshUID(_) => f.write_str("@UID"),
            Value::Record(map) => {
                f.write_str("{")?;
                let mut first = true;
                for (field, value) in map {
                    if !first {
                        f.write_str(", ")?;
                    }
                    first = false;
                    write!(f, "{}: {}", field, value)?;
                }
                f.write_str("}")
            }
            Value::BoolExp(b) => write!(f, "{}", b),
            Value::Unknown => f.write_str("_"),
        }
    }
}

// =============================================================================
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataflow::domains::JoinResult;

    #[test]
    fn test_from_move_value_integers() {
        assert_eq!(
            Value::from_move_value(&MoveValue::U8(42)),
            Value::Constant(Constant::Num(42))
        );
        assert_eq!(
            Value::from_move_value(&MoveValue::U64(100)),
            Value::Constant(Constant::Num(100))
        );
        assert_eq!(
            Value::from_move_value(&MoveValue::U128(999)),
            Value::Constant(Constant::Num(999))
        );
    }

    #[test]
    fn test_from_move_value_bool() {
        assert_eq!(
            Value::from_move_value(&MoveValue::Bool(true)),
            Value::Constant(Constant::Bool(true))
        );
    }

    #[test]
    fn test_from_move_value_unknown() {
        // Address, Vector, Struct etc. → Unknown
        assert_eq!(
            Value::from_move_value(&MoveValue::Vector(vec![])),
            Value::Unknown
        );
    }

    #[test]
    fn test_join_same_constant() {
        let mut v1 = Value::Constant(Constant::Num(5));
        let v2 = Value::Constant(Constant::Num(5));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert_eq!(v1, Value::Constant(Constant::Num(5)));
    }

    #[test]
    fn test_join_different_constants() {
        let mut v1 = Value::Constant(Constant::Num(5));
        let v2 = Value::Constant(Constant::Num(10));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_join_unknown_absorbs() {
        let mut v1 = Value::Unknown;
        let v2 = Value::Constant(Constant::Num(5));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_join_constant_with_unknown() {
        let mut v1 = Value::Constant(Constant::Num(5));
        let v2 = Value::Unknown;
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_display() {
        assert_eq!(format!("{}", Value::Constant(Constant::Num(42))), "42");
        assert_eq!(format!("{}", Value::Constant(Constant::Bool(true))), "true");
        assert_eq!(format!("{}", Value::Unknown), "_");
    }

    #[test]
    fn test_predicates() {
        let c = Value::Constant(Constant::Num(1));
        assert!(c.is_constant());
        assert!(!c.is_unknown());

        let u = Value::Unknown;
        assert!(!u.is_constant());
        assert!(u.is_unknown());
    }

    #[test]
    fn test_from_move_value_u256() {
        // U256 values should be converted to Constant::U256
        let u256_val = move_core_types::u256::U256::from(999999999999999999u128);
        let value = Value::from_move_value(&MoveValue::U256(u256_val));
        match value {
            Value::Constant(Constant::U256(bytes)) => {
                // Verify it's a 32-byte array
                assert_eq!(bytes.len(), 32);
            }
            _ => panic!("Expected U256 constant, got {:?}", value),
        }
    }

    #[test]
    fn test_from_move_value_address() {
        // Address values should be converted to Constant::Address
        let addr = AccountAddress::from_hex_literal("0x123456789abcdef").expect("valid address");
        let value = Value::from_move_value(&MoveValue::Address(addr));
        match value {
            Value::Constant(Constant::Address(stored_addr)) => {
                // Verify the address is stored correctly
                assert_eq!(stored_addr, addr);
            }
            _ => panic!("Expected Address constant, got {:?}", value),
        }
    }

    #[test]
    fn test_u256_constant_display() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x12;
        bytes[1] = 0x34;
        let u256_const = Constant::U256(bytes);
        let display = format!("{}", u256_const);
        assert!(display.starts_with("0x"));
        assert!(display.ends_with("u256"));
    }

    #[test]
    fn test_address_constant_display() {
        let addr = AccountAddress::from_hex_literal("0x123456789abcdef").expect("valid address");
        let addr_const = Constant::Address(addr);
        let display = format!("{}", addr_const);
        assert!(display.starts_with("@0x"));
    }

    #[test]
    fn test_u256_value_display() {
        let mut bytes = [0u8; 32];
        bytes[31] = 42;
        let value = Value::Constant(Constant::U256(bytes));
        let display = format!("{}", value);
        assert!(display.starts_with("0x"));
        assert!(display.ends_with("u256"));
    }

    #[test]
    fn test_address_value_display() {
        let addr = AccountAddress::from_hex_literal("0xf").expect("valid address");
        let value = Value::Constant(Constant::Address(addr));
        let display = format!("{}", value);
        assert!(display.starts_with("@0x"));
    }

    #[test]
    fn test_join_same_u256_constant() {
        let bytes = [42u8; 32];
        let mut v1 = Value::Constant(Constant::U256(bytes));
        let v2 = Value::Constant(Constant::U256(bytes));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert_eq!(v1, Value::Constant(Constant::U256(bytes)));
    }

    #[test]
    fn test_join_different_u256_constants() {
        let mut bytes1 = [0u8; 32];
        let mut bytes2 = [1u8; 32];
        bytes1[0] = 100;
        bytes2[0] = 200;
        let mut v1 = Value::Constant(Constant::U256(bytes1));
        let v2 = Value::Constant(Constant::U256(bytes2));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_join_same_address_constant() {
        let addr = AccountAddress::from_hex_literal("0x123456789abcdef").expect("valid address");
        let mut v1 = Value::Constant(Constant::Address(addr));
        let v2 = Value::Constant(Constant::Address(addr));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert_eq!(v1, Value::Constant(Constant::Address(addr)));
    }

    #[test]
    fn test_join_different_address_constants() {
        let addr1 = AccountAddress::from_hex_literal("0x111").expect("valid address");
        let addr2 = AccountAddress::from_hex_literal("0x222").expect("valid address");
        let mut v1 = Value::Constant(Constant::Address(addr1));
        let v2 = Value::Constant(Constant::Address(addr2));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_join_num_with_u256_widens() {
        // Different constant types should widen to Unknown
        let mut v1 = Value::Constant(Constant::Num(100));
        let v2 = Value::Constant(Constant::U256([0u8; 32]));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_join_address_with_num_widens() {
        // Different constant types should widen to Unknown
        let addr = AccountAddress::from_hex_literal("0x123").expect("valid address");
        let mut v1 = Value::Constant(Constant::Address(addr));
        let v2 = Value::Constant(Constant::Num(123));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_u256_constant_is_constant() {
        let value = Value::Constant(Constant::U256([99u8; 32]));
        assert!(value.is_constant());
        assert!(!value.is_unknown());
    }

    #[test]
    fn test_address_constant_is_constant() {
        let addr = AccountAddress::from_hex_literal("0xabc").expect("valid address");
        let value = Value::Constant(Constant::Address(addr));
        assert!(value.is_constant());
        assert!(!value.is_unknown());
    }

    // ─── Env tests ────────────────────────────────────────────────────

    #[test]
    fn test_env_join_same() {
        use crate::access_path::{AccessPath, Root};
        let ap = AccessPath::new_root(Root::formal(0));
        let mut v1 = Value::Env(ap.clone());
        let v2 = Value::Env(ap);
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert!(matches!(v1, Value::Env(_)));
    }

    #[test]
    fn test_env_join_different() {
        use crate::access_path::{AccessPath, Root};
        let mut v1 = Value::Env(AccessPath::new_root(Root::formal(0)));
        let v2 = Value::Env(AccessPath::new_root(Root::formal(1)));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_env_join_with_constant() {
        use crate::access_path::{AccessPath, Root};
        let mut v1 = Value::Env(AccessPath::new_root(Root::formal(0)));
        let v2 = Value::Constant(Constant::Num(42));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_constant_join_with_env() {
        use crate::access_path::{AccessPath, Root};
        let mut v1 = Value::Constant(Constant::Num(42));
        let v2 = Value::Env(AccessPath::new_root(Root::formal(0)));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_env_join_with_unknown() {
        use crate::access_path::{AccessPath, Root};
        let mut v1 = Value::Env(AccessPath::new_root(Root::formal(0)));
        let v2 = Value::Unknown;
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_unknown_absorbs_env() {
        use crate::access_path::{AccessPath, Root};
        let mut v1 = Value::Unknown;
        let v2 = Value::Env(AccessPath::new_root(Root::formal(0)));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_env_display() {
        use crate::access_path::{AccessPath, Root};
        let v = Value::Env(AccessPath::new_root(Root::formal(1)));
        assert_eq!(format!("{}", v), "Env(Formal(1))");
    }

    #[test]
    fn test_env_ordering() {
        use crate::access_path::{AccessPath, Root};
        let c = Value::Constant(Constant::Num(0));
        let e = Value::Env(AccessPath::new_root(Root::formal(0)));
        let u = Value::Unknown;
        // Constant < Env < Unknown
        assert!(c < e);
        assert!(e < u);
    }

    #[test]
    fn test_env_predicates() {
        use crate::access_path::{AccessPath, Root};
        let e = Value::Env(AccessPath::new_root(Root::formal(0)));
        assert!(!e.is_constant());
        assert!(!e.is_unknown());
        assert!(e.is_deterministic());

        let c = Value::Constant(Constant::Num(1));
        assert!(c.is_deterministic());

        let u = Value::Unknown;
        assert!(!u.is_deterministic());
    }

    // ─── FreshUID tests ──────────────────────────────────────────────

    fn test_bytecode_loc(label: usize, instr_idx: usize) -> super::BytecodeLoc {
        super::BytecodeLoc {
            module_id: normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xcafe").unwrap(),
                name: Symbol::from("test_module"),
            },
            func_name: Symbol::from("test_fn"),
            label,
            instr_idx,
        }
    }

    #[test]
    fn test_fresh_uid_join_same() {
        let loc = test_bytecode_loc(0, 1);
        let mut v1 = Value::FreshUID(loc.clone());
        let v2 = Value::FreshUID(loc);
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert!(matches!(v1, Value::FreshUID(_)));
    }

    #[test]
    fn test_fresh_uid_join_different_loc() {
        let mut v1 = Value::FreshUID(test_bytecode_loc(0, 1));
        let v2 = Value::FreshUID(test_bytecode_loc(0, 2));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_fresh_uid_join_with_constant() {
        let mut v1 = Value::FreshUID(test_bytecode_loc(0, 1));
        let v2 = Value::Constant(Constant::Num(42));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_fresh_uid_join_with_env() {
        use crate::access_path::{AccessPath, Root};
        let mut v1 = Value::FreshUID(test_bytecode_loc(0, 1));
        let v2 = Value::Env(AccessPath::new_root(Root::formal(0)));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_fresh_uid_join_with_unknown() {
        let mut v1 = Value::FreshUID(test_bytecode_loc(0, 1));
        let v2 = Value::Unknown;
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_unknown_absorbs_fresh_uid() {
        let mut v1 = Value::Unknown;
        let v2 = Value::FreshUID(test_bytecode_loc(0, 1));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_fresh_uid_display() {
        let v = Value::FreshUID(test_bytecode_loc(0, 1));
        assert_eq!(format!("{}", v), "@UID");
    }

    #[test]
    fn test_fresh_uid_ordering() {
        use crate::access_path::{AccessPath, Root};
        let c = Value::Constant(Constant::Num(0));
        let e = Value::Env(AccessPath::new_root(Root::formal(0)));
        let uid = Value::FreshUID(test_bytecode_loc(0, 1));
        let u = Value::Unknown;
        // Constant < Env < FreshUID < Unknown
        assert!(c < e);
        assert!(e < uid);
        assert!(uid < u);
    }

    #[test]
    fn test_fresh_uid_predicates() {
        let uid = Value::FreshUID(test_bytecode_loc(0, 1));
        assert!(!uid.is_constant());
        assert!(!uid.is_unknown());
        assert!(uid.is_deterministic());
    }

    // ─── Record tests ────────────────────────────────────────────────

    #[test]
    fn test_empty_record() {
        let record = Value::empty_record();
        assert!(record.is_record());
        assert!(!record.is_unknown());
        assert!(record.is_deterministic());
        assert_eq!(record.as_record().unwrap().len(), 0);
    }

    #[test]
    fn test_record_with_field() {
        let field = Symbol::from("x");
        let value = Value::Constant(Constant::Num(42));
        let record = Value::record_with_field(field, value.clone());

        assert!(record.is_record());
        let map = record.as_record().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map.get(&field), Some(&value));
    }

    #[test]
    #[should_panic(expected = "Cannot create Record with Unknown value")]
    fn test_record_with_field_rejects_unknown() {
        let field = Symbol::from("x");
        Value::record_with_field(field, Value::Unknown);
    }

    #[test]
    fn test_record_get_field() {
        let field_x = Symbol::from("x");
        let field_y = Symbol::from("y");
        let mut record = Value::empty_record();
        record.record_insert_field(field_x, Value::Constant(Constant::Num(10)));
        record.record_insert_field(field_y, Value::Constant(Constant::Num(20)));

        assert_eq!(
            record.record_get_field(field_x),
            Some(&Value::Constant(Constant::Num(10)))
        );
        assert_eq!(
            record.record_get_field(field_y),
            Some(&Value::Constant(Constant::Num(20)))
        );
        assert_eq!(record.record_get_field(Symbol::from("z")), None);
    }

    #[test]
    fn test_record_insert_field() {
        let mut record = Value::empty_record();
        let field = Symbol::from("x");
        let value = Value::Constant(Constant::Num(5));

        record.record_insert_field(field, value.clone());
        assert_eq!(record.record_get_field(field), Some(&value));
    }

    #[test]
    #[should_panic(expected = "Cannot insert Unknown value into Record")]
    fn test_record_insert_field_rejects_unknown() {
        let mut record = Value::empty_record();
        record.record_insert_field(Symbol::from("x"), Value::Unknown);
    }

    #[test]
    #[should_panic(expected = "Cannot insert field into non-Record")]
    fn test_record_insert_field_panics_on_non_record() {
        let mut value = Value::Unknown;
        value.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(1)));
    }

    #[test]
    fn test_record_remove_field() {
        let mut record = Value::empty_record();
        let field = Symbol::from("x");
        record.record_insert_field(field, Value::Constant(Constant::Num(5)));

        assert!(record.record_remove_field(field));
        assert_eq!(record.record_get_field(field), None);
        assert!(!record.record_remove_field(field)); // Already removed
    }

    #[test]
    fn test_record_display_empty() {
        let record = Value::empty_record();
        assert_eq!(format!("{}", record), "{}");
    }

    #[test]
    fn test_record_display_single_field() {
        let record =
            Value::record_with_field(Symbol::from("x"), Value::Constant(Constant::Num(42)));
        assert_eq!(format!("{}", record), "{x: 42}");
    }

    #[test]
    fn test_record_display_multiple_fields() {
        let mut record = Value::empty_record();
        record.record_insert_field(Symbol::from("a"), Value::Constant(Constant::Num(1)));
        record.record_insert_field(Symbol::from("b"), Value::Constant(Constant::Bool(true)));
        let display = format!("{}", record);
        // BTreeMap maintains sorted order by key
        assert!(display.contains("a: 1"));
        assert!(display.contains("b: true"));
    }

    #[test]
    fn test_record_join_same() {
        let mut r1 = Value::empty_record();
        r1.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        r1.record_insert_field(Symbol::from("y"), Value::Constant(Constant::Num(10)));

        let mut r2 = Value::empty_record();
        r2.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        r2.record_insert_field(Symbol::from("y"), Value::Constant(Constant::Num(10)));

        let original = r1.clone();
        assert_eq!(r1.join(&r2), JoinResult::Unchanged);
        assert_eq!(r1, original);
    }

    #[test]
    fn test_record_join_different_field_values() {
        let mut r1 = Value::empty_record();
        r1.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        r1.record_insert_field(Symbol::from("y"), Value::Constant(Constant::Num(10)));

        let mut r2 = Value::empty_record();
        r2.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        r2.record_insert_field(Symbol::from("y"), Value::Constant(Constant::Num(20))); // Different!

        assert_eq!(r1.join(&r2), JoinResult::Changed);
        // Result should keep x (same value) but drop y (different values)
        let expected =
            Value::record_with_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        assert_eq!(r1, expected);
    }

    #[test]
    fn test_record_join_partial_overlap() {
        let mut r1 = Value::empty_record();
        r1.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        r1.record_insert_field(Symbol::from("y"), Value::Constant(Constant::Num(10)));

        let mut r2 = Value::empty_record();
        r2.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        r2.record_insert_field(Symbol::from("z"), Value::Constant(Constant::Num(30)));

        assert_eq!(r1.join(&r2), JoinResult::Changed);
        // Only x is common and has same value
        let expected =
            Value::record_with_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));
        assert_eq!(r1, expected);
    }

    #[test]
    fn test_record_join_no_common_fields() {
        let mut r1 = Value::empty_record();
        r1.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));

        let mut r2 = Value::empty_record();
        r2.record_insert_field(Symbol::from("y"), Value::Constant(Constant::Num(10)));

        assert_eq!(r1.join(&r2), JoinResult::Changed);
        // No common fields -> empty record
        assert_eq!(r1, Value::empty_record());
    }

    #[test]
    fn test_record_join_with_unknown() {
        let mut r = Value::empty_record();
        r.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));

        let unknown = Value::Unknown;
        assert_eq!(r.join(&unknown), JoinResult::Changed);
        assert_eq!(r, Value::Unknown);
    }

    #[test]
    fn test_unknown_absorbs_record() {
        let mut unknown = Value::Unknown;
        let mut r = Value::empty_record();
        r.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));

        assert_eq!(unknown.join(&r), JoinResult::Unchanged);
        assert_eq!(unknown, Value::Unknown);
    }

    #[test]
    fn test_record_join_with_constant() {
        let mut r = Value::empty_record();
        r.record_insert_field(Symbol::from("x"), Value::Constant(Constant::Num(5)));

        let c = Value::Constant(Constant::Num(10));
        assert_eq!(r.join(&c), JoinResult::Changed);
        assert_eq!(r, Value::Unknown);
    }

    #[test]
    fn test_record_ordering() {
        use crate::access_path::{AccessPath, Root};
        let c = Value::Constant(Constant::Num(0));
        let e = Value::Env(AccessPath::new_root(Root::formal(0)));
        let uid = Value::FreshUID(test_bytecode_loc(0, 1));
        let rec = Value::empty_record();
        let bexp = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        ));
        let u = Value::Unknown;

        // Constant < Env < FreshUID < Record < BoolExp < Unknown
        assert!(c < e);
        assert!(e < uid);
        assert!(uid < rec);
        assert!(rec < bexp);
        assert!(bexp < u);
    }

    #[test]
    fn test_record_with_env_value() {
        use crate::access_path::{AccessPath, Root};
        let env = Value::Env(AccessPath::new_root(Root::formal(0)));
        let record = Value::record_with_field(Symbol::from("x"), env.clone());

        assert_eq!(record.record_get_field(Symbol::from("x")), Some(&env));
    }

    #[test]
    fn test_record_with_nested_record() {
        let inner = Value::record_with_field(Symbol::from("a"), Value::Constant(Constant::Num(1)));
        let outer = Value::record_with_field(Symbol::from("inner"), inner.clone());

        assert_eq!(outer.record_get_field(Symbol::from("inner")), Some(&inner));
    }

    #[test]
    fn test_record_predicates() {
        let record = Value::empty_record();
        assert!(!record.is_constant());
        assert!(!record.is_unknown());
        assert!(record.is_record());
        assert!(record.is_deterministic());
    }

    // ─── BoolExp join tests ─────────────────────────────────────────

    #[test]
    fn test_boolexp_join_same() {
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        let mut v1 = Value::BoolExp(b.clone());
        let v2 = Value::BoolExp(b);
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert!(matches!(v1, Value::BoolExp(_)));
    }

    #[test]
    fn test_boolexp_join_different() {
        // Design decision: no BoolExp::Unknown; different expressions widen to Value::Unknown
        let mut v1 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        ));
        let v2 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        ));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_boolexp_join_with_constant() {
        let mut v1 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        ));
        let v2 = Value::Constant(Constant::Bool(true));
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_boolexp_join_with_unknown() {
        let mut v1 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        ));
        let v2 = Value::Unknown;
        assert_eq!(v1.join(&v2), JoinResult::Changed);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_unknown_absorbs_boolexp() {
        let mut v1 = Value::Unknown;
        let v2 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        ));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
        assert_eq!(v1, Value::Unknown);
    }

    #[test]
    fn test_boolexp_join_nested_same() {
        let inner1 = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        let inner2 = BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        );
        let b = BoolExp::and(inner1, inner2);
        let mut v1 = Value::BoolExp(b.clone());
        let v2 = Value::BoolExp(b);
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
    }

    // ─── BoolExp display tests ──────────────────────────────────────

    #[test]
    fn test_boolexp_display_cmp() {
        let b = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        ));
        assert_eq!(format!("{}", b), "(5 == 10)");
    }

    #[test]
    fn test_boolexp_display_env_gt_unknown() {
        use crate::access_path::{AccessPath, Root};
        // Gt normalizes to Lt with swapped operands: Gt(Env(Formal(0)), _) → Lt(_, Env(Formal(0)))
        let b = Value::BoolExp(BoolExp::cmp(
            CmpOp::Gt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Unknown,
        ));
        assert_eq!(format!("{}", b), "(_ < Env(Formal(0)))");
    }

    #[test]
    fn test_boolexp_display_and() {
        let left = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        );
        let right = BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(3)),
            Value::Constant(Constant::Num(4)),
        );
        let b = Value::BoolExp(BoolExp::and(left, right));
        assert_eq!(format!("{}", b), "((1 == 2) && (3 < 4))");
    }

    #[test]
    fn test_boolexp_display_not() {
        let inner = BoolExp::cmp(
            CmpOp::Neq,
            Value::Constant(Constant::Bool(false)),
            Value::Constant(Constant::Bool(true)),
        );
        let b = Value::BoolExp(BoolExp::not(inner));
        assert_eq!(format!("{}", b), "(!(false != true))");
    }

    // ─── BoolExp substitute tests ───────────────────────────────────

    #[test]
    fn test_boolexp_substitute_cmp() {
        use crate::access_path::{AccessPath, Root};
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(42)),
        );
        let v = Value::BoolExp(b);
        let actual = Value::Constant(Constant::Num(7));
        let result = v.substitute(&[actual.clone()]);
        // After substitution, Formal(0) → Constant(7)
        // Eq is commutative, so normalized: smaller operand first
        let expected = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(7)),
            Value::Constant(Constant::Num(42)),
        ));
        assert_eq!(result, expected);
    }

    #[test]
    fn test_boolexp_substitute_and() {
        use crate::access_path::{AccessPath, Root};
        let left = BoolExp::cmp(
            CmpOp::Eq,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(1)),
        );
        let right = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(1))),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::and(left, right);
        let v = Value::BoolExp(b);
        let result = v.substitute(&[
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(3)),
        ]);
        // Both formals substituted
        let expected = Value::BoolExp(BoolExp::and(
            BoolExp::cmp(
                CmpOp::Eq,
                Value::Constant(Constant::Num(5)),
                Value::Constant(Constant::Num(1)),
            ),
            BoolExp::cmp(
                CmpOp::Lt,
                Value::Constant(Constant::Num(3)),
                Value::Constant(Constant::Num(10)),
            ),
        ));
        assert_eq!(result, expected);
    }

    #[test]
    fn test_boolexp_substitute_preserves_unknown_operand() {
        use crate::access_path::{AccessPath, Root};
        let b = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Unknown,
        );
        let v = Value::BoolExp(b);
        let actual = Value::Constant(Constant::Num(99));
        let result = v.substitute(&[actual]);
        // Formal(0) → 99, Unknown stays Unknown
        let expected = Value::BoolExp(BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(99)),
            Value::Unknown,
        ));
        assert_eq!(result, expected);
    }

    // ─── BoolExp ordering/predicates ────────────────────────────────

    #[test]
    fn test_boolexp_ordering() {
        use crate::access_path::{AccessPath, Root};
        let c = Value::Constant(Constant::Num(0));
        let e = Value::Env(AccessPath::new_root(Root::formal(0)));
        let uid = Value::FreshUID(test_bytecode_loc(0, 1));
        let rec = Value::empty_record();
        let bexp = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        ));
        let u = Value::Unknown;

        // Constant < Env < FreshUID < Record < BoolExp < Unknown
        assert!(c < e);
        assert!(e < uid);
        assert!(uid < rec);
        assert!(rec < bexp);
        assert!(bexp < u);
    }

    #[test]
    fn test_boolexp_predicates() {
        let bexp = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        ));
        assert!(!bexp.is_constant());
        assert!(!bexp.is_unknown());
        assert!(!bexp.is_record());
        assert!(bexp.is_deterministic());
    }

    // ─── BoolExp normalization tests ────────────────────────────────

    #[test]
    fn test_normalize_eq_commutative() {
        // Cmp(Eq, 10, 5) normalizes to Cmp(Eq, 5, 10) since Constant(5) < Constant(10)
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(5)),
        );
        assert_eq!(
            b,
            BoolExp::Cmp(
                CmpOp::Eq,
                Box::new(Value::Constant(Constant::Num(5))),
                Box::new(Value::Constant(Constant::Num(10))),
            )
        );
    }

    #[test]
    fn test_normalize_neq_commutative() {
        use crate::access_path::{AccessPath, Root};
        // Cmp(Neq, Env(Formal(1)), Env(Formal(0))) normalizes to Cmp(Neq, Env(Formal(0)), Env(Formal(1)))
        let b = BoolExp::cmp(
            CmpOp::Neq,
            Value::Env(AccessPath::new_root(Root::formal(1))),
            Value::Env(AccessPath::new_root(Root::formal(0))),
        );
        assert_eq!(
            b,
            BoolExp::Cmp(
                CmpOp::Neq,
                Box::new(Value::Env(AccessPath::new_root(Root::formal(0)))),
                Box::new(Value::Env(AccessPath::new_root(Root::formal(1)))),
            )
        );
    }

    #[test]
    fn test_normalize_gt_to_lt() {
        // Cmp(Gt, a, b) becomes Cmp(Lt, b, a)
        let b = BoolExp::cmp(
            CmpOp::Gt,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(5)),
        );
        assert_eq!(
            b,
            BoolExp::Cmp(
                CmpOp::Lt,
                Box::new(Value::Constant(Constant::Num(5))),
                Box::new(Value::Constant(Constant::Num(10))),
            )
        );
    }

    #[test]
    fn test_normalize_ge_to_le() {
        // Cmp(Ge, a, b) becomes Cmp(Le, b, a)
        let b = BoolExp::cmp(
            CmpOp::Ge,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(5)),
        );
        assert_eq!(
            b,
            BoolExp::Cmp(
                CmpOp::Le,
                Box::new(Value::Constant(Constant::Num(5))),
                Box::new(Value::Constant(Constant::Num(10))),
            )
        );
    }

    #[test]
    fn test_normalize_lt_no_change() {
        // Cmp(Lt, 5, 10) stays as-is
        let b = BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        assert_eq!(
            b,
            BoolExp::Cmp(
                CmpOp::Lt,
                Box::new(Value::Constant(Constant::Num(5))),
                Box::new(Value::Constant(Constant::Num(10))),
            )
        );
    }

    #[test]
    fn test_normalize_and_commutative() {
        // And(bigger, smaller) normalizes to And(smaller, bigger)
        let bigger = BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(20)),
        );
        let smaller = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        );
        let b = BoolExp::and(bigger.clone(), smaller.clone());
        assert_eq!(b, BoolExp::And(Box::new(smaller), Box::new(bigger)));
    }

    #[test]
    fn test_normalize_or_commutative() {
        let bigger = BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(20)),
        );
        let smaller = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        );
        let b = BoolExp::or(bigger.clone(), smaller.clone());
        assert_eq!(b, BoolExp::Or(Box::new(smaller), Box::new(bigger)));
    }

    #[test]
    fn test_normalize_double_negation() {
        let inner = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(1)),
            Value::Constant(Constant::Num(2)),
        );
        let double_neg = BoolExp::not(BoolExp::not(inner.clone()));
        assert_eq!(double_neg, inner);
    }

    #[test]
    fn test_normalize_join_commuted_eq() {
        // BoolExp::cmp(Eq, a, b) and BoolExp::cmp(Eq, b, a) should be equal after normalization
        let mut v1 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        ));
        let v2 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(5)),
        ));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
    }

    #[test]
    fn test_normalize_join_gt_vs_lt() {
        // BoolExp::cmp(Gt, a, b) and BoolExp::cmp(Lt, b, a) should be equal after normalization
        let mut v1 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Gt,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(5)),
        ));
        let v2 = Value::BoolExp(BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        ));
        assert_eq!(v1.join(&v2), JoinResult::Unchanged);
    }

    // ─── CmpOp::negate tests ──────────────────────────────────────────

    #[test]
    fn test_negate_round_trips() {
        for op in &[
            CmpOp::Eq,
            CmpOp::Neq,
            CmpOp::Lt,
            CmpOp::Ge,
            CmpOp::Le,
            CmpOp::Gt,
        ] {
            assert_eq!(op.negate().negate(), *op);
        }
    }

    #[test]
    fn test_negate_specific() {
        assert_eq!(CmpOp::Eq.negate(), CmpOp::Neq);
        assert_eq!(CmpOp::Neq.negate(), CmpOp::Eq);
        assert_eq!(CmpOp::Lt.negate(), CmpOp::Ge);
        assert_eq!(CmpOp::Ge.negate(), CmpOp::Lt);
        assert_eq!(CmpOp::Le.negate(), CmpOp::Gt);
        assert_eq!(CmpOp::Gt.negate(), CmpOp::Le);
    }

    // ─── Simplify tests ───────────────────────────────────────────────

    #[test]
    fn test_simplify_constant_fold_eq_true() {
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(5)),
        );
        assert_eq!(b.simplify(), Simplified::True);
    }

    #[test]
    fn test_simplify_constant_fold_eq_false() {
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        assert_eq!(b.simplify(), Simplified::False);
    }

    #[test]
    fn test_simplify_constant_fold_lt_true() {
        let b = BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        assert_eq!(b.simplify(), Simplified::True);
    }

    #[test]
    fn test_simplify_constant_fold_lt_false() {
        let b = BoolExp::cmp(
            CmpOp::Lt,
            Value::Constant(Constant::Num(10)),
            Value::Constant(Constant::Num(5)),
        );
        assert_eq!(b.simplify(), Simplified::False);
    }

    #[test]
    fn test_simplify_bool_coercion_unwrap() {
        use crate::access_path::{AccessPath, Root};
        // Eq(true, BoolExp(inner)) → inner.simplify()
        let inner = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Bool(true)),
            Value::BoolExp(inner.clone()),
        );
        assert_eq!(b.simplify(), Simplified::Expr(inner));
    }

    #[test]
    fn test_simplify_bool_coercion_unwrap_reversed() {
        use crate::access_path::{AccessPath, Root};
        // Eq(BoolExp(inner), true) → inner.simplify()
        let inner = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::BoolExp(inner.clone()),
            Value::Constant(Constant::Bool(true)),
        );
        assert_eq!(b.simplify(), Simplified::Expr(inner));
    }

    #[test]
    fn test_simplify_bool_coercion_tautology() {
        // Eq(true, true) → True (constant folding)
        let b = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Bool(true)),
            Value::Constant(Constant::Bool(true)),
        );
        assert_eq!(b.simplify(), Simplified::True);
    }

    #[test]
    fn test_simplify_not_into_cmp() {
        use crate::access_path::{AccessPath, Root};
        // Not(Cmp(Neq, a, b)) → Cmp(Eq, a, b)
        let inner = BoolExp::cmp(
            CmpOp::Neq,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Unknown,
        );
        let b = BoolExp::not(inner);
        let result = b.simplify();
        let expected = BoolExp::cmp(
            CmpOp::Eq,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Unknown,
        );
        assert_eq!(result, Simplified::Expr(expected));
    }

    #[test]
    fn test_simplify_and_true_x() {
        use crate::access_path::{AccessPath, Root};
        let x = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        // true_expr: Eq(5, 5) → True
        let true_expr = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(5)),
        );
        let b = BoolExp::and(true_expr, x.clone());
        assert_eq!(b.simplify(), Simplified::Expr(x));
    }

    #[test]
    fn test_simplify_and_false_x() {
        use crate::access_path::{AccessPath, Root};
        let x = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        // false_expr: Eq(5, 10) → False
        let false_expr = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::and(false_expr, x);
        assert_eq!(b.simplify(), Simplified::False);
    }

    #[test]
    fn test_simplify_or_true_x() {
        use crate::access_path::{AccessPath, Root};
        let x = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        let true_expr = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(5)),
        );
        let b = BoolExp::or(true_expr, x);
        assert_eq!(b.simplify(), Simplified::True);
    }

    #[test]
    fn test_simplify_or_false_x() {
        use crate::access_path::{AccessPath, Root};
        let x = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        let false_expr = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::or(false_expr, x.clone());
        assert_eq!(b.simplify(), Simplified::Expr(x));
    }

    #[test]
    fn test_simplify_not_true() {
        // Not(Eq(5, 5)) → Not(True) → False
        let inner = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(5)),
        );
        let b = BoolExp::not(inner);
        assert_eq!(b.simplify(), Simplified::False);
    }

    #[test]
    fn test_simplify_not_false() {
        // Not(Eq(5, 10)) → Not(False) → True
        let inner = BoolExp::cmp(
            CmpOp::Eq,
            Value::Constant(Constant::Num(5)),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::not(inner);
        assert_eq!(b.simplify(), Simplified::True);
    }

    #[test]
    fn test_simplify_idempotent_and() {
        use crate::access_path::{AccessPath, Root};
        let x = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::and(x.clone(), x.clone());
        assert_eq!(b.simplify(), Simplified::Expr(x));
    }

    #[test]
    fn test_simplify_idempotent_or() {
        use crate::access_path::{AccessPath, Root};
        let x = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        let b = BoolExp::or(x.clone(), x.clone());
        assert_eq!(b.simplify(), Simplified::Expr(x));
    }

    #[test]
    fn test_simplify_non_simplifiable() {
        use crate::access_path::{AccessPath, Root};
        // Cmp with non-constant operands doesn't simplify
        let b = BoolExp::cmp(
            CmpOp::Lt,
            Value::Env(AccessPath::new_root(Root::formal(0))),
            Value::Constant(Constant::Num(10)),
        );
        assert_eq!(b.simplify(), Simplified::Expr(b.clone()));
    }
}

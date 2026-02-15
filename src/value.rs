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

/// Abstract value: a known constant, an environment-captured value, a fresh
/// UID, a record of field values, or unknown.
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Constant(Constant),
    Env(AccessPath),
    FreshUID(BytecodeLoc),
    Record(BTreeMap<Symbol, Value>),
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
        let u = Value::Unknown;

        // Constant < Env < FreshUID < Record < Unknown
        assert!(c < e);
        assert!(e < uid);
        assert!(uid < rec);
        assert!(rec < u);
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
}

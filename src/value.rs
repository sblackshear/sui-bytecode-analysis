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

use crate::dataflow::domains::{AbstractDomain, JoinResult};
use move_binary_format::normalized;
use move_core_types::runtime_value::MoveValue;
use move_symbol_pool::Symbol;
use std::fmt;

/// A compile-time constant value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Constant {
    Bool(bool),
    /// Unsigned integer value (u8 through u128).
    Num(u128),
}

/// Abstract value: either a known constant or unknown.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Constant(Constant),
    Unknown,
}

impl Value {
    /// Convert a `MoveValue` into a `Value`.
    ///
    /// Integer types (U8..U128) become `Constant(Num(_))`, booleans become
    /// `Constant(Bool(_))`, everything else becomes `Unknown`.
    pub fn from_move_value(mv: &MoveValue) -> Self {
        match mv {
            MoveValue::Bool(b) => Value::Constant(Constant::Bool(*b)),
            MoveValue::U8(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U16(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U32(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U64(n) => Value::Constant(Constant::Num(*n as u128)),
            MoveValue::U128(n) => Value::Constant(Constant::Num(*n)),
            MoveValue::Address(_) => Value::Unknown,
            MoveValue::Signer(_) => Value::Unknown,
            MoveValue::Vector(_) => Value::Unknown,
            MoveValue::Struct(_) => Value::Unknown,
            MoveValue::U256(_) => Value::Unknown,
            MoveValue::Variant(_) => Value::Unknown,
        }
    }

    /// Convert a normalized constant (type + BCS data) into a `Value`.
    ///
    /// Handles integer and boolean types; everything else becomes `Unknown`.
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
            normalized::Type::Address => Value::Unknown,
            normalized::Type::Signer => Value::Unknown,
            normalized::Type::Datatype(_) => Value::Unknown,
            normalized::Type::Vector(_) => Value::Unknown,
            normalized::Type::TypeParameter(_) => Value::Unknown,
            normalized::Type::Reference(_, _) => Value::Unknown,
            normalized::Type::U256 => Value::Unknown,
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
}

impl AbstractDomain for Value {
    fn join(&mut self, other: &Self) -> JoinResult {
        match (&*self, other) {
            // Already unknown — absorbs everything.
            (Value::Unknown, _) => JoinResult::Unchanged,
            // Same constant — no change.
            (Value::Constant(a), Value::Constant(b)) if a == b => JoinResult::Unchanged,
            // Different constant or self is constant and other is unknown — widen.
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
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Constant(c) => write!(f, "{}", c),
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
        assert_eq!(
            format!("{}", Value::Constant(Constant::Bool(true))),
            "true"
        );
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
}

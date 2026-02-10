// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Abstract access paths for identifying memory cells in Move programs.
//!
//! An access path is a root (formal parameter, local variable, return value, or
//! call-return value) followed by zero or more offsets (field, vector index, or
//! dynamic field). Some examples:
//!
//! * `Formal(0)` — the first parameter
//! * `Formal(0).x` — field `x` of the first parameter
//! * `Local(3).value` — the `value` field of local variable 3
//! * `Formal(1)/{_}` — a dynamic field child of the second parameter
//! * `CallReturn{B0,3,0}` — the first return value from the call at block 0,
//!   instruction 3
//!
//! This is a Sui-specific simplification of the access path abstraction from
//! `move-stackless-bytecode`. Key differences:
//! * No global storage roots (`move_to`/`move_from` do not exist in Sui)
//! * Fields are identified by name (`Symbol`) rather than positional index
//! * Enum variant fields are accessed through the same `Field` offset as
//!   struct fields (the variant is context, not a navigation step)
//! * Sui dynamic field offsets are supported
//! * `CallReturn` roots for tracking intraprocedural call-return values

use crate::value::Value;
use move_stackless_bytecode_2::ast::Label;
use move_symbol_pool::Symbol;
use std::fmt;

/// Index of a local variable or function parameter.
pub type TempIndex = usize;

// =================================================================================================
// Data Model

/// Root of an access path: a formal parameter, local variable, return value,
/// or call-return value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Root {
    /// A formal parameter of the current function.
    Formal(TempIndex),
    /// A local variable in the current function.
    Local(TempIndex),
    /// A return value of the current function.
    Return(usize),
    /// Value returned from a specific call site within the current function.
    /// Used in intraprocedural mode to track what happens to call results.
    CallReturn {
        /// Basic block label of the call site.
        label: Label,
        /// Instruction index within the block.
        instr_idx: usize,
        /// Which return value (0 for single-return calls).
        return_idx: usize,
    },
    /// Value freshly constructed by a Pack instruction at a specific site.
    /// Used to track locally allocated objects through ownership flows.
    Pack {
        /// Basic block label of the Pack site.
        label: Label,
        /// Instruction index within the block.
        instr_idx: usize,
    },
}

/// Offset of an access path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Offset {
    /// Access a field by name. Works for both struct fields and enum variant
    /// fields — in Move bytecode, variant field access
    /// (`ImmBorrowVariantField` / `MutBorrowVariantField`) is still a field
    /// access; the variant is the context, not a separate navigation step.
    Field(Symbol),

    /// Index into a vector. The `Value` is `Constant(Num(i))` when the index
    /// is a known compile-time constant, or `Unknown` otherwise.
    VectorIndex(Value),

    /// Access through a `0x2::dynamic_field` operation. The `Value` is the
    /// key when it is a known constant, or `Unknown` otherwise.
    DynamicField(Value),

    /// Access through a `0x2::dynamic_object_field` operation. The `Value`
    /// is the key when it is a known constant, or `Unknown` otherwise.
    DynamicObjectField(Value),

    /// Wildcard representing "some field" within a container whose identity
    /// is not statically known (e.g., a field within a dynamic child).
    /// Used to distinguish mutating the container itself vs. mutating
    /// fields within it.
    Wildcard,
}

/// The kind of an offset, ignoring the carried value.
///
/// Used for widening in the trie join: offsets of the same kind but different
/// values are collapsed into a single offset with `Value::Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetKind {
    Field,
    VectorIndex,
    DynamicField,
    DynamicObjectField,
    Wildcard,
}

/// A unique identifier for a memory cell: a root followed by zero or more
/// offsets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccessPath {
    root: Root,
    offsets: Vec<Offset>,
}

// =================================================================================================
// Root

impl Root {
    /// Create a `Root` for a formal parameter.
    pub fn formal(index: TempIndex) -> Self {
        Root::Formal(index)
    }

    /// Create a `Root` for a local variable.
    pub fn local(index: TempIndex) -> Self {
        Root::Local(index)
    }

    /// Create a `Root` for a return value.
    pub fn ret(index: usize) -> Self {
        Root::Return(index)
    }

    /// Create a `Root` for a call-return value.
    pub fn call_return(label: Label, instr_idx: usize, return_idx: usize) -> Self {
        Root::CallReturn {
            label,
            instr_idx,
            return_idx,
        }
    }

    /// Return `true` if this root is a formal parameter.
    pub fn is_formal(&self) -> bool {
        matches!(self, Self::Formal(_))
    }

    /// Return `true` if this root is a local variable.
    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local(_))
    }

    /// Return `true` if this root is a return value.
    pub fn is_return(&self) -> bool {
        matches!(self, Self::Return(_))
    }

    /// Return `true` if this root is a call-return value.
    pub fn is_call_return(&self) -> bool {
        matches!(self, Self::CallReturn { .. })
    }

    /// Create a `Root` for a freshly packed value at a specific site.
    pub fn pack(label: Label, instr_idx: usize) -> Self {
        Root::Pack { label, instr_idx }
    }

    /// Return `true` if this root is a packed value.
    pub fn is_pack(&self) -> bool {
        matches!(self, Self::Pack { .. })
    }
}

// =================================================================================================
// Offset

impl Offset {
    /// Create a field offset.
    pub fn field(name: Symbol) -> Self {
        Self::Field(name)
    }

    /// Create a vector index offset with a known or unknown value.
    pub fn vector_index(v: Value) -> Self {
        Self::VectorIndex(v)
    }

    /// Create a vector index offset with an unknown index.
    pub fn vector_index_unknown() -> Self {
        Self::VectorIndex(Value::Unknown)
    }

    /// Create a dynamic field offset with a known or unknown key.
    pub fn dynamic_field(v: Value) -> Self {
        Self::DynamicField(v)
    }

    /// Create a dynamic field offset with an unknown key.
    pub fn dynamic_field_unknown() -> Self {
        Self::DynamicField(Value::Unknown)
    }

    /// Create a dynamic object field offset with a known or unknown key.
    pub fn dynamic_object_field(v: Value) -> Self {
        Self::DynamicObjectField(v)
    }

    /// Create a dynamic object field offset with an unknown key.
    pub fn dynamic_object_field_unknown() -> Self {
        Self::DynamicObjectField(Value::Unknown)
    }

    /// Create a wildcard offset representing "some field" within a container.
    pub fn wildcard() -> Self {
        Self::Wildcard
    }

    /// Return `true` if this offset is the same in all concrete executions.
    ///
    /// Field offsets are statically known. Vector indices, dynamic field
    /// offsets, and dynamic object field offsets are statically known only
    /// when their value is a known constant. Wildcards are never statically
    /// known.
    pub fn is_statically_known(&self) -> bool {
        match self {
            Self::Field(_) => true,
            Self::VectorIndex(v) | Self::DynamicField(v) | Self::DynamicObjectField(v) => {
                v.is_constant()
            }
            Self::Wildcard => false,
        }
    }

    /// Return `true` if this is a dynamic field or dynamic object field offset.
    pub fn is_dynamic(&self) -> bool {
        matches!(self, Self::DynamicField(_) | Self::DynamicObjectField(_))
    }

    /// Return the kind of this offset, ignoring any carried value.
    pub fn kind(&self) -> OffsetKind {
        match self {
            Self::Field(_) => OffsetKind::Field,
            Self::VectorIndex(_) => OffsetKind::VectorIndex,
            Self::DynamicField(_) => OffsetKind::DynamicField,
            Self::DynamicObjectField(_) => OffsetKind::DynamicObjectField,
            Self::Wildcard => OffsetKind::Wildcard,
        }
    }

    /// Create an offset of the same kind with `Value::Unknown`.
    ///
    /// Returns `None` for `Field` and `Wildcard` (which don't carry values).
    pub fn with_unknown_value(&self) -> Option<Self> {
        match self.kind() {
            OffsetKind::VectorIndex => Some(Self::VectorIndex(Value::Unknown)),
            OffsetKind::DynamicField => Some(Self::DynamicField(Value::Unknown)),
            OffsetKind::DynamicObjectField => Some(Self::DynamicObjectField(Value::Unknown)),
            OffsetKind::Field | OffsetKind::Wildcard => None,
        }
    }
}

// =================================================================================================
// AccessPath

impl AccessPath {
    /// Create an access path from a root and a sequence of offsets.
    pub fn new(root: Root, offsets: Vec<Offset>) -> Self {
        AccessPath { root, offsets }
    }

    /// Create an access path with no offsets.
    pub fn new_root(root: Root) -> Self {
        AccessPath {
            root,
            offsets: vec![],
        }
    }

    /// Unpack into root and offsets.
    pub fn into_parts(self) -> (Root, Vec<Offset>) {
        (self.root, self.offsets)
    }

    /// Return a reference to the root.
    pub fn root(&self) -> &Root {
        &self.root
    }

    /// Return a reference to the offsets.
    pub fn offsets(&self) -> &[Offset] {
        &self.offsets
    }

    /// Extend this access path by appending offset `o`.
    pub fn add_offset(&mut self, o: Offset) {
        self.offsets.push(o)
    }

    /// Prepend `prefix` to this path: replace the root with `prefix`'s root
    /// and prepend `prefix`'s offsets before this path's offsets.
    pub fn prepend(&mut self, prefix: Self) {
        self.root = prefix.root;
        let mut new_offsets = prefix.offsets;
        new_offsets.append(&mut self.offsets);
        self.offsets = new_offsets;
    }

    /// Return `true` if every offset in the path is statically known.
    pub fn is_statically_known(&self) -> bool {
        self.offsets.iter().all(|o| o.is_statically_known())
    }

    /// Strip the last offset from this path and append `child_offset`.
    ///
    /// Used for dynamic field operations where the UID alias (e.g.
    /// `Formal(0).id`) should become the parent's dynamic child
    /// (`Formal(0)/{_}`).
    ///
    /// If the path has no offsets, `child_offset` is simply appended.
    pub fn to_parent_dynamic_child(&self, child_offset: Offset) -> Self {
        let mut offsets = self.offsets.clone();
        offsets.pop();
        offsets.push(child_offset);
        AccessPath {
            root: self.root.clone(),
            offsets,
        }
    }
}

// =================================================================================================
// From impl

impl From<AccessPath> for (Root, Vec<Offset>) {
    fn from(ap: AccessPath) -> Self {
        ap.into_parts()
    }
}

// =================================================================================================
// Display

impl fmt::Display for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Formal(i) => write!(f, "Formal({})", i),
            Self::Local(i) => write!(f, "Local({})", i),
            Self::Return(i) => write!(f, "Ret({})", i),
            Self::CallReturn {
                label,
                instr_idx,
                return_idx,
            } => write!(f, "CallReturn{{B{},{},{}}}", label, instr_idx, return_idx),
            Self::Pack { label, instr_idx } => write!(f, "Pack{{B{},{}}}", label, instr_idx),
        }
    }
}

impl fmt::Display for Offset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field(name) => write!(f, ".{}", name),
            Self::VectorIndex(v) => write!(f, "[{}]", v),
            Self::DynamicField(v) | Self::DynamicObjectField(v) => write!(f, "/{{{}}}", v),
            Self::Wildcard => f.write_str("/*"),
        }
    }
}

impl fmt::Display for AccessPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.root)?;
        for offset in &self.offsets {
            write!(f, "{}", offset)?;
        }
        Ok(())
    }
}

// =================================================================================================
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Value;

    fn sym(s: &str) -> Symbol {
        Symbol::from(s)
    }

    #[test]
    fn test_root_constructors_and_predicates() {
        let formal = Root::formal(0);
        assert!(formal.is_formal());
        assert!(!formal.is_local());
        assert!(!formal.is_return());
        assert!(!formal.is_call_return());

        let local = Root::local(3);
        assert!(!local.is_formal());
        assert!(local.is_local());
        assert!(!local.is_return());
        assert!(!local.is_call_return());

        let ret = Root::ret(1);
        assert!(!ret.is_formal());
        assert!(!ret.is_local());
        assert!(ret.is_return());
        assert!(!ret.is_call_return());

        let cr = Root::call_return(0, 3, 0);
        assert!(!cr.is_formal());
        assert!(!cr.is_local());
        assert!(!cr.is_return());
        assert!(cr.is_call_return());
    }

    #[test]
    fn test_call_return_display() {
        let cr = Root::call_return(2, 5, 1);
        assert_eq!(format!("{}", cr), "CallReturn{B2,5,1}");
    }

    #[test]
    fn test_call_return_access_path() {
        let ap = AccessPath::new(Root::call_return(0, 3, 0), vec![Offset::field(sym("pool"))]);
        assert_eq!(format!("{}", ap), "CallReturn{B0,3,0}.pool");
        assert!(ap.root().is_call_return());
    }

    #[test]
    fn test_call_return_ordering() {
        let cr1 = Root::call_return(0, 1, 0);
        let cr2 = Root::call_return(0, 2, 0);
        assert!(cr1 < cr2);
    }

    #[test]
    fn test_from_access_path() {
        let ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        let (root, offsets): (Root, Vec<Offset>) = ap.into();
        assert!(matches!(root, Root::Formal(0)));
        assert_eq!(offsets.len(), 1);
    }

    #[test]
    fn test_offset_constructors() {
        let f = Offset::field(sym("balance"));
        assert!(matches!(f, Offset::Field(s) if s.as_str() == "balance"));

        let vi = Offset::vector_index_unknown();
        assert!(matches!(vi, Offset::VectorIndex(Value::Unknown)));
    }

    #[test]
    fn test_offset_is_statically_known() {
        assert!(Offset::field(sym("x")).is_statically_known());
        assert!(!Offset::vector_index_unknown().is_statically_known());
        assert!(!Offset::dynamic_field_unknown().is_statically_known());
        assert!(!Offset::dynamic_object_field_unknown().is_statically_known());

        // Constant-valued offsets are statically known.
        use crate::value::Constant;
        assert!(Offset::vector_index(Value::Constant(Constant::Num(2))).is_statically_known());
        assert!(Offset::dynamic_field(Value::Constant(Constant::Num(5))).is_statically_known());
    }

    #[test]
    fn test_access_path_construction() {
        let ap = AccessPath::new_root(Root::formal(0));
        assert!(ap.root().is_formal());
        assert!(ap.offsets().is_empty());

        let ap2 = AccessPath::new(Root::local(1), vec![Offset::field(sym("value"))]);
        assert!(ap2.root().is_local());
        assert_eq!(ap2.offsets().len(), 1);
    }

    #[test]
    fn test_access_path_add_offset() {
        let mut ap = AccessPath::new_root(Root::formal(0));
        ap.add_offset(Offset::field(sym("inner")));
        ap.add_offset(Offset::field(sym("value")));
        assert_eq!(ap.offsets().len(), 2);
    }

    #[test]
    fn test_access_path_prepend() {
        let mut ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("b"))]);
        let prefix = AccessPath::new(Root::formal(1), vec![Offset::field(sym("a"))]);
        ap.prepend(prefix);
        assert!(matches!(ap.root(), Root::Formal(1)));
        assert_eq!(ap.offsets().len(), 2);
        assert!(matches!(&ap.offsets()[0], Offset::Field(s) if s.as_str() == "a"));
        assert!(matches!(&ap.offsets()[1], Offset::Field(s) if s.as_str() == "b"));
    }

    #[test]
    fn test_access_path_into_parts() {
        let ap = AccessPath::new(
            Root::formal(2),
            vec![Offset::field(sym("x")), Offset::vector_index_unknown()],
        );
        let (root, offsets) = ap.into_parts();
        assert!(matches!(root, Root::Formal(2)));
        assert_eq!(offsets.len(), 2);
    }

    #[test]
    fn test_is_statically_known() {
        let ap = AccessPath::new(
            Root::formal(0),
            vec![Offset::field(sym("a")), Offset::field(sym("b"))],
        );
        assert!(ap.is_statically_known());

        let ap2 = AccessPath::new(
            Root::formal(0),
            vec![
                Offset::field(sym("items")),
                Offset::vector_index_unknown(),
            ],
        );
        assert!(!ap2.is_statically_known());

        let ap3 = AccessPath::new(Root::formal(0), vec![Offset::dynamic_field_unknown()]);
        assert!(!ap3.is_statically_known());

        let ap4 = AccessPath::new(
            Root::formal(0),
            vec![Offset::dynamic_object_field_unknown()],
        );
        assert!(!ap4.is_statically_known());
    }

    #[test]
    fn test_struct_field_access() {
        let ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("balance"))]);
        assert_eq!(format!("{}", ap), "Formal(0).balance");
        assert!(ap.is_statically_known());
    }

    #[test]
    fn test_enum_variant_field_access() {
        let ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("value"))]);
        assert_eq!(format!("{}", ap), "Formal(0).value");
        assert!(ap.is_statically_known());
    }

    #[test]
    fn test_enum_shared_field_name() {
        let ok_path = AccessPath::new(Root::formal(0), vec![Offset::field(sym("value"))]);
        let err_path = AccessPath::new(Root::formal(0), vec![Offset::field(sym("value"))]);
        assert_eq!(ok_path, err_path);
    }

    #[test]
    fn test_nested_struct_in_enum() {
        let ap = AccessPath::new(
            Root::formal(0),
            vec![Offset::field(sym("inner")), Offset::field(sym("x"))],
        );
        assert_eq!(format!("{}", ap), "Formal(0).inner.x");
    }

    #[test]
    fn test_display_return_path() {
        let ap = AccessPath::new(Root::ret(0), vec![Offset::vector_index_unknown()]);
        assert_eq!(format!("{}", ap), "Ret(0)[_]");
    }

    #[test]
    fn test_root_ordering() {
        let formal0 = Root::formal(0);
        let formal1 = Root::formal(1);
        assert!(formal0 < formal1);
    }

    #[test]
    fn test_offset_ordering() {
        let f1 = Offset::field(sym("a"));
        let f2 = Offset::field(sym("b"));
        assert_ne!(f1, f2);
    }

    #[test]
    fn test_access_path_equality() {
        let ap1 = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        let ap2 = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        assert_eq!(ap1, ap2);
    }

    #[test]
    fn test_access_path_empty_offsets_is_statically_known() {
        let ap = AccessPath::new_root(Root::formal(0));
        assert!(ap.is_statically_known());
    }

    #[test]
    fn test_dynamic_field_display() {
        let ap = AccessPath::new(Root::formal(0), vec![Offset::dynamic_field_unknown()]);
        assert_eq!(format!("{}", ap), "Formal(0)/{_}");
    }

    #[test]
    fn test_dynamic_object_field_display() {
        let ap = AccessPath::new(
            Root::formal(0),
            vec![Offset::dynamic_object_field_unknown()],
        );
        assert_eq!(format!("{}", ap), "Formal(0)/{_}");
    }

    #[test]
    fn test_struct_field_then_dynamic_field() {
        let ap = AccessPath::new(
            Root::formal(0),
            vec![Offset::field(sym("id")), Offset::dynamic_field_unknown()],
        );
        assert_eq!(format!("{}", ap), "Formal(0).id/{_}");
        assert!(!ap.is_statically_known());
    }

    #[test]
    fn test_btree_set_usage() {
        use std::collections::BTreeSet;
        let mut set = BTreeSet::new();
        set.insert(Root::formal(0));
        set.insert(Root::call_return(1, 2, 0));
        assert_eq!(set.len(), 2);

        let mut oset = BTreeSet::new();
        oset.insert(Offset::field(sym("x")));
        oset.insert(Offset::vector_index_unknown());
        assert_eq!(oset.len(), 2);

        let mut apset = BTreeSet::new();
        apset.insert(AccessPath::new_root(Root::formal(0)));
        apset.insert(AccessPath::new_root(Root::formal(1)));
        assert_eq!(apset.len(), 2);
    }

    #[test]
    fn test_root_hash_derive() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(Root::formal(0));
        set.insert(Root::call_return(1, 2, 0));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn test_pack_root_constructors_and_predicates() {
        let pack = Root::pack(0, 3);
        assert!(pack.is_pack());
        assert!(!pack.is_formal());
        assert!(!pack.is_local());
        assert!(!pack.is_return());
        assert!(!pack.is_call_return());
    }

    #[test]
    fn test_pack_display() {
        let pack = Root::pack(2, 5);
        assert_eq!(format!("{}", pack), "Pack{B2,5}");
    }

    #[test]
    fn test_pack_ordering() {
        let p1 = Root::pack(0, 1);
        let p2 = Root::pack(0, 2);
        assert!(p1 < p2);
    }

    #[test]
    fn test_pack_access_path() {
        let ap = AccessPath::new(Root::pack(1, 0), vec![Offset::field(sym("id"))]);
        assert_eq!(format!("{}", ap), "Pack{B1,0}.id");
        assert!(ap.root().is_pack());
    }
}

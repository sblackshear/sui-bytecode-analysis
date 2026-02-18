// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! A trie (prefix tree) keyed by access paths for compact set representation
//! with efficient join.
//!
//! Each node in the trie optionally carries a data payload of type `T`
//! (an `AbstractDomain`). Children are keyed by `Offset`. The top level maps
//! `Root`s to their subtrees.
//!
//! Adapted from the upstream Move access-path trie, simplified for Sui
//! (no global storage, no footprint substitution).

use crate::access_path::{AccessPath, Offset, OffsetKind, Root};
use crate::dataflow::domains::{AbstractDomain, JoinResult};
use std::collections::BTreeMap;
use std::fmt;

// =============================================================================
// TrieNode

/// A single node in the access-path trie.
///
/// Each node optionally holds data of type `T` and has children keyed by
/// `Offset`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrieNode<T: AbstractDomain + Clone> {
    data: Option<T>,
    children: BTreeMap<Offset, TrieNode<T>>,
}

impl<T: AbstractDomain + Clone> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            data: None,
            children: BTreeMap::new(),
        }
    }
}

impl<T: AbstractDomain + Clone> TrieNode<T> {
    /// Create a leaf node with the given data.
    pub fn new_leaf(data: T) -> Self {
        Self {
            data: Some(data),
            children: BTreeMap::new(),
        }
    }

    /// Create an empty node (no data, no children).
    pub fn new_empty() -> Self {
        Self::default()
    }

    /// Return a reference to the data, if present.
    pub fn data(&self) -> Option<&T> {
        self.data.as_ref()
    }

    /// Return a mutable reference to the data, if present.
    pub fn data_mut(&mut self) -> Option<&mut T> {
        self.data.as_mut()
    }

    /// Set the data on this node.
    pub fn set_data(&mut self, data: T) {
        self.data = Some(data);
    }

    /// Return a reference to the children map.
    pub fn children(&self) -> &BTreeMap<Offset, TrieNode<T>> {
        &self.children
    }

    /// Return `true` if this node has no data and no children.
    pub fn is_empty(&self) -> bool {
        self.data.is_none() && self.children.is_empty()
    }

    /// Assert structural invariant (debug builds only): Wildcard children
    /// must be leaf nodes (no children of their own).
    #[cfg(debug_assertions)]
    pub fn debug_assert_valid(&self) {
        for (offset, child) in &self.children {
            if *offset == Offset::Wildcard {
                debug_assert!(
                    child.children.is_empty(),
                    "Wildcard node must have no children, but found: {:?}",
                    child.children.keys().collect::<Vec<_>>()
                );
            }
            child.debug_assert_valid();
        }
    }

    /// Navigate to a child by offset, returning a reference if it exists.
    pub fn get_offset(&self, offset: &Offset) -> Option<&TrieNode<T>> {
        self.children.get(offset)
    }

    /// Navigate to a child by offset, returning a mutable reference if it
    /// exists.
    pub fn get_offset_mut(&mut self, offset: &Offset) -> Option<&mut TrieNode<T>> {
        self.children.get_mut(offset)
    }

    /// Return `true` if all offsets in the subtree rooted at this node are
    /// statically known (i.e., all children keys are `Field`).
    pub fn keys_statically_known(&self) -> bool {
        self.children.keys().all(|k| k.is_statically_known())
            && self.children.values().all(|v| v.keys_statically_known())
    }

    /// Join the data of `other` into `self`. `None` acts as bottom.
    fn join_data_opt(&mut self, other: &Option<T>) -> JoinResult {
        match (&mut self.data, other) {
            (_, None) => JoinResult::Unchanged,
            (None, Some(d)) => {
                self.data = Some(d.clone());
                JoinResult::Changed
            }
            (Some(existing), Some(other_d)) => existing.join(other_d),
        }
    }

    /// Iterate all paths reachable from this node, yielding `(offsets, &T)`.
    ///
    /// `prefix` accumulates the offsets traversed so far.
    fn iter_paths_opt<'a>(&'a self, prefix: &mut Vec<Offset>, out: &mut Vec<(Vec<Offset>, &'a T)>) {
        if let Some(ref d) = self.data {
            out.push((prefix.clone(), d));
        }
        for (offset, child) in &self.children {
            prefix.push(offset.clone());
            child.iter_paths_opt(prefix, out);
            prefix.pop();
        }
    }
}

impl<T: AbstractDomain + Clone> AbstractDomain for TrieNode<T> {
    fn join(&mut self, other: &Self) -> JoinResult {
        let mut changed = self.join_data_opt(&other.data);
        for (offset, other_child) in &other.children {
            match self.children.get_mut(offset) {
                Some(my_child) => {
                    changed = changed.combine(my_child.join(other_child));
                }
                None => {
                    // If an unknown-keyed sibling of the same kind already exists,
                    // merge into it instead of inserting a concrete key that
                    // widening would immediately collapse.
                    if let Some(unknown_key) = offset.with_unknown_value() {
                        if *offset != unknown_key {
                            if let Some(unknown_sibling) = self.children.get_mut(&unknown_key) {
                                changed = changed.combine(unknown_sibling.join(other_child));
                                continue;
                            }
                        }
                    }
                    self.children.insert(offset.clone(), other_child.clone());
                    changed = JoinResult::Changed;
                }
            }
        }
        // Widening pass: collapse same-kind value-carrying offsets into one
        // with Value::Unknown. This ensures convergence when loops write to
        // different constant indices.
        for kind in [
            OffsetKind::VectorIndex,
            OffsetKind::DynamicField,
            OffsetKind::DynamicObjectField,
        ] {
            let keys_of_kind: Vec<Offset> = self
                .children
                .keys()
                .filter(|k| k.kind() == kind)
                .cloned()
                .collect();
            if keys_of_kind.len() > 1 {
                // Merge all children of this kind into one with Unknown value.
                let unknown_key = keys_of_kind[0]
                    .with_unknown_value()
                    .expect("value-carrying offset");
                let mut merged = TrieNode::new_empty();
                for key in &keys_of_kind {
                    if let Some(child) = self.children.remove(key) {
                        merged.join(&child);
                    }
                }
                // Re-insert the merged child under the unknown key.
                // Track whether the widening actually changed content.
                match self.children.get_mut(&unknown_key) {
                    Some(existing) => {
                        changed = changed.combine(existing.join(&merged));
                    }
                    None => {
                        self.children.insert(unknown_key, merged);
                        changed = JoinResult::Changed;
                    }
                }
            }
        }
        changed
    }
}

// =============================================================================
// AccessPathTrie

/// A trie mapping access paths to data of type `T`.
///
/// The top level maps `Root`s to their subtrees. Each subtree is a
/// `TrieNode<T>` with children keyed by `Offset`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessPathTrie<T: AbstractDomain + Clone> {
    roots: BTreeMap<Root, TrieNode<T>>,
}

impl<T: AbstractDomain + Clone> Default for AccessPathTrie<T> {
    fn default() -> Self {
        Self {
            roots: BTreeMap::new(),
        }
    }
}

impl<T: AbstractDomain + Clone> AccessPathTrie<T> {
    /// Create an empty trie.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return `true` if the trie contains no entries.
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// Assert structural invariant (debug builds only): no Wildcard node
    /// has children.
    #[cfg(debug_assertions)]
    pub fn debug_assert_valid(&self) {
        for node in self.roots.values() {
            node.debug_assert_valid();
        }
    }

    /// Return a reference to the roots map.
    pub fn roots(&self) -> &BTreeMap<Root, TrieNode<T>> {
        &self.roots
    }

    /// Update the trie at the given access path.
    ///
    /// If `strong` is true, the data at the path is overwritten. If `strong`
    /// is false (weak update), the data is joined with any existing data.
    ///
    /// A strong update is only sound when the path uniquely identifies a
    /// single memory cell (i.e., all offsets are statically known).
    pub fn update_access_path(&mut self, ap: AccessPath, data: T, strong: bool) {
        let (root, offsets) = ap.into_parts();
        let node = self.roots.entry(root).or_default();
        update_node(node, &offsets, data, strong);
    }

    /// Look up the data at the given access path, if present.
    pub fn get_access_path(&self, ap: &AccessPath) -> Option<&T> {
        let node = self.roots.get(ap.root())?;
        let mut current = node;
        for offset in ap.offsets() {
            current = current.get_offset(offset)?;
        }
        current.data()
    }

    /// Remove the data at the given access path (and its subtree).
    ///
    /// Returns `true` if something was actually removed.
    pub fn remove_access_path(&mut self, ap: &AccessPath) -> bool {
        let offsets = ap.offsets();
        if offsets.is_empty() {
            return self.roots.remove(ap.root()).is_some();
        }
        let Some(node) = self.roots.get_mut(ap.root()) else {
            return false;
        };
        remove_from_node(node, offsets)
    }

    /// Bind a local: set data at `Local(idx)` with a strong update.
    pub fn bind_local(&mut self, idx: usize, data: T) {
        self.update_access_path(AccessPath::new_root(Root::local(idx)), data, true);
    }

    /// Bind a formal: set data at `Formal(idx)` with a strong update.
    pub fn bind_formal(&mut self, idx: usize, data: T) {
        self.update_access_path(AccessPath::new_root(Root::formal(idx)), data, true);
    }

    /// Bind a return value: set data at `Return(idx)` with a strong update.
    pub fn bind_return(&mut self, idx: usize, data: T) {
        self.update_access_path(AccessPath::new_root(Root::ret(idx)), data, true);
    }

    /// Get data for a local.
    pub fn get_local(&self, idx: usize) -> Option<&T> {
        self.roots.get(&Root::local(idx))?.data()
    }

    /// Get data for a formal.
    pub fn get_formal(&self, idx: usize) -> Option<&T> {
        self.roots.get(&Root::formal(idx))?.data()
    }

    /// Iterate all complete access paths with their data.
    pub fn iter_paths(&self) -> Vec<(AccessPath, &T)> {
        let mut out = Vec::new();
        for (root, node) in &self.roots {
            let mut prefix = Vec::new();
            let mut path_data = Vec::new();
            node.iter_paths_opt(&mut prefix, &mut path_data);
            for (offsets, data) in path_data {
                out.push((AccessPath::new(root.clone(), offsets), data));
            }
        }
        out
    }

    /// Iterate all access paths with their data, including intermediate nodes
    /// that have data.
    pub fn iter_paths_opt(&self) -> Vec<(AccessPath, Option<&T>)> {
        let mut out = Vec::new();
        for (root, node) in &self.roots {
            iter_all_nodes(root, node, &mut Vec::new(), &mut out);
        }
        out
    }

    /// Apply a function to each path+data pair and keep only those where the
    /// function returns `Some`.
    pub fn filter_map_paths<U: AbstractDomain + Clone>(
        &self,
        f: impl Fn(&AccessPath, &T) -> Option<U>,
    ) -> AccessPathTrie<U> {
        let mut result = AccessPathTrie::new();
        for (path, data) in self.iter_paths() {
            if let Some(new_data) = f(&path, data) {
                result.update_access_path(path, new_data, true);
            }
        }
        result
    }
}

fn iter_all_nodes<'a, T: AbstractDomain + Clone>(
    root: &Root,
    node: &'a TrieNode<T>,
    prefix: &mut Vec<Offset>,
    out: &mut Vec<(AccessPath, Option<&'a T>)>,
) {
    out.push((AccessPath::new(root.clone(), prefix.clone()), node.data()));
    for (offset, child) in node.children() {
        prefix.push(offset.clone());
        iter_all_nodes(root, child, prefix, out);
        prefix.pop();
    }
}

/// Navigate down the trie to the target node, creating intermediate nodes as
/// needed, then apply data.
fn update_node<T: AbstractDomain + Clone>(
    node: &mut TrieNode<T>,
    offsets: &[Offset],
    data: T,
    strong: bool,
) {
    if offsets.is_empty() {
        if strong {
            node.data = Some(data);
            // Strong update also clears children (complete overwrite).
            node.children.clear();
        } else {
            // Weak update: join with existing.
            node.join_data_opt(&Some(data));
        }
        return;
    }
    // Wildcard means "some unknown field" — it must be terminal.
    debug_assert!(
        offsets[0] != Offset::Wildcard || offsets.len() == 1,
        "Wildcard offset must be terminal, but found {} trailing offsets: {:?}",
        offsets.len() - 1,
        &offsets[1..]
    );
    let child = node
        .children
        .entry(offsets[0].clone())
        .or_insert_with(TrieNode::new_empty);
    update_node(child, &offsets[1..], data, strong);
}

/// Remove the node at the given offset path. Returns `true` if something was
/// removed.
fn remove_from_node<T: AbstractDomain + Clone>(node: &mut TrieNode<T>, offsets: &[Offset]) -> bool {
    if offsets.len() == 1 {
        return node.children.remove(&offsets[0]).is_some();
    }
    let Some(child) = node.children.get_mut(&offsets[0]) else {
        return false;
    };
    let removed = remove_from_node(child, &offsets[1..]);
    // Clean up empty intermediate nodes.
    if child.is_empty() {
        node.children.remove(&offsets[0]);
    }
    removed
}

impl<T: AbstractDomain + Clone> AbstractDomain for AccessPathTrie<T> {
    fn join(&mut self, other: &Self) -> JoinResult {
        let mut changed = JoinResult::Unchanged;
        for (root, other_node) in &other.roots {
            match self.roots.get_mut(root) {
                Some(my_node) => {
                    changed = changed.combine(my_node.join(other_node));
                }
                None => {
                    self.roots.insert(root.clone(), other_node.clone());
                    changed = JoinResult::Changed;
                }
            }
        }
        changed
    }
}

// =============================================================================
// Display

impl<T: AbstractDomain + Clone + fmt::Debug> fmt::Display for AccessPathTrie<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let paths = self.iter_paths();
        if paths.is_empty() {
            return write!(f, "{{}}");
        }
        write!(f, "{{")?;
        for (i, (path, data)) in paths.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{}: {:?}", path, data)?;
        }
        write!(f, "}}")
    }
}

// =============================================================================
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataflow::domains::JoinResult;
    use move_symbol_pool::Symbol;

    /// A trivial domain for testing: a single `u32` value, join = max.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Val(u32);

    impl AbstractDomain for Val {
        fn join(&mut self, other: &Self) -> JoinResult {
            if other.0 > self.0 {
                self.0 = other.0;
                JoinResult::Changed
            } else {
                JoinResult::Unchanged
            }
        }
    }

    fn sym(s: &str) -> Symbol {
        Symbol::from(s)
    }

    #[test]
    fn test_insert_and_lookup() {
        let mut trie = AccessPathTrie::new();
        let ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        trie.update_access_path(ap.clone(), Val(42), true);

        assert_eq!(trie.get_access_path(&ap), Some(&Val(42)));
    }

    #[test]
    fn test_lookup_missing() {
        let trie: AccessPathTrie<Val> = AccessPathTrie::new();
        let ap = AccessPath::new_root(Root::formal(0));
        assert_eq!(trie.get_access_path(&ap), None);
    }

    #[test]
    fn test_remove() {
        let mut trie = AccessPathTrie::new();
        let ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        trie.update_access_path(ap.clone(), Val(1), true);
        assert!(trie.remove_access_path(&ap));
        assert_eq!(trie.get_access_path(&ap), None);
    }

    #[test]
    fn test_remove_root() {
        let mut trie = AccessPathTrie::new();
        let ap = AccessPath::new_root(Root::formal(0));
        trie.update_access_path(ap.clone(), Val(1), true);
        assert!(trie.remove_access_path(&ap));
        assert!(trie.is_empty());
    }

    #[test]
    fn test_remove_nonexistent() {
        let mut trie: AccessPathTrie<Val> = AccessPathTrie::new();
        let ap = AccessPath::new_root(Root::formal(99));
        assert!(!trie.remove_access_path(&ap));
    }

    #[test]
    fn test_strong_update_overwrites() {
        let mut trie = AccessPathTrie::new();
        let ap = AccessPath::new_root(Root::formal(0));
        trie.update_access_path(ap.clone(), Val(1), true);
        trie.update_access_path(ap.clone(), Val(2), true);
        assert_eq!(trie.get_access_path(&ap), Some(&Val(2)));
    }

    #[test]
    fn test_weak_update_joins() {
        let mut trie = AccessPathTrie::new();
        let ap = AccessPath::new_root(Root::formal(0));
        trie.update_access_path(ap.clone(), Val(1), false);
        trie.update_access_path(ap.clone(), Val(5), false);
        // join = max, so result is 5
        assert_eq!(trie.get_access_path(&ap), Some(&Val(5)));
    }

    #[test]
    fn test_strong_update_clears_children() {
        let mut trie = AccessPathTrie::new();
        let child_ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        trie.update_access_path(child_ap.clone(), Val(10), true);

        // Strong update at the root should clear the child.
        let root_ap = AccessPath::new_root(Root::formal(0));
        trie.update_access_path(root_ap, Val(99), true);

        assert_eq!(trie.get_access_path(&child_ap), None);
    }

    #[test]
    fn test_join_overlapping_tries() {
        let mut trie1 = AccessPathTrie::new();
        let mut trie2 = AccessPathTrie::new();

        let ap_a = AccessPath::new(Root::formal(0), vec![Offset::field(sym("a"))]);
        let ap_b = AccessPath::new(Root::formal(0), vec![Offset::field(sym("b"))]);

        trie1.update_access_path(ap_a.clone(), Val(1), true);
        trie2.update_access_path(ap_a.clone(), Val(3), true);
        trie2.update_access_path(ap_b.clone(), Val(5), true);

        let result = trie1.join(&trie2);
        assert_eq!(result, JoinResult::Changed);

        // ap_a should be max(1, 3) = 3
        assert_eq!(trie1.get_access_path(&ap_a), Some(&Val(3)));
        // ap_b should be 5
        assert_eq!(trie1.get_access_path(&ap_b), Some(&Val(5)));
    }

    #[test]
    fn test_join_disjoint_tries() {
        let mut trie1 = AccessPathTrie::new();
        let mut trie2 = AccessPathTrie::new();

        let ap1 = AccessPath::new_root(Root::formal(0));
        let ap2 = AccessPath::new_root(Root::formal(1));

        trie1.update_access_path(ap1.clone(), Val(1), true);
        trie2.update_access_path(ap2.clone(), Val(2), true);

        trie1.join(&trie2);
        assert_eq!(trie1.get_access_path(&ap1), Some(&Val(1)));
        assert_eq!(trie1.get_access_path(&ap2), Some(&Val(2)));
    }

    #[test]
    fn test_join_unchanged() {
        let mut trie1 = AccessPathTrie::new();
        let trie2 = AccessPathTrie::new();
        let ap = AccessPath::new_root(Root::formal(0));
        trie1.update_access_path(ap, Val(1), true);

        let result = trie1.join(&trie2);
        assert_eq!(result, JoinResult::Unchanged);
    }

    #[test]
    fn test_iter_paths() {
        let mut trie = AccessPathTrie::new();
        trie.update_access_path(
            AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]),
            Val(1),
            true,
        );
        trie.update_access_path(
            AccessPath::new(Root::formal(0), vec![Offset::field(sym("y"))]),
            Val(2),
            true,
        );
        trie.update_access_path(AccessPath::new_root(Root::formal(1)), Val(3), true);

        let paths = trie.iter_paths();
        assert_eq!(paths.len(), 3);
    }

    #[test]
    fn test_keys_statically_known() {
        let mut trie = AccessPathTrie::new();
        trie.update_access_path(
            AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]),
            Val(1),
            true,
        );
        let node = trie.roots().get(&Root::formal(0)).unwrap();
        assert!(node.keys_statically_known());

        trie.update_access_path(
            AccessPath::new(Root::formal(0), vec![Offset::vector_index_unknown()]),
            Val(2),
            true,
        );
        let node = trie.roots().get(&Root::formal(0)).unwrap();
        assert!(!node.keys_statically_known());
    }

    #[test]
    fn test_bind_and_get_helpers() {
        let mut trie = AccessPathTrie::new();
        trie.bind_local(0, Val(10));
        trie.bind_formal(1, Val(20));
        trie.bind_return(0, Val(30));

        assert_eq!(trie.get_local(0), Some(&Val(10)));
        assert_eq!(trie.get_formal(1), Some(&Val(20)));
        // get_formal for return doesn't exist, test via get_access_path
        assert_eq!(
            trie.get_access_path(&AccessPath::new_root(Root::ret(0))),
            Some(&Val(30))
        );
    }

    #[test]
    fn test_deep_path() {
        let mut trie = AccessPathTrie::new();
        let deep = AccessPath::new(
            Root::formal(0),
            vec![
                Offset::field(sym("a")),
                Offset::field(sym("b")),
                Offset::field(sym("c")),
            ],
        );
        trie.update_access_path(deep.clone(), Val(100), true);
        assert_eq!(trie.get_access_path(&deep), Some(&Val(100)));
    }

    #[test]
    fn test_filter_map_paths() {
        let mut trie = AccessPathTrie::new();
        trie.update_access_path(AccessPath::new_root(Root::formal(0)), Val(1), true);
        trie.update_access_path(AccessPath::new_root(Root::formal(1)), Val(10), true);

        let filtered = trie.filter_map_paths(|_path, data| {
            if data.0 > 5 {
                Some(Val(data.0 * 2))
            } else {
                None
            }
        });
        assert_eq!(
            filtered.get_access_path(&AccessPath::new_root(Root::formal(1))),
            Some(&Val(20))
        );
        assert_eq!(
            filtered.get_access_path(&AccessPath::new_root(Root::formal(0))),
            None
        );
    }

    #[test]
    fn test_call_return_root_in_trie() {
        let mut trie = AccessPathTrie::new();
        let cr = Root::call_return(0, 3, 0);
        let ap = AccessPath::new(cr, vec![Offset::field(sym("pool"))]);
        trie.update_access_path(ap.clone(), Val(7), true);
        assert_eq!(trie.get_access_path(&ap), Some(&Val(7)));
    }

    #[test]
    fn test_display() {
        let mut trie = AccessPathTrie::new();
        trie.update_access_path(AccessPath::new_root(Root::formal(0)), Val(1), true);
        let s = format!("{}", trie);
        assert!(s.contains("Formal(0)"));
        assert!(s.contains("Val(1)"));
    }

    #[test]
    fn test_empty_trie_display() {
        let trie: AccessPathTrie<Val> = AccessPathTrie::new();
        assert_eq!(format!("{}", trie), "{}");
    }

    #[test]
    fn test_trie_node_join() {
        let mut n1 = TrieNode::new_leaf(Val(1));
        let n2 = TrieNode::new_leaf(Val(5));
        let result = n1.join(&n2);
        assert_eq!(result, JoinResult::Changed);
        assert_eq!(n1.data(), Some(&Val(5)));

        // Joining again should be unchanged.
        let result2 = n1.join(&n2);
        assert_eq!(result2, JoinResult::Unchanged);
    }

    #[test]
    fn test_trie_node_join_children() {
        let mut n1 = TrieNode::new_empty();
        n1.children
            .insert(Offset::field(sym("x")), TrieNode::new_leaf(Val(1)));

        let mut n2 = TrieNode::new_empty();
        n2.children
            .insert(Offset::field(sym("y")), TrieNode::new_leaf(Val(2)));

        n1.join(&n2);
        assert_eq!(n1.children.len(), 2);
    }

    #[test]
    fn test_vector_index_weak_update_semantics() {
        // VectorIndex offsets should typically use weak updates since they
        // don't uniquely identify a cell.
        let mut trie = AccessPathTrie::new();
        let ap = AccessPath::new(Root::formal(0), vec![Offset::vector_index_unknown()]);
        trie.update_access_path(ap.clone(), Val(1), false);
        trie.update_access_path(ap.clone(), Val(5), false);
        // Weak update joins: max(1, 5) = 5
        assert_eq!(trie.get_access_path(&ap), Some(&Val(5)));
    }

    #[test]
    fn test_widening_collapses_different_vector_indices() {
        use crate::value::{Constant, Value};

        // Two tries with different constant vector indices should widen to
        // a single VectorIndex(Unknown) child after join.
        let mut trie1 = AccessPathTrie::new();
        let ap0 = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index(Value::Constant(Constant::Num(0)))],
        );
        trie1.update_access_path(ap0, Val(1), true);

        let mut trie2 = AccessPathTrie::new();
        let ap1 = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index(Value::Constant(Constant::Num(1)))],
        );
        trie2.update_access_path(ap1, Val(2), true);

        let result = trie1.join(&trie2);
        assert_eq!(result, JoinResult::Changed);

        // Should have been widened to VectorIndex(Unknown).
        let widened = AccessPath::new(Root::formal(0), vec![Offset::vector_index_unknown()]);
        assert!(trie1.get_access_path(&widened).is_some());

        // The original constant-keyed children should be gone.
        let node = trie1.roots().get(&Root::formal(0)).unwrap();
        assert_eq!(node.children().len(), 1);
    }

    #[test]
    fn test_widening_does_not_collapse_single_constant() {
        use crate::value::{Constant, Value};

        // A single constant vector index should NOT be widened.
        let mut trie1 = AccessPathTrie::new();
        let ap = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index(Value::Constant(Constant::Num(2)))],
        );
        trie1.update_access_path(ap.clone(), Val(10), true);

        let trie2 = AccessPathTrie::new();
        trie1.join(&trie2);

        // Should still be accessible at the constant index.
        assert_eq!(trie1.get_access_path(&ap), Some(&Val(10)));
    }

    #[test]
    fn test_widening_dynamic_field() {
        use crate::value::{Constant, Value};

        let mut trie1 = AccessPathTrie::new();
        let ap_a = AccessPath::new(
            Root::formal(0),
            vec![Offset::dynamic_field(Value::Constant(Constant::Num(5)))],
        );
        trie1.update_access_path(ap_a, Val(1), true);

        let mut trie2 = AccessPathTrie::new();
        let ap_b = AccessPath::new(
            Root::formal(0),
            vec![Offset::dynamic_field(Value::Constant(Constant::Num(10)))],
        );
        trie2.update_access_path(ap_b, Val(2), true);

        trie1.join(&trie2);

        let widened = AccessPath::new(Root::formal(0), vec![Offset::dynamic_field_unknown()]);
        assert!(trie1.get_access_path(&widened).is_some());
    }

    #[test]
    fn test_widening_preserves_field_children() {
        use crate::value::{Constant, Value};

        // Field children should not be affected by widening.
        let mut trie1 = AccessPathTrie::new();
        let field_ap = AccessPath::new(Root::formal(0), vec![Offset::field(sym("x"))]);
        let vec_ap = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index(Value::Constant(Constant::Num(0)))],
        );
        trie1.update_access_path(field_ap.clone(), Val(1), true);
        trie1.update_access_path(vec_ap, Val(2), true);

        let mut trie2 = AccessPathTrie::new();
        let vec_ap2 = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index(Value::Constant(Constant::Num(1)))],
        );
        trie2.update_access_path(vec_ap2, Val(3), true);

        trie1.join(&trie2);

        // Field child should still be present and unchanged.
        assert_eq!(trie1.get_access_path(&field_ap), Some(&Val(1)));

        // Vector indices should be widened.
        let widened = AccessPath::new(Root::formal(0), vec![Offset::vector_index_unknown()]);
        assert!(trie1.get_access_path(&widened).is_some());
    }

    #[test]
    fn test_widening_subsumes_concrete_after_unknown_exists() {
        use crate::value::Value;

        // Create a trie with Formal(0)[_].left (already widened).
        let mut trie1 = AccessPathTrie::new();
        let widened_ap = AccessPath::new(
            Root::formal(0),
            vec![Offset::vector_index_unknown(), Offset::field(sym("left"))],
        );
        trie1.update_access_path(widened_ap.clone(), Val(1), true);

        // Create a trie with Formal(0)[Env(Formal(0).right)].left (concrete key).
        let concrete_key = Value::Env(AccessPath::new(
            Root::formal(0),
            vec![Offset::field(sym("right"))],
        ));
        let mut trie2 = AccessPathTrie::new();
        let concrete_ap = AccessPath::new(
            Root::formal(0),
            vec![
                Offset::vector_index(concrete_key),
                Offset::field(sym("left")),
            ],
        );
        trie2.update_access_path(concrete_ap, Val(1), true);

        // Joining should report Unchanged — the concrete key is subsumed by [_].
        let result = trie1.join(&trie2);
        assert_eq!(
            result,
            JoinResult::Unchanged,
            "Concrete key should be subsumed by existing unknown sibling"
        );

        // The trie should still have exactly one VectorIndex child (the unknown one).
        let node = trie1.roots().get(&Root::formal(0)).unwrap();
        assert_eq!(node.children().len(), 1);
        assert!(trie1.get_access_path(&widened_ap).is_some());
    }
}

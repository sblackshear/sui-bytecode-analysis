// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Entrypoint analysis for Move packages.
//!
//! Determines which functions form a package's external API surface:
//! - `public` or `entry` functions are entrypoints
//! - `public(package)` / `friend` and `private` functions are never entrypoints

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use move_binary_format::{CompiledModule, file_format::Visibility};
use move_model_2::normalized::ModuleId;
use move_symbol_pool::Symbol;

use crate::call_graph::{CallGraph, FunctionId};

/// Maps each module to the set of entrypoint functions it contains.
pub type EntrypointMap = BTreeMap<ModuleId, BTreeSet<FunctionId>>;

/// Maps each function to its (visibility, is_entry) pair.
pub type VisibilityMap = BTreeMap<FunctionId, (Visibility, bool)>;

/// Extract visibility information from compiled modules.
///
/// For each function definition in each module, records its `Visibility` and
/// `is_entry` flag, keyed by `FunctionId`.
pub fn extract_visibility(modules: &[CompiledModule]) -> VisibilityMap {
    let mut map = VisibilityMap::new();

    for module in modules {
        let self_id = module.self_id();
        let module_id = ModuleId {
            address: *self_id.address(),
            name: Symbol::from(self_id.name().as_str()),
        };

        for func_def in module.function_defs() {
            let handle = module.function_handle_at(func_def.function);
            let name = Symbol::from(module.identifier_at(handle.name).as_str());
            let func_id: FunctionId = (module_id, name);
            map.insert(func_id, (func_def.visibility, func_def.is_entry));
        }
    }

    map
}

/// Compute the set of entrypoint functions given visibility info.
///
/// Only `Public` and `is_entry` functions are entrypoints.
/// `public(package)` / `friend` functions are package-internal and cannot be
/// called from outside the package, so they are never entrypoints.
pub fn compute_entrypoints(
    visibility: &VisibilityMap,
    _call_graph: &CallGraph,
) -> BTreeSet<FunctionId> {
    visibility
        .iter()
        .filter(|(_, (vis, is_entry))| matches!(vis, Visibility::Public) || *is_entry)
        .map(|(func_id, _)| *func_id)
        .collect()
}

/// Run the full entrypoints analysis on a set of compiled modules.
///
/// Builds the model and call graph internally, then returns entrypoints
/// grouped by module.
pub fn analyze(modules: &[CompiledModule]) -> Result<EntrypointMap> {
    let model = crate::dependency::build_model(modules);
    let call_graph = CallGraph::from_model(&model);
    let visibility = extract_visibility(modules);
    let entrypoints = compute_entrypoints(&visibility, &call_graph);

    let mut map = EntrypointMap::new();
    for func_id in entrypoints {
        map.entry(func_id.0).or_default().insert(func_id);
    }
    Ok(map)
}

/// Collect all entrypoints in the map into a single flat set.
pub fn all_entrypoints(map: &EntrypointMap) -> BTreeSet<FunctionId> {
    map.values().flatten().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call_graph::{from_test_data, make_test_func_id};

    fn vis_map(entries: &[(FunctionId, Visibility, bool)]) -> VisibilityMap {
        entries
            .iter()
            .map(|(id, vis, entry)| (*id, (*vis, *entry)))
            .collect()
    }

    #[test]
    fn test_public_is_entrypoint() {
        let f = make_test_func_id("M", "f");
        let graph = from_test_data(&[f], &[]);
        let vis = vis_map(&[(f, Visibility::Public, false)]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(eps.contains(&f));
    }

    #[test]
    fn test_entry_is_entrypoint() {
        let f = make_test_func_id("M", "f");
        let graph = from_test_data(&[f], &[]);
        let vis = vis_map(&[(f, Visibility::Private, true)]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(eps.contains(&f));
    }

    #[test]
    fn test_private_not_entrypoint() {
        let f = make_test_func_id("M", "f");
        let graph = from_test_data(&[f], &[]);
        let vis = vis_map(&[(f, Visibility::Private, false)]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(!eps.contains(&f));
    }

    #[test]
    fn test_friend_called_by_public() {
        // public g -> friend f: only g is an entrypoint
        let g = make_test_func_id("M2", "g");
        let f = make_test_func_id("M1", "f");
        let graph = from_test_data(&[g, f], &[(g, f)]);
        let vis = vis_map(&[
            (g, Visibility::Public, false),
            (f, Visibility::Friend, false),
        ]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(eps.contains(&g));
        assert!(!eps.contains(&f));
    }

    #[test]
    fn test_friend_without_entrypoint_caller() {
        // isolated friend function
        let f = make_test_func_id("M", "f");
        let graph = from_test_data(&[f], &[]);
        let vis = vis_map(&[(f, Visibility::Friend, false)]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(!eps.contains(&f));
    }

    #[test]
    fn test_multi_hop_chain() {
        // h(public) -> g(friend) -> f(friend): only h is an entrypoint
        let h = make_test_func_id("M3", "h");
        let g = make_test_func_id("M2", "g");
        let f = make_test_func_id("M1", "f");
        let graph = from_test_data(&[h, g, f], &[(h, g), (g, f)]);
        let vis = vis_map(&[
            (h, Visibility::Public, false),
            (g, Visibility::Friend, false),
            (f, Visibility::Friend, false),
        ]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(eps.contains(&h));
        assert!(!eps.contains(&g));
        assert!(!eps.contains(&f));
    }

    #[test]
    fn test_friend_called_only_by_private() {
        // private p -> friend f
        let p = make_test_func_id("M1", "p");
        let f = make_test_func_id("M2", "f");
        let graph = from_test_data(&[p, f], &[(p, f)]);
        let vis = vis_map(&[
            (p, Visibility::Private, false),
            (f, Visibility::Friend, false),
        ]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(!eps.contains(&p));
        assert!(!eps.contains(&f));
    }

    #[test]
    fn test_diamond_pattern() {
        //     pub_a
        //    /     \
        // friend_b  friend_c
        //    \     /
        //   friend_d
        // Only pub_a is an entrypoint; friend functions are package-internal.
        let a = make_test_func_id("M1", "a");
        let b = make_test_func_id("M2", "b");
        let c = make_test_func_id("M3", "c");
        let d = make_test_func_id("M4", "d");
        let graph = from_test_data(&[a, b, c, d], &[(a, b), (a, c), (b, d), (c, d)]);
        let vis = vis_map(&[
            (a, Visibility::Public, false),
            (b, Visibility::Friend, false),
            (c, Visibility::Friend, false),
            (d, Visibility::Friend, false),
        ]);
        let eps = compute_entrypoints(&vis, &graph);
        assert!(eps.contains(&a));
        assert!(!eps.contains(&b));
        assert!(!eps.contains(&c));
        assert!(!eps.contains(&d));
    }
}

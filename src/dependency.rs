// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Dependency resolution for cross-package analysis.
//!
//! Provides infrastructure to resolve a package's transitive dependency closure,
//! load all dependencies into a single `Model`, and check whether a corpus is
//! dependency-closed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::LazyLock;

use anyhow::{Context, Result};
use move_binary_format::CompiledModule;
use move_core_types::account_address::AccountAddress;
use move_model_2::compiled_model::Model;
use sui_framework::BuiltInFramework;

use crate::corpus::{Corpus, load_modules};

/// Addresses of the built-in framework packages (0x1, 0x2, 0x3, 0xb, 0xdee9).
static FRAMEWORK_ADDRESSES: LazyLock<BTreeSet<AccountAddress>> = LazyLock::new(|| {
    BuiltInFramework::iter_system_packages()
        .map(|pkg| AccountAddress::from(pkg.id))
        .collect()
});

/// Compiled modules for all built-in framework packages.
static FRAMEWORK_MODULES: LazyLock<Vec<CompiledModule>> = LazyLock::new(|| {
    BuiltInFramework::iter_system_packages()
        .flat_map(|pkg| pkg.modules())
        .collect()
});

/// Return true if `addr` is a built-in framework package (0x1, 0x2, 0x3, 0xb, 0xdee9).
pub fn is_framework_address(addr: &AccountAddress) -> bool {
    FRAMEWORK_ADDRESSES.contains(addr)
}

/// Return the compiled modules for all built-in framework packages.
pub fn framework_modules() -> &'static [CompiledModule] {
    &FRAMEWORK_MODULES
}

/// Build a `Model` from user-supplied modules, automatically including
/// the built-in framework modules (0x1, 0x2, 0x3, 0xb, 0xdee9).
///
/// User-supplied modules whose address matches a framework package are
/// dropped to avoid duplicate-module panics.
pub fn build_model(modules: &[CompiledModule]) -> Model {
    let mut all = FRAMEWORK_MODULES.clone();
    for module in modules {
        let addr = *module.address_identifier_at(module.self_handle().address);
        if !is_framework_address(&addr) {
            all.push(module.clone());
        }
    }
    let config = move_model_2::model::ModelConfig {
        allow_missing_dependencies: false,
    };
    Model::from_compiled_with_config(config, &BTreeMap::new(), all)
}

/// The result of computing a transitive dependency closure.
pub struct DependencyClosure {
    /// All package addresses in the closure (including the target itself),
    /// in the order they were discovered (BFS).
    pub packages: Vec<AccountAddress>,
    /// Dependency addresses that were not found in the dataset.
    pub missing: BTreeSet<AccountAddress>,
}

/// Extract the set of package addresses that `modules` depend on.
///
/// Walks every `ModuleHandle` in every module and collects unique addresses,
/// excluding the module's own address (self-references).
pub fn extract_dependency_addresses(modules: &[CompiledModule]) -> BTreeSet<AccountAddress> {
    let mut deps = BTreeSet::new();
    for module in modules {
        let self_handle = module.self_handle();
        let self_addr = *module.address_identifier_at(self_handle.address);
        for handle in module.module_handles() {
            let addr = *module.address_identifier_at(handle.address);
            if addr != self_addr {
                deps.insert(addr);
            }
        }
    }
    deps
}

/// Compute the transitive dependency closure for `target`.
///
/// Performs a BFS starting from `target`, probing the corpus directory layout
/// to discover each package's immediate dependencies. Framework addresses
/// (0x1, 0x2, 0x3, 0xb, 0xdee9) are skipped — they are provided by
/// [`build_model`] at model-construction time.
///
/// When `panic_on_missing` is true (analysis path), panics with a descriptive
/// message naming the missing address. When false (corpus check path), collects
/// missing addresses into `DependencyClosure::missing`.
pub fn transitive_closure(
    target: AccountAddress,
    corpus: &Corpus,
    panic_on_missing: bool,
) -> Result<DependencyClosure> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut missing = BTreeSet::new();
    let mut queue = VecDeque::new();

    queue.push_back(target);
    visited.insert(target);

    while let Some(addr) = queue.pop_front() {
        // Framework packages are loaded separately via build_model.
        if is_framework_address(&addr) {
            continue;
        }

        let pkg_dir = match corpus.find_package(&addr) {
            Some(dir) => dir,
            None => {
                if panic_on_missing {
                    panic!(
                        "missing dependency 0x{} required by transitive closure of 0x{}",
                        addr.to_canonical_string(false),
                        target.to_canonical_string(false),
                    );
                }
                missing.insert(addr);
                continue;
            }
        };

        order.push(addr);

        let bytecode_dir = pkg_dir.join("bytecode_modules");
        let modules = load_modules(&bytecode_dir).with_context(|| {
            format!("loading modules for 0x{}", addr.to_canonical_string(false))
        })?;

        for dep_addr in extract_dependency_addresses(&modules) {
            if visited.insert(dep_addr) {
                queue.push_back(dep_addr);
            }
        }
    }

    Ok(DependencyClosure {
        packages: order,
        missing,
    })
}

/// Load all `.mv` modules for every package in the closure into a flat `Vec`.
pub fn load_closure_modules(
    closure: &DependencyClosure,
    corpus: &Corpus,
) -> Result<Vec<CompiledModule>> {
    let mut all_modules = Vec::new();
    for &addr in &closure.packages {
        let Some(pkg_dir) = corpus.find_package(&addr) else {
            continue;
        };
        let bytecode_dir = pkg_dir.join("bytecode_modules");
        let modules = load_modules(&bytecode_dir).with_context(|| {
            format!("loading modules for 0x{}", addr.to_canonical_string(false))
        })?;
        all_modules.extend(modules);
    }
    Ok(all_modules)
}

/// Build a `Model` containing all modules in the closure plus framework modules.
pub fn build_closure_model(closure: &DependencyClosure, corpus: &Corpus) -> Result<Model> {
    let modules = load_closure_modules(closure, corpus)?;
    Ok(build_model(&modules))
}

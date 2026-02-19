// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Snapshot tests for the write-set analysis.
//!
//! Compiles Move source from `tests/write_set_fixtures/` to stackless bytecode,
//! runs write-set analysis on each function, and snapshots the formatted
//! `FunctionSummary` output.
//!
//! New `.move` files added to `tests/write_set_fixtures/sources/` are picked up
//! automatically — no test code changes needed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use move_binary_format::CompiledModule;
use move_stackless_bytecode_2::ast;
use move_symbol_pool::Symbol;
use sui_bytecode_analysis::call_graph::{CallGraph, FunctionId};
use sui_bytecode_analysis::dataflow::analyses::{taint, write_set};
use sui_bytecode_analysis::{dependency, display, entrypoints};
use sui_move_build::BuildConfig;

// ── Compilation helpers ─────────────────────────────────────────────────────

fn compile_fixture() -> Vec<CompiledModule> {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/write_set_fixtures");
    let config = BuildConfig::new_for_testing();
    let compiled = config
        .build(&fixture_dir)
        .unwrap_or_else(|e| panic!("fixture compilation failed: {e:#}"));

    let mut modules = Vec::new();
    for unit in compiled.get_modules_and_deps() {
        let mut bytes = vec![];
        unit.serialize_with_version(unit.version, &mut bytes)
            .expect("serialize failed");
        let module = CompiledModule::deserialize_with_defaults(&bytes).expect("deserialize failed");
        modules.push(module);
    }
    modules
}

fn to_stackless(modules: Vec<CompiledModule>) -> ast::StacklessBytecode {
    let (_model, bytecode) =
        move_stackless_bytecode_2::from_compiled_modules(modules, false).expect("translation");
    bytecode
}

// ── Formatting ──────────────────────────────────────────────────────────────

/// Format all functions in a module using the shared pretty formatter.
fn format_module(
    bytecode: &ast::StacklessBytecode,
    modules: &[CompiledModule],
    module_name: &str,
) -> String {
    let compiled_module = modules
        .iter()
        .find(|m| m.self_id().name().as_str() == module_name)
        .unwrap_or_else(|| panic!("compiled module not found for {}", module_name));

    let mut out = String::new();
    for pkg in &bytecode.packages {
        for (mname, module) in &pkg.modules {
            if mname.as_str() == module_name {
                // Collect and sort function names for deterministic output.
                let mut func_names: Vec<&Symbol> = module.functions.keys().collect();
                func_names.sort_by_key(|s| s.as_str());
                for fname in func_names {
                    let func = &module.functions[fname];
                    if func.basic_blocks.is_empty() {
                        continue;
                    }
                    let (_, num_params) =
                        display::resolve_params(compiled_module, fname.as_str(), module_name);
                    let module_id = move_binary_format::normalized::ModuleId {
                        address: pkg.address,
                        name: *mname,
                    };
                    let summary = write_set::analyze(func, num_params, module_id, *fname, None);
                    let text = display::format_summary_pretty(
                        &summary,
                        module_name,
                        fname.as_str(),
                        compiled_module,
                    );
                    out.push_str(&text);

                    let taint_summary =
                        taint::analyze(func, num_params, module_id, *fname, false, None);
                    out.push_str(&format!("{}", taint_summary));

                    out.push('\n');
                }
            }
        }
    }
    out
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[test]
fn test_write_set_all_modules() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules.clone());

    let sources_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/write_set_fixtures/sources");

    let mut move_files: Vec<String> = std::fs::read_dir(&sources_dir)
        .expect("read sources dir")
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("move") {
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            } else {
                None
            }
        })
        .collect();
    move_files.sort();

    for module_name in &move_files {
        // Skip interprocedural-only modules from intraprocedural tests
        if module_name == "interprocedural"
            || module_name == "interproc_dynamic"
            || module_name == "interproc_guards"
        {
            continue;
        }
        let output = format_module(&bytecode, &modules, module_name);
        if output.is_empty() {
            continue;
        }
        insta::assert_snapshot!(format!("write_set_{}", module_name), output);
    }
}

/// Format functions using interprocedural analysis summaries.
fn format_module_interprocedural(
    bytecode: &ast::StacklessBytecode,
    modules: &[CompiledModule],
    module_name: &str,
    summaries: &BTreeMap<FunctionId, write_set::FunctionSummary>,
) -> String {
    let compiled_module = modules
        .iter()
        .find(|m| m.self_id().name().as_str() == module_name)
        .unwrap_or_else(|| panic!("compiled module not found for {}", module_name));

    let mut out = String::new();
    for pkg in &bytecode.packages {
        for (mname, module) in &pkg.modules {
            if mname.as_str() == module_name {
                let mut func_names: Vec<&Symbol> = module.functions.keys().collect();
                func_names.sort_by_key(|s| s.as_str());
                for fname in func_names {
                    let func = &module.functions[fname];
                    if func.basic_blocks.is_empty() {
                        continue;
                    }
                    let module_id = move_binary_format::normalized::ModuleId {
                        address: pkg.address,
                        name: *mname,
                    };
                    let func_id = (module_id, *fname);
                    if let Some(summary) = summaries.get(&func_id) {
                        let (_, num_params) =
                            display::resolve_params(compiled_module, fname.as_str(), module_name);
                        let text = display::format_summary_pretty(
                            summary,
                            module_name,
                            fname.as_str(),
                            compiled_module,
                        );
                        out.push_str(&text);

                        let taint_summary =
                            taint::analyze(func, num_params, module_id, *fname, false, None);
                        out.push_str(&format!("{}", taint_summary));

                        out.push('\n');
                    }
                }
            }
        }
    }
    out
}

#[test]
fn test_write_set_interprocedural() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules.clone());

    // Build model and call graph for interprocedural analysis.
    let model = dependency::build_model(&modules);
    let call_graph = CallGraph::from_model(&model);

    // Build param counts from compiled modules (includes framework modules).
    let mut param_counts: BTreeMap<FunctionId, usize> = BTreeMap::new();
    for module in modules.iter().chain(dependency::framework_modules()) {
        let self_handle = module.self_handle();
        let addr = *module.address_identifier_at(self_handle.address);
        let module_name_sym = Symbol::from(module.self_id().name().as_str());
        for func_def in module.function_defs() {
            let handle = module.function_handle_at(func_def.function);
            let func_name_sym = Symbol::from(module.identifier_at(handle.name).as_str());
            let sig = module.signature_at(handle.parameters);
            let module_id = move_binary_format::normalized::ModuleId {
                address: addr,
                name: module_name_sym,
            };
            param_counts.insert((module_id, func_name_sym), sig.0.len());
        }
    }

    let native_summaries = sui_bytecode_analysis::native_models::build_native_summaries();
    let summaries =
        write_set::analyze_interprocedural(&bytecode, &call_graph, &param_counts, native_summaries);

    let output = format_module_interprocedural(&bytecode, &modules, "interprocedural", &summaries);
    if !output.is_empty() {
        insta::assert_snapshot!("write_set_interprocedural", output);
    }

    let output_dynamic =
        format_module_interprocedural(&bytecode, &modules, "interproc_dynamic", &summaries);
    if !output_dynamic.is_empty() {
        insta::assert_snapshot!("write_set_interproc_dynamic", output_dynamic);
    }

    let output_guards =
        format_module_interprocedural(&bytecode, &modules, "interproc_guards", &summaries);
    if !output_guards.is_empty() {
        insta::assert_snapshot!("write_set_interproc_guards", output_guards);
    }
}

// ── Entrypoint-filtered tests ───────────────────────────────────────────────

/// Format only entrypoint functions in a module (mirrors CLI `SummarizePackage` behavior).
fn format_module_entrypoints_only(
    bytecode: &ast::StacklessBytecode,
    modules: &[CompiledModule],
    module_name: &str,
    all_entrypoints: &BTreeSet<FunctionId>,
) -> String {
    let compiled_module = modules
        .iter()
        .find(|m| m.self_id().name().as_str() == module_name)
        .unwrap_or_else(|| panic!("compiled module not found for {}", module_name));

    let mut out = String::new();
    for pkg in &bytecode.packages {
        for (mname, module) in &pkg.modules {
            if mname.as_str() == module_name {
                let mut func_names: Vec<&Symbol> = module.functions.keys().collect();
                func_names.sort_by_key(|s| s.as_str());
                for fname in func_names {
                    let func = &module.functions[fname];
                    if func.basic_blocks.is_empty() {
                        continue;
                    }

                    let module_id = move_binary_format::normalized::ModuleId {
                        address: pkg.address,
                        name: *mname,
                    };
                    let func_id = (module_id, *fname);

                    let is_entrypoint = all_entrypoints.contains(&func_id);
                    if !is_entrypoint {
                        continue;
                    }

                    let (_, num_params) =
                        display::resolve_params(compiled_module, fname.as_str(), module_name);
                    let summary = write_set::analyze(func, num_params, module_id, *fname, None);
                    let text = display::format_summary_pretty(
                        &summary,
                        module_name,
                        fname.as_str(),
                        compiled_module,
                    );
                    out.push_str(&text);

                    let taint_summary =
                        taint::analyze(func, num_params, module_id, *fname, true, None);
                    out.push_str(&format!("{}", taint_summary));

                    out.push('\n');
                }
            }
        }
    }
    out
}

/// Regression test: `public(package)` functions must NOT appear as entrypoints.
///
/// The `visibility` fixture defines:
/// - `public fun increment`       → entrypoint (public)
/// - `entry fun reset`            → entrypoint (entry)
/// - `public(package) fun bump_score` → NOT an entrypoint
/// - `fun internal_set`           → NOT an entrypoint (private)
///
/// Only `increment` and `reset` should appear in the snapshot.
#[test]
fn test_write_set_entrypoint_visibility() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules.clone());

    let entrypoint_map = entrypoints::analyze(&modules).expect("entrypoint analysis");
    let all_eps = entrypoints::all_entrypoints(&entrypoint_map);

    let output = format_module_entrypoints_only(&bytecode, &modules, "visibility", &all_eps);
    assert!(
        !output.is_empty(),
        "expected entrypoint output for visibility module"
    );
    insta::assert_snapshot!("write_set_entrypoint_visibility", output);
}

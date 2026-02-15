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

use std::path::Path;

use move_binary_format::CompiledModule;
use move_stackless_bytecode_2::ast;
use move_symbol_pool::Symbol;
use sui_bytecode_analysis::dataflow::analyses::write_set;
use sui_bytecode_analysis::display;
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
                    let summary = write_set::analyze(func, num_params, module_id, *fname);
                    let text = display::format_summary_pretty(
                        &summary,
                        module_name,
                        fname.as_str(),
                        compiled_module,
                    );
                    out.push_str(&text);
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
        let output = format_module(&bytecode, &modules, module_name);
        if output.is_empty() {
            continue;
        }
        insta::assert_snapshot!(format!("write_set_{}", module_name), output);
    }
}

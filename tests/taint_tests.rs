// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Snapshot tests for the taint analysis.
//!
//! Compiles Move source from `tests/taint_fixtures/` to stackless bytecode,
//! runs taint analysis on each function, and snapshots the formatted output.
//! Also asserts that the worklist converges within a reasonable iteration count.

use std::path::Path;

use move_binary_format::CompiledModule;
use move_stackless_bytecode_2::ast;
use move_symbol_pool::Symbol;
use sui_bytecode_analysis::dataflow::analyses::taint;
use sui_bytecode_analysis::display;
use sui_move_build::BuildConfig;

// ── Compilation helpers ─────────────────────────────────────────────────────

fn compile_fixture() -> Vec<CompiledModule> {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/taint_fixtures");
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

// ── Tests ───────────────────────────────────────────────────────────────────

#[test]
fn test_taint_convergence() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules.clone());

    let mut output = String::new();

    for pkg in &bytecode.packages {
        for (mname, module) in &pkg.modules {
            if mname.as_str() != "convergence" {
                continue;
            }

            let compiled_module = modules
                .iter()
                .find(|m| m.self_id().name().as_str() == "convergence")
                .expect("compiled module not found for convergence");

            let mut func_names: Vec<&Symbol> = module.functions.keys().collect();
            func_names.sort_by_key(|s| s.as_str());

            for fname in func_names {
                let func = &module.functions[fname];
                if func.basic_blocks.is_empty() {
                    continue;
                }

                let (_, num_params) =
                    display::resolve_params(compiled_module, fname.as_str(), "convergence");
                let module_id = move_binary_format::normalized::ModuleId {
                    address: pkg.address,
                    name: *mname,
                };

                let summary = taint::analyze(func, num_params, module_id, *fname, false, None);

                let num_blocks = func.basic_blocks.len();
                let max_allowed = num_blocks * 50;

                // The analysis must converge well within the safety bound.
                // After the widening fix, loops with vector indexing should
                // stabilize in ~2× the number of blocks.
                assert!(
                    summary.iterations < max_allowed,
                    "Function {} did not converge: {} iterations (limit {})",
                    fname,
                    summary.iterations,
                    max_allowed,
                );

                output.push_str(&format!(
                    "fun {}  blocks={}  iterations={}\n",
                    fname, num_blocks, summary.iterations,
                ));
                output.push_str(&format!("{}", summary));
                output.push('\n');
            }
        }
    }

    insta::assert_snapshot!("taint_convergence", output);
}

// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Snapshot tests for the taint analysis.
//!
//! Compiles Move source from `tests/taint_fixtures/` to stackless bytecode,
//! runs taint analysis on each function, and snapshots the formatted output.
//! Also asserts that the worklist converges within a reasonable iteration count.

use std::collections::BTreeMap;
use std::path::Path;

use move_binary_format::CompiledModule;
use move_stackless_bytecode_2::ast;
use move_symbol_pool::Symbol;
use sui_bytecode_analysis::call_graph::FunctionId;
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

// ── Interprocedural taint tests ─────────────────────────────────────────────

/// Interprocedural taint test: env source propagation through function calls.
///
/// Verifies that when a value flows from an entry parameter through a chain
/// of non-entry function calls to a `balance::split` sink, the taint analysis
/// attributes the CoinSplit sink back to the originating entry parameter.
///
/// The `do_split_internal` function passes its `amount` parameter through
/// `compute()` before calling `balance::split`. Because `do_split_internal` is
/// not an entry function, `amount` (Formal(0)) only has env sources.
/// `resolve_callee_trace` must propagate those env sources so the dependency
/// chain survives.
///
/// We drive the analysis manually in topological order (callees first)
/// for just the test module's functions, avoiding a pre-existing framework
/// wildcard assertion issue.
#[test]
fn test_taint_env_propagation() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules.clone());

    let compiled_module = modules
        .iter()
        .find(|m| m.self_id().name().as_str() == "env_propagation")
        .expect("compiled module not found for env_propagation");

    // Collect functions in the test module and determine analysis order.
    // Topological order: compute, extract → do_split_internal → split_with_voucher
    // (callees before callers).
    let analysis_order = [
        "compute",
        "extract",
        "do_split_internal",
        "split_with_voucher",
    ];
    let entry_functions = ["split_with_voucher"];

    let mut summaries: BTreeMap<FunctionId, taint::TaintSummary> = BTreeMap::new();
    let mut output = String::new();

    for pkg in &bytecode.packages {
        for (mname, module) in &pkg.modules {
            if mname.as_str() != "env_propagation" {
                continue;
            }

            for func_name_str in &analysis_order {
                let fname = module
                    .functions
                    .keys()
                    .find(|s| s.as_str() == *func_name_str)
                    .unwrap_or_else(|| panic!("function {} not found", func_name_str));
                let func = &module.functions[fname];
                if func.basic_blocks.is_empty() {
                    continue;
                }

                let (param_types, num_params) =
                    display::resolve_params(compiled_module, fname.as_str(), "env_propagation");
                let module_id = move_binary_format::normalized::ModuleId {
                    address: pkg.address,
                    name: *mname,
                };

                let is_entry = entry_functions.contains(func_name_str);
                let mut summary = taint::analyze(
                    func,
                    num_params,
                    module_id.clone(),
                    *fname,
                    is_entry,
                    Some(&summaries),
                );

                // Enrich source descriptions with parameter type names
                display::enrich_source_descriptions(&mut summary.reports, &param_types);

                // Format for snapshot
                let params: Vec<String> = param_types
                    .iter()
                    .enumerate()
                    .map(|(i, ty)| format!("p{}: {}", i, ty))
                    .collect();
                output.push_str(&format!(
                    "env_propagation::{}({})\n",
                    fname,
                    params.join(", ")
                ));
                output.push_str(&format!("{}", summary));
                output.push('\n');

                let func_id = (module_id, *fname);
                summaries.insert(func_id, summary);
            }
        }
    }

    insta::assert_snapshot!("taint_env_propagation", output);
}

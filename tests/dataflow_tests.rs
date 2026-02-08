// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Snapshot tests for liveness and reaching-definitions analyses.
//!
//! Compiles Move source from `tests/dataflow_fixtures/` to stackless bytecode,
//! runs each analysis, and snapshots the per-instruction state.

use std::fmt::Write;
use std::path::Path;

use move_binary_format::CompiledModule;
use move_stackless_bytecode_2::ast;
use sui_bytecode_analysis::dataflow::{
    analyses::{liveness, reaching_defs},
    analysis::DataflowAnalysis,
};
use sui_move_build::BuildConfig;

// ── Compilation helpers ─────────────────────────────────────────────────────

fn compile_fixture() -> Vec<CompiledModule> {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dataflow_fixtures");
    let config = BuildConfig::new_for_testing();
    let compiled = config
        .build(&fixture_dir)
        .unwrap_or_else(|e| panic!("fixture compilation failed: {e:#}"));

    let mut modules = Vec::new();
    for unit in compiled.get_modules() {
        let mut bytes = vec![];
        unit.serialize_with_version(unit.version, &mut bytes)
            .expect("serialize failed");
        let module = CompiledModule::deserialize_with_defaults(&bytes).expect("deserialize failed");
        modules.push(module);
    }
    modules
}

fn to_stackless(modules: Vec<CompiledModule>) -> ast::StacklessBytecode {
    let (_model, bytecode) = move_stackless_bytecode_2::from_compiled_modules(modules, false)
        .expect("translation failed");
    bytecode
}

// ── Formatting helpers ──────────────────────────────────────────────────────

fn format_liveness(func: &ast::Function) -> String {
    let state_map = liveness::analyze(func);
    let per_instr = liveness::Liveness.state_per_instruction(&state_map, func, |before, after| {
        (before.clone(), after.clone())
    });

    let mut out = String::new();
    writeln!(out, "Function: {}", func.name).unwrap();

    for (&label, block) in &func.basic_blocks {
        writeln!(out, "  LBL_{}:", label).unwrap();
        for (idx, instr) in block.instructions.iter().enumerate() {
            let (before, after) = &per_instr[&(label, idx)];
            let before_set: Vec<_> = before.iter().collect();
            let after_set: Vec<_> = after.iter().collect();
            writeln!(out, "    live: {:?}", before_set).unwrap();
            writeln!(out, "      {}", instr).unwrap();
            // Show the final state after the last instruction in the block.
            if idx == block.instructions.len() - 1 {
                writeln!(out, "    live: {:?}", after_set).unwrap();
            }
        }
    }
    out
}

fn format_reaching_defs(func: &ast::Function) -> String {
    let num_locals = reaching_defs::count_locals(func);
    let state_map = reaching_defs::analyze(func, num_locals);
    let transfer = reaching_defs::ReachingDefs::new();
    let per_instr = transfer.state_per_instruction(&state_map, func, |before, after| {
        (before.clone(), after.clone())
    });

    let mut out = String::new();
    writeln!(out, "Function: {}", func.name).unwrap();

    for (&label, block) in &func.basic_blocks {
        writeln!(out, "  LBL_{}:", label).unwrap();
        for (idx, instr) in block.instructions.iter().enumerate() {
            let (before, after) = &per_instr[&(label, idx)];
            writeln!(out, "    defs: {}", format_def_state(before)).unwrap();
            writeln!(out, "      {}", instr).unwrap();
            if idx == block.instructions.len() - 1 {
                writeln!(out, "    defs: {}", format_def_state(after)).unwrap();
            }
        }
    }
    out
}

fn format_def_state(state: &reaching_defs::ReachingDefsState) -> String {
    if state.is_empty() {
        return "{}".to_string();
    }
    let entries: Vec<String> = state
        .iter()
        .map(|(local, sites)| {
            let sites_str: Vec<String> = sites
                .iter()
                .map(|(lbl, idx)| {
                    if *lbl == usize::MAX {
                        format!("entry:{idx}")
                    } else {
                        format!("{lbl}:{idx}")
                    }
                })
                .collect();
            format!("lcl_{local}: {{{}}}", sites_str.join(", "))
        })
        .collect();
    format!("{{{}}}", entries.join(", "))
}

// ── Tests ───────────────────────────────────────────────────────────────────

fn find_function<'a>(
    bytecode: &'a ast::StacklessBytecode,
    module_name: &str,
    func_name: &str,
) -> &'a ast::Function {
    for pkg in &bytecode.packages {
        for (mname, module) in &pkg.modules {
            if mname.as_str() == module_name {
                for (fname, func) in &module.functions {
                    if fname.as_str() == func_name {
                        return func;
                    }
                }
            }
        }
    }
    panic!("function {module_name}::{func_name} not found");
}

#[test]
fn test_liveness_conditionals_max() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "conditionals", "max");
    insta::assert_snapshot!(format_liveness(func));
}

#[test]
fn test_liveness_loops_sum_to() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "loops", "sum_to");
    insta::assert_snapshot!(format_liveness(func));
}

#[test]
fn test_liveness_calls_double() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "calls", "double");
    insta::assert_snapshot!(format_liveness(func));
}

#[test]
fn test_liveness_calls_add() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "calls", "add");
    insta::assert_snapshot!(format_liveness(func));
}

#[test]
fn test_reaching_defs_conditionals_max() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "conditionals", "max");
    insta::assert_snapshot!(format_reaching_defs(func));
}

#[test]
fn test_reaching_defs_loops_sum_to() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "loops", "sum_to");
    insta::assert_snapshot!(format_reaching_defs(func));
}

#[test]
fn test_reaching_defs_calls_double() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "calls", "double");
    insta::assert_snapshot!(format_reaching_defs(func));
}

#[test]
fn test_reaching_defs_calls_add() {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules);
    let func = find_function(&bytecode, "calls", "add");
    insta::assert_snapshot!(format_reaching_defs(func));
}

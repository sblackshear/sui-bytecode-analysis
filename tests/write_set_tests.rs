// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Snapshot tests for the write-set analysis.
//!
//! Compiles Move source from `tests/write_set_fixtures/` to stackless bytecode,
//! runs write-set analysis on each function, and snapshots the formatted
//! `FunctionSummary` output.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use move_binary_format::CompiledModule;
use move_stackless_bytecode_2::ast;
use move_symbol_pool::Symbol;
use sui_bytecode_analysis::dataflow::analyses::write_set;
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

/// Build a map from (module_name, func_name) → parameter_count by inspecting
/// the compiled modules directly.
fn build_param_counts(modules: &[CompiledModule]) -> BTreeMap<(String, String), usize> {
    let mut map = BTreeMap::new();
    for module in modules {
        let self_id = module.self_id();
        let module_name = self_id.name().to_string();
        for func_def in module.function_defs() {
            let handle = module.function_handle_at(func_def.function);
            let func_name = module.identifier_at(handle.name).to_string();
            let sig = module.signature_at(handle.parameters);
            map.insert((module_name.clone(), func_name), sig.0.len());
        }
    }
    map
}

// ── Formatting ──────────────────────────────────────────────────────────────

fn format_summary(
    bytecode: &ast::StacklessBytecode,
    param_counts: &BTreeMap<(String, String), usize>,
    module_name: &str,
    func_name: &str,
) -> String {
    let func = find_function(bytecode, module_name, func_name);
    let key = (module_name.to_string(), func_name.to_string());
    let num_params = param_counts
        .get(&key)
        .copied()
        .unwrap_or_else(|| panic!("no param count for {module_name}::{func_name}"));
    let summary = write_set::analyze(func, num_params);

    let mut out = String::new();
    writeln!(
        out,
        "Function: {module_name}::{func_name} ({num_params} params)"
    )
    .unwrap();
    write!(out, "{summary}").unwrap();
    out
}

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

/// Format all functions in a module for a combined snapshot.
fn format_module(
    bytecode: &ast::StacklessBytecode,
    param_counts: &BTreeMap<(String, String), usize>,
    module_name: &str,
) -> String {
    let mut out = String::new();
    for pkg in &bytecode.packages {
        for (mname, module) in &pkg.modules {
            if mname.as_str() == module_name {
                // Collect and sort function names for deterministic output.
                let mut func_names: Vec<&Symbol> = module.functions.keys().collect();
                func_names.sort_by_key(|s| s.as_str());
                for fname in func_names {
                    let text = format_summary(bytecode, param_counts, module_name, fname.as_str());
                    out.push_str(&text);
                    out.push('\n');
                }
            }
        }
    }
    out
}

// ── Tests ───────────────────────────────────────────────────────────────────

// ---------- field_writes ----------

// Expected:
//   set_value(c: &mut Counter, v: u64):
//     writes: {Formal(0).value}    (MutBorrowField "value" → WriteRef)
//   set_both(p: &mut Pair, a: u64, b: u64):
//     writes: {Formal(0).first, Formal(0).second}
//   set_nested(n: &mut Nested, v: u64):
//     writes: {Formal(0).inner.x}  (chained MutBorrowField)
//   get_value(c: &Counter): u64:
//     writes: {}                    (read-only, no writes)
#[test]
fn test_write_set_field_writes() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "field_writes"));
}

// ---------- vectors ----------

// Expected:
//   push(v: &mut vector<u64>, elem: u64):
//     writes: {Formal(0)[_]}       (VecPushBack)
//   pop(v: &mut vector<u64>):
//     writes: {Formal(0)[_]}       (VecPopBack)
//   swap_elems(v: &mut vector<u64>, i: u64, j: u64):
//     writes: {Formal(0)[_]}       (VecSwap)
//   set_element(v: &mut vector<u64>, i: u64, val: u64):
//     writes: {Formal(0)[_]}       (VecMutBorrow → WriteRef)
//   read_element(v: &vector<u64>, i: u64):
//     writes: {}                    (only VecImmBorrow + ReadRef)
#[test]
fn test_write_set_vectors() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "vectors"));
}

// ---------- conditionals ----------

// Expected:
//   conditional_write(c: &mut Counter, flag: bool):
//     writes: {Formal(0).value}    (both branches write same field)
//   one_branch_write(c: &mut Counter, flag: bool):
//     writes: {Formal(0).value}    (may-analysis: one branch is enough)
#[test]
fn test_write_set_conditionals() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "conditionals"));
}

// ---------- loops ----------

// Expected:
//   fill_vector(v: &mut vector<u64>, n: u64):
//     writes: {Formal(0)[_]}       (push_back in loop body)
//   increment_n_times(c: &mut Counter, n: u64):
//     writes: {Formal(0).value}    (field write in loop body)
#[test]
fn test_write_set_loops() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "loops"));
}

// ---------- calls ----------

// Expected:
//   call_with_mut_ref(c: &mut Counter):
//     writes: {Formal(0)}          (conservative: &mut arg to call)
//   call_with_imm_ref(c: &Counter):
//     writes: {}                    (&imm ref not written)
//   call_by_value(c: Counter):
//     writes: {Formal(0)}          (conservative: by-value arg to call)
//   helper_mut(c: &mut Counter):
//     writes: {Formal(0).value}    (direct field write inside helper)
//   helper_read(c: &Counter):
//     writes: {}                    (only reads)
//   consume(_c: Counter):
//     writes: {}                    (abort, but no actual writes before it)
#[test]
fn test_write_set_calls() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "calls"));
}

// ---------- ownership ----------

// Expected:
//   do_transfer(obj: MyObj, recipient: address):
//     writes: {Formal(0)}               (by-value to transfer)
//     ownership_flows: Owned → {Formal(0)}
//   do_share(obj: MyObj):
//     writes: {Formal(0)}
//     ownership_flows: Shared → {Formal(0)}
//   do_freeze(obj: MyObj):
//     writes: {Formal(0)}
//     ownership_flows: Immutable → {Formal(0)}
//   create_and_share(ctx: &mut TxContext):
//     writes: Formal(0) + CallReturn{...}  (ctx passed &mut to object::new,
//              plus the newly packed obj is passed to share_object)
//     ownership_flows: Shared → {CallReturn{...}} (or fresh value path)
//   do_public_transfer(obj: MyObj, recipient: address):
//     writes: {Formal(0)}
//     ownership_flows: Owned → {Formal(0)}
#[test]
fn test_write_set_ownership() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "ownership"));
}

// ---------- constant_values ----------
//
// Tests that constant indices and keys are tracked precisely.
//
// Expected:
//   vec_set_literal_index(v: &mut vector<u64>):
//     writes: {Formal(0)[0]}            (constant literal 0)
//   vec_set_index_three(v: &mut vector<u64>):
//     writes: {Formal(0)[3]}            (constant literal 3)
//   vec_set_two_indices(v: &mut vector<u64>):
//     writes: {Formal(0)[0], Formal(0)[1]}  (both kept, same block)
//   vec_set_via_local(v: &mut vector<u64>):
//     writes: {Formal(0)[5]}            (constant propagated through local)
//   vec_set_runtime_index(v: &mut vector<u64>, i: u64):
//     writes: {Formal(0)[_]}            (runtime param → unknown)
//   vec_set_u8_index(v: &mut vector<u64>):
//     writes: {Formal(0)[2]}            (constant u64 value 2)
//   vec_push_always_unknown(v: &mut vector<u64>):
//     writes: {Formal(0)[_]}            (push_back always unknown index)
//   vec_mutate_field_const_index(v: &mut vector<Point>):
//     writes: {Formal(0)[0].x}          (constant index → precise field)
//   vec_mutate_field_runtime_index(v: &mut vector<Point>, i: u64):
//     writes: {Formal(0)[_]/*}          (runtime index → wildcard)
//   vec_mutate_two_fields_const(v: &mut vector<Point>):
//     writes: {Formal(0)[1].x, Formal(0)[1].y}  (both fields precise)
//   df_add_const_key(reg: &mut Registry):
//     writes: {Formal(0)/{5}}           (constant dynamic field key)
//   df_add_runtime_key(reg: &mut Registry, key: u64, value: u64):
//     writes: {Formal(0)/{_}}           (runtime key → unknown)
//   df_remove_const_key(reg: &mut Registry):
//     writes: {Formal(0)/{10}}          (constant remove key)
//   df_mutate_const_key(reg: &mut Registry):
//     writes: {Formal(0)/{7}}           (constant key → strong update)
//   df_add_bool_key(reg: &mut Registry):
//     writes: {Formal(0)/{true}}        (boolean constant key)
//   df_add_two_keys(reg: &mut Registry):
//     writes: {Formal(0)/{1}, Formal(0)/{2}}  (both kept, same block)
//   dof_add_const_key(reg: &mut Registry, child: Child):
//     writes: {Formal(0)/{3}}           (constant dynamic object field key)
//   dof_mutate_const_key(reg: &mut Registry):
//     writes: {Formal(0)/{42}.v}        (constant key → precise field, strong update)
//   dof_add_runtime_key(reg: &mut Registry, key: u64, child: Child):
//     writes: {Formal(0)/{_}}           (runtime key → unknown)
//   df_add_key_via_local(reg: &mut Registry):
//     writes: {Formal(0)/{99}}          (constant propagated through local)
#[test]
fn test_write_set_constant_values() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "constant_values"));
}

// ---------- read_ref ----------
//
// Tests the ReadRef aliasing false positive.
//
// In Move, `*ref` produces a deep copy.  Consuming or mutating the copy
// should NOT appear as a write to the original.  The analysis currently
// propagates aliases through ReadRef, so every function in this module
// reports spurious writes.
//
// Expected (ideal — once ReadRef is fixed):
//   copy_field_then_consume(p: &Pair):     writes = {}
//   copy_whole_then_consume(p: &Pair):     writes = {}
//   copy_then_mutate(p: &Pair):            writes = {}
//
// Actual (current — false positives):
//   copy_field_then_consume:   writes includes Formal(0).x
//   copy_whole_then_consume:   writes includes Formal(0)
//   copy_then_mutate:          writes includes Formal(0).x
#[test]
fn test_write_set_read_ref() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "read_ref"));
}

// ---------- options ----------
//
// Tests for option function models (destroy_some, extract).
//
// Expected:
//   destroy_some_then_transfer(obj: MyObj, recipient: address):
//     writes: {Formal(0), Formal(1)}
//     ownership_flows: Owned → {Formal(0).inner[0]}
//   extract_then_transfer(obj: &mut MyObj, recipient: address):
//     writes: {Formal(0).inner[0], Formal(1)}
//     ownership_flows: Owned → {Formal(0).inner[0]}
#[test]
fn test_write_set_options() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "options"));
}

// ---------- dynamic_fields ----------

// Expected:
//   add_field(reg: &mut Registry, key: u64, value: u64):
//     writes: {Formal(0).id}       (&mut reg.id passed to dynamic_field::add)
//     (conservative: the &mut arg to the call gets written)
//   remove_field(reg: &mut Registry, key: u64):
//     writes: {Formal(0).id}       (same pattern with dynamic_field::remove)
#[test]
fn test_write_set_dynamic_fields() {
    let modules = compile_fixture();
    let param_counts = build_param_counts(&modules);
    let bytecode = to_stackless(modules);
    insta::assert_snapshot!(format_module(&bytecode, &param_counts, "dynamic_fields"));
}

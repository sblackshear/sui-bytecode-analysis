// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Tests for the permission-object field-check analysis.
//!
//! Compiles Move source from `tests/permission_check_fixtures/` and asserts
//! that, for each function taking a permission-object parameter, the set of
//! non-excluded fields that are *not* read-and-asserted matches the expected
//! set.

use std::path::Path;

use move_binary_format::CompiledModule;
use move_binary_format::normalized::Type;
use move_model_2::normalized::SymbolPool;
use move_stackless_bytecode_2::ast;
use move_symbol_pool::Symbol;
use sui_bytecode_analysis::{
    dataflow::analyses::permission_check::{self, FunctionReport},
    permission_objects,
};
use sui_move_build::BuildConfig;

// ── Compilation helpers ─────────────────────────────────────────────────────

fn compile_fixture() -> Vec<CompiledModule> {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/permission_check_fixtures");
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
    let (_model, bytecode) = move_stackless_bytecode_2::from_compiled_modules(modules, false)
        .expect("translation failed");
    bytecode
}

/// Find the compiled module for a given source-level module name (e.g. "good_cap").
fn find_compiled_module<'a>(modules: &'a [CompiledModule], name: &str) -> &'a CompiledModule {
    modules
        .iter()
        .find(|m| m.self_id().name().as_str() == name)
        .unwrap_or_else(|| panic!("compiled module {name} not found"))
}

/// Find the stackless bytecode `Function` for `module_name::func_name`.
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

/// Resolve a function's parameter types as normalized `Type<Symbol>`s.
fn param_types(module: &CompiledModule, func_name: &str) -> Vec<Type<Symbol>> {
    let mut pool = SymbolPool;
    for fdef in module.function_defs() {
        let handle = module.function_handle_at(fdef.function);
        if module.identifier_at(handle.name).as_str() == func_name {
            let sig = module.signature_at(handle.parameters);
            return sig
                .0
                .iter()
                .map(|tok| Type::new(&mut pool, module, tok))
                .collect();
        }
    }
    panic!("function {func_name} not found in module");
}

/// Run the analysis for a single function identified by (module_name, func_name).
fn run(module_name: &str, func_name: &str) -> FunctionReport {
    let modules = compile_fixture();
    let bytecode = to_stackless(modules.clone());
    let perm_table = permission_objects::analyze(&modules);
    let perm_fields = permission_check::collect_permission_fields(&modules, &perm_table);

    let cm = find_compiled_module(&modules, module_name);
    let tys = param_types(cm, func_name);
    let func = find_function(&bytecode, module_name, func_name);
    permission_check::analyze(func, &tys, &perm_table, &perm_fields)
}

fn missing_field_names(report: &FunctionReport) -> Vec<String> {
    let mut out: Vec<String> = report
        .params
        .iter()
        .flat_map(|p| p.missing_fields.iter().map(|s| s.as_str().to_string()))
        .collect();
    out.sort();
    out
}

// ── Supporting test: enumerating permission fields ──────────────────────────

#[test]
fn collect_permission_fields_excludes_id_and_dummy_field() {
    let modules = compile_fixture();
    let perm_table = permission_objects::analyze(&modules);
    let perm_fields = permission_check::collect_permission_fields(&modules, &perm_table);

    // multi_field::AdminCap should have scope + tier (id excluded).
    let entry = perm_fields
        .iter()
        .find(|(id, _)| {
            id.module_id.name.as_str() == "multi_field" && id.type_name.as_str() == "AdminCap"
        })
        .expect("multi_field::AdminCap not found in perm_fields");
    let names: Vec<&str> = entry.1.iter().map(|s| s.as_str()).collect();
    assert_eq!(names, vec!["scope", "tier"]);

    // dummy_only::Receipt has only dummy_field → excluded → empty.
    let entry = perm_fields
        .iter()
        .find(|(id, _)| {
            id.module_id.name.as_str() == "dummy_only" && id.type_name.as_str() == "Receipt"
        })
        .expect("dummy_only::Receipt not found in perm_fields");
    assert!(entry.1.is_empty(), "expected empty, got {:?}", entry.1);
}

// ── Core analysis tests ─────────────────────────────────────────────────────

#[test]
fn good_cap_is_clean() {
    let report = run("good_cap", "use_cap");
    assert!(
        report.is_clean(),
        "expected clean, got missing: {:?}",
        missing_field_names(&report)
    );
}

#[test]
fn missing_read_flags_scope() {
    let report = run("missing_read", "use_cap");
    assert_eq!(missing_field_names(&report), vec!["scope"]);
}

#[test]
fn read_no_assert_flags_scope() {
    let report = run("read_no_assert", "use_cap");
    assert_eq!(missing_field_names(&report), vec!["scope"]);
}

#[test]
fn id_only_is_clean() {
    let report = run("id_only", "use_cap");
    assert!(
        report.is_clean(),
        "expected clean, got missing: {:?}",
        missing_field_names(&report)
    );
}

#[test]
fn dummy_only_consume_is_clean() {
    let report = run("dummy_only", "consume");
    assert!(
        report.is_clean(),
        "expected clean, got missing: {:?}",
        missing_field_names(&report)
    );
}

#[test]
fn hot_potato_consume_checked_is_clean() {
    let report = run("hot_potato_field", "consume_checked");
    assert!(
        report.is_clean(),
        "expected clean, got missing: {:?}",
        missing_field_names(&report)
    );
}

#[test]
fn hot_potato_consume_unchecked_flags_amount() {
    let report = run("hot_potato_field", "consume_unchecked");
    assert_eq!(missing_field_names(&report), vec!["amount"]);
}

#[test]
fn multi_field_partial_flags_tier() {
    let report = run("multi_field", "use_cap");
    assert_eq!(missing_field_names(&report), vec!["tier"]);
}

#[test]
fn multi_field_full_is_clean() {
    let report = run("multi_field", "use_cap_full");
    assert!(
        report.is_clean(),
        "expected clean, got missing: {:?}",
        missing_field_names(&report)
    );
}

#[test]
fn assert_in_callee_is_a_known_false_positive() {
    // `use_cap` delegates the field check to a helper function. The field
    // *is* asserted, but the analysis is intraprocedural and drops tags at
    // call boundaries. This test pins the current (false-positive) behavior;
    // if interprocedural reasoning is added, update this test.
    let report = run("assert_helper", "use_cap");
    assert_eq!(
        missing_field_names(&report),
        vec!["scope"],
        "expected intraprocedural false positive: assert is inside the `check` callee"
    );
}

#[test]
fn branchy_is_clean_under_may_semantics() {
    let report = run("branchy", "use_cap");
    assert!(
        report.is_clean(),
        "expected clean under may-semantics, got missing: {:?}",
        missing_field_names(&report)
    );
}

// ── Capability destructor exemption ─────────────────────────────────────────

#[test]
fn cap_pure_destructor_is_clean() {
    // A capability passed by value and unpacked purely to destroy it reads no
    // field for authorization; destruction is unconditional, so it is exempt.
    let report = run("cap_destroy", "destroy");
    assert!(
        report.is_clean(),
        "expected pure destructor to be clean, got missing: {:?}",
        missing_field_names(&report)
    );
}

#[test]
fn cap_authorize_then_destroy_flags_unchecked_field() {
    // The capability is used for authorization (asserts `scope`) but never
    // checks `secret` before destroying it — the destructor exemption must not
    // hide the unchecked field.
    let report = run("cap_destroy", "authorize_then_destroy");
    assert_eq!(missing_field_names(&report), vec!["secret"]);
}

#[test]
fn cap_rotation_destroys_input_is_clean() {
    // Rotation destroys the input capability and mints a fresh replacement.
    // Packing a new `AdminCap` must not defeat the destructor exemption for the
    // genuinely-destroyed input, so `rotate` reports no missing fields.
    let report = run("cap_destroy", "rotate");
    assert!(
        report.is_clean(),
        "expected destroyed input to be exempt, got missing: {:?}",
        missing_field_names(&report)
    );
}

// ── Entrypoint-filtered driver ──────────────────────────────────────────────

/// Run `analyze_entrypoints` once and return reports keyed by
/// `(module_name, func_name)` so tests can assert against friendly names.
fn run_entrypoints() -> std::collections::BTreeMap<(String, String), FunctionReport> {
    let modules = compile_fixture();
    let (model, bytecode) =
        move_stackless_bytecode_2::from_compiled_modules(modules.clone(), false)
            .expect("translation failed");
    let call_graph = sui_bytecode_analysis::call_graph::CallGraph::from_model(&model);
    let perm_table = permission_objects::analyze(&modules);
    let reports =
        permission_check::analyze_entrypoints(&modules, &bytecode, &perm_table, &call_graph)
            .expect("analyze_entrypoints failed");
    reports
        .into_iter()
        .map(|(fid, report)| {
            (
                (fid.0.name.as_str().to_string(), fid.1.as_str().to_string()),
                report,
            )
        })
        .collect()
}

#[test]
fn entrypoints_include_public_and_entry_but_exclude_friend_and_private() {
    let reports = run_entrypoints();
    let keys: Vec<(&str, &str)> = reports
        .keys()
        .filter(|(m, _)| m == "visibility")
        .map(|(m, f)| (m.as_str(), f.as_str()))
        .collect();

    assert!(
        keys.contains(&("visibility", "pub_unchecked")),
        "expected public fn to appear, got {keys:?}"
    );
    assert!(
        keys.contains(&("visibility", "pub_checked")),
        "expected public fn to appear (even when clean), got {keys:?}"
    );
    assert!(
        keys.contains(&("visibility", "entry_unchecked")),
        "expected entry fn to appear, got {keys:?}"
    );
    assert!(
        !keys.contains(&("visibility", "friend_unchecked")),
        "public(package) fn should be excluded, got {keys:?}"
    );
    assert!(
        !keys.contains(&("visibility", "private_unchecked")),
        "private fn should be excluded, got {keys:?}"
    );
}

#[test]
fn entrypoint_report_flags_missing_field_on_public_fn() {
    let reports = run_entrypoints();
    let report = reports
        .get(&("visibility".to_string(), "pub_unchecked".to_string()))
        .expect("pub_unchecked missing from entrypoint report");
    assert_eq!(missing_field_names(report), vec!["scope"]);
}

#[test]
fn entrypoint_report_flags_missing_field_on_entry_fn() {
    let reports = run_entrypoints();
    let report = reports
        .get(&("visibility".to_string(), "entry_unchecked".to_string()))
        .expect("entry_unchecked missing from entrypoint report");
    assert_eq!(missing_field_names(report), vec!["scope"]);
}

#[test]
fn entrypoint_report_marks_clean_public_fn_as_clean() {
    let reports = run_entrypoints();
    let report = reports
        .get(&("visibility".to_string(), "pub_checked".to_string()))
        .expect("pub_checked missing from entrypoint report");
    assert!(
        report.is_clean(),
        "expected clean, got missing: {:?}",
        missing_field_names(report)
    );
}

#[test]
fn hot_potato_borrow_accessor_is_not_a_check_site() {
    // A hot potato passed by immutable reference is being read, not consumed,
    // so an accessor like `amount(r: &Receipt)` is exempt from the report.
    let reports = run_entrypoints();
    assert!(
        !reports.contains_key(&("hot_potato_field".to_string(), "amount".to_string())),
        "by-ref hot-potato accessor should be excluded from the report"
    );
    // The by-value consume site is still analyzed and flagged.
    let report = reports
        .get(&(
            "hot_potato_field".to_string(),
            "consume_unchecked".to_string(),
        ))
        .expect("consume_unchecked missing from entrypoint report");
    assert_eq!(missing_field_names(report), vec!["amount"]);
}

#[test]
fn interprocedural_sees_assert_in_callee() {
    // `assert_helper::use_cap` delegates the field check to the `check`
    // helper. The single-function `analyze` reports this as a false positive
    // (see `assert_in_callee_is_a_known_false_positive`), but the
    // interprocedural entrypoint driver propagates the callee's assert and
    // marks `scope` as checked.
    let reports = run_entrypoints();
    let report = reports
        .get(&("assert_helper".to_string(), "use_cap".to_string()))
        .expect("assert_helper::use_cap missing from entrypoint report");
    assert!(
        report.is_clean(),
        "expected interprocedural analysis to see the callee assert, got missing: {:?}",
        missing_field_names(report)
    );
}

// ── Diverging abort helpers ─────────────────────────────────────────────────

/// Missing fields for `abort_helper_fn::<func_name>` under the interprocedural
/// entrypoint driver.
fn abort_helper_missing(func_name: &str) -> Vec<String> {
    let reports = run_entrypoints();
    let report = reports
        .get(&("abort_helper_fn".to_string(), func_name.to_string()))
        .unwrap_or_else(|| panic!("abort_helper_fn::{func_name} missing from entrypoint report"));
    missing_field_names(report)
}

#[test]
fn direct_assert_is_clean() {
    // Baseline: the same check written with `assert!` is already recognised.
    assert!(abort_helper_missing("consume_direct").is_empty());
}

#[test]
fn abort_via_simple_helper_is_clean() {
    // `if (paid != amount) { err_simple(); }` where `err_simple` is
    // `fun err_simple() { abort 402 }`. The branch block ends in a *call*, not
    // an `Abort`, so seeing this check requires knowing the callee diverges.
    assert_eq!(
        abort_helper_missing("consume_via_simple"),
        Vec::<String>::new()
    );
}

#[test]
fn abort_via_branchy_helper_is_clean() {
    // The helper branches three ways internally but aborts on every path.
    assert_eq!(
        abort_helper_missing("consume_via_branchy"),
        Vec::<String>::new()
    );
}

#[test]
fn abort_via_looping_helper_is_clean() {
    // The helper loops before aborting: no path reaches a `Return`.
    assert_eq!(
        abort_helper_missing("consume_via_loop"),
        Vec::<String>::new()
    );
}

#[test]
fn abort_via_transitive_helper_is_clean() {
    // The helper diverges only because *it* calls a diverging helper.
    // Divergence must propagate bottom-up through the call graph.
    assert_eq!(
        abort_helper_missing("consume_via_transitive"),
        Vec::<String>::new()
    );
}

#[test]
fn abort_via_conditional_helper_still_flags_field() {
    // Negative control: `maybe_err` returns when its argument is false, so the
    // branch is not an abort sink and the comparison gates nothing. Treating
    // every abort-containing callee as diverging would wrongly clear this.
    assert_eq!(abort_helper_missing("consume_via_maybe"), vec!["amount"]);
}

#[test]
fn entrypoint_driver_skips_functions_without_permission_params() {
    // Every report produced by the driver must correspond to an entrypoint
    // that has at least one permission-object parameter.
    let reports = run_entrypoints();
    for ((m, f), r) in &reports {
        assert!(
            !r.params.is_empty(),
            "{m}::{f} has no perm-object params but appears in report"
        );
    }
}

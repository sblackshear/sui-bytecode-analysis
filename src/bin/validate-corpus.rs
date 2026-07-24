// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Unified corpus validation binary that runs call-graph extraction and/or
//! dataflow analyses on mainnet packages.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use move_binary_format::CompiledModule;
use move_core_types::account_address::AccountAddress;
use move_symbol_pool::Symbol;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sui_bytecode_analysis::{
    call_graph::{CallGraph, FunctionId},
    corpus::{Corpus, PackageDir, load_modules},
    dataflow::analyses::{liveness, permission_check, reaching_defs, taint, write_set},
    dependency, entrypoints, native_models, object_metadata, permission_objects,
};

#[derive(Parser)]
#[command(name = "validate-corpus")]
#[command(about = "Run call-graph and/or dataflow analyses on mainnet packages")]
struct Cli {
    /// Root directory of the sui-packages corpus (contains dataset subdirs).
    /// May also be set via the SUI_PACKAGES_ROOT environment variable.
    #[arg(long, env = "SUI_PACKAGES_ROOT")]
    corpus_root: PathBuf,

    /// Primary dataset to validate (subdirectory of corpus-root).
    #[arg(long, default_value = "mainnet_most_used")]
    dataset: String,

    /// Comma-separated list of analyses to run.
    /// Valid values: call-graphs, dataflow, entrypoints, object-metadata,
    /// permission-check. Default: all.
    #[arg(long, value_delimiter = ',', default_values_t = vec!["call-graphs".to_string(), "dataflow".to_string(), "entrypoints".to_string(), "object-metadata".to_string(), "permission-check".to_string()])]
    analyses: Vec<String>,

    /// Write generated call graphs as `call_graph_generated.json` (only with call-graphs).
    #[arg(long)]
    generate: bool,

    /// Alternate output directory for generated files (used with --generate).
    #[arg(long)]
    output_dir: Option<PathBuf>,

    /// Process only packages whose ID starts with this prefix (e.g., "0x00").
    #[arg(long)]
    filter: Option<String>,

    /// Use intraprocedural write-set analysis (default is interprocedural)
    #[arg(long)]
    intraprocedural: bool,

    /// Disable taint analysis (runs by default alongside dataflow)
    #[arg(long)]
    no_taint: bool,

    /// Dump per-finding permission-check results as JSONL to this path
    /// (one line per flagged entrypoint). Investigative aid for FP triage.
    #[arg(long)]
    dump_findings: Option<PathBuf>,
}

// ── Call-graph serde types ──────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct PackageCallGraph {
    package_id: String,
    module_call_graphs: Vec<ModuleCallGraph>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct ModuleCallGraph {
    module_name: String,
    call_graph: BTreeMap<String, Vec<String>>,
}

// ── Call-graph analysis ─────────────────────────────────────────────────────

enum CallGraphResult {
    Pass,
    Fail(Vec<String>),
    Generated(usize),
    NoReference,
}

fn extract_call_graph(
    modules: &[CompiledModule],
    pkg_addrs: &BTreeSet<AccountAddress>,
) -> Result<(PackageCallGraph, CallGraph)> {
    let model = dependency::build_model(modules);

    let mut module_graphs: Vec<ModuleCallGraph> = Vec::new();

    for module in model.modules() {
        let module_id = module.id();

        // Only include modules belonging to the target package; dependency
        // modules are loaded for cross-package call resolution but should
        // not appear as top-level entries in the call graph.  We use the
        // set of self-addresses from the package's own bytecode rather than
        // the on-chain package ID because upgraded packages keep their
        // original address in the bytecode.
        if !pkg_addrs.contains(&module_id.address) {
            continue;
        }

        let module_name = module.name().as_str().to_owned();

        let mut call_map: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for function in module.functions() {
            let fn_name = function.name().as_str().to_owned();
            let mut callees: Vec<String> = function
                .calls()
                .iter()
                .map(|(callee_mod_id, callee_fn_name)| {
                    format!(
                        "0x{}::{}::{}",
                        callee_mod_id.address.to_canonical_string(false),
                        callee_mod_id.name.as_str(),
                        callee_fn_name.as_str(),
                    )
                })
                .collect();
            callees.sort();
            call_map.insert(fn_name, callees);
        }

        module_graphs.push(ModuleCallGraph {
            module_name,
            call_graph: call_map,
        });
    }

    module_graphs.sort_by(|a, b| a.module_name.cmp(&b.module_name));

    let pkg_id = pkg_addrs
        .iter()
        .next()
        .map(|a| format!("0x{}", a.to_canonical_string(false)))
        .unwrap_or_default();
    let call_graph = CallGraph::from_model(&model);

    Ok((
        PackageCallGraph {
            package_id: pkg_id,
            module_call_graphs: module_graphs,
        },
        call_graph,
    ))
}

fn compare_call_graphs(expected: &PackageCallGraph, actual: &PackageCallGraph) -> Vec<String> {
    let mut diffs = Vec::new();

    if expected.package_id != actual.package_id {
        diffs.push(format!(
            "package_id mismatch: expected={}, actual={}",
            expected.package_id, actual.package_id
        ));
    }

    let expected_modules: BTreeMap<&str, &ModuleCallGraph> = expected
        .module_call_graphs
        .iter()
        .map(|m| (m.module_name.as_str(), m))
        .collect();
    let actual_modules: BTreeMap<&str, &ModuleCallGraph> = actual
        .module_call_graphs
        .iter()
        .map(|m| (m.module_name.as_str(), m))
        .collect();

    for name in expected_modules.keys() {
        if !actual_modules.contains_key(name) {
            diffs.push(format!("module '{name}' missing from actual"));
        }
    }
    for name in actual_modules.keys() {
        if !expected_modules.contains_key(name) {
            diffs.push(format!("module '{name}' unexpected in actual"));
        }
    }

    for (name, exp_mod) in &expected_modules {
        let Some(act_mod) = actual_modules.get(name) else {
            continue;
        };
        for (fn_name, exp_callees) in &exp_mod.call_graph {
            match act_mod.call_graph.get(fn_name) {
                None => {
                    diffs.push(format!(
                        "module '{name}': function '{fn_name}' missing from actual"
                    ));
                }
                Some(act_callees) => {
                    if exp_callees != act_callees {
                        diffs.push(format!(
                            "module '{name}': function '{fn_name}' callees differ:\n  expected: {exp_callees:?}\n  actual:   {act_callees:?}",
                        ));
                    }
                }
            }
        }
        for fn_name in act_mod.call_graph.keys() {
            if !exp_mod.call_graph.contains_key(fn_name) {
                diffs.push(format!(
                    "module '{name}': function '{fn_name}' unexpected in actual"
                ));
            }
        }
    }

    diffs
}

fn run_call_graphs(
    pkg: &PackageDir,
    modules: &[CompiledModule],
    pkg_addrs: &BTreeSet<AccountAddress>,
    generate: bool,
    output_dir: Option<&Path>,
) -> Result<CallGraphResult> {
    let (mut actual, _call_graph) = extract_call_graph(modules, pkg_addrs)?;

    // Override with the canonical package ID from directory structure
    // (may differ from the bytecode self-address for upgraded packages).
    actual.package_id = pkg.package_id.clone();

    if generate {
        let json = serde_json::to_string_pretty(&actual)?;
        let bytes = json.len();
        let out_dir = output_dir.unwrap_or(&pkg.path);
        let out_path = out_dir.join("call_graph_generated.json");
        if output_dir.is_some() {
            fs::create_dir_all(out_dir)?;
        }
        fs::write(&out_path, &json)?;
        return Ok(CallGraphResult::Generated(bytes));
    }

    let reference_path = pkg.path.join("call_graph.json");
    if !reference_path.exists() {
        return Ok(CallGraphResult::NoReference);
    }

    let reference_json = fs::read_to_string(&reference_path)
        .with_context(|| format!("cannot read {}", reference_path.display()))?;
    let expected: PackageCallGraph = serde_json::from_str(&reference_json)
        .with_context(|| format!("cannot parse {}", reference_path.display()))?;

    let diffs = compare_call_graphs(&expected, &actual);
    if diffs.is_empty() {
        Ok(CallGraphResult::Pass)
    } else {
        Ok(CallGraphResult::Fail(diffs))
    }
}

// ── Dataflow analysis ───────────────────────────────────────────────────────

struct DataflowStats {
    modules: usize,
    functions: usize,
    functions_with_body: usize,
    total_blocks: usize,
    taint_reports: usize,
    taint_functions_with_reports: usize,
}

fn run_dataflow(
    modules: &[CompiledModule],
    interprocedural: bool,
    run_taint: bool,
) -> Result<DataflowStats> {
    // Build a map of FunctionId → num_params from compiled modules.
    // Include framework modules so we have param counts for all functions in the model.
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

    let model = dependency::build_model(modules);

    let stackless = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        move_stackless_bytecode_2::from_model(&model, false)
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(panic) => {
            let msg = panic
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            bail!("translator panicked: {msg}");
        }
    };

    let mut stats = DataflowStats {
        modules: 0,
        functions: 0,
        functions_with_body: 0,
        total_blocks: 0,
        taint_reports: 0,
        taint_functions_with_reports: 0,
    };

    // Run liveness and reaching defs per-function, and gather stats.
    for package in &stackless.packages {
        for (_module_name, module) in &package.modules {
            stats.modules += 1;
            for (_func_name, func) in &module.functions {
                stats.functions += 1;

                if func.basic_blocks.is_empty() {
                    continue;
                }
                stats.functions_with_body += 1;
                stats.total_blocks += func.basic_blocks.len();

                let _liveness_result = liveness::analyze(func);

                let num_locals = reaching_defs::count_locals(func);
                let _reaching_result = reaching_defs::analyze(func, num_locals);
            }
        }
    }

    // Build call graph (needed for interprocedural write-set and/or taint).
    let call_graph = if interprocedural || run_taint {
        Some(CallGraph::from_model(&model))
    } else {
        None
    };

    // Write-set analysis: interprocedural or per-function.
    if interprocedural {
        let native_summaries = native_models::build_native_summaries();
        let _summaries = write_set::analyze_interprocedural(
            &stackless,
            call_graph.as_ref().unwrap(),
            &param_counts,
            native_summaries,
        );
    } else {
        for package in &stackless.packages {
            for (module_name, module) in &package.modules {
                for (func_name, func) in &module.functions {
                    if func.basic_blocks.is_empty() {
                        continue;
                    }
                    let module_id = move_binary_format::normalized::ModuleId {
                        address: package.address,
                        name: *module_name,
                    };
                    let func_id: FunctionId = (module_id.clone(), *func_name);
                    let num_params = *param_counts.get(&func_id).unwrap_or_else(|| {
                        panic!(
                            "param count not found for 0x{}::{}::{}",
                            package.address.to_canonical_string(false),
                            module_name,
                            func_name
                        )
                    });
                    let _write_set_result =
                        write_set::analyze(func, num_params, module_id, *func_name, None);
                }
            }
        }
    }

    // Taint analysis (interprocedural, shares model/stackless/call_graph).
    if run_taint {
        let entrypoint_map = entrypoints::analyze(modules)?;
        let entry_functions: std::collections::HashSet<_> = entrypoint_map
            .values()
            .flat_map(|set| set.iter().copied())
            .collect();
        let taint_summaries = taint::analyze_taint_interprocedural(
            &stackless,
            call_graph.as_ref().unwrap(),
            &param_counts,
            &entry_functions,
        );
        for summary in taint_summaries.values() {
            if !summary.reports.is_empty() {
                stats.taint_functions_with_reports += 1;
                stats.taint_reports += summary.reports.len();
            }
        }
    }

    Ok(stats)
}

// ── Permission-check analysis ───────────────────────────────────────────────

#[derive(Default)]
struct PermCheckStats {
    /// Entrypoints analyzed (i.e. public/entry fns with at least one
    /// permission-object parameter).
    entrypoints_analyzed: usize,
    /// Entrypoints flagged (at least one non-excluded field not asserted).
    entrypoints_flagged: usize,
    /// Total missing-field findings across all flagged entrypoints.
    missing_fields: usize,
}

/// One flagged entrypoint, for `--dump-findings` triage output.
#[derive(Serialize)]
struct PermFinding {
    package_id: String,
    module: String,
    function: String,
    param_idx: usize,
    perm_type: String,
    missing_fields: Vec<String>,
}

fn run_permission_check(
    modules: &[CompiledModule],
    package_id: &str,
    findings_out: Option<&std::sync::Mutex<Vec<PermFinding>>>,
) -> Result<PermCheckStats> {
    let perm_table = permission_objects::analyze(modules);
    if perm_table.is_empty() {
        return Ok(PermCheckStats::default());
    }

    let model = dependency::build_model(modules);
    let stackless = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        move_stackless_bytecode_2::from_model(&model, false)
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(panic) => {
            let msg = panic
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            bail!("translator panicked: {msg}");
        }
    };

    let call_graph = CallGraph::from_model(&model);
    let reports =
        permission_check::analyze_entrypoints(modules, &stackless, &perm_table, &call_graph)?;

    let mut stats = PermCheckStats::default();
    for (func_id, report) in &reports {
        stats.entrypoints_analyzed += 1;
        let missing: usize = report.params.iter().map(|p| p.missing_fields.len()).sum();
        if missing > 0 {
            stats.entrypoints_flagged += 1;
            stats.missing_fields += missing;
            if let Some(out) = findings_out {
                let mut guard = out.lock().unwrap();
                for p in &report.params {
                    if p.missing_fields.is_empty() {
                        continue;
                    }
                    guard.push(PermFinding {
                        package_id: package_id.to_string(),
                        module: func_id.0.name.as_str().to_string(),
                        function: func_id.1.as_str().to_string(),
                        param_idx: p.param_idx,
                        perm_type: p.perm_type.to_string(),
                        missing_fields: p
                            .missing_fields
                            .iter()
                            .map(|s| s.as_str().to_string())
                            .collect(),
                    });
                }
            }
        }
    }
    Ok(stats)
}

// ── Main ────────────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let cli = Cli::parse();

    let run_call_graph_analysis = cli.analyses.iter().any(|a| a == "call-graphs");
    let run_dataflow_analysis = cli.analyses.iter().any(|a| a == "dataflow");
    let run_entrypoints_analysis = cli.analyses.iter().any(|a| a == "entrypoints");
    let run_object_metadata_analysis = cli.analyses.iter().any(|a| a == "object-metadata");
    let run_permission_check_analysis = cli.analyses.iter().any(|a| a == "permission-check");

    for a in &cli.analyses {
        if a != "call-graphs"
            && a != "dataflow"
            && a != "entrypoints"
            && a != "object-metadata"
            && a != "permission-check"
        {
            bail!(
                "unknown analysis: '{a}'. Valid values: call-graphs, dataflow, entrypoints, object-metadata, permission-check"
            );
        }
    }

    if cli.generate && !run_call_graph_analysis {
        bail!("--generate requires --analyses call-graphs");
    }

    let dataset_path = cli.corpus_root.join(&cli.dataset);
    if !dataset_path.exists() {
        bail!(
            "dataset path does not exist: {}\nDownload the mainnet packages dataset first.",
            dataset_path.display()
        );
    }

    let corpus = Corpus::new(cli.corpus_root.clone(), &cli.dataset);
    let packages = corpus.discover_packages(cli.filter.as_deref())?;
    if packages.is_empty() {
        bail!("no packages found in {}", dataset_path.display());
    }

    eprintln!(
        "Processing {} packages (analyses: {})...",
        packages.len(),
        cli.analyses.join(", ")
    );

    // Call-graph counters.
    let cg_pass = AtomicUsize::new(0);
    let cg_fail = AtomicUsize::new(0);
    let cg_error = AtomicUsize::new(0);
    let cg_generated_bytes = AtomicUsize::new(0);

    // Dataflow counters.
    let df_pass = AtomicUsize::new(0);
    let df_error = AtomicUsize::new(0);
    let df_modules = AtomicUsize::new(0);
    let df_functions = AtomicUsize::new(0);
    let df_functions_with_body = AtomicUsize::new(0);
    let df_blocks = AtomicUsize::new(0);
    let df_taint_reports = AtomicUsize::new(0);
    let df_taint_funcs_with_reports = AtomicUsize::new(0);

    // Entrypoints counters.
    let ep_pass = AtomicUsize::new(0);
    let ep_error = AtomicUsize::new(0);
    let ep_total_entrypoints = AtomicUsize::new(0);
    let ep_total_modules = AtomicUsize::new(0);

    // Permission-check counters.
    let pc_pass = AtomicUsize::new(0);
    let pc_error = AtomicUsize::new(0);
    let pc_entrypoints_analyzed = AtomicUsize::new(0);
    let pc_entrypoints_flagged = AtomicUsize::new(0);
    let pc_missing_fields = AtomicUsize::new(0);

    // Object-metadata counters.
    let om_pass = AtomicUsize::new(0);
    let om_error = AtomicUsize::new(0);
    let om_object_types = AtomicUsize::new(0);
    let om_owned = AtomicUsize::new(0);
    let om_immutable = AtomicUsize::new(0);
    let om_shared = AtomicUsize::new(0);
    let om_party = AtomicUsize::new(0);
    let om_receive = AtomicUsize::new(0);
    let om_singletons = AtomicUsize::new(0);
    let om_dynamic_fields = AtomicUsize::new(0);

    let generate = cli.generate;
    let output_dir = cli.output_dir.as_deref();
    let interprocedural = !cli.intraprocedural;
    let run_taint = !cli.no_taint;

    let findings_collector: Option<std::sync::Mutex<Vec<PermFinding>>> =
        cli.dump_findings.as_ref().map(|_| Default::default());

    packages.par_iter().for_each(|pkg| {
        let bytecode_dir = pkg.path.join("bytecode_modules");
        if !bytecode_dir.exists() {
            return;
        }

        let modules = match load_modules(&bytecode_dir) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("ERROR {}: {e:#}", pkg.package_id);
                if run_call_graph_analysis {
                    cg_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_dataflow_analysis {
                    df_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_entrypoints_analysis {
                    ep_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_object_metadata_analysis {
                    om_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_permission_check_analysis {
                    pc_error.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        };
        if modules.is_empty() {
            return;
        }

        // Collect the self-addresses used by this package's own bytecode.
        // For upgraded packages these may differ from the on-chain package ID.
        let pkg_addrs: BTreeSet<AccountAddress> = modules
            .iter()
            .map(|m| *m.address_identifier_at(m.self_handle().address))
            .collect();

        // Resolve transitive dependencies and load all modules.
        // Always use the bytecode from the discovered directory for the target
        // package — the corpus may also contain an older version (at the
        // original bytecode address) that lacks functions added in upgrades.
        let self_addr = *modules[0].address_identifier_at(modules[0].self_handle().address);
        let pkg_modules = modules;
        let modules = match (|| -> Result<Vec<CompiledModule>> {
            let closure = dependency::transitive_closure(self_addr, &corpus, false)?;
            let mut dep_modules = Vec::new();
            for &addr in &closure.packages {
                if addr == self_addr {
                    continue; // Use pkg_modules from the discovered path instead
                }
                if let Some(pkg_dir) = corpus.find_package(&addr) {
                    let bdir = pkg_dir.join("bytecode_modules");
                    dep_modules.extend(load_modules(&bdir)?);
                }
            }
            let mut all = pkg_modules;
            all.extend(dep_modules);
            Ok(all)
        })() {
            Ok(m) if !m.is_empty() => m,
            Ok(_) => return,
            Err(e) => {
                eprintln!("ERROR [dep-resolution] {}: {e:#}", pkg.package_id);
                if run_call_graph_analysis {
                    cg_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_dataflow_analysis {
                    df_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_entrypoints_analysis {
                    ep_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_object_metadata_analysis {
                    om_error.fetch_add(1, Ordering::Relaxed);
                }
                if run_permission_check_analysis {
                    pc_error.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        };

        // Call-graph analysis.
        if run_call_graph_analysis {
            match run_call_graphs(pkg, &modules, &pkg_addrs, generate, output_dir) {
                Ok(CallGraphResult::Pass | CallGraphResult::NoReference) => {
                    cg_pass.fetch_add(1, Ordering::Relaxed);
                }
                Ok(CallGraphResult::Fail(diffs)) => {
                    cg_fail.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "FAIL [call-graphs] {}: {} differences",
                        pkg.package_id,
                        diffs.len()
                    );
                    for diff in &diffs {
                        eprintln!("  {diff}");
                    }
                }
                Ok(CallGraphResult::Generated(bytes)) => {
                    cg_pass.fetch_add(1, Ordering::Relaxed);
                    cg_generated_bytes.fetch_add(bytes, Ordering::Relaxed);
                }
                Err(e) => {
                    cg_error.fetch_add(1, Ordering::Relaxed);
                    eprintln!("ERROR [call-graphs] {}: {e:#}", pkg.package_id);
                }
            }
        }

        // Dataflow analysis (includes taint when enabled).
        if run_dataflow_analysis {
            match run_dataflow(&modules, interprocedural, run_taint) {
                Ok(stats) => {
                    df_pass.fetch_add(1, Ordering::Relaxed);
                    df_modules.fetch_add(stats.modules, Ordering::Relaxed);
                    df_functions.fetch_add(stats.functions, Ordering::Relaxed);
                    df_functions_with_body.fetch_add(stats.functions_with_body, Ordering::Relaxed);
                    df_blocks.fetch_add(stats.total_blocks, Ordering::Relaxed);
                    df_taint_reports.fetch_add(stats.taint_reports, Ordering::Relaxed);
                    df_taint_funcs_with_reports
                        .fetch_add(stats.taint_functions_with_reports, Ordering::Relaxed);
                }
                Err(e) => {
                    df_error.fetch_add(1, Ordering::Relaxed);
                    eprintln!("ERROR [dataflow] {}: {e:#}", pkg.package_id);
                }
            }
        }

        // Entrypoints analysis.
        if run_entrypoints_analysis {
            match entrypoints::analyze(&modules) {
                Ok(ep_map) => {
                    ep_pass.fetch_add(1, Ordering::Relaxed);
                    let n_entrypoints: usize = ep_map.values().map(|s| s.len()).sum();
                    ep_total_entrypoints.fetch_add(n_entrypoints, Ordering::Relaxed);
                    ep_total_modules.fetch_add(ep_map.len(), Ordering::Relaxed);
                }
                Err(e) => {
                    ep_error.fetch_add(1, Ordering::Relaxed);
                    eprintln!("ERROR [entrypoints] {}: {e:#}", pkg.package_id);
                }
            }
        }

        // Permission-check analysis.
        if run_permission_check_analysis {
            match run_permission_check(&modules, &pkg.package_id, findings_collector.as_ref()) {
                Ok(stats) => {
                    pc_pass.fetch_add(1, Ordering::Relaxed);
                    pc_entrypoints_analyzed
                        .fetch_add(stats.entrypoints_analyzed, Ordering::Relaxed);
                    pc_entrypoints_flagged.fetch_add(stats.entrypoints_flagged, Ordering::Relaxed);
                    pc_missing_fields.fetch_add(stats.missing_fields, Ordering::Relaxed);
                }
                Err(e) => {
                    pc_error.fetch_add(1, Ordering::Relaxed);
                    eprintln!("ERROR [permission-check] {}: {e:#}", pkg.package_id);
                }
            }
        }

        // Object-metadata analysis.
        if run_object_metadata_analysis {
            match object_metadata::analyze(&modules) {
                Ok(table) => {
                    om_pass.fetch_add(1, Ordering::Relaxed);
                    om_object_types.fetch_add(table.len(), Ordering::Relaxed);
                    for meta in table.values() {
                        if meta.ownership.contains(&object_metadata::Ownership::Owned) {
                            om_owned.fetch_add(1, Ordering::Relaxed);
                        }
                        if meta
                            .ownership
                            .contains(&object_metadata::Ownership::Immutable)
                        {
                            om_immutable.fetch_add(1, Ordering::Relaxed);
                        }
                        if meta.ownership.contains(&object_metadata::Ownership::Shared) {
                            om_shared.fetch_add(1, Ordering::Relaxed);
                        }
                        if meta.ownership.contains(&object_metadata::Ownership::Party) {
                            om_party.fetch_add(1, Ordering::Relaxed);
                        }
                        if meta
                            .ownership
                            .contains(&object_metadata::Ownership::Receive)
                        {
                            om_receive.fetch_add(1, Ordering::Relaxed);
                        }
                        if meta.singleton {
                            om_singletons.fetch_add(1, Ordering::Relaxed);
                        }
                        if meta.dynamic_fields {
                            om_dynamic_fields.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(e) => {
                    om_error.fetch_add(1, Ordering::Relaxed);
                    eprintln!("ERROR [object-metadata] {}: {e:#}", pkg.package_id);
                }
            }
        }
    });

    eprintln!();

    if let (Some(path), Some(collector)) = (cli.dump_findings.as_ref(), findings_collector) {
        let findings = collector.into_inner().unwrap();
        let mut buf = String::new();
        for f in &findings {
            buf.push_str(&serde_json::to_string(f)?);
            buf.push('\n');
        }
        fs::write(path, buf)?;
        eprintln!(
            "[permission-check] dumped {} findings to {}",
            findings.len(),
            path.display()
        );
    }

    let mut has_failures = false;

    if run_call_graph_analysis {
        let pass = cg_pass.load(Ordering::Relaxed);
        let fail = cg_fail.load(Ordering::Relaxed);
        let errors = cg_error.load(Ordering::Relaxed);
        eprintln!("[call-graphs] {pass} passed, {fail} failed, {errors} errors");
        if generate {
            eprintln!(
                "[call-graphs] generated bytes: {}",
                cg_generated_bytes.load(Ordering::Relaxed)
            );
        }
        if fail > 0 || errors > 0 {
            has_failures = true;
        }
    }

    if run_dataflow_analysis {
        let pass = df_pass.load(Ordering::Relaxed);
        let errors = df_error.load(Ordering::Relaxed);
        let mods = df_modules.load(Ordering::Relaxed);
        let funcs = df_functions.load(Ordering::Relaxed);
        let funcs_body = df_functions_with_body.load(Ordering::Relaxed);
        let blocks = df_blocks.load(Ordering::Relaxed);
        eprintln!("[dataflow] {pass} passed, {errors} errors");
        eprintln!(
            "[dataflow] analyzed: {mods} modules, {funcs} functions ({funcs_body} with bodies), {blocks} basic blocks"
        );
        if run_taint {
            let t_reports = df_taint_reports.load(Ordering::Relaxed);
            let t_funcs = df_taint_funcs_with_reports.load(Ordering::Relaxed);
            eprintln!("[taint] {t_reports} reports across {t_funcs} functions");
        }
        if errors > 0 {
            has_failures = true;
        }
    }

    if run_entrypoints_analysis {
        let pass = ep_pass.load(Ordering::Relaxed);
        let errors = ep_error.load(Ordering::Relaxed);
        let n_ep = ep_total_entrypoints.load(Ordering::Relaxed);
        let n_mod = ep_total_modules.load(Ordering::Relaxed);
        eprintln!("[entrypoints] {pass} passed, {errors} errors");
        eprintln!("[entrypoints] found: {n_ep} entrypoints across {n_mod} modules");
        if errors > 0 {
            has_failures = true;
        }
    }

    if run_permission_check_analysis {
        let pass = pc_pass.load(Ordering::Relaxed);
        let errors = pc_error.load(Ordering::Relaxed);
        let analyzed = pc_entrypoints_analyzed.load(Ordering::Relaxed);
        let flagged = pc_entrypoints_flagged.load(Ordering::Relaxed);
        let missing = pc_missing_fields.load(Ordering::Relaxed);
        eprintln!("[permission-check] {pass} passed, {errors} errors");
        eprintln!(
            "[permission-check] {analyzed} entrypoints analyzed, {flagged} flagged, {missing} missing-field findings"
        );
        if errors > 0 {
            has_failures = true;
        }
    }

    if run_object_metadata_analysis {
        let pass = om_pass.load(Ordering::Relaxed);
        let errors = om_error.load(Ordering::Relaxed);
        let n_types = om_object_types.load(Ordering::Relaxed);
        let n_owned = om_owned.load(Ordering::Relaxed);
        let n_immutable = om_immutable.load(Ordering::Relaxed);
        let n_shared = om_shared.load(Ordering::Relaxed);
        let n_party = om_party.load(Ordering::Relaxed);
        let n_receive = om_receive.load(Ordering::Relaxed);
        let n_singletons = om_singletons.load(Ordering::Relaxed);
        let n_dyn = om_dynamic_fields.load(Ordering::Relaxed);
        eprintln!("[object-metadata] {pass} passed, {errors} errors");
        eprintln!("[object-metadata] found: {n_types} object types");
        eprintln!(
            "[object-metadata] ownership: {n_owned} owned, {n_immutable} immutable, {n_shared} shared, {n_party} party, {n_receive} receive"
        );
        eprintln!("[object-metadata] {n_singletons} singletons, {n_dyn} with dynamic fields");
        if errors > 0 {
            has_failures = true;
        }
    }

    if has_failures {
        bail!("some analyses had failures or errors (see above)");
    }

    Ok(())
}

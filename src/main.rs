// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use move_binary_format::CompiledModule;
use move_core_types::account_address::AccountAddress;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::time::Duration;
use sui_bytecode_analysis::{
    BytecodeTestRunner, StubGenerator,
    call_graph::{CallGraph, FunctionId},
    corpus,
    dataflow::analyses::{taint, write_set},
    dependency, display, entrypoints, native_models, object_metadata, package_diff,
    permission_objects, sui_rpc,
};
use sui_types::base_types::ObjectID;

#[derive(Parser)]
#[command(name = "sui-bytecode-test")]
#[command(about = "Run Move unit tests against compiled bytecode")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Convert Move bytecode modules to parser-validated Move IR
    MvToMvir {
        /// Input .mv files or directories containing them
        #[arg(required = true, num_args = 1..)]
        input: Vec<PathBuf>,

        /// Output file for one input, or output directory for multiple inputs
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Convert and parse-check inputs without writing output
        #[arg(long)]
        check: bool,
    },

    /// Generate stub source files from bytecode
    GenerateStubs {
        /// Input .mv files or directories containing them
        #[arg(short, long, num_args = 1..)]
        input: Vec<PathBuf>,

        /// Output directory for the stub package
        #[arg(short, long)]
        output: PathBuf,

        /// Package name (defaults to first module's name)
        #[arg(long)]
        name: Option<String>,
    },

    /// Run tests against bytecode
    Test {
        /// Original .mv files or directories (searched recursively)
        #[arg(long, num_args = 1..)]
        bytecode: Vec<PathBuf>,

        /// Path to test package (directory with Move.toml)
        #[arg(long)]
        package: PathBuf,

        /// Filter tests by name (regex)
        #[arg(long)]
        filter: Option<String>,

        /// Number of threads (0 = auto)
        #[arg(long, default_value = "0")]
        threads: usize,

        /// Collect coverage information for later use with `move coverage` subcommands
        #[arg(long)]
        coverage: bool,
    },

    /// Analyze a package and show object metadata, entrypoints, and write-sets
    SummarizePackage {
        /// Path to package directory containing bytecode_modules/
        #[arg(short, long)]
        path: PathBuf,

        /// Show all functions including non-entrypoints
        #[arg(long)]
        all_functions: bool,

        /// Use intraprocedural analysis (default is interprocedural)
        #[arg(long)]
        intraprocedural: bool,

        /// Disable taint analysis (source-sink data flow tracking)
        #[arg(long)]
        no_taint: bool,

        /// Root directory of the sui-packages corpus for dependency resolution.
        /// When provided, transitive dependencies are resolved before analysis.
        #[arg(long)]
        corpus_root: Option<PathBuf>,

        /// Dataset within corpus-root (default: mainnet_most_used).
        /// Only used when --corpus-root is provided.
        #[arg(long, default_value = "mainnet_most_used")]
        dataset: String,
    },

    /// Compare two versions of a package and show what changed
    SummarizeUpgrades {
        /// First (before) package object ID
        #[arg(long)]
        before: ObjectID,

        /// Second (after) package object ID
        #[arg(long)]
        after: ObjectID,

        /// Target Sui network
        #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet)]
        network: CliNetwork,
    },

    /// Find all on-chain versions of a package using Sui beta GraphQL
    PackageVersions {
        /// Package object ID (for example 0x...)
        #[arg(long)]
        package_id: String,

        /// Target Sui network
        #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet)]
        network: CliNetwork,

        /// Number of records per GraphQL page
        #[arg(long, default_value_t = 50)]
        page_size: usize,

        /// Maximum number of records to return (all if omitted)
        #[arg(long)]
        max_results: Option<usize>,
    },
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "unknown panic".to_owned())
}

fn discover_mv_inputs(inputs: &[PathBuf]) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut files = Vec::new();
    for input in inputs {
        if input.is_file() {
            if input.extension().is_some_and(|ext| ext == "mv") {
                let name = input
                    .file_name()
                    .map(PathBuf::from)
                    .context("input file has no name")?;
                files.push((input.clone(), name));
            } else {
                anyhow::bail!("input is not a .mv file: {}", input.display());
            }
        } else if input.is_dir() {
            for entry in walkdir::WalkDir::new(input)
                .follow_links(true)
                .into_iter()
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.file_type().is_file())
                .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "mv"))
            {
                let relative = entry
                    .path()
                    .strip_prefix(input)
                    .context("failed to compute input-relative output path")?;
                files.push((entry.path().to_path_buf(), relative.to_path_buf()));
            }
        } else {
            anyhow::bail!("input does not exist: {}", input.display());
        }
    }
    files.sort();
    files.dedup_by(|a, b| a.0 == b.0);
    if files.is_empty() {
        anyhow::bail!("no .mv files found");
    }
    Ok(files)
}

fn run_mv_to_mvir(inputs: Vec<PathBuf>, output: Option<PathBuf>, check: bool) -> Result<()> {
    let files = discover_mv_inputs(&inputs)?;
    if !check && files.len() > 1 && output.is_none() {
        anyhow::bail!("--output <DIRECTORY> is required for multiple input modules");
    }

    let mut converted = 0usize;
    let mut failures = Vec::new();
    for (path, relative) in &files {
        let result = catch_unwind(AssertUnwindSafe(|| -> Result<String> {
            let bytes = std::fs::read(path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            sui_bytecode_analysis::mv_to_mvir::convert_bytes(
                &bytes,
                &sui_bytecode_analysis::mv_to_mvir::ConvertOptions::default(),
            )
        }))
        .map_err(|payload| anyhow::anyhow!("conversion panicked: {}", panic_message(payload)))
        .and_then(|result| result);

        match result {
            Ok(rendered) => {
                converted += 1;
                if check {
                    continue;
                }
                match &output {
                    None => print!("{rendered}"),
                    Some(output) if files.len() == 1 && output.extension().is_some() => {
                        if let Some(parent) = output.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::write(output, rendered)?;
                    }
                    Some(output) => {
                        let mut destination = output.join(relative);
                        destination.set_extension("mvir");
                        if let Some(parent) = destination.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::write(destination, rendered)?;
                    }
                }
            }
            Err(error) => {
                eprintln!("FAILED {}: {error:#}", path.display());
                failures.push((path.clone(), error));
            }
        }
    }

    eprintln!(
        "Move IR conversion: {} succeeded, {} failed, {} total",
        converted,
        failures.len(),
        files.len()
    );
    if failures.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("{} module(s) failed conversion", failures.len())
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl From<CliNetwork> for sui_rpc::SuiNetwork {
    fn from(value: CliNetwork) -> Self {
        match value {
            CliNetwork::Mainnet => sui_rpc::SuiNetwork::Mainnet,
            CliNetwork::Testnet => sui_rpc::SuiNetwork::Testnet,
            CliNetwork::Devnet => sui_rpc::SuiNetwork::Devnet,
        }
    }
}

/// Try to infer corpus root and dataset from a package path.
///
/// The corpus layout is `{corpus_root}/{dataset}/{prefix}/{pkg_id}/bytecode_modules/`.
/// If `path` matches this convention, returns `(corpus_root, dataset)`.
fn infer_corpus(path: &std::path::Path) -> Option<(PathBuf, String)> {
    // path = .../corpus_root/dataset/0xNN/remaining
    let prefix_dir = path.parent()?; // .../corpus_root/dataset/0xNN
    let prefix_name = prefix_dir.file_name()?.to_str()?;
    if !prefix_name.starts_with("0x") || prefix_name.len() != 4 {
        return None;
    }
    let dataset_dir = prefix_dir.parent()?; // .../corpus_root/dataset
    let dataset = dataset_dir.file_name()?.to_str()?.to_string();
    let corpus_root = dataset_dir.parent()?; // .../corpus_root
    // Sanity check: the dataset dir should exist and contain 0x-prefixed subdirs.
    if !dataset_dir.is_dir() || !corpus_root.is_dir() {
        return None;
    }
    Some((corpus_root.to_path_buf(), dataset))
}

/// Run the SummarizePackage command.
fn run_summarize_package(
    path: PathBuf,
    all_functions: bool,
    interprocedural: bool,
    taint: bool,
    corpus_root: Option<PathBuf>,
    dataset: String,
) -> Result<()> {
    let bytecode_dir = path.join("bytecode_modules");
    if !bytecode_dir.exists() {
        anyhow::bail!("no bytecode_modules/ in {}", path.display());
    }

    // Resolve corpus root: explicit flag, auto-detected from path, or none.
    let corpus_config: Option<(PathBuf, String)> = if let Some(root) = corpus_root {
        Some((root, dataset))
    } else {
        infer_corpus(&path).map(|(root, ds)| {
            eprintln!(
                "Auto-detected corpus: root={}, dataset={}",
                root.display(),
                ds
            );
            (root, ds)
        })
    };

    let modules = if let Some((root, ds)) = corpus_config {
        // Resolve transitive dependencies via the corpus, but always use the
        // user-specified path for the target package modules. The corpus may
        // contain a different version (e.g. the original publication) whose
        // bytecode address matches but lacks functions added in upgrades.
        let corpus = corpus::Corpus::new(root, &ds);
        let pkg_modules = corpus::load_modules(&bytecode_dir)?;
        if pkg_modules.is_empty() {
            anyhow::bail!("no modules found");
        }
        let self_addr = *pkg_modules[0].address_identifier_at(pkg_modules[0].self_handle().address);
        let closure = dependency::transitive_closure(self_addr, &corpus, true)?;
        let mut dep_modules = Vec::new();
        for &addr in &closure.packages {
            if addr == self_addr {
                continue; // Use pkg_modules from the specified path instead
            }
            if let Some(pkg_dir) = corpus.find_package(&addr) {
                let bdir = pkg_dir.join("bytecode_modules");
                dep_modules.extend(corpus::load_modules(&bdir)?);
            }
        }
        let mut all = pkg_modules;
        all.extend(dep_modules);
        all
    } else {
        corpus::load_modules(&bytecode_dir)?
    };
    if modules.is_empty() {
        anyhow::bail!("no modules found");
    }

    // Get object metadata
    let object_meta = object_metadata::analyze(&modules)?;
    if !object_meta.is_empty() {
        println!("=== Object Metadata ===");
        for (obj_id, metadata) in &object_meta {
            let type_name = format!("{}::{}", obj_id.module_id.name, obj_id.type_name);
            println!("{}", type_name);
            let ownerships: Vec<String> =
                metadata.ownership.iter().map(|o| o.to_string()).collect();
            println!("  Ownership: {}", ownerships.join(", "));
            println!("  Singleton: {}", metadata.singleton);
            println!("  Dynamic fields: {}", metadata.dynamic_fields);
        }
        println!();
    }

    // Get permission objects (capabilities and hot potatoes)
    let permissions = permission_objects::analyze(&modules);
    if !permissions.is_empty() {
        println!("=== Permission Objects ===");
        for (type_id, kind) in &permissions {
            println!("{}::{}", type_id.module_id.name, type_id.type_name);
            println!("  Kind: {}", kind);
        }
        println!();
    }

    // Get entrypoints
    let entrypoint_map = entrypoints::analyze(&modules)?;
    let all_entrypoints: std::collections::HashSet<_> = entrypoint_map
        .values()
        .flat_map(|set| set.iter().copied())
        .collect();

    // Build the model for function signatures
    let model = dependency::build_model(&modules);

    // Build stackless bytecode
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
            anyhow::bail!("translator panicked: {msg}");
        }
    };

    // Helper: find a compiled module by both address and name.
    // Using name-only matching is incorrect when multiple framework packages
    // define modules with the same name (e.g. std::address vs sui::address).
    let all_compiled: Vec<&CompiledModule> = modules
        .iter()
        .chain(dependency::framework_modules())
        .collect();
    let find_compiled = |addr: &AccountAddress, module_name: &str| -> Option<&CompiledModule> {
        all_compiled
            .iter()
            .find(|m: &&&CompiledModule| {
                let self_handle = m.self_handle();
                let m_addr = m.address_identifier_at(self_handle.address);
                m_addr == addr && m.self_id().name().as_str() == module_name
            })
            .copied()
    };

    // Build param counts for all functions (needed for both modes).
    // Key by FunctionId (includes address) to avoid collisions across packages.
    let mut param_counts: std::collections::BTreeMap<FunctionId, usize> =
        std::collections::BTreeMap::new();
    for package in &stackless.packages {
        for (module_name, module) in &package.modules {
            let compiled_module = find_compiled(&package.address, module_name.as_str());
            if let Some(compiled_module) = compiled_module {
                for (func_name, func) in &module.functions {
                    if func.basic_blocks.is_empty() {
                        continue;
                    }
                    let (_, num_params) = display::resolve_params(
                        compiled_module,
                        func_name.as_str(),
                        module_name.as_str(),
                    );
                    let module_id = move_binary_format::normalized::ModuleId {
                        address: package.address,
                        name: *module_name,
                    };
                    let func_id: FunctionId = (module_id, *func_name);
                    param_counts.insert(func_id, num_params);
                }
            }
        }
    }

    // Run analysis (interprocedural or per-function).
    let summaries = if interprocedural {
        let call_graph = CallGraph::from_model(&model);
        let native_summaries = native_models::build_native_summaries();
        write_set::analyze_interprocedural(&stackless, &call_graph, &param_counts, native_summaries)
    } else {
        // Intraprocedural: analyze each function independently.
        let mut summaries = std::collections::BTreeMap::new();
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
                    let num_params = param_counts.get(&func_id).copied().unwrap_or(0);
                    let summary = write_set::analyze(func, num_params, module_id, *func_name, None);
                    summaries.insert(func_id, summary);
                }
            }
        }
        summaries
    };

    println!("=== Entrypoints ===");
    for package in &stackless.packages {
        for (module_name, module) in &package.modules {
            for (func_name, func) in &module.functions {
                if func.basic_blocks.is_empty() {
                    continue;
                }

                let is_entrypoint = all_entrypoints.iter().any(|(m, f)| {
                    m.name.as_str() == module_name.as_str() && f.as_str() == func_name.as_str()
                });

                // Include init functions as entrypoints
                let is_init = func_name.as_str() == "init";
                let should_display = all_functions || is_entrypoint || is_init;

                if !should_display {
                    continue;
                }

                let compiled_module = find_compiled(&package.address, module_name.as_str())
                    .unwrap_or_else(|| panic!("compiled module not found for {}", module_name));

                let module_id = move_binary_format::normalized::ModuleId {
                    address: package.address,
                    name: *module_name,
                };
                let func_id = (module_id, *func_name);

                let summary = match summaries.get(&func_id) {
                    Some(s) => s,
                    None => continue,
                };

                // Skip functions with no writes and no ownership flows (unless entrypoint or init)
                if summary.writes.is_empty()
                    && summary.ownership_flows.is_empty()
                    && !is_entrypoint
                    && !is_init
                {
                    continue;
                }

                let formatted = display::format_summary_pretty(
                    summary,
                    module_name.as_str(),
                    func_name.as_str(),
                    compiled_module,
                );

                let status = if all_functions && !is_entrypoint && !is_init {
                    " [not an entrypoint]"
                } else {
                    ""
                };

                // The formatted output starts with the signature line;
                // append the status marker to the first line.
                if status.is_empty() {
                    print!("{}", formatted);
                } else {
                    let mut lines = formatted.lines();
                    if let Some(first) = lines.next() {
                        println!("{}{}", first, status);
                        for line in lines {
                            println!("{}", line);
                        }
                    }
                }
            }
        }
    }

    // ── Taint analysis ─────────────────────────────────────────────
    if taint {
        let mut taint_summaries = if interprocedural {
            let call_graph = CallGraph::from_model(&model);
            taint::analyze_taint_interprocedural(
                &stackless,
                &call_graph,
                &param_counts,
                &all_entrypoints,
            )
        } else {
            let mut taint_summaries = std::collections::BTreeMap::new();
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
                        let num_params = param_counts.get(&func_id).copied().unwrap_or(0);
                        let is_entry =
                            all_entrypoints.contains(&func_id) || func_name.as_str() == "init";
                        let summary =
                            taint::analyze(func, num_params, module_id, *func_name, is_entry, None);
                        taint_summaries.insert(func_id, summary);
                    }
                }
            }
            taint_summaries
        };

        // Enrich source descriptions with parameter type names
        for ((module_id, func_name), summary) in taint_summaries.iter_mut() {
            if let Some(cm) = find_compiled(&module_id.address, module_id.name.as_str()) {
                let (param_types, _) =
                    display::resolve_params(cm, func_name.as_str(), module_id.name.as_str());
                display::enrich_source_descriptions(&mut summary.reports, &param_types);
            }
        }

        // Display taint reports
        let has_reports = taint_summaries.values().any(|s| !s.reports.is_empty());

        if has_reports {
            println!("\n=== Taint Flows ===");
            for ((module_id, func_name), summary) in &taint_summaries {
                if summary.reports.is_empty() {
                    continue;
                }
                println!("\n{}::{}:", module_id.name.as_str(), func_name.as_str());
                for report in &summary.reports {
                    println!("  {}", display::format_taint_report_pretty(report));
                }
            }
        } else {
            println!("\n=== Taint Flows ===");
            println!("  (no taint flows detected)");
        }

        // Display full taint summaries (return taint + taint trie)
        let has_summaries = taint_summaries
            .values()
            .any(|s| !s.return_taint.is_empty() || !s.taint.is_empty());
        if has_summaries {
            println!("\n=== Taint Summaries ===");
            for ((module_id, func_name), summary) in &taint_summaries {
                let has_return_taint = summary.return_taint.iter().any(|t| !t.is_empty());
                let has_taint_paths = !summary.taint.is_empty();
                if !has_return_taint && !has_taint_paths {
                    continue;
                }
                println!("\n{}::{}:", module_id.name.as_str(), func_name.as_str());
                print!("{}", summary);
            }
        }
    }

    Ok(())
}

fn run_summarize_upgrades(before: ObjectID, after: ObjectID, network: CliNetwork) -> Result<()> {
    let before_str = before.to_string();
    let after_str = after.to_string();

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;
    let sui_network: sui_rpc::SuiNetwork = network.into();

    // Check lineage: fetch all versions and verify both packages appear.
    println!("Checking package lineage...");
    let versions =
        sui_rpc::fetch_all_package_versions(&client, sui_network, &before_str, 50, None)?;

    let before_found = versions.iter().any(|v| v.address == before_str);
    let after_found = versions.iter().any(|v| v.address == after_str);

    if !before_found || !after_found {
        anyhow::bail!(
            "packages {before} and {after} do not appear to be \
             part of the same upgrade lineage"
        );
    }

    // Verify version ordering: before must be an older version than after.
    let before_version = versions
        .iter()
        .find(|v| v.address == before_str)
        .and_then(|v| v.version);
    let after_version = versions
        .iter()
        .find(|v| v.address == after_str)
        .and_then(|v| v.version);

    match (before_version, after_version) {
        (Some(bv), Some(av)) if bv >= av => {
            anyhow::bail!(
                "before package {before} (version {bv}) is not older than \
                 after package {after} (version {av}); swap the arguments"
            );
        }
        (Some(bv), Some(av)) => {
            println!(
                "Confirmed: both packages are in the same lineage \
                 ({} versions found, comparing v{bv} -> v{av})",
                versions.len()
            );
        }
        _ => {
            println!(
                "Confirmed: both packages are in the same lineage ({} versions found)",
                versions.len()
            );
        }
    }

    // Fetch bytecode modules for both packages.
    println!("Fetching before package ({before})...");
    let before_modules = sui_rpc::fetch_package_modules(&client, sui_network, &before_str)?;
    println!(
        "  {} modules: {}",
        before_modules.len(),
        before_modules
            .iter()
            .map(|m| m.self_id().name().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    println!("Fetching after package ({after})...");
    let after_modules = sui_rpc::fetch_package_modules(&client, sui_network, &after_str)?;
    println!(
        "  {} modules: {}",
        after_modules.len(),
        after_modules
            .iter()
            .map(|m| m.self_id().name().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    // Run the diff.
    println!("\nComputing diff...\n");
    let diff = package_diff::diff_packages(&before_modules, &after_modules)?;
    diff.display();

    Ok(())
}

fn run_package_versions(
    package_id: String,
    network: CliNetwork,
    page_size: usize,
    max_results: Option<usize>,
) -> Result<()> {
    if page_size == 0 {
        anyhow::bail!("page-size must be greater than 0");
    }

    let canonical_package_id = AccountAddress::from_hex_literal(&package_id)
        .map(|addr| format!("{addr:#x}"))
        .map_err(|e| anyhow::anyhow!("invalid package ID '{}': {e}", package_id))?;

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    let versions = sui_rpc::fetch_all_package_versions(
        &client,
        network.into(),
        &canonical_package_id,
        page_size,
        max_results,
    )?;

    if versions.is_empty() {
        println!("No package versions found for {canonical_package_id}");
        return Ok(());
    }

    println!(
        "Found {} package versions for {canonical_package_id}",
        versions.len()
    );
    println!(
        "{:<66} {:<10} {:<44} {}",
        "package_id", "version", "digest", "previous_tx"
    );
    for row in versions {
        println!(
            "{:<66} {:<10} {:<44} {}",
            row.address,
            row.version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            row.digest.unwrap_or_else(|| "-".to_string()),
            row.previous_transaction_digest
                .unwrap_or_else(|| "-".to_string())
        );
    }

    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::MvToMvir {
            input,
            output,
            check,
        } => run_mv_to_mvir(input, output, check),
        Commands::GenerateStubs {
            input,
            output,
            name,
        } => {
            let generator = StubGenerator::from_paths(&input)?;
            let generator = if let Some(name) = name {
                generator.with_package_name(name)
            } else {
                generator
            };
            generator.generate(&output)?;
            println!("Generated stub package at: {}", output.display());
            Ok(())
        }
        Commands::Test {
            bytecode,
            package,
            filter,
            threads,
            coverage,
        } => {
            let runner = BytecodeTestRunner::new(&bytecode, package)?;
            let diagnostics = runner.run(filter.as_deref(), threads, coverage)?;
            if diagnostics.all_passed {
                Ok(())
            } else {
                std::process::exit(1)
            }
        }
        Commands::SummarizePackage {
            path,
            all_functions,
            intraprocedural,
            no_taint,
            corpus_root,
            dataset,
        } => run_summarize_package(
            path,
            all_functions,
            !intraprocedural,
            !no_taint,
            corpus_root,
            dataset,
        ),
        Commands::SummarizeUpgrades {
            before,
            after,
            network,
        } => run_summarize_upgrades(before, after, network),
        Commands::PackageVersions {
            package_id,
            network,
            page_size,
            max_results,
        } => run_package_versions(package_id, network, page_size, max_results),
    }
}

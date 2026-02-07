// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Runs liveness and reaching-definitions analyses on all functions in mainnet
//! packages, validating that both analyses terminate and produce results for
//! every function.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use move_binary_format::CompiledModule;
use move_model_2::model::ModelConfig;
use rayon::prelude::*;
use sui_bytecode_analysis::dataflow::analyses::{liveness, reaching_defs};

#[derive(Parser)]
#[command(name = "run-dataflow-analyses")]
#[command(about = "Run liveness and reaching-definitions analyses on mainnet packages")]
struct Cli {
    /// Path to the dataset directory containing prefix subdirs (0x00..0xff).
    #[arg(
        long,
        default_value = "/Users/shb/sui-packages/packages/mainnet_most_used"
    )]
    dataset_path: PathBuf,

    /// Process only packages whose ID starts with this prefix (e.g., "0x00").
    #[arg(long)]
    filter: Option<String>,
}

// ── Package discovery (same as validate-call-graphs) ────────────────────────

struct PackageDir {
    package_id: String,
    path: PathBuf,
}

fn discover_packages(dataset_path: &Path, filter: Option<&str>) -> Result<Vec<PackageDir>> {
    let mut packages = Vec::new();

    let mut prefix_dirs: Vec<_> = fs::read_dir(dataset_path)
        .with_context(|| format!("cannot read dataset dir: {}", dataset_path.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .collect();
    prefix_dirs.sort_by_key(|e| e.file_name());

    for prefix_entry in prefix_dirs {
        let prefix_name = prefix_entry.file_name();
        let prefix_str = prefix_name.to_string_lossy();

        let mut pkg_dirs: Vec<_> = fs::read_dir(prefix_entry.path())
            .with_context(|| {
                format!("cannot read prefix dir: {}", prefix_entry.path().display())
            })?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .collect();
        pkg_dirs.sort_by_key(|e| e.file_name());

        for pkg_entry in pkg_dirs {
            let dir_name = pkg_entry.file_name();
            let dir_str = dir_name.to_string_lossy();

            let prefix_hex = prefix_str.strip_prefix("0x").unwrap_or(&prefix_str);
            let package_id = format!("0x{prefix_hex}{dir_str}");

            if let Some(ref f) = filter {
                if !package_id.starts_with(f) {
                    continue;
                }
            }

            packages.push(PackageDir {
                package_id,
                path: pkg_entry.path(),
            });
        }
    }

    Ok(packages)
}

// ── Bytecode loading ────────────────────────────────────────────────────────

fn load_modules(bytecode_dir: &Path) -> Result<Vec<CompiledModule>> {
    let mut entries: Vec<_> = fs::read_dir(bytecode_dir)
        .with_context(|| format!("cannot read bytecode dir: {}", bytecode_dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .map(|ext| ext == "mv")
                .unwrap_or(false)
        })
        .collect();
    entries.sort_by_key(|e| e.file_name());

    let mut modules = Vec::new();
    for entry in entries {
        let bytes = fs::read(entry.path())
            .with_context(|| format!("cannot read module: {}", entry.path().display()))?;
        let module = CompiledModule::deserialize_with_defaults(&bytes)
            .with_context(|| format!("cannot deserialize: {}", entry.path().display()))?;
        modules.push(module);
    }
    Ok(modules)
}

// ── Analysis ────────────────────────────────────────────────────────────────

struct PackageStats {
    modules: usize,
    functions: usize,
    functions_with_body: usize,
    total_blocks: usize,
}

fn analyze_package(modules: Vec<CompiledModule>) -> Result<PackageStats> {
    let address_map = BTreeMap::new();
    let config = ModelConfig {
        allow_missing_dependencies: true,
    };
    let model =
        move_model_2::compiled_model::Model::from_compiled_with_config(config, &address_map, modules);

    // The upstream translator can panic on some bytecode patterns (e.g. vector
    // type mismatches).  Catch panics so we can report them as errors instead
    // of crashing the whole run.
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

    let mut stats = PackageStats {
        modules: 0,
        functions: 0,
        functions_with_body: 0,
        total_blocks: 0,
    };

    for package in &stackless.packages {
        for (_module_name, module) in &package.modules {
            stats.modules += 1;
            for (_func_name, func) in &module.functions {
                stats.functions += 1;

                // Skip functions with no basic blocks (native/empty).
                if func.basic_blocks.is_empty() {
                    continue;
                }
                stats.functions_with_body += 1;
                stats.total_blocks += func.basic_blocks.len();

                // Run liveness (backward).
                let _liveness_result = liveness::analyze(func);

                // Run reaching definitions (forward).
                let num_locals = reaching_defs::count_locals(func);
                let _reaching_result = reaching_defs::analyze(func, num_locals);
            }
        }
    }

    Ok(stats)
}

// ── Main ────────────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let cli = Cli::parse();

    if !cli.dataset_path.exists() {
        bail!(
            "dataset path does not exist: {}\nDownload the mainnet packages dataset first.",
            cli.dataset_path.display()
        );
    }

    let packages = discover_packages(&cli.dataset_path, cli.filter.as_deref())?;
    if packages.is_empty() {
        bail!("no packages found in {}", cli.dataset_path.display());
    }

    eprintln!("Processing {} packages...", packages.len());

    let pass_count = AtomicUsize::new(0);
    let error_count = AtomicUsize::new(0);
    let total_modules = AtomicUsize::new(0);
    let total_functions = AtomicUsize::new(0);
    let total_functions_with_body = AtomicUsize::new(0);
    let total_blocks = AtomicUsize::new(0);

    packages.par_iter().for_each(|pkg| {
        let bytecode_dir = pkg.path.join("bytecode_modules");
        if !bytecode_dir.exists() {
            return;
        }

        let result = (|| -> Result<PackageStats> {
            let modules = load_modules(&bytecode_dir)?;
            if modules.is_empty() {
                return Ok(PackageStats {
                    modules: 0,
                    functions: 0,
                    functions_with_body: 0,
                    total_blocks: 0,
                });
            }
            analyze_package(modules)
        })();

        match result {
            Ok(stats) => {
                pass_count.fetch_add(1, Ordering::Relaxed);
                total_modules.fetch_add(stats.modules, Ordering::Relaxed);
                total_functions.fetch_add(stats.functions, Ordering::Relaxed);
                total_functions_with_body
                    .fetch_add(stats.functions_with_body, Ordering::Relaxed);
                total_blocks.fetch_add(stats.total_blocks, Ordering::Relaxed);
            }
            Err(e) => {
                error_count.fetch_add(1, Ordering::Relaxed);
                eprintln!("ERROR {}: {e:#}", pkg.package_id);
            }
        }
    });

    let pass = pass_count.load(Ordering::Relaxed);
    let errors = error_count.load(Ordering::Relaxed);
    let mods = total_modules.load(Ordering::Relaxed);
    let funcs = total_functions.load(Ordering::Relaxed);
    let funcs_body = total_functions_with_body.load(Ordering::Relaxed);
    let blocks = total_blocks.load(Ordering::Relaxed);

    eprintln!();
    eprintln!("Results: {pass} passed, {errors} errors (total: {} packages)", packages.len());
    eprintln!(
        "Analyzed: {mods} modules, {funcs} functions ({funcs_body} with bodies), {blocks} basic blocks"
    );

    if errors > 0 {
        bail!("{errors} errors");
    }

    Ok(())
}

// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use clap::{Parser, Subcommand};
use move_model_2::{compiled_model::Model, model::ModelConfig};
use std::collections::BTreeMap;
use std::path::PathBuf;
use sui_bytecode_analysis::{BytecodeTestRunner, StubGenerator, corpus, object_metadata, entrypoints, dataflow::analyses::write_set};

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

        /// Show only entrypoints (skip non-entrypoint functions)
        #[arg(long)]
        entrypoints_only: bool,
    },
}

/// Run the SummarizePackage command.
fn run_summarize_package(path: PathBuf, entrypoints_only: bool) -> Result<()> {
    let bytecode_dir = path.join("bytecode_modules");
    if !bytecode_dir.exists() {
        anyhow::bail!("no bytecode_modules/ in {}", path.display());
    }

    let modules = corpus::load_modules(&bytecode_dir)?;
    if modules.is_empty() {
        anyhow::bail!("no modules found");
    }

    // Build param counts from compiled modules
    let mut param_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for module in &modules {
        let self_id = module.self_id();
        let module_name = self_id.name().to_string();
        for func_def in module.function_defs() {
            let handle = module.function_handle_at(func_def.function);
            let func_name = module.identifier_at(handle.name).to_string();
            let sig = module.signature_at(handle.parameters);
            param_counts.insert((module_name.clone(), func_name), sig.0.len());
        }
    }

    // Get object metadata
    let object_meta = object_metadata::analyze(&modules)?;
    if !object_meta.is_empty() {
        println!("=== Object Metadata ===");
        for (obj_id, metadata) in &object_meta {
            println!("{}", obj_id);
            print!("  Ownership: [");
            let ownerships: Vec<String> = metadata.ownership.iter().map(|o| o.to_string()).collect();
            println!("{}", ownerships.join(", "));
            println!("  Singleton: {}", metadata.singleton);
            println!("  Dynamic fields: {}", metadata.dynamic_fields);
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
    let address_map = BTreeMap::new();
    let config = ModelConfig {
        allow_missing_dependencies: true,
    };
    let model = Model::from_compiled_with_config(config, &address_map, modules.to_vec());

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

                if entrypoints_only && !is_entrypoint {
                    continue;
                }

                let num_params = param_counts
                    .get(&(module_name.to_string(), func_name.to_string()))
                    .copied()
                    .unwrap_or(0);

                let summary = write_set::analyze(func, num_params);

                // Skip functions with no writes and no ownership flows (unless entrypoint)
                if summary.writes.is_empty() && summary.ownership_flows.is_empty() && !is_entrypoint {
                    continue;
                }

                let status = if is_entrypoint { "" } else { "  [not an entrypoint]" };
                println!("{}::{}  ({} params){}", module_name, func_name, num_params, status);

                if !summary.writes.is_empty() {
                    println!("  writes:");
                    for (path, _) in summary.writes.iter_paths() {
                        println!("    {}", path);
                    }
                }

                for (ownership, trie) in &summary.ownership_flows {
                    if !trie.is_empty() {
                        println!("  {}:", ownership);
                        for (path, _) in trie.iter_paths() {
                            println!("    {}", path);
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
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
            entrypoints_only,
        } => run_summarize_package(path, entrypoints_only),
    }
}

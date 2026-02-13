// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use move_core_types::account_address::AccountAddress;
use move_model_2::{compiled_model::Model, model::ModelConfig};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;
use sui_bytecode_analysis::{
    BytecodeTestRunner, StubGenerator, corpus, dataflow::analyses::write_set, display, entrypoints,
    graphql, object_metadata,
};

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

        /// Show all functions including non-entrypoints
        #[arg(long)]
        all_functions: bool,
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

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl From<CliNetwork> for graphql::SuiNetwork {
    fn from(value: CliNetwork) -> Self {
        match value {
            CliNetwork::Mainnet => graphql::SuiNetwork::Mainnet,
            CliNetwork::Testnet => graphql::SuiNetwork::Testnet,
            CliNetwork::Devnet => graphql::SuiNetwork::Devnet,
        }
    }
}

/// Run the SummarizePackage command.
fn run_summarize_package(path: PathBuf, all_functions: bool) -> Result<()> {
    let bytecode_dir = path.join("bytecode_modules");
    if !bytecode_dir.exists() {
        anyhow::bail!("no bytecode_modules/ in {}", path.display());
    }

    let modules = corpus::load_modules(&bytecode_dir)?;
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

                // Include init functions as entrypoints
                let is_init = func_name.as_str() == "init";
                let should_display = all_functions || is_entrypoint || is_init;

                if !should_display {
                    continue;
                }

                let compiled_module = modules
                    .iter()
                    .find(|m| m.self_id().name().as_str() == module_name.as_str());

                let (_, num_params) = display::resolve_params(
                    compiled_module,
                    func_name.as_str(),
                    module_name.as_str(),
                );

                let module_id = move_binary_format::normalized::ModuleId {
                    address: package.address,
                    name: *module_name,
                };
                let summary = write_set::analyze(func, num_params, module_id, *func_name);

                // Skip functions with no writes and no ownership flows (unless entrypoint or init)
                if summary.writes.is_empty()
                    && summary.ownership_flows.is_empty()
                    && !is_entrypoint
                    && !is_init
                {
                    continue;
                }

                let formatted = display::format_summary_pretty(
                    &summary,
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

    let versions = graphql::fetch_all_package_versions(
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
        } => run_summarize_package(path, all_functions),
        Commands::PackageVersions {
            package_id,
            network,
            page_size,
            max_results,
        } => run_package_versions(package_id, network, page_size, max_results),
    }
}

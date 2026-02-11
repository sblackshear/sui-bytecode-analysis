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
    BytecodeTestRunner, StubGenerator, corpus, dataflow::analyses::write_set, entrypoints, graphql,
    object_metadata,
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

/// Format a SignatureToken for display
fn format_signature_token(
    token: &move_binary_format::file_format::SignatureToken,
    module: &move_binary_format::CompiledModule,
    current_module: &str,
) -> String {
    use move_binary_format::file_format::SignatureToken as ST;

    match token {
        ST::Bool => "bool".to_string(),
        ST::U8 => "u8".to_string(),
        ST::U16 => "u16".to_string(),
        ST::U32 => "u32".to_string(),
        ST::U64 => "u64".to_string(),
        ST::U128 => "u128".to_string(),
        ST::U256 => "u256".to_string(),
        ST::Address => "address".to_string(),
        ST::Signer => "signer".to_string(),
        ST::Vector(inner) => {
            format!(
                "vector<{}>",
                format_signature_token(inner, module, current_module)
            )
        }
        ST::Reference(ref_) => {
            format!("&{}", format_signature_token(ref_, module, current_module))
        }
        ST::MutableReference(ref_) => {
            format!(
                "&mut {}",
                format_signature_token(ref_, module, current_module)
            )
        }
        ST::TypeParameter(idx) => format!("T{}", idx),
        ST::Datatype(datatype_idx) => {
            // Resolve datatype to module::typename
            let datatype_handle = module.datatype_handle_at(*datatype_idx);
            let module_handle = module.module_handle_at(datatype_handle.module);

            // Check if this is a type from the current module
            if module_handle == module.self_handle() {
                module.identifier_at(datatype_handle.name).to_string()
            } else {
                let module_name = module.identifier_at(module_handle.name);
                let datatype_name = module.identifier_at(datatype_handle.name);
                format!("{}::{}", module_name, datatype_name)
            }
        }
        ST::DatatypeInstantiation(inst) => {
            // DatatypeInstantiation is a Box<(DatatypeHandleIndex, Vec<SignatureToken>)>
            let (datatype_idx, type_args) = &**inst;
            let datatype_handle = module.datatype_handle_at(*datatype_idx);
            let module_handle = module.module_handle_at(datatype_handle.module);

            let base_name = if module_handle == module.self_handle() {
                module.identifier_at(datatype_handle.name).to_string()
            } else {
                let module_name = module.identifier_at(module_handle.name);
                let datatype_name = module.identifier_at(datatype_handle.name);
                format!("{}::{}", module_name, datatype_name)
            };

            let formatted_args: Vec<String> = type_args
                .iter()
                .map(|ty| format_signature_token(ty, module, current_module))
                .collect();

            format!("{}<{}>", base_name, formatted_args.join(", "))
        }
    }
}

/// Format a normalized::Type for display.
/// Strips module prefix if from current module, handles generics and primitives.
fn format_type_for_display(
    ty: &move_binary_format::normalized::Type<move_symbol_pool::Symbol>,
    current_module: &str,
) -> String {
    use move_binary_format::normalized::Type as NT;

    match ty {
        NT::Bool => "bool".to_string(),
        NT::U8 => "u8".to_string(),
        NT::U16 => "u16".to_string(),
        NT::U32 => "u32".to_string(),
        NT::U64 => "u64".to_string(),
        NT::U128 => "u128".to_string(),
        NT::U256 => "u256".to_string(),
        NT::Address => "address".to_string(),
        NT::Signer => "signer".to_string(),
        NT::Vector(inner) => {
            format!("vector<{}>", format_type_for_display(inner, current_module))
        }
        NT::Reference(_, inner) => {
            format!("&{}", format_type_for_display(inner, current_module))
        }
        NT::Datatype(dt) => {
            let module_name = dt.module.name.as_str();
            let type_name = dt.name.as_str();

            let base = if module_name == current_module {
                type_name.to_string()
            } else {
                format!("{}::{}", module_name, type_name)
            };

            if dt.type_arguments.is_empty() {
                base
            } else {
                let args_str = dt
                    .type_arguments
                    .iter()
                    .map(|arg| format_type_for_display(arg, current_module))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{}<{}>", base, args_str)
            }
        }
        NT::TypeParameter(idx) => format!("T{}", idx),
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

                // Get function parameters from normalized module
                let compiled_module = modules
                    .iter()
                    .find(|m| m.self_id().name().as_str() == module_name.as_str());

                let (param_types, num_params) = if let Some(mod_) = compiled_module {
                    let params = mod_
                        .function_defs()
                        .iter()
                        .find_map(|func_def| {
                            let handle = mod_.function_handle_at(func_def.function);
                            if mod_.identifier_at(handle.name).as_str() == func_name.as_str() {
                                let sig = mod_.signature_at(handle.parameters);
                                let types: Vec<String> = sig
                                    .0
                                    .iter()
                                    .map(|token| {
                                        format_signature_token(token, mod_, module_name.as_str())
                                    })
                                    .collect();
                                Some((types, sig.0.len()))
                            } else {
                                None
                            }
                        })
                        .unwrap_or_else(|| (Vec::new(), 0));
                    params
                } else {
                    (Vec::new(), 0)
                };

                let summary = write_set::analyze(func, num_params);

                // Skip functions with no writes and no ownership flows (unless entrypoint or init)
                if summary.writes.is_empty()
                    && summary.ownership_flows.is_empty()
                    && !is_entrypoint
                    && !is_init
                {
                    continue;
                }

                // Format function signature with actual types
                let sig = if !param_types.is_empty() {
                    let params = param_types
                        .iter()
                        .enumerate()
                        .map(|(i, ty)| format!("p{}: {}", i, ty))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{}::{}({})", module_name, func_name, params)
                } else {
                    format!("{}::{}", module_name, func_name)
                };

                let status = if all_functions && !is_entrypoint && !is_init {
                    " [not an entrypoint]"
                } else {
                    ""
                };
                println!("{}{}", sig, status);

                // Create a mapping function to replace Formal(N) with pN
                let format_path = |path_str: &str| -> String {
                    let mut result = path_str.to_string();
                    // Replace Formal(N) with pN
                    for i in 0..num_params {
                        result = result.replace(&format!("Formal({})", i), &format!("p{}", i));
                    }
                    // Convert / to .
                    result.replace("/", ".")
                };

                // Filter writes: only show those rooted in formals
                let all_writes = summary.writes.iter_paths();
                let formal_writes: Vec<_> = all_writes
                    .into_iter()
                    .filter(|(path, _)| {
                        let path_str = format!("{}", path);
                        path_str.starts_with("Formal(")
                    })
                    .collect();

                if !formal_writes.is_empty() {
                    println!("  writes:");
                    for (path, _) in formal_writes {
                        let path_str = format!("{}", path);
                        let formatted = format_path(&path_str);
                        println!("    {}", formatted);
                    }
                }

                for (ownership, set) in &summary.ownership_flows {
                    if set.is_empty() {
                        continue;
                    }

                    println!("  {}:", ownership);
                    for (path, ty) in set.iter() {
                        let path_str = format!("{}", path);

                        // Extract root and remainder
                        let (root, remainder) = if let Some(slash_pos) = path_str.find('/') {
                            (&path_str[..slash_pos], &path_str[slash_pos..])
                        } else {
                            (path_str.as_str(), "")
                        };

                        // Format the type for display
                        let type_display = format_type_for_display(ty, module_name.as_str());

                        // Determine origin note
                        let origin_note = if root.starts_with("Formal(") {
                            // Extract formal index for formal origins
                            if let Some(idx_str) = root
                                .strip_prefix("Formal(")
                                .and_then(|s| s.split(')').next())
                            {
                                if let Ok(idx) = idx_str.parse::<usize>() {
                                    format!(" (from formal p{})", idx)
                                } else {
                                    String::new()
                                }
                            } else {
                                String::new()
                            }
                        } else if root.starts_with("Pack") {
                            " (created)".to_string()
                        } else if root.starts_with("CallReturn") {
                            " (returned)".to_string()
                        } else {
                            String::new()
                        };

                        // Format the remainder
                        let formatted_remainder = if !remainder.is_empty() {
                            let mut result = remainder.to_string();
                            // Convert / to .
                            result = result.replace("/", ".");
                            result
                        } else {
                            String::new()
                        };

                        println!("    {}{}{}", type_display, formatted_remainder, origin_note);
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

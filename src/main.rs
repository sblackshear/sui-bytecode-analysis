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

        /// Show all functions including non-entrypoints
        #[arg(long)]
        all_functions: bool,
    },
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
            format!("vector<{}>", format_signature_token(inner, module, current_module))
        }
        ST::Reference(ref_) => {
            format!("&{}", format_signature_token(ref_, module, current_module))
        }
        ST::MutableReference(ref_) => {
            format!("&mut {}", format_signature_token(ref_, module, current_module))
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
            let ownerships: Vec<String> = metadata.ownership.iter().map(|o| o.to_string()).collect();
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
                let compiled_module = modules.iter().find(|m| {
                    m.self_id().name().as_str() == module_name.as_str()
                });

                let (param_types, num_params) = if let Some(mod_) = compiled_module {
                    let params = mod_.function_defs()
                        .iter()
                        .find_map(|func_def| {
                            let handle = mod_.function_handle_at(func_def.function);
                            if mod_.identifier_at(handle.name).as_str() == func_name.as_str() {
                                let sig = mod_.signature_at(handle.parameters);
                                let types: Vec<String> = sig.0.iter()
                                    .map(|token| format_signature_token(token, mod_, module_name.as_str()))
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
                if summary.writes.is_empty() && summary.ownership_flows.is_empty() && !is_entrypoint && !is_init {
                    continue;
                }

                // Format function signature with actual types
                let sig = if !param_types.is_empty() {
                    let params = param_types.iter()
                        .enumerate()
                        .map(|(i, ty)| format!("p{}: {}", i, ty))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{}::{}({})", module_name, func_name, params)
                } else {
                    format!("{}::{}", module_name, func_name)
                };

                let status = if all_functions && !is_entrypoint && !is_init { " [not an entrypoint]" } else { "" };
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

                for (ownership, trie) in &summary.ownership_flows {
                    if trie.is_empty() {
                        continue;
                    }

                    println!("  {}:", ownership);
                    for (path, _) in trie.iter_paths() {
                        let path_str = format!("{}", path);

                        // Extract root and remainder
                        let (root, remainder) = if let Some(slash_pos) = path_str.find('/') {
                            (&path_str[..slash_pos], &path_str[slash_pos..])
                        } else {
                            (path_str.as_str(), "")
                        };

                        // Determine display type and origin note
                        let (type_display, origin_note) = if root.starts_with("Formal(") {
                            // Extract formal index
                            if let Some(idx_str) = root.strip_prefix("Formal(").and_then(|s| s.split(')').next()) {
                                if let Ok(idx) = idx_str.parse::<usize>() {
                                    let type_str = if idx < param_types.len() {
                                        // Remove reference prefixes for cleaner display
                                        let ty = &param_types[idx];
                                        if ty.starts_with("&mut ") {
                                            ty[5..].to_string()
                                        } else if ty.starts_with("&") {
                                            ty[1..].to_string()
                                        } else {
                                            ty.clone()
                                        }
                                    } else {
                                        format!("p{}", idx)
                                    };
                                    (type_str, format!(" (from formal p{})", idx))
                                } else {
                                    (root.to_string(), String::new())
                                }
                            } else {
                                (root.to_string(), String::new())
                            }
                        } else if root.starts_with("Pack") {
                            (root.to_string(), " (created)".to_string())
                        } else if root.starts_with("CallReturn") {
                            (root.to_string(), " (returned)".to_string())
                        } else {
                            (root.to_string(), String::new())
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
    }
}

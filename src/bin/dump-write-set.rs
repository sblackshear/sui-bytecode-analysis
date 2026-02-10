// Quick dump tool: pretty-print write-set analysis for a single package.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Parser;
use move_model_2::{compiled_model::Model, model::ModelConfig};
use sui_bytecode_analysis::{
    corpus::load_modules,
    dataflow::analyses::write_set,
};

#[derive(Parser)]
#[command(name = "dump-write-set")]
struct Cli {
    /// Path to a package directory containing `bytecode_modules/`.
    path: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let bytecode_dir = cli.path.join("bytecode_modules");
    if !bytecode_dir.exists() {
        bail!("no bytecode_modules/ in {}", cli.path.display());
    }

    let modules = load_modules(&bytecode_dir)?;
    if modules.is_empty() {
        bail!("no modules found");
    }

    // Build param counts from compiled modules.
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

    let address_map = BTreeMap::new();
    let config = ModelConfig {
        allow_missing_dependencies: true,
    };
    let model = Model::from_compiled_with_config(config, &address_map, modules.to_vec());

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

    for package in &stackless.packages {
        for (module_name, module) in &package.modules {
            for (func_name, func) in &module.functions {
                if func.basic_blocks.is_empty() {
                    continue;
                }
                let num_params = param_counts
                    .get(&(module_name.to_string(), func_name.to_string()))
                    .copied()
                    .unwrap_or(0);
                let summary = write_set::analyze(func, num_params);

                // Skip functions with no writes and no ownership flows.
                if summary.writes.is_empty() && summary.ownership_flows.is_empty() {
                    continue;
                }

                println!("{}::{}  ({} params)", module_name, func_name, num_params);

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
                println!();
            }
        }
    }

    Ok(())
}

use anyhow::{Context, Result};
use clap::Parser;
use move_binary_format::file_format::{Bytecode, CompiledModule, SignatureToken};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Parser)]
#[command(about = "Analyze bytecode modules to find functions with UpgradeCap parameters that don't call sui::package functions")]
struct Args {
    #[arg(
        long,
        default_value = "/Users/shb/sui-packages/packages/mainnet_most_used"
    )]
    corpus_root: PathBuf,

    #[arg(long, default_value = "upgradecap_no_package_calls.csv")]
    output: PathBuf,

    #[arg(long)]
    verbose: bool,
}

#[derive(Debug)]
struct FunctionResult {
    package_id: String,
    module_name: String,
    function_name: String,
    signature: String,
}

#[derive(Debug, Default)]
struct Statistics {
    packages_processed: usize,
    modules_analyzed: usize,
    functions_analyzed: usize,
    functions_with_upgradecap: usize,
    functions_no_package_calls: usize,
    errors: usize,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if args.verbose {
        println!("Starting analysis...");
        println!("Corpus root: {}", args.corpus_root.display());
        println!("Output file: {}", args.output.display());
    }

    let mut stats = Statistics::default();
    let packages = discover_packages(&args.corpus_root, args.verbose)?;

    if args.verbose {
        println!("Found {} packages", packages.len());
    }

    let mut results = Vec::new();

    for (idx, package_path) in packages.iter().enumerate() {
        if args.verbose && (idx + 1) % 100 == 0 {
            println!("Processed {}/{} packages...", idx + 1, packages.len());
        }

        match analyze_package(package_path, &mut stats, args.verbose) {
            Ok(mut package_results) => results.append(&mut package_results),
            Err(e) => {
                if args.verbose {
                    eprintln!("Error analyzing package {}: {}", package_path.display(), e);
                }
                stats.errors += 1;
            }
        }
    }

    write_csv(&args.output, &results)?;

    if args.verbose {
        println!("\n=== Analysis Complete ===");
        println!("Packages processed: {}", stats.packages_processed);
        println!("Modules analyzed: {}", stats.modules_analyzed);
        println!("Functions analyzed: {}", stats.functions_analyzed);
        println!(
            "Functions with UpgradeCap parameters: {}",
            stats.functions_with_upgradecap
        );
        println!(
            "Functions NOT calling sui::package: {} ({:.2}%)",
            stats.functions_no_package_calls,
            if stats.functions_with_upgradecap > 0 {
                (stats.functions_no_package_calls as f64 / stats.functions_with_upgradecap as f64)
                    * 100.0
            } else {
                0.0
            }
        );
        println!("Errors: {}", stats.errors);
        println!("Results written to: {}", args.output.display());
    }

    Ok(())
}

fn discover_packages(corpus_root: &Path, verbose: bool) -> Result<Vec<PathBuf>> {
    let mut packages = Vec::new();

    for entry in WalkDir::new(corpus_root)
        .follow_links(true)
        .max_depth(2)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.is_dir() && path.join("bytecode_modules").exists() {
            packages.push(path.to_path_buf());
        }
    }

    if verbose {
        println!("Discovered {} package directories", packages.len());
    }

    Ok(packages)
}

fn analyze_package(
    package_path: &Path,
    stats: &mut Statistics,
    verbose: bool,
) -> Result<Vec<FunctionResult>> {
    stats.packages_processed += 1;

    let package_id = extract_package_id(package_path)?;

    let bytecode_dir = package_path.join("bytecode_modules");
    if !bytecode_dir.exists() {
        return Ok(Vec::new());
    }

    let mut results = Vec::new();

    for entry in fs::read_dir(&bytecode_dir)? {
        let entry = entry?;
        let path = entry.path();

        if path.extension().and_then(|s| s.to_str()) == Some("mv") {
            stats.modules_analyzed += 1;

            match analyze_module(&path, &package_id, stats) {
                Ok(mut module_results) => {
                    results.append(&mut module_results);
                }
                Err(e) => {
                    if verbose {
                        eprintln!("Error analyzing module {}: {}", path.display(), e);
                    }
                    stats.errors += 1;
                }
            }
        }
    }

    Ok(results)
}

fn extract_package_id(package_path: &Path) -> Result<String> {
    let metadata_path = package_path.join("metadata.json");
    if metadata_path.exists() {
        let content = fs::read_to_string(&metadata_path)?;
        let metadata: serde_json::Value = serde_json::from_str(&content)?;
        if let Some(id) = metadata.get("id").and_then(|v| v.as_str()) {
            return Ok(id.to_string());
        }
    }

    let package_name = package_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");

    if package_name.len() == 64 && package_name.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(format!("0x{}", package_name));
    }

    Ok(format!("0x{}", package_name))
}

fn analyze_module(
    module_path: &Path,
    package_id: &str,
    stats: &mut Statistics,
) -> Result<Vec<FunctionResult>> {
    let bytes = fs::read(module_path)?;
    let module = CompiledModule::deserialize_with_defaults(&bytes)
        .with_context(|| format!("Failed to deserialize module: {}", module_path.display()))?;

    let module_name = module.self_id().name().to_string();
    let mut results = Vec::new();

    for func_def in &module.function_defs {
        stats.functions_analyzed += 1;

        let func_handle = module.function_handle_at(func_def.function);
        let func_name = module.identifier_at(func_handle.name).to_string();
        let params = module.signature_at(func_handle.parameters);

        let has_upgradecap = params
            .0
            .iter()
            .any(|param| is_upgradecap_param(&module, param));

        if has_upgradecap {
            stats.functions_with_upgradecap += 1;

            let is_public_or_entry = func_def.visibility
                == move_binary_format::file_format::Visibility::Public
                || func_def.is_entry;

            if !is_public_or_entry {
                continue;
            }

            let passes_cap = passes_upgradecap_to_any_callee(&module, func_def, &params);

            if !passes_cap {
                stats.functions_no_package_calls += 1;

                let signature = format_signature(&module, func_def);
                results.push(FunctionResult {
                    package_id: package_id.to_string(),
                    module_name: module_name.clone(),
                    function_name: func_name,
                    signature,
                });
            }
        }
    }

    Ok(results)
}

fn is_upgradecap_param(module: &CompiledModule, token: &SignatureToken) -> bool {
    match token {
        SignatureToken::Reference(inner) | SignatureToken::MutableReference(inner) => {
            is_upgradecap_type(module, inner)
        }
        _ => is_upgradecap_type(module, token),
    }
}

fn is_upgradecap_type(module: &CompiledModule, token: &SignatureToken) -> bool {
    match token {
        SignatureToken::Datatype(idx) => {
            let handle = module.datatype_handle_at(*idx);
            let module_handle = module.module_handle_at(handle.module);
            let address = module.address_identifier_at(module_handle.address);
            let module_name = module.identifier_at(module_handle.name);
            let type_name = module.identifier_at(handle.name);

            address.to_hex_literal() == "0x2"
                && module_name.as_str() == "package"
                && type_name.as_str() == "UpgradeCap"
        }
        _ => false,
    }
}

fn passes_upgradecap_to_any_callee(
    module: &CompiledModule,
    func_def: &move_binary_format::file_format::FunctionDefinition,
    params: &move_binary_format::file_format::Signature,
) -> bool {
    let code = match &func_def.code {
        Some(c) => c,
        None => return false,
    };

    // Find which parameter indices are UpgradeCap
    let upgradecap_param_indices: Vec<u8> = params
        .0
        .iter()
        .enumerate()
        .filter_map(|(idx, param)| {
            if is_upgradecap_param(module, param) {
                Some(idx as u8)
            } else {
                None
            }
        })
        .collect();

    if upgradecap_param_indices.is_empty() {
        return false;
    }

    // Check if UpgradeCap is used and there are function calls
    let mut upgradecap_used = false;
    let mut has_calls = false;

    for bytecode in &code.code {
        match bytecode {
            // Track if UpgradeCap local is referenced
            Bytecode::CopyLoc(idx)
            | Bytecode::MoveLoc(idx)
            | Bytecode::ImmBorrowLoc(idx)
            | Bytecode::MutBorrowLoc(idx) => {
                if upgradecap_param_indices.contains(idx) {
                    upgradecap_used = true;
                }
            }
            // Track if there are any function calls
            Bytecode::Call(_) | Bytecode::CallGeneric(_) => {
                has_calls = true;
            }
            _ => {}
        }
    }

    // If UpgradeCap is used AND there are calls, assume it might be passed
    upgradecap_used && has_calls
}

fn format_signature(
    module: &CompiledModule,
    func_def: &move_binary_format::file_format::FunctionDefinition,
) -> String {
    let func_handle = module.function_handle_at(func_def.function);
    let func_name = module.identifier_at(func_handle.name);
    let params = module.signature_at(func_handle.parameters);
    let returns = module.signature_at(func_handle.return_);
    let type_params = &func_handle.type_parameters;

    let mut sig = String::new();

    if func_def.visibility == move_binary_format::file_format::Visibility::Public {
        sig.push_str("public ");
    }

    if func_def.is_entry {
        sig.push_str("entry ");
    }

    sig.push_str("fun ");
    sig.push_str(func_name.as_str());

    if !type_params.is_empty() {
        sig.push('<');
        for (i, _constraints) in type_params.iter().enumerate() {
            if i > 0 {
                sig.push_str(", ");
            }
            sig.push_str(&format!("T{}", i));
        }
        sig.push('>');
    }

    sig.push('(');
    for (i, param) in params.0.iter().enumerate() {
        if i > 0 {
            sig.push_str(", ");
        }
        sig.push_str(&format_type(module, param));
    }
    sig.push(')');

    if !returns.0.is_empty() {
        if returns.0.len() == 1 {
            sig.push_str(": ");
            sig.push_str(&format_type(module, &returns.0[0]));
        } else {
            sig.push_str(": (");
            for (i, ret) in returns.0.iter().enumerate() {
                if i > 0 {
                    sig.push_str(", ");
                }
                sig.push_str(&format_type(module, ret));
            }
            sig.push(')');
        }
    }

    sig
}

fn format_type(module: &CompiledModule, token: &SignatureToken) -> String {
    match token {
        SignatureToken::Bool => "bool".to_string(),
        SignatureToken::U8 => "u8".to_string(),
        SignatureToken::U16 => "u16".to_string(),
        SignatureToken::U32 => "u32".to_string(),
        SignatureToken::U64 => "u64".to_string(),
        SignatureToken::U128 => "u128".to_string(),
        SignatureToken::U256 => "u256".to_string(),
        SignatureToken::Address => "address".to_string(),
        SignatureToken::Signer => "signer".to_string(),

        SignatureToken::Vector(inner) => {
            format!("vector<{}>", format_type(module, inner))
        }

        SignatureToken::Reference(inner) => {
            format!("&{}", format_type(module, inner))
        }

        SignatureToken::MutableReference(inner) => {
            format!("&mut {}", format_type(module, inner))
        }

        SignatureToken::Datatype(idx) => {
            let handle = module.datatype_handle_at(*idx);
            let module_handle = module.module_handle_at(handle.module);
            let address = module.address_identifier_at(module_handle.address);
            let module_name = module.identifier_at(module_handle.name);
            let type_name = module.identifier_at(handle.name);
            format!("{}::{}::{}", address, module_name, type_name)
        }

        SignatureToken::DatatypeInstantiation(inst) => {
            let (idx, type_args) = &**inst;
            let handle = module.datatype_handle_at(*idx);
            let module_handle = module.module_handle_at(handle.module);
            let address = module.address_identifier_at(module_handle.address);
            let module_name = module.identifier_at(module_handle.name);
            let type_name = module.identifier_at(handle.name);

            let mut s = format!("{}::{}::{}", address, module_name, type_name);
            s.push('<');
            for (i, arg) in type_args.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                s.push_str(&format_type(module, arg));
            }
            s.push('>');
            s
        }

        SignatureToken::TypeParameter(idx) => format!("T{}", idx),
    }
}

fn write_csv(output_path: &Path, results: &[FunctionResult]) -> Result<()> {
    let mut writer = csv::Writer::from_path(output_path)?;

    writer.write_record(["Package ID", "Module Name", "Function Name", "Signature"])?;

    for result in results {
        writer.write_record([
            &result.package_id,
            &result.module_name,
            &result.function_name,
            &result.signature,
        ])?;
    }

    writer.flush()?;
    Ok(())
}

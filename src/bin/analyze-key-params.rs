use anyhow::{Context, Result};
use clap::Parser;
use move_binary_format::file_format::{
    AbilitySet, CompiledModule, DatatypeHandleIndex, SignatureToken,
};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Parser)]
#[command(about = "Analyze bytecode modules to find functions with the most key-ability parameters")]
struct Args {
    #[arg(
        long,
        default_value = "/Users/shb/sui-packages/packages/mainnet_most_used"
    )]
    corpus_root: PathBuf,

    #[arg(long, default_value = "key_analysis.csv")]
    output: PathBuf,

    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Clone)]
struct FunctionInfo {
    module_name: String,
    function_name: String,
    key_count: usize,
    total_args: usize,
    signature: String,
}

#[derive(Debug)]
struct PackageAnalysis {
    package_id: String,
    function_name: String,
    key_count: usize,
    signature: String,
}

#[derive(Debug, Default)]
struct Statistics {
    packages_processed: usize,
    packages_with_key_params: usize,
    modules_analyzed: usize,
    functions_analyzed: usize,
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
            Ok(Some(analysis)) => results.push(analysis),
            Ok(None) => {}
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
        println!(
            "Packages with key params: {}",
            stats.packages_with_key_params
        );
        println!("Modules analyzed: {}", stats.modules_analyzed);
        println!("Functions analyzed: {}", stats.functions_analyzed);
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
) -> Result<Option<PackageAnalysis>> {
    stats.packages_processed += 1;

    let package_id = extract_package_id(package_path)?;

    let bytecode_dir = package_path.join("bytecode_modules");
    if !bytecode_dir.exists() {
        return Ok(None);
    }

    let mut all_functions = Vec::new();

    for entry in fs::read_dir(&bytecode_dir)? {
        let entry = entry?;
        let path = entry.path();

        if path.extension().and_then(|s| s.to_str()) == Some("mv") {
            stats.modules_analyzed += 1;

            match analyze_module(&path, stats) {
                Ok(mut functions) => {
                    all_functions.append(&mut functions);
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

    let winner = select_winner(all_functions);

    if let Some(ref w) = winner {
        stats.packages_with_key_params += 1;
        Ok(Some(PackageAnalysis {
            package_id,
            function_name: format!("{}::{}", w.module_name, w.function_name),
            key_count: w.key_count,
            signature: w.signature.clone(),
        }))
    } else {
        Ok(None)
    }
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

fn analyze_module(module_path: &Path, stats: &mut Statistics) -> Result<Vec<FunctionInfo>> {
    let bytes = fs::read(module_path)?;
    let module = CompiledModule::deserialize_with_defaults(&bytes)
        .with_context(|| format!("Failed to deserialize module: {}", module_path.display()))?;

    let module_name = module.self_id().name().to_string();
    let mut functions = Vec::new();

    for func_def in &module.function_defs {
        stats.functions_analyzed += 1;

        let func_handle = module.function_handle_at(func_def.function);
        let func_name = module.identifier_at(func_handle.name).to_string();
        let params = module.signature_at(func_handle.parameters);
        let type_params = &func_handle.type_parameters;

        let mut key_count = 0;
        for param in &params.0 {
            if has_key_ability(&module, param, type_params) {
                key_count += 1;
            }
        }

        if key_count > 0 {
            let signature = format_signature(&module, func_def);
            functions.push(FunctionInfo {
                module_name: module_name.clone(),
                function_name: func_name,
                key_count,
                total_args: params.0.len(),
                signature,
            });
        }
    }

    Ok(functions)
}

fn has_key_ability(
    module: &CompiledModule,
    token: &SignatureToken,
    type_params: &[AbilitySet],
) -> bool {
    match token {
        SignatureToken::Bool
        | SignatureToken::U8
        | SignatureToken::U16
        | SignatureToken::U32
        | SignatureToken::U64
        | SignatureToken::U128
        | SignatureToken::U256
        | SignatureToken::Address
        | SignatureToken::Signer => false,

        SignatureToken::Vector(inner) => has_key_ability(module, inner, type_params),

        SignatureToken::Reference(inner) | SignatureToken::MutableReference(inner) => {
            has_key_ability(module, inner, type_params)
        }

        SignatureToken::Datatype(idx) => {
            let handle = module.datatype_handle_at(*idx);
            handle.abilities.has_key()
        }

        SignatureToken::DatatypeInstantiation(inst) => {
            let (idx, type_args) = &**inst;
            check_instantiation_has_key(module, *idx, type_args, type_params)
        }

        SignatureToken::TypeParameter(idx) => type_params
            .get(*idx as usize)
            .map(|abilities| abilities.has_key())
            .unwrap_or(false),
    }
}

fn check_instantiation_has_key(
    module: &CompiledModule,
    handle_idx: DatatypeHandleIndex,
    type_args: &[SignatureToken],
    type_params: &[AbilitySet],
) -> bool {
    let handle = module.datatype_handle_at(handle_idx);

    if !handle.abilities.has_key() {
        return false;
    }

    let phantom_params: Vec<_> = handle
        .type_parameters
        .iter()
        .map(|p| p.is_phantom)
        .collect();

    let type_arg_abilities: Vec<AbilitySet> = type_args
        .iter()
        .map(|arg| compute_abilities(module, arg, type_params))
        .collect();

    match AbilitySet::polymorphic_abilities(
        handle.abilities,
        phantom_params.into_iter(),
        type_arg_abilities.into_iter(),
    ) {
        Ok(abilities) => abilities.has_key(),
        Err(_) => false,
    }
}

fn compute_abilities(
    module: &CompiledModule,
    token: &SignatureToken,
    type_params: &[AbilitySet],
) -> AbilitySet {
    match token {
        SignatureToken::Bool
        | SignatureToken::U8
        | SignatureToken::U16
        | SignatureToken::U32
        | SignatureToken::U64
        | SignatureToken::U128
        | SignatureToken::U256
        | SignatureToken::Address => AbilitySet::PRIMITIVES,

        SignatureToken::Signer => AbilitySet::SIGNER,

        SignatureToken::Vector(inner) => {
            let inner_abilities = compute_abilities(module, inner, type_params);
            AbilitySet::polymorphic_abilities(
                AbilitySet::VECTOR,
                std::iter::once(false),
                std::iter::once(inner_abilities),
            )
            .unwrap_or(AbilitySet::EMPTY)
        }

        SignatureToken::Reference(_) | SignatureToken::MutableReference(_) => {
            AbilitySet::REFERENCES
        }

        SignatureToken::Datatype(idx) => {
            let handle = module.datatype_handle_at(*idx);
            handle.abilities
        }

        SignatureToken::DatatypeInstantiation(inst) => {
            let (idx, type_args) = &**inst;
            let handle = module.datatype_handle_at(*idx);

            let phantom_params: Vec<_> = handle
                .type_parameters
                .iter()
                .map(|p| p.is_phantom)
                .collect();

            let type_arg_abilities: Vec<AbilitySet> = type_args
                .iter()
                .map(|arg| compute_abilities(module, arg, type_params))
                .collect();

            AbilitySet::polymorphic_abilities(
                handle.abilities,
                phantom_params.into_iter(),
                type_arg_abilities.into_iter(),
            )
            .unwrap_or(AbilitySet::EMPTY)
        }

        SignatureToken::TypeParameter(idx) => type_params
            .get(*idx as usize)
            .copied()
            .unwrap_or(AbilitySet::EMPTY),
    }
}

fn select_winner(functions: Vec<FunctionInfo>) -> Option<FunctionInfo> {
    functions.into_iter().max_by(|a, b| {
        match a.key_count.cmp(&b.key_count) {
            Ordering::Equal => match a.total_args.cmp(&b.total_args) {
                Ordering::Equal => {
                    let a_name = format!("{}::{}", a.module_name, a.function_name);
                    let b_name = format!("{}::{}", b.module_name, b.function_name);
                    b_name.cmp(&a_name)
                }
                other => other,
            },
            other => other,
        }
    })
}

fn format_signature(module: &CompiledModule, func_def: &move_binary_format::file_format::FunctionDefinition) -> String {
    let func_handle = module.function_handle_at(func_def.function);
    let params = module.signature_at(func_handle.parameters);
    let returns = module.signature_at(func_handle.return_);
    let type_params = &func_handle.type_parameters;

    let mut sig = String::new();

    if !type_params.is_empty() {
        sig.push('<');
        for (i, constraints) in type_params.iter().enumerate() {
            if i > 0 {
                sig.push_str(", ");
            }
            sig.push_str(&format!("T{}", i));
            if *constraints != AbilitySet::EMPTY {
                sig.push_str(": ");
                sig.push_str(&format_ability_set(*constraints));
            }
        }
        sig.push('>');
    }

    sig.push('(');
    for (i, param) in params.0.iter().enumerate() {
        if i > 0 {
            sig.push_str(", ");
        }
        sig.push_str(&format_type(module, param, &HashMap::new()));
    }
    sig.push(')');

    if !returns.0.is_empty() {
        if returns.0.len() == 1 {
            sig.push_str(": ");
            sig.push_str(&format_type(module, &returns.0[0], &HashMap::new()));
        } else {
            sig.push_str(": (");
            for (i, ret) in returns.0.iter().enumerate() {
                if i > 0 {
                    sig.push_str(", ");
                }
                sig.push_str(&format_type(module, ret, &HashMap::new()));
            }
            sig.push(')');
        }
    }

    sig
}

fn format_ability_set(abilities: AbilitySet) -> String {
    let mut parts = Vec::new();
    if abilities.has_copy() {
        parts.push("copy");
    }
    if abilities.has_drop() {
        parts.push("drop");
    }
    if abilities.has_store() {
        parts.push("store");
    }
    if abilities.has_key() {
        parts.push("key");
    }
    parts.join(" + ")
}

fn format_type(
    module: &CompiledModule,
    token: &SignatureToken,
    _type_param_map: &HashMap<u16, String>,
) -> String {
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
            format!("vector<{}>", format_type(module, inner, _type_param_map))
        }

        SignatureToken::Reference(inner) => {
            format!("&{}", format_type(module, inner, _type_param_map))
        }

        SignatureToken::MutableReference(inner) => {
            format!("&mut {}", format_type(module, inner, _type_param_map))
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
                s.push_str(&format_type(module, arg, _type_param_map));
            }
            s.push('>');
            s
        }

        SignatureToken::TypeParameter(idx) => format!("T{}", idx),
    }
}

fn write_csv(output_path: &Path, results: &[PackageAnalysis]) -> Result<()> {
    let mut writer = csv::Writer::from_path(output_path)?;

    writer.write_record(&["Package ID", "Function Name", "Key Inputs", "Signature"])?;

    for result in results {
        writer.write_record(&[
            &result.package_id,
            &result.function_name,
            &result.key_count.to_string(),
            &result.signature,
        ])?;
    }

    writer.flush()?;
    Ok(())
}

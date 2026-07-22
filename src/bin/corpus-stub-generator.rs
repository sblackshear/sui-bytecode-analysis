// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Corpus Stub Generator
//!
//! Processes Move source files from the mainnet corpus and generates wrapper modules
//! with test scaffolding for modules containing `init` functions.

use anyhow::{Context, Result};
use clap::Parser;
use indoc::formatdoc;
use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tracing_subscriber::EnvFilter;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(name = "corpus-stub-generator")]
#[command(about = "Generate test wrapper modules for Move corpus")]
struct Args {
    /// Root directory of the corpus (a dataset directory such as
    /// `.../mainnet_most_used`). May also be set via SUI_CORPUS_ROOT.
    #[arg(long, env = "SUI_CORPUS_ROOT")]
    corpus_root: PathBuf,

    /// Output directory for generated stubs.
    /// May also be set via the SUI_STUBS_ROOT environment variable.
    #[arg(long, env = "SUI_STUBS_ROOT")]
    output_root: PathBuf,

    /// Root of a local Sui checkout, used only with --coverage to locate the
    /// `move-package-alt` binary at `<sui-root>/target/debug/move-package-alt`.
    /// May also be set via the SUI_ROOT environment variable.
    #[arg(long, env = "SUI_ROOT")]
    sui_root: Option<PathBuf>,

    /// Parse and analyze without writing files
    #[arg(long)]
    dry_run: bool,

    /// Detailed progress logging
    #[arg(long)]
    verbose: bool,

    /// Process only first N modules (for testing)
    #[arg(long)]
    limit: Option<usize>,

    /// Collect code coverage by testing each module
    #[arg(long)]
    coverage: bool,

    /// Output file for coverage report
    #[arg(long, default_value = "coverage_report.json")]
    coverage_output: PathBuf,
}

#[derive(Debug)]
struct Stats {
    total_modules: usize,
    modules_with_init: usize,
    stubs_generated: usize,
    errors: Vec<(PathBuf, String)>,
}

impl Stats {
    fn new() -> Self {
        Self {
            total_modules: 0,
            modules_with_init: 0,
            stubs_generated: 0,
            errors: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct CoverageResult {
    address: String,
    module: String,
    has_init: bool,
    build_success: bool,
    test_success: bool,
    error_message: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct CoverageReport {
    timestamp: String,
    total_modules: usize,
    modules_with_init: usize,
    build_success_count: usize,
    test_success_count: usize,
    results: Vec<CoverageResult>,
}

#[derive(Debug, Clone)]
enum InitParameter {
    Otw { name: String },
    TxContext { mutable: bool },
}

#[derive(Debug)]
struct ModuleInfo {
    address: String,
    name: String,
    init_params: Option<Vec<InitParameter>>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if args.verbose {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::from_default_env().add_directive(tracing::Level::DEBUG.into()),
            )
            .init();
    }

    let mut stats = Stats::new();
    let mut module_infos = Vec::new();

    println!("Discovering Move modules in corpus...");
    let module_files = discover_modules(&args.corpus_root)?;
    println!("Found {} module files", module_files.len());

    let modules_to_process = if let Some(limit) = args.limit {
        &module_files[..limit.min(module_files.len())]
    } else {
        &module_files[..]
    };

    println!("Processing {} modules...", modules_to_process.len());

    for path in modules_to_process {
        stats.total_modules += 1;

        if args.verbose {
            println!("Processing: {}", path.display());
        }

        match process_module(path) {
            Ok(module_info) => {
                if module_info.init_params.is_some() {
                    stats.modules_with_init += 1;
                }

                if !args.dry_run {
                    match write_stub(&args.output_root, &module_info) {
                        Ok(_) => {
                            stats.stubs_generated += 1;
                            if args.verbose {
                                println!(
                                    "  ✓ Generated stub for {}::{}",
                                    module_info.address, module_info.name
                                );
                            }
                            module_infos.push(module_info);
                        }
                        Err(e) => {
                            stats
                                .errors
                                .push((path.clone(), format!("Failed to write stub: {}", e)));
                        }
                    }
                } else {
                    module_infos.push(module_info);
                }
            }
            Err(e) => {
                stats.errors.push((path.clone(), e.to_string()));
                if args.verbose {
                    println!("  ✗ Error: {}", e);
                }
            }
        }
    }

    if !args.dry_run {
        println!("Generating root Move.toml...");
        generate_root_manifest(&args.output_root)?;
    }

    print_diagnostics(&stats, args.dry_run);

    if args.coverage && !args.dry_run {
        println!("\n=== Starting Coverage Collection ===");
        let sui_root = args.sui_root.as_ref().context(
            "--coverage requires --sui-root (or SUI_ROOT) pointing at a local Sui checkout \
             that provides target/debug/move-package-alt",
        )?;
        let coverage_results =
            collect_coverage(&args.output_root, sui_root, &module_infos, args.verbose)?;
        let report = generate_coverage_report(&coverage_results);

        let report_json = serde_json::to_string_pretty(&report)?;
        fs::write(&args.coverage_output, report_json)?;

        print_coverage_summary(&report);
        println!(
            "\nCoverage report written to: {}",
            args.coverage_output.display()
        );
    }

    Ok(())
}

fn discover_modules(corpus_root: &Path) -> Result<Vec<PathBuf>> {
    let mut modules = Vec::new();

    for entry in WalkDir::new(corpus_root)
        .follow_links(true)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("move") {
            modules.push(path.to_path_buf());
        }
    }

    Ok(modules)
}

fn process_module(path: &Path) -> Result<ModuleInfo> {
    let (address, module_name) = extract_module_info(path)?;
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read module file: {}", path.display()))?;

    let init_params = detect_init_function(&content, &module_name)?;

    Ok(ModuleInfo {
        address,
        name: module_name,
        init_params,
    })
}

fn extract_module_info(path: &Path) -> Result<(String, String)> {
    let file_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .context("Invalid file name")?
        .to_string();

    let mut current = path.parent().context("No parent directory")?;

    // Navigate up to find the address directory
    // Expected structure: {prefix}/{full_address}/.../{module}.move
    let mut address_part = None;
    let mut prefix_part = None;

    while let Some(parent) = current.parent() {
        if let Some(dir_name) = current.file_name().and_then(|s| s.to_str()) {
            // Check if this looks like an address directory (starts with 0x or is a hex string)
            if dir_name.starts_with("0x")
                || dir_name.len() > 10 && dir_name.chars().all(|c| c.is_ascii_hexdigit())
            {
                address_part = Some(dir_name);
                if let Some(prefix_dir) = parent.file_name().and_then(|s| s.to_str())
                    && prefix_dir.starts_with("0x")
                    && prefix_dir.len() <= 4
                {
                    prefix_part = Some(prefix_dir);
                    break;
                }
            }
        }
        current = parent;
    }

    let address = match (prefix_part, address_part) {
        (Some(prefix), Some(addr)) if addr.starts_with("0x") => addr.to_string(),
        (Some(prefix), Some(addr)) => format!("{}{}", prefix, addr),
        (None, Some(addr)) if addr.starts_with("0x") => addr.to_string(),
        (None, Some(addr)) if addr.chars().all(|c| c.is_ascii_hexdigit()) => {
            // Handle addresses without prefix (e.g., test_output directory)
            format!("0x{}", addr)
        }
        _ => anyhow::bail!("Could not extract address from path: {}", path.display()),
    };

    Ok((address, file_stem))
}

fn detect_init_function(content: &str, module_name: &str) -> Result<Option<Vec<InitParameter>>> {
    let init_regex = Regex::new(r"(?m)^\s*fun\s+init\s*\((.*?)\)")?;

    if let Some(captures) = init_regex.captures(content) {
        let params_str = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let params = parse_init_params(params_str, module_name)?;
        Ok(Some(params))
    } else {
        Ok(None)
    }
}

fn parse_init_params(params_str: &str, module_name: &str) -> Result<Vec<InitParameter>> {
    let mut params = Vec::new();
    let otw_name = module_name.to_uppercase();

    // Split by comma, handling nested generics
    let param_parts = split_params(params_str);

    for part in param_parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }

        // Parse parameter: name: type or &mut type, etc.
        if let Some(colon_pos) = part.find(':') {
            let param_name = part[..colon_pos].trim();
            let param_type = part[colon_pos + 1..].trim();

            // Check if this is an OTW parameter
            if param_name == otw_name && param_name.chars().all(|c| c.is_uppercase() || c == '_') {
                params.push(InitParameter::Otw {
                    name: otw_name.clone(),
                });
            } else if param_type.contains("TxContext") {
                let mutable = part.contains("&mut") || part.contains("mut");
                params.push(InitParameter::TxContext { mutable });
            }
        }
    }

    Ok(params)
}

fn split_params(s: &str) -> Vec<String> {
    let mut params = Vec::new();
    let mut current = String::new();
    let mut depth = 0;

    for ch in s.chars() {
        match ch {
            '<' => {
                depth += 1;
                current.push(ch);
            }
            '>' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                params.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }

    if !current.trim().is_empty() {
        params.push(current.trim().to_string());
    }

    params
}

fn write_stub(output_root: &Path, module_info: &ModuleInfo) -> Result<()> {
    let stub_content = generate_stub_content(module_info);

    // Determine output path: {output_root}/{prefix}/{full_address}/sources/{module}_wrapper.move
    let address_without_0x = module_info
        .address
        .strip_prefix("0x")
        .unwrap_or(&module_info.address);
    let prefix = if address_without_0x.len() >= 2 {
        format!("0x{}", &address_without_0x[..2])
    } else {
        "0x00".to_string()
    };

    let output_dir = output_root
        .join(&prefix)
        .join(&module_info.address)
        .join("sources");

    fs::create_dir_all(&output_dir).with_context(|| {
        format!(
            "Failed to create output directory: {}",
            output_dir.display()
        )
    })?;

    let output_file = output_dir.join(format!("{}_wrapper.move", module_info.name));

    fs::write(&output_file, stub_content)
        .with_context(|| format!("Failed to write stub file: {}", output_file.display()))?;

    Ok(())
}

fn generate_stub_content(module_info: &ModuleInfo) -> String {
    let address = &module_info.address;
    let module_name = &module_info.name;

    if let Some(params) = &module_info.init_params {
        let param_args = generate_param_args(params, module_name);
        let otw_decl = if params
            .iter()
            .any(|p| matches!(p, InitParameter::Otw { .. }))
        {
            format!(
                "    public struct {} has drop {{}}\n\n",
                module_name.to_uppercase()
            )
        } else {
            String::new()
        };

        formatdoc! {r#"
            module {address}::{module_name}_wrapper {{
                use {address}::{module_name};

            {otw_decl}    #[test_only]
                public fun test_init(ctx: &mut 0x2::tx_context::TxContext) {{
                    {module_name}::init({param_args});
                }}

                #[test]
                fun run_me() {{
                    let mut ctx = 0x2::tx_context::dummy();
                    test_init(&mut ctx);
                }}
            }}
        "#}
    } else {
        formatdoc! {r#"
            module {address}::{module_name}_wrapper {{
                use {address}::{module_name};
            }}
        "#}
    }
}

fn generate_param_args(params: &[InitParameter], _module_name: &str) -> String {
    params
        .iter()
        .map(|p| match p {
            InitParameter::Otw { name } => format!("{} {{}}", name),
            InitParameter::TxContext { mutable } => {
                if *mutable {
                    "&mut ctx".to_string()
                } else {
                    "&ctx".to_string()
                }
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn generate_root_manifest(output_root: &Path) -> Result<()> {
    let manifest_content = formatdoc! {r#"
        [package]
        name = "corpus_stubs"
        edition = "2024.beta"

        [env.mainnet]

        [env.mainnet.dependencies]
        Sui = {{ git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/mainnet" }}

        [env.mainnet.addresses]
        std = "0x1"
        sui = "0x2"
    "#};

    let manifest_path = output_root.join("Move.toml");
    fs::write(&manifest_path, manifest_content)
        .with_context(|| format!("Failed to write Move.toml: {}", manifest_path.display()))?;

    Ok(())
}

fn collect_coverage(
    stubs_dir: &Path,
    sui_root: &Path,
    module_infos: &[ModuleInfo],
    verbose: bool,
) -> Result<Vec<CoverageResult>> {
    println!("Building stubs package...");

    let move_package_bin = sui_root.join("target/debug/move-package-alt");

    // Try to build the package
    let build_output = Command::new(&move_package_bin)
        .args(["build", "--environment", "mainnet", "--path"])
        .arg(stubs_dir)
        .output()?;

    if !build_output.status.success() {
        println!("Warning: Package build failed, coverage data will be limited");
        if verbose {
            let stderr = String::from_utf8_lossy(&build_output.stderr);
            println!("Build error: {}", stderr);
        }
    } else {
        println!("✓ Package built successfully");
    }

    // Try to run tests
    println!("Running tests...");
    let test_output = Command::new(&move_package_bin)
        .args(["test", "--environment", "mainnet", "--path"])
        .arg(stubs_dir)
        .output()?;

    let stdout = String::from_utf8_lossy(&test_output.stdout);
    let stderr = String::from_utf8_lossy(&test_output.stderr);

    // Parse test results
    let passed_tests = parse_test_results(&stdout, &stderr);

    // Generate results for each module
    let mut results = Vec::new();
    for module_info in module_infos {
        let test_name = format!(
            "{}::{}::run_me",
            module_info.address,
            format!("{}_wrapper", module_info.name)
        );
        let test_success = passed_tests.contains(&test_name);

        results.push(CoverageResult {
            address: module_info.address.clone(),
            module: module_info.name.clone(),
            has_init: module_info.init_params.is_some(),
            build_success: true,
            test_success,
            error_message: if test_success {
                None
            } else {
                Some("Test failed or not run".to_string())
            },
        });
    }

    println!("✓ Test run complete");
    Ok(results)
}

fn parse_test_results(stdout: &str, _stderr: &str) -> std::collections::HashSet<String> {
    let mut passed = std::collections::HashSet::new();

    // Parse output for passed tests
    // Looking for patterns like: "[ PASS    ] 0x123::module::test_name"
    for line in stdout.lines() {
        if line.contains("PASS") {
            if let Some(test_name) = extract_test_name(line) {
                passed.insert(test_name);
            }
        }
    }

    passed
}

fn extract_test_name(line: &str) -> Option<String> {
    // Try to extract test name from various formats
    if let Some(idx) = line.find("::") {
        let after = &line[idx..];
        if let Some(parts) = after.split_whitespace().next() {
            return Some(parts.to_string());
        }
    }
    None
}

fn generate_coverage_report(results: &[CoverageResult]) -> CoverageReport {
    let build_success_count = results.iter().filter(|r| r.build_success).count();
    let test_success_count = results.iter().filter(|r| r.test_success).count();
    let modules_with_init = results.iter().filter(|r| r.has_init).count();

    CoverageReport {
        timestamp: chrono::Utc::now().to_rfc3339(),
        total_modules: results.len(),
        modules_with_init,
        build_success_count,
        test_success_count,
        results: results.to_vec(),
    }
}

fn print_coverage_summary(report: &CoverageReport) {
    println!("\n=== Coverage Summary ===");
    println!("Timestamp: {}", report.timestamp);
    println!("Total modules tested: {}", report.total_modules);
    println!("Modules with init: {}", report.modules_with_init);
    println!(
        "Build success: {} ({:.1}%)",
        report.build_success_count,
        100.0 * report.build_success_count as f64 / report.total_modules as f64
    );
    println!(
        "Test success: {} ({:.1}%)",
        report.test_success_count,
        100.0 * report.test_success_count as f64 / report.modules_with_init as f64
    );

    let build_failures = report.results.iter().filter(|r| !r.build_success).count();
    let test_failures = report
        .results
        .iter()
        .filter(|r| r.has_init && r.build_success && !r.test_success)
        .count();

    println!("\nFailure breakdown:");
    println!("  Build failures: {}", build_failures);
    println!("  Test failures: {}", test_failures);
}

fn print_diagnostics(stats: &Stats, dry_run: bool) {
    println!("\n=== Corpus Stub Generation Report ===");
    println!("Total modules processed: {}", stats.total_modules);
    println!("Modules with init functions: {}", stats.modules_with_init);

    if !dry_run {
        println!("Stubs generated: {}", stats.stubs_generated);
    } else {
        println!("(Dry run - no files written)");
    }

    println!("Errors encountered: {}", stats.errors.len());

    if !stats.errors.is_empty() {
        println!("\nErrors:");
        for (path, error) in &stats.errors {
            println!("  {} - {}", path.display(), error);
        }
    }
}

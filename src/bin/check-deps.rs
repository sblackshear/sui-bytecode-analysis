// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Check whether a bytecode corpus is dependency-closed, and report which
//! packages have missing transitive dependencies.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Mutex,
};

use anyhow::{Result, bail};
use clap::Parser;
use move_core_types::account_address::AccountAddress;
use rayon::prelude::*;
use sui_bytecode_analysis::{
    corpus::{Corpus, package_path},
    dependency,
};

#[derive(Parser)]
#[command(name = "check-deps")]
#[command(about = "Check dependency closure of a bytecode corpus")]
struct Cli {
    /// Root directory of the sui-packages corpus (contains dataset subdirs).
    /// May also be set via the SUI_PACKAGES_ROOT environment variable.
    #[arg(long, env = "SUI_PACKAGES_ROOT")]
    corpus_root: PathBuf,

    /// Primary dataset to check (subdirectory of corpus-root).
    #[arg(long, default_value = "mainnet_most_used")]
    dataset: String,

    /// Process only packages whose ID starts with this prefix (e.g., "0x00").
    #[arg(long)]
    filter: Option<String>,

    /// Print per-package dependency breakdown.
    #[arg(long)]
    verbose: bool,
}

/// Per-package result collected from the parallel scan.
struct PkgResult {
    package_id: String,
    missing: BTreeSet<AccountAddress>,
    dep_count: usize,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let dataset_path = cli.corpus_root.join(&cli.dataset);
    if !dataset_path.exists() {
        bail!("dataset path does not exist: {}", dataset_path.display());
    }

    // Use a primary-only corpus so "missing" reflects what's absent from the
    // primary dataset (fallback availability is reported separately).
    let corpus = Corpus::single(dataset_path.clone());

    // 1. Discover packages.
    let packages = corpus.discover_packages(cli.filter.as_deref())?;
    if packages.is_empty() {
        bail!("no packages found in {}", dataset_path.display());
    }
    eprintln!("Discovered {} packages", packages.len());

    // 2. Compute transitive closure for each package in parallel.
    let results: Mutex<Vec<PkgResult>> = Mutex::new(Vec::new());
    let errors: Mutex<Vec<String>> = Mutex::new(Vec::new());

    packages.par_iter().for_each(|pkg| {
        let Ok(addr) = AccountAddress::from_hex_literal(&pkg.package_id) else {
            return;
        };

        match dependency::transitive_closure(addr, &corpus, false) {
            Ok(closure) => {
                results.lock().unwrap().push(PkgResult {
                    package_id: pkg.package_id.clone(),
                    missing: closure.missing,
                    dep_count: closure.packages.len(),
                });
            }
            Err(e) => {
                errors
                    .lock()
                    .unwrap()
                    .push(format!("{}: {e:#}", pkg.package_id));
            }
        }
    });

    let results = results.into_inner().unwrap();
    let errors = errors.into_inner().unwrap();

    // 3. Aggregate results.
    let complete: Vec<_> = results.iter().filter(|r| r.missing.is_empty()).collect();
    let incomplete: Vec<_> = results.iter().filter(|r| !r.missing.is_empty()).collect();

    // Collect all unique missing addresses and how many packages need each.
    let mut missing_demand: BTreeMap<AccountAddress, usize> = BTreeMap::new();
    for r in &incomplete {
        for &addr in &r.missing {
            *missing_demand.entry(addr).or_default() += 1;
        }
    }

    // 4. Check fallback availability for each missing address.
    let fallback_path = cli.corpus_root.join("mainnet");
    let has_fallback = cli.dataset != "mainnet" && fallback_path.exists();
    let mut in_fallback: BTreeSet<AccountAddress> = BTreeSet::new();
    if has_fallback {
        for &addr in missing_demand.keys() {
            let probe = package_path(&fallback_path, &addr).join("bytecode_modules");
            if probe.exists() {
                in_fallback.insert(addr);
            }
        }
    }

    // 5. Print summary report.
    println!("=== Dependency Closure Report ===");
    println!();
    println!("Dataset:  {}", dataset_path.display());
    if has_fallback {
        println!("Fallback: {}", fallback_path.display());
    }
    println!();
    println!("Total packages:    {}", results.len());
    println!(
        "Complete (closed): {} ({:.1}%)",
        complete.len(),
        100.0 * complete.len() as f64 / results.len().max(1) as f64,
    );
    println!(
        "Incomplete:        {} ({:.1}%)",
        incomplete.len(),
        100.0 * incomplete.len() as f64 / results.len().max(1) as f64,
    );
    if !errors.is_empty() {
        println!("Errors:            {}", errors.len());
    }
    println!();
    println!(
        "Unique missing dependency addresses: {}",
        missing_demand.len()
    );
    if has_fallback {
        println!("  Available in fallback: {}", in_fallback.len());
        println!(
            "  Not available anywhere: {}",
            missing_demand.len() - in_fallback.len(),
        );
    }

    // Top missing addresses ranked by demand.
    if !missing_demand.is_empty() {
        println!();
        println!("Top missing dependencies (by # packages that need them):");
        let mut ranked: Vec<_> = missing_demand.iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for (i, (addr, count)) in ranked.iter().enumerate() {
            let fallback_tag = if has_fallback {
                if in_fallback.contains(addr) {
                    " [in fallback]"
                } else {
                    " [NOT in fallback]"
                }
            } else {
                ""
            };
            println!(
                "  {:>3}. 0x{} — needed by {} package(s){}",
                i + 1,
                addr.to_canonical_string(false),
                count,
                fallback_tag,
            );
        }
    }

    // Verbose per-package breakdown.
    if cli.verbose && !incomplete.is_empty() {
        println!();
        println!("=== Per-Package Breakdown (incomplete only) ===");
        let mut sorted_incomplete: Vec<_> = incomplete.iter().collect();
        sorted_incomplete.sort_by_key(|r| &r.package_id);
        for r in sorted_incomplete {
            println!();
            println!(
                "{} ({} deps, {} missing)",
                r.package_id,
                r.dep_count,
                r.missing.len()
            );
            for addr in &r.missing {
                let tag = if has_fallback && in_fallback.contains(addr) {
                    " [in fallback]"
                } else if has_fallback {
                    " [NOT in fallback]"
                } else {
                    ""
                };
                println!("  missing: 0x{}{}", addr.to_canonical_string(false), tag);
            }
        }
    }

    if !errors.is_empty() {
        println!();
        println!("=== Errors ===");
        for e in &errors {
            println!("  {e}");
        }
    }

    Ok(())
}

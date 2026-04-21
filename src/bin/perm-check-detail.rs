// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Dump per-entrypoint permission-check findings for one or more packages.
//! Investigation-only tool.

use std::{collections::BTreeSet, path::PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use move_core_types::account_address::AccountAddress;
use sui_bytecode_analysis::{
    corpus::{Corpus, load_modules},
    dataflow::analyses::permission_check,
    dependency, permission_objects,
};

#[derive(Parser)]
#[command(about = "Print per-entrypoint permission-check findings")]
struct Cli {
    #[arg(long, default_value = "/Users/shb/sui-packages/packages")]
    corpus_root: PathBuf,

    #[arg(long, default_value = "mainnet_most_used")]
    dataset: String,

    /// Package ID prefix filter (e.g. "0x00abc..."). Required.
    #[arg(long)]
    filter: String,

    /// Only print packages with at least one flagged entrypoint.
    #[arg(long)]
    flagged_only: bool,

    /// Maximum number of packages to report.
    #[arg(long, default_value = "1")]
    max_packages: usize,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let corpus = Corpus::new(cli.corpus_root.clone(), &cli.dataset);
    let packages = corpus.discover_packages(Some(&cli.filter))?;
    if packages.is_empty() {
        bail!("no packages match filter '{}'", cli.filter);
    }

    let mut printed = 0usize;
    for pkg in &packages {
        if printed >= cli.max_packages {
            break;
        }
        let bytecode_dir = pkg.path.join("bytecode_modules");
        if !bytecode_dir.exists() {
            continue;
        }
        let modules = load_modules(&bytecode_dir).with_context(|| pkg.package_id.clone())?;
        if modules.is_empty() {
            continue;
        }

        // Self-addresses of this package.
        let pkg_addrs: BTreeSet<AccountAddress> = modules
            .iter()
            .map(|m| *m.address_identifier_at(m.self_handle().address))
            .collect();

        let self_addr = *modules[0].address_identifier_at(modules[0].self_handle().address);
        let pkg_modules = modules;
        let closure = dependency::transitive_closure(self_addr, &corpus, false)?;
        let mut dep_modules = Vec::new();
        for &addr in &closure.packages {
            if addr == self_addr {
                continue;
            }
            if let Some(pkg_dir) = corpus.find_package(&addr) {
                let bdir = pkg_dir.join("bytecode_modules");
                dep_modules.extend(load_modules(&bdir)?);
            }
        }
        let mut all_modules = pkg_modules;
        all_modules.extend(dep_modules);

        let perm_table = permission_objects::analyze(&all_modules);
        if perm_table.is_empty() {
            if !cli.flagged_only {
                println!("=== {} ===", pkg.package_id);
                println!("(no permission objects)");
                println!();
            }
            continue;
        }

        let model = dependency::build_model(&all_modules);
        let stackless = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            move_stackless_bytecode_2::from_model(&model, false)
        })) {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                eprintln!("ERROR [{}]: {e:#}", pkg.package_id);
                continue;
            }
            Err(_) => {
                eprintln!("PANIC [{}]", pkg.package_id);
                continue;
            }
        };

        let reports = permission_check::analyze_entrypoints(&all_modules, &stackless, &perm_table)?;

        let flagged: Vec<_> = reports
            .iter()
            .filter(|(_, r)| !r.is_clean())
            .filter(|(id, _)| pkg_addrs.contains(&id.0.address))
            .collect();

        if flagged.is_empty() && cli.flagged_only {
            continue;
        }

        println!("=== {} ===", pkg.package_id);
        println!("permission types:");
        for (ty, kind) in &perm_table {
            if !pkg_addrs.contains(&ty.module_id.address) {
                continue;
            }
            println!("  {ty}  [{kind}]");
        }
        println!("flagged entrypoints ({}):", flagged.len());
        for (fid, report) in &flagged {
            let addr_short = format!("0x{}", fid.0.address.to_canonical_string(false));
            println!(
                "  {}::{}::{}",
                &addr_short,
                fid.0.name.as_str(),
                fid.1.as_str()
            );
            for p in &report.params {
                if p.missing_fields.is_empty() {
                    continue;
                }
                let names: Vec<String> = p
                    .missing_fields
                    .iter()
                    .map(|s| s.as_str().to_owned())
                    .collect();
                println!(
                    "    param[{}] type={} missing_fields=[{}]",
                    p.param_idx,
                    p.perm_type,
                    names.join(", ")
                );
            }
        }
        println!();
        printed += 1;
    }

    Ok(())
}

// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Shared infrastructure for walking the mainnet bytecode corpus.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use move_binary_format::CompiledModule;
use move_core_types::account_address::AccountAddress;

/// A discovered package directory in the corpus.
pub struct PackageDir {
    /// Full 0x-prefixed, 64-hex-char package ID.
    pub package_id: String,
    /// Path to the package directory.
    pub path: PathBuf,
}

/// Discover all packages under `dataset_path`, optionally filtered by ID prefix.
///
/// The dataset is laid out as `dataset_path/0xPP/REMAINING/bytecode_modules/*.mv`
/// where `PP` is a two-hex-char prefix and `REMAINING` is the rest of the address.
pub fn discover_packages(dataset_path: &Path, filter: Option<&str>) -> Result<Vec<PackageDir>> {
    let mut packages = Vec::new();

    let mut prefix_dirs: Vec<_> = fs::read_dir(dataset_path)
        .with_context(|| format!("cannot read dataset dir: {}", dataset_path.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .collect();
    prefix_dirs.sort_by_key(|e| e.file_name());

    for prefix_entry in prefix_dirs {
        let prefix_name = prefix_entry.file_name();
        let prefix_str = prefix_name.to_string_lossy();

        let mut pkg_dirs: Vec<_> = fs::read_dir(prefix_entry.path())
            .with_context(|| format!("cannot read prefix dir: {}", prefix_entry.path().display()))?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .collect();
        pkg_dirs.sort_by_key(|e| e.file_name());

        for pkg_entry in pkg_dirs {
            let dir_name = pkg_entry.file_name();
            let dir_str = dir_name.to_string_lossy();

            // Reconstruct full package ID: "0x" + prefix (without "0x") + dir_name
            let prefix_hex = prefix_str.strip_prefix("0x").unwrap_or(&prefix_str);
            let package_id = format!("0x{prefix_hex}{dir_str}");

            if let Some(f) = filter {
                if !package_id.starts_with(f) {
                    continue;
                }
            }

            packages.push(PackageDir {
                package_id,
                path: pkg_entry.path(),
            });
        }
    }

    Ok(packages)
}

/// Load all `.mv` compiled modules from a `bytecode_modules/` directory.
pub fn load_modules(bytecode_dir: &Path) -> Result<Vec<CompiledModule>> {
    let mut entries: Vec<_> = fs::read_dir(bytecode_dir)
        .with_context(|| format!("cannot read bytecode dir: {}", bytecode_dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|ext| ext == "mv").unwrap_or(false))
        .collect();
    entries.sort_by_key(|e| e.file_name());

    let mut modules = Vec::new();
    for entry in entries {
        let bytes = fs::read(entry.path())
            .with_context(|| format!("cannot read module: {}", entry.path().display()))?;
        let module = CompiledModule::deserialize_with_defaults(&bytes)
            .with_context(|| format!("cannot deserialize: {}", entry.path().display()))?;
        modules.push(module);
    }
    Ok(modules)
}

/// Construct the corpus directory path for a given package address.
///
/// The corpus layout is `dataset_path/0x{first_2_hex}/{remaining_62_hex}/`.
pub fn package_path(dataset_path: &Path, addr: &AccountAddress) -> PathBuf {
    let hex = addr.to_canonical_string(false);
    let prefix = &hex[..2];
    let remaining = &hex[2..];
    dataset_path.join(format!("0x{prefix}")).join(remaining)
}

/// A handle to the sui-packages corpus on disk.
///
/// Knows the directory layout (`root/{dataset}/0xPP/REMAINING/bytecode_modules/`)
/// and resolves packages by searching the primary dataset first, then falling
/// back to `mainnet`.
pub struct Corpus {
    /// Ordered dataset directories to search (primary first, then fallback).
    search_paths: Vec<PathBuf>,
}

impl Corpus {
    /// Create a corpus rooted at `root` with `primary` as the preferred dataset.
    ///
    /// Falls back to `mainnet` when a package isn't in the primary dataset.
    /// If the primary dataset *is* `mainnet`, no fallback is added.
    pub fn new(root: PathBuf, primary: &str) -> Self {
        let mut search_paths = vec![root.join(primary)];
        if primary != "mainnet" {
            let fallback = root.join("mainnet");
            if !search_paths.contains(&fallback) {
                search_paths.push(fallback);
            }
        }
        Corpus { search_paths }
    }

    /// Create a corpus that only searches a single dataset directory (no fallback).
    pub fn single(dataset_path: PathBuf) -> Self {
        Corpus {
            search_paths: vec![dataset_path],
        }
    }

    /// Find the package directory for `addr`, searching datasets in order.
    ///
    /// Returns the path to the package dir (containing `bytecode_modules/`).
    pub fn find_package(&self, addr: &AccountAddress) -> Option<PathBuf> {
        for base in &self.search_paths {
            let dir = package_path(base, addr);
            if dir.join("bytecode_modules").exists() {
                return Some(dir);
            }
        }
        None
    }

    /// Discover all packages in the primary dataset.
    pub fn discover_packages(&self, filter: Option<&str>) -> Result<Vec<PackageDir>> {
        discover_packages(&self.search_paths[0], filter)
    }
}

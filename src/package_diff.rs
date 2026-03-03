// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Structural and textual diffing of two Move bytecode package versions.

use anyhow::{Context, Result};
use move_binary_format::file_format::{Bytecode, CompiledModule};
use move_core_types::account_address::AccountAddress;
use move_model_2::{
    compiled_model,
    source_kind::{SourceKind, WithoutSource},
};
use move_symbol_pool::Symbol;
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Public data structures
// ---------------------------------------------------------------------------

pub struct PackageDiff {
    pub module_diffs: BTreeMap<String, ModuleDiff>,
    pub modules_added: Vec<String>,
    pub modules_removed: Vec<String>,
}

pub struct ModuleDiff {
    pub types_added: Vec<String>,
    pub types_removed: Vec<String>,
    pub functions_added: Vec<String>,
    pub functions_removed: Vec<String>,
    pub functions_disabled: Vec<String>,
    pub functions_changed: Vec<FunctionChanged>,
}

pub struct FunctionChanged {
    pub name: String,
    pub before_text: String,
    pub after_text: String,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub fn diff_packages(
    before_modules: &[CompiledModule],
    after_modules: &[CompiledModule],
) -> Result<PackageDiff> {
    // Build name sets keyed by module name.
    let before_index = ModuleIndex::build(before_modules);
    let after_index = ModuleIndex::build(after_modules);

    let before_names: BTreeSet<&str> = before_index.modules.keys().map(|s| s.as_str()).collect();
    let after_names: BTreeSet<&str> = after_index.modules.keys().map(|s| s.as_str()).collect();

    let modules_added: Vec<String> = after_names
        .difference(&before_names)
        .map(|s| s.to_string())
        .collect();
    let modules_removed: Vec<String> = before_names
        .difference(&after_names)
        .map(|s| s.to_string())
        .collect();

    // For modules present in both, do structural + textual diff.
    let shared: Vec<&str> = before_names.intersection(&after_names).copied().collect();

    // Build Models so we can access normalized modules (with code) for equivalence checks.
    let before_model = build_model(before_modules);
    let after_model = build_model(after_modules);

    // Decompile both packages for textual diffs of changed functions.
    let before_decompiled = decompile_model(before_model)?;
    let after_decompiled = decompile_model(after_model)?;

    // Extract user package addresses so we look up the right package in the
    // decompiled output (framework modules may share module names).
    let before_addr = package_address(before_modules);
    let after_addr = package_address(after_modules);

    let mut module_diffs = BTreeMap::new();
    for module_name in shared {
        let bi = &before_index.modules[module_name];
        let ai = &after_index.modules[module_name];

        let types_added: Vec<String> = ai
            .types
            .difference(&bi.types)
            .map(|s| s.to_string())
            .collect();
        // Type removal should never happen in a valid upgrade (the type system forbids it).
        // If we see any, warn rather than silently including them.
        let types_removed: Vec<String> = bi
            .types
            .difference(&ai.types)
            .map(|s| s.to_string())
            .collect();
        if !types_removed.is_empty() {
            eprintln!(
                "WARNING: module `{module_name}` appears to have removed types {:?}. \
                 This should be impossible in a valid upgrade — the data may be corrupt \
                 or the packages may not actually be sequential versions.",
                types_removed
            );
        }
        let functions_added: Vec<String> = ai
            .functions
            .difference(&bi.functions)
            .map(|s| s.to_string())
            .collect();
        let functions_removed: Vec<String> = bi
            .functions
            .difference(&ai.functions)
            .map(|s| s.to_string())
            .collect();

        // For functions present in both, check equivalence via normalized bytecode.
        let common_fns: BTreeSet<&str> = bi
            .functions
            .intersection(&ai.functions)
            .map(|s| s.as_str())
            .collect();

        // Find the after CompiledModule for abort-only detection.
        let after_compiled = after_modules
            .iter()
            .find(|m| m.self_id().name().as_str() == module_name);

        let mut functions_disabled = Vec::new();
        let mut functions_changed = Vec::new();
        for func_name in &common_fns {
            let changed = check_function_changed(
                &before_decompiled.model,
                &after_decompiled.model,
                module_name,
                func_name,
            );
            if !changed {
                continue;
            }
            // Check if the new version is abort-only (function was "disabled").
            if after_compiled.is_some_and(|m| is_abort_only(m, func_name)) {
                functions_disabled.push(func_name.to_string());
            } else {
                let before_text = render_single_function(
                    &before_decompiled,
                    before_addr,
                    module_name,
                    func_name,
                )?;
                let after_text =
                    render_single_function(&after_decompiled, after_addr, module_name, func_name)?;
                functions_changed.push(FunctionChanged {
                    name: func_name.to_string(),
                    before_text,
                    after_text,
                });
            }
        }

        // Only record the module diff if there is something to report.
        if !types_added.is_empty()
            || !types_removed.is_empty()
            || !functions_added.is_empty()
            || !functions_removed.is_empty()
            || !functions_disabled.is_empty()
            || !functions_changed.is_empty()
        {
            module_diffs.insert(
                module_name.to_string(),
                ModuleDiff {
                    types_added,
                    types_removed,
                    functions_added,
                    functions_removed,
                    functions_disabled,
                    functions_changed,
                },
            );
        }
    }

    Ok(PackageDiff {
        module_diffs,
        modules_added,
        modules_removed,
    })
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Lightweight index extracted from raw `CompiledModule`s — just names.
struct ModuleIndex {
    modules: BTreeMap<String, ModuleMembers>,
}

struct ModuleMembers {
    functions: BTreeSet<String>,
    types: BTreeSet<String>,
}

impl ModuleIndex {
    fn build(modules: &[CompiledModule]) -> Self {
        let mut map = BTreeMap::new();
        for m in modules {
            let mod_name = m.self_id().name().to_string();
            let mut functions = BTreeSet::new();
            for fdef in &m.function_defs {
                let handle = m.function_handle_at(fdef.function);
                let name = m.identifier_at(handle.name).to_string();
                functions.insert(name);
            }
            let mut types = BTreeSet::new();
            for sdef in &m.struct_defs {
                let handle = m.datatype_handle_at(sdef.struct_handle);
                let name = m.identifier_at(handle.name).to_string();
                types.insert(name);
            }
            for edef in &m.enum_defs {
                let handle = m.datatype_handle_at(edef.enum_handle);
                let name = m.identifier_at(handle.name).to_string();
                types.insert(name);
            }
            map.insert(mod_name, ModuleMembers { functions, types });
        }
        ModuleIndex { modules: map }
    }
}

/// Check whether a function in a compiled module is "abort-only": a straight-line
/// sequence of instructions ending in `Abort` with no `Ret` and no branches.
/// Such functions are effectively disabled stubs.
fn is_abort_only(module: &CompiledModule, func_name: &str) -> bool {
    let Some(fdef) = module.function_defs.iter().find(|fdef| {
        let handle = module.function_handle_at(fdef.function);
        module.identifier_at(handle.name).as_str() == func_name
    }) else {
        return false;
    };
    let Some(code_unit) = &fdef.code else {
        return false;
    };
    let code = &code_unit.code;
    if code.is_empty() {
        return false;
    }
    // Must end with Abort.
    if !matches!(code.last(), Some(Bytecode::Abort)) {
        return false;
    }
    // Must have no Ret (every path aborts).
    if code.iter().any(|bc| matches!(bc, Bytecode::Ret)) {
        return false;
    }
    // Must have no branches (straight-line code only).
    if code.iter().any(|bc| {
        matches!(
            bc,
            Bytecode::BrTrue(_) | Bytecode::BrFalse(_) | Bytecode::Branch(_)
        )
    }) {
        return false;
    }
    true
}

/// Extract the self-address shared by all modules in a package.
fn package_address(modules: &[CompiledModule]) -> AccountAddress {
    let addr = *modules[0].address_identifier_at(modules[0].self_handle().address);
    debug_assert!(
        modules
            .iter()
            .all(|m| { *m.address_identifier_at(m.self_handle().address) == addr })
    );
    addr
}

fn build_model(modules: &[CompiledModule]) -> compiled_model::Model {
    crate::dependency::build_model(modules)
}

fn decompile_model(
    model: compiled_model::Model,
) -> Result<move_decompiler::ast::Decompiled<WithoutSource>> {
    move_decompiler::translate::model(model).context("decompilation failed")
}

/// Check whether a function changed between two model versions using
/// normalized bytecode equivalence.
fn check_function_changed(
    before: &move_model_2::model::Model<WithoutSource>,
    after: &move_model_2::model::Model<WithoutSource>,
    module_name: &str,
    func_name: &str,
) -> bool {
    let mod_sym = Symbol::from(module_name);
    let func_sym = Symbol::from(func_name);

    let bf = before
        .modules()
        .find(|m| m.name() == mod_sym)
        .and_then(|m| {
            let compiled = m.compiled();
            compiled.functions.get(&func_sym).cloned()
        });
    let af = after.modules().find(|m| m.name() == mod_sym).and_then(|m| {
        let compiled = m.compiled();
        compiled.functions.get(&func_sym).cloned()
    });

    match (bf, af) {
        (Some(b), Some(a)) => !b.equivalent(&a),
        _ => true, // if we can't find one, treat as changed
    }
}

/// Render a single function from the decompiled output.
fn render_single_function<S: SourceKind>(
    decompiled: &move_decompiler::ast::Decompiled<S>,
    pkg_addr: AccountAddress,
    module_name: &str,
    func_name: &str,
) -> Result<String> {
    let mod_sym = Symbol::from(module_name);
    let func_sym = Symbol::from(func_name);

    // Find the package by address (framework modules may share module names).
    let pkg = decompiled
        .packages
        .iter()
        .find(|p| p.address == pkg_addr)
        .with_context(|| format!("package {pkg_addr} not found in decompiled output"))?;

    let ast_mod = pkg.modules.get(&mod_sym).with_context(|| {
        format!("module `{module_name}` not found in decompiled output for package {pkg_addr}")
    })?;

    let ast_func = ast_mod.functions.get(&func_sym).with_context(|| {
        let available: Vec<_> = ast_mod.functions.keys().map(|k| k.as_str()).collect();
        format!(
            "function `{module_name}::{func_name}` not found in decompiled output \
             (available: {available:?})"
        )
    })?;

    // Build a synthetic single-function AST module.
    let mut single_fn_mod = ast_mod.clone();
    single_fn_mod.functions = BTreeMap::from([(func_sym, ast_func.clone())]);

    // Find the model package and module for signature information.
    let model_pkg = decompiled
        .model
        .maybe_package(&pkg.address)
        .with_context(|| format!("package {} not found in model", pkg.address))?;
    let model_mod = model_pkg
        .maybe_module(mod_sym)
        .with_context(|| format!("module `{module_name}` not found in model"))?;

    let pkg_name = pkg
        .name
        .map(|s| s.as_str().to_owned())
        .unwrap_or_else(|| format!("{}", pkg.address));

    let doc = move_decompiler::pretty_printer::module(
        &decompiled.model,
        &pkg_name,
        model_mod,
        &single_fn_mod,
    )
    .with_context(|| format!("decompilation error for `{module_name}::{func_name}`"))?;

    let full = doc.render(100);
    Ok(extract_function_section(&full))
}

/// Extract the text after the `// -- functions --` marker from decompiled output.
fn extract_function_section(text: &str) -> String {
    // The pretty printer emits sections like:
    //   // -- structs --
    //   // -- functions --
    // We want everything after "// -- functions --".
    if let Some(idx) = text.find("// -- functions --") {
        let after = &text[idx + "// -- functions --".len()..];
        let trimmed = after.trim();
        // Remove the trailing closing brace of the module if present.
        if let Some(stripped) = trimmed.strip_suffix('}') {
            stripped.trim_end().to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        // Fallback: return everything after the module header line.
        text.to_string()
    }
}

// ---------------------------------------------------------------------------
// Unified diff
// ---------------------------------------------------------------------------

/// Produce a unified-diff style output from two multi-line strings.
fn unified_diff(before: &str, after: &str) -> String {
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    let m = a.len();
    let n = b.len();

    // Build LCS table.
    let mut dp = vec![vec![0u32; n + 1]; m + 1];
    for i in 1..=m {
        for j in 1..=n {
            dp[i][j] = if a[i - 1] == b[j - 1] {
                dp[i - 1][j - 1] + 1
            } else {
                dp[i - 1][j].max(dp[i][j - 1])
            };
        }
    }

    // Backtrack to produce diff lines.
    let mut lines: Vec<String> = Vec::new();
    let (mut i, mut j) = (m, n);
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && a[i - 1] == b[j - 1] {
            lines.push(format!(" {}", a[i - 1]));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || dp[i][j - 1] >= dp[i - 1][j]) {
            lines.push(format!("+{}", b[j - 1]));
            j -= 1;
        } else {
            lines.push(format!("-{}", a[i - 1]));
            i -= 1;
        }
    }
    lines.reverse();
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Display
// ---------------------------------------------------------------------------

impl PackageDiff {
    pub fn display(&self) {
        if !self.modules_added.is_empty() {
            println!("Modules added:");
            for m in &self.modules_added {
                println!("  + {m}");
            }
            println!();
        }
        if !self.modules_removed.is_empty() {
            println!("Modules removed:");
            for m in &self.modules_removed {
                println!("  - {m}");
            }
            println!();
        }
        for (mod_name, diff) in &self.module_diffs {
            println!("=== Module: {mod_name} ===");
            if !diff.types_added.is_empty() {
                println!("  Types added:");
                for t in &diff.types_added {
                    println!("    + {t}");
                }
            }
            if !diff.types_removed.is_empty() {
                println!("  Types removed:");
                for t in &diff.types_removed {
                    println!("    - {t}");
                }
            }
            if !diff.functions_added.is_empty() {
                println!("  Functions added:");
                for f in &diff.functions_added {
                    println!("    + {f}");
                }
            }
            if !diff.functions_removed.is_empty() {
                println!("  Functions removed:");
                for f in &diff.functions_removed {
                    println!("    - {f}");
                }
            }
            if !diff.functions_disabled.is_empty() {
                println!("  Functions disabled:");
                for f in &diff.functions_disabled {
                    println!("    - {f}");
                }
            }
            for fc in &diff.functions_changed {
                println!("  Function changed: {}", fc.name);
                let diff_text = unified_diff(&fc.before_text, &fc.after_text);
                for line in diff_text.lines() {
                    println!("    {line}");
                }
                println!();
            }
            if diff.types_added.is_empty()
                && diff.types_removed.is_empty()
                && diff.functions_added.is_empty()
                && diff.functions_removed.is_empty()
                && diff.functions_disabled.is_empty()
                && diff.functions_changed.is_empty()
            {
                println!("  (no changes)");
            }
            println!();
        }
        if self.modules_added.is_empty()
            && self.modules_removed.is_empty()
            && self.module_diffs.is_empty()
        {
            println!("No differences detected.");
        }
    }
}

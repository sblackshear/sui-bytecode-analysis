// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Pretty-formatting for access paths, function summaries, and Move types.
//!
//! Shared between the CLI (`summarize-package`) and snapshot tests so that both
//! produce the same human-readable output.

use std::fmt::Write;

use move_binary_format::CompiledModule;
use move_binary_format::file_format::SignatureToken;
use move_binary_format::normalized;
use move_symbol_pool::Symbol;

use crate::access_path::{AccessPath, Offset, Root};
use crate::dataflow::analyses::write_set::{FunctionSummary, Guard};
use crate::taint_spec::{SinkKind, SourceKind};
use crate::trace::TaintReport;
use crate::value::{BoolExp, CmpOp, Constant, Simplified, Value};

// =============================================================================
// Path formatting

/// Pretty-format an access path: `Formal(0).field` → `p0.field`.
pub fn format_path_pretty(path: &AccessPath) -> String {
    let mut out = format_root_pretty(path.root());
    for offset in path.offsets() {
        format_offset_pretty(&mut out, offset);
    }
    out
}

fn format_root_pretty(root: &Root) -> String {
    match root {
        Root::Formal(i) => format!("p{}", i),
        Root::Local(i) => format!("Local({})", i),
        Root::Return(i) => format!("Ret({})", i),
        Root::CallReturn {
            label,
            instr_idx,
            return_idx,
        } => format!("CallReturn{{B{},{},{}}}", label, instr_idx, return_idx),
        Root::Pack { label, instr_idx } => format!("Pack{{B{},{}}}", label, instr_idx),
    }
}

fn format_offset_pretty(out: &mut String, offset: &Offset) {
    match offset {
        Offset::Field(name) => write!(out, ".{}", name).unwrap(),
        Offset::VectorIndex(v) => write!(out, "[{}]", format_value_pretty(v)).unwrap(),
        Offset::DynamicField(v) | Offset::DynamicObjectField(v) => {
            write!(out, ".{{{}}}", format_value_pretty(v)).unwrap()
        }
        Offset::Wildcard => out.push_str(".*"),
    }
}

fn format_value_pretty(value: &Value) -> String {
    match value {
        Value::Constant(c) => format!("{}", c),
        Value::Env(path) => format_path_pretty(path),
        Value::FreshUID(_) => "@UID".to_string(),
        Value::Record(map) => {
            if map.is_empty() {
                "{}".to_string()
            } else {
                let fields: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k, format_value_pretty(v)))
                    .collect();
                format!("{{{}}}", fields.join(", "))
            }
        }
        Value::BoolExp(b) => format_bool_exp_pretty(b),
        Value::Unknown => "_".to_string(),
    }
}

fn format_bool_exp_pretty(b: &BoolExp) -> String {
    match b.simplify() {
        Simplified::True => "true".to_string(),
        Simplified::False => "false".to_string(),
        Simplified::Expr(simplified) => format_simplified_bool_exp(&simplified),
    }
}

fn format_simplified_bool_exp(b: &BoolExp) -> String {
    match b {
        // Display coercion patterns concisely
        BoolExp::Cmp(CmpOp::Eq, lhs, rhs) if is_bool_const(lhs, true) => format_value_pretty(rhs),
        BoolExp::Cmp(CmpOp::Eq, lhs, rhs) if is_bool_const(rhs, true) => format_value_pretty(lhs),
        BoolExp::Cmp(CmpOp::Neq, lhs, rhs) if is_bool_const(lhs, true) => {
            format!("(!{})", format_value_pretty(rhs))
        }
        BoolExp::Cmp(CmpOp::Neq, lhs, rhs) if is_bool_const(rhs, true) => {
            format!("(!{})", format_value_pretty(lhs))
        }
        BoolExp::Cmp(CmpOp::Eq, lhs, rhs) if is_bool_const(lhs, false) => {
            format!("(!{})", format_value_pretty(rhs))
        }
        BoolExp::Cmp(CmpOp::Eq, lhs, rhs) if is_bool_const(rhs, false) => {
            format!("(!{})", format_value_pretty(lhs))
        }
        BoolExp::Cmp(CmpOp::Neq, lhs, rhs) if is_bool_const(lhs, false) => format_value_pretty(rhs),
        BoolExp::Cmp(CmpOp::Neq, lhs, rhs) if is_bool_const(rhs, false) => format_value_pretty(lhs),
        // Normal cases
        BoolExp::Cmp(op, lhs, rhs) => {
            format!(
                "({} {} {})",
                format_value_pretty(lhs),
                op,
                format_value_pretty(rhs)
            )
        }
        BoolExp::And(a, b) => {
            format!(
                "({} && {})",
                format_bool_exp_pretty(a),
                format_bool_exp_pretty(b)
            )
        }
        BoolExp::Or(a, b) => {
            format!(
                "({} || {})",
                format_bool_exp_pretty(a),
                format_bool_exp_pretty(b)
            )
        }
        BoolExp::Not(e) => format!("(!{})", format_bool_exp_pretty(e)),
    }
}

fn is_bool_const(v: &Value, expected: bool) -> bool {
    matches!(v, Value::Constant(Constant::Bool(b)) if *b == expected)
}

/// Pretty-format a guard's conditions with simplification.
///
/// Returns `None` if the guard is effectively unconditional after simplification
/// (all clauses simplify to true and no unknown). Returns `Some("false")` if any
/// clause simplifies to false.
fn format_guard_pretty(guard: &Guard) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for b in &guard.clauses {
        match b.simplify() {
            Simplified::True => continue,
            Simplified::False => return Some("false".to_string()),
            Simplified::Expr(e) => parts.push(format_simplified_bool_exp(&e)),
        }
    }
    if guard.has_unknown {
        parts.push("<unknown>".to_string());
    }
    if parts.is_empty() {
        None
    } else if parts.len() == 1 {
        Some(parts.into_iter().next().unwrap())
    } else {
        Some(format!("({})", parts.join(" && ")))
    }
}

// =============================================================================
// Type formatting

/// Format a `SignatureToken` for display, resolving datatype names.
///
/// Types from `current_module` are shown without a module prefix.
pub fn format_signature_token(
    token: &SignatureToken,
    module: &CompiledModule,
    current_module: &str,
) -> String {
    use SignatureToken as ST;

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
            let datatype_handle = module.datatype_handle_at(*datatype_idx);
            let module_handle = module.module_handle_at(datatype_handle.module);

            if module_handle == module.self_handle() {
                module.identifier_at(datatype_handle.name).to_string()
            } else {
                let module_name = module.identifier_at(module_handle.name);
                let datatype_name = module.identifier_at(datatype_handle.name);
                format!("{}::{}", module_name, datatype_name)
            }
        }
        ST::DatatypeInstantiation(inst) => {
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

/// Format a `normalized::Type` for display.
///
/// Strips module prefix if from `current_module`, handles generics and primitives.
pub fn format_type_for_display(ty: &normalized::Type<Symbol>, current_module: &str) -> String {
    use normalized::Type as NT;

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

// =============================================================================
// Parameter resolution

/// Resolve function parameter types from a compiled module.
///
/// Returns `(formatted_types, num_params)`. Panics if the function is not
/// found in the module.
pub fn resolve_params(
    compiled_module: &CompiledModule,
    func_name: &str,
    module_name: &str,
) -> (Vec<String>, usize) {
    compiled_module
        .function_defs()
        .iter()
        .find_map(|func_def| {
            let handle = compiled_module.function_handle_at(func_def.function);
            if compiled_module.identifier_at(handle.name).as_str() == func_name {
                let sig = compiled_module.signature_at(handle.parameters);
                let types: Vec<String> = sig
                    .0
                    .iter()
                    .map(|token| format_signature_token(token, compiled_module, module_name))
                    .collect();
                Some((types, sig.0.len()))
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("function {} not found in module {}", func_name, module_name))
}

// =============================================================================
// Summary formatting

/// Pretty-format a function summary in the same style used by the CLI.
///
/// Produces output like:
/// ```text
/// module::func(p0: Type, p1: Type)
///   writes:
///     p0.field
///   Owned:
///     MyObj (from p0)
/// ```
pub fn format_summary_pretty(
    summary: &FunctionSummary,
    module_name: &str,
    func_name: &str,
    compiled_module: &CompiledModule,
) -> String {
    let mut out = String::new();

    // Build function signature
    let (param_types, _num_params) = resolve_params(compiled_module, func_name, module_name);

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

    writeln!(out, "{}", sig).unwrap();

    // Filter writes to formal-rooted paths
    let formal_writes: Vec<_> = summary
        .writes
        .iter_paths()
        .into_iter()
        .filter(|(path, _)| path.root().is_formal())
        .collect();

    if !formal_writes.is_empty() {
        writeln!(out, "  writes:").unwrap();
        for (path, guard) in formal_writes {
            let path_str = format_path_pretty(&path);
            if guard.is_unconditional() {
                writeln!(out, "    {}", path_str).unwrap();
            } else {
                match format_guard_pretty(guard) {
                    None => writeln!(out, "    {}", path_str).unwrap(),
                    Some(s) => writeln!(out, "    {} when {}", path_str, s).unwrap(),
                }
            }
        }
    }

    // Ownership flows
    for (ownership, inner) in &summary.ownership_flows {
        if inner.is_empty() {
            continue;
        }
        writeln!(out, "  {}:", ownership).unwrap();
        for ((path, ty), guard) in inner {
            let type_display = format_type_for_display(ty, module_name);
            let base = match path.root() {
                Root::Formal(_) => {
                    format!("{} (from {})", type_display, format_path_pretty(path))
                }
                Root::Pack { .. } => {
                    format!("{} (created)", type_display)
                }
                _ => {
                    format!("{} (returned)", type_display)
                }
            };
            if guard.is_unconditional() {
                writeln!(out, "    {}", base).unwrap();
            } else {
                match format_guard_pretty(guard) {
                    None => writeln!(out, "    {}", base).unwrap(),
                    Some(s) => writeln!(out, "    {} when {}", base, s).unwrap(),
                }
            }
        }
    }

    out
}

// =============================================================================
// Taint report formatting

/// Format a taint report with access-path-level detail.
///
/// Eager reports carry `sink_arg_paths`/`sink_arg_types` and produce rich
/// output like `p0.balance (Coin<SUI>) transferred to p1 [EntryInput]`.
/// Deferred reports (empty arg context) fall back to the simple format.
pub fn format_taint_report_pretty(report: &TaintReport) -> String {
    if !report.sink_arg_paths.is_empty() {
        if let Some(s) = format_with_detail(report) {
            return s;
        }
    }
    // Fallback: simple format
    format!("{}", report)
}

/// Try to format a report using its embedded sink-arg context. Returns `None`
/// if the sink kind doesn't have a rich formatter.
fn format_with_detail(report: &TaintReport) -> Option<String> {
    match &report.sink.kind {
        SinkKind::TransferRecipient => format_transfer_report(report),
        SinkKind::FreezeObject => format_freeze_share_report(report, "frozen"),
        SinkKind::ShareObject => format_freeze_share_report(report, "shared"),
        SinkKind::CoinSplit => format_coin_split_report(report),
        _ => None,
    }
}

/// Get the source label for a report: use `source_description` if set, else `source.kind`.
fn source_label(report: &TaintReport) -> String {
    report
        .source_description
        .clone()
        .unwrap_or_else(|| report.source.kind.to_string())
}

/// Format: `<object> (<type>) transferred to <recipient> [source]`
fn format_transfer_report(report: &TaintReport) -> Option<String> {
    // TransferRecipient: arg 0 = object, arg 1 = recipient
    let object_desc = format_arg_description(report, 0);
    let recipient_desc = format_tainted_path_or_arg(report, 1);

    Some(format!(
        "{} transferred to {} [{}]",
        object_desc,
        recipient_desc,
        source_label(report),
    ))
}

/// Format: `<object> (<type>) frozen/shared [source]`
fn format_freeze_share_report(report: &TaintReport, verb: &str) -> Option<String> {
    let object_desc = format_arg_description(report, 0);

    Some(format!(
        "{} {} [{}]",
        object_desc,
        verb,
        source_label(report),
    ))
}

/// Format: `<coin> (<type>) split with tainted amount <amount_path> [source]`
fn format_coin_split_report(report: &TaintReport) -> Option<String> {
    let coin_desc = format_arg_description(report, 0);
    let amount_desc = format_tainted_path_or_arg(report, 1);

    Some(format!(
        "{} split with tainted amount {} [{}]",
        coin_desc,
        amount_desc,
        source_label(report),
    ))
}

/// Format an argument's description: `<path> (<type>)` or `<type> (created)`.
fn format_arg_description(report: &TaintReport, arg_idx: usize) -> String {
    let type_str = report
        .sink_arg_types
        .get(arg_idx)
        .cloned()
        .unwrap_or_default();

    let paths = report.sink_arg_paths.get(arg_idx);

    // Pick the best path: prefer Formal-rooted, then Pack, then first available
    let best_path = paths.and_then(|ps| {
        ps.iter()
            .find(|p| p.root().is_formal())
            .or_else(|| ps.first())
    });

    match best_path {
        Some(path) if path.root().is_formal() => {
            let pretty = format_path_pretty(path);
            if type_str.is_empty() {
                pretty
            } else {
                format!("{} ({})", pretty, type_str)
            }
        }
        Some(path) if path.root().is_pack() => {
            if type_str.is_empty() {
                "(created)".to_string()
            } else {
                format!("{} (created)", type_str)
            }
        }
        _ => {
            if type_str.is_empty() {
                "?".to_string()
            } else {
                type_str
            }
        }
    }
}

/// Use the `tainted_path` from the report if available, otherwise fall back
/// to the report's `sink_arg_paths` for the given arg.
fn format_tainted_path_or_arg(report: &TaintReport, arg_idx: usize) -> String {
    // Prefer tainted_path from the report (it's the path in the taint trie
    // where the report was collected, which corresponds to the tainted arg)
    if let Some(path) = &report.tainted_path {
        if path.root().is_formal() {
            return format_path_pretty(path);
        }
    }

    // Fall back to report's arg paths
    let paths = report.sink_arg_paths.get(arg_idx);
    let best_path = paths.and_then(|ps| {
        ps.iter()
            .find(|p| p.root().is_formal())
            .or_else(|| ps.first())
    });

    match best_path {
        Some(path) => format_path_pretty(path),
        None => "?".to_string(),
    }
}

// =============================================================================
// Source description enrichment

/// Compute a human-readable source description from a tainted access path
/// and the function's parameter types.
///
/// For an `EntryInput` source with a `tainted_path` rooted at `Formal(i)`,
/// this returns the type name of parameter `i` with any field offsets appended
/// (e.g., `"Voucher.amount"`, `"u64"`, `"Balance<T0>"`).
///
/// Returns `None` for non-formal roots or if param types are unavailable.
pub fn format_source_description(path: &AccessPath, param_types: &[String]) -> Option<String> {
    let i = match path.root() {
        Root::Formal(i) => *i,
        _ => return None,
    };
    let raw_type = param_types.get(i)?;
    // Strip reference prefixes to get the base type name
    let base_type = raw_type
        .strip_prefix("&mut ")
        .or_else(|| raw_type.strip_prefix("&"))
        .unwrap_or(raw_type);

    let mut out = base_type.to_string();
    for offset in path.offsets() {
        format_offset_pretty(&mut out, offset);
    }
    Some(out)
}

/// Enrich `source_description` on all reports that have `EntryInput` sources.
///
/// Call this after analysis completes but before display, providing the
/// function's parameter types (as returned by `resolve_params`).
///
/// Tries the `tainted_path` first, then falls back to `Formal`-rooted paths
/// in `sink_arg_paths` (for eager reports where the tainted argument was
/// aliased through a local).
pub fn enrich_source_descriptions(reports: &mut [TaintReport], param_types: &[String]) {
    for report in reports.iter_mut() {
        if !matches!(report.source.kind, SourceKind::EntryInput) {
            continue;
        }
        // Try tainted_path first (works when it's Formal-rooted)
        if let Some(path) = &report.tainted_path {
            if let Some(desc) = format_source_description(path, param_types) {
                report.source_description = Some(desc);
                continue;
            }
        }
        // Fall back: search sink_arg_paths for a Formal-rooted path among
        // the tainted argument indexes
        let formal_path = report
            .sink
            .tainted_arg_indexes
            .iter()
            .filter_map(|&idx| report.sink_arg_paths.get(idx))
            .flat_map(|paths| paths.iter())
            .find(|p| p.root().is_formal());
        if let Some(path) = formal_path {
            report.source_description = format_source_description(path, param_types);
        }
    }
}

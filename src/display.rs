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
use crate::dataflow::analyses::write_set::FunctionSummary;
use crate::value::Value;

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
        Value::Env(path) => format!("Env({})", format_path_pretty(path)),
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
        Value::Unknown => "_".to_string(),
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
        for (path, _) in formal_writes {
            writeln!(out, "    {}", format_path_pretty(&path)).unwrap();
        }
    }

    // Ownership flows
    for (ownership, set) in &summary.ownership_flows {
        if set.is_empty() {
            continue;
        }
        writeln!(out, "  {}:", ownership).unwrap();
        for (path, ty) in set.iter() {
            let type_display = format_type_for_display(ty, module_name);
            match path.root() {
                Root::Formal(_) => {
                    writeln!(
                        out,
                        "    {} (from {})",
                        type_display,
                        format_path_pretty(path)
                    )
                    .unwrap();
                }
                Root::Pack { .. } => {
                    writeln!(out, "    {} (created)", type_display).unwrap();
                }
                _ => {
                    writeln!(out, "    {} (returned)", type_display).unwrap();
                }
            }
        }
    }

    out
}

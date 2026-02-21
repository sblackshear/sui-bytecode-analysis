// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Permission object analysis for Move packages on Sui.
//!
//! Identifies two kinds of permission-bearing struct types from compiled bytecode:
//!
//! - **Capabilities**: structs with the `key` ability whose name ends in `Cap` or
//!   `Capability`. These are conventionally passed as `&T` parameters to gate access
//!   to sensitive operations.
//!
//! - **Hot potatoes**: structs with *no* abilities (`AbilitySet::EMPTY`). Because they
//!   cannot be dropped, stored, or copied, the caller must consume them — making them
//!   a proof that some permission check has already occurred.

use std::collections::BTreeMap;

use move_binary_format::CompiledModule;
use move_binary_format::file_format::AbilitySet;
use move_binary_format::normalized as norm;
use move_symbol_pool::Symbol;

use crate::taint_spec::short_hex_literal;

// ── Data structures ─────────────────────────────────────────────────────────

/// Identifies a permission-bearing struct type (without generics).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PermissionTypeId {
    pub module_id: norm::ModuleId<Symbol>,
    pub type_name: Symbol,
}

impl std::fmt::Display for PermissionTypeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}::{}::{}",
            short_hex_literal(&self.module_id.address),
            self.module_id.name.as_str(),
            self.type_name.as_str(),
        )
    }
}

/// Classification of a permission object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionKind {
    /// Struct with `key` ability and name ending in "Cap" or "Capability".
    Capability,
    /// Struct with no abilities at all.
    HotPotato,
}

impl std::fmt::Display for PermissionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Capability => write!(f, "Capability"),
            Self::HotPotato => write!(f, "HotPotato"),
        }
    }
}

/// The result of permission analysis: a map from each permission type to its kind.
pub type PermissionObjectTable = BTreeMap<PermissionTypeId, PermissionKind>;

// ── Name heuristics ─────────────────────────────────────────────────────────

/// Returns `true` if the struct name matches the Sui capability naming convention
/// (ends with "Cap" or "Capability").
fn has_capability_name(name: &str) -> bool {
    name.ends_with("Cap") || name.ends_with("Capability")
}

// ── Analysis ────────────────────────────────────────────────────────────────

/// Analyze a package's compiled modules for permission objects.
///
/// Returns a table mapping each capability or hot-potato type to its
/// [`PermissionKind`].
pub fn analyze(modules: &[CompiledModule]) -> PermissionObjectTable {
    let mut table = PermissionObjectTable::new();

    for module in modules {
        let self_id = module.self_id();
        let module_id = norm::ModuleId {
            address: *self_id.address(),
            name: Symbol::from(self_id.name().as_str()),
        };

        for struct_def in module.struct_defs() {
            let handle = module.datatype_handle_at(struct_def.struct_handle);
            let name_str = module.identifier_at(handle.name).as_str();
            let abilities = handle.abilities;

            let kind = if abilities.has_key() && has_capability_name(name_str) {
                Some(PermissionKind::Capability)
            } else if abilities == AbilitySet::EMPTY {
                Some(PermissionKind::HotPotato)
            } else {
                None
            };

            if let Some(kind) = kind {
                let type_id = PermissionTypeId {
                    module_id,
                    type_name: Symbol::from(name_str),
                };
                table.insert(type_id, kind);
            }
        }
    }

    table
}

// ── Query helpers ───────────────────────────────────────────────────────────

/// Resolve a (possibly reference-wrapped) type to its [`PermissionTypeId`],
/// if it names a struct in the table.
fn resolve_type(
    ty: &norm::Type<Symbol>,
    table: &PermissionObjectTable,
) -> Option<PermissionTypeId> {
    match ty {
        norm::Type::Datatype(dt) => {
            let id = PermissionTypeId {
                module_id: dt.module.clone(),
                type_name: dt.name,
            };
            if table.contains_key(&id) {
                Some(id)
            } else {
                None
            }
        }
        norm::Type::Reference(_, inner) => resolve_type(inner, table),
        _ => None,
    }
}

/// Check whether `ty` (possibly a reference) is a known capability type.
pub fn is_capability(ty: &norm::Type<Symbol>, table: &PermissionObjectTable) -> bool {
    resolve_type(ty, table)
        .and_then(|id| table.get(&id))
        .copied()
        == Some(PermissionKind::Capability)
}

/// Check whether `ty` (possibly a reference) is a known hot potato type.
pub fn is_hot_potato(ty: &norm::Type<Symbol>, table: &PermissionObjectTable) -> bool {
    resolve_type(ty, table)
        .and_then(|id| table.get(&id))
        .copied()
        == Some(PermissionKind::HotPotato)
}

#[cfg(test)]
mod tests {
    use super::*;
    use move_core_types::account_address::AccountAddress;

    fn make_table(entries: &[(&str, &str, &str, PermissionKind)]) -> PermissionObjectTable {
        let mut table = PermissionObjectTable::new();
        for (addr, mod_name, type_name, kind) in entries {
            let id = PermissionTypeId {
                module_id: norm::ModuleId {
                    address: AccountAddress::from_hex_literal(addr).unwrap(),
                    name: Symbol::from(*mod_name),
                },
                type_name: Symbol::from(*type_name),
            };
            table.insert(id, *kind);
        }
        table
    }

    fn make_type(addr: &str, mod_name: &str, type_name: &str) -> norm::Type<Symbol> {
        norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: AccountAddress::from_hex_literal(addr).unwrap(),
                name: Symbol::from(mod_name),
            },
            name: Symbol::from(type_name),
            type_arguments: vec![],
        }))
    }

    // ── has_capability_name tests ───────────────────────────────────────

    #[test]
    fn cap_suffix_matches() {
        assert!(has_capability_name("AdminCap"));
        assert!(has_capability_name("Cap"));
    }

    #[test]
    fn capability_suffix_matches() {
        assert!(has_capability_name("MintCapability"));
        assert!(has_capability_name("Capability"));
    }

    #[test]
    fn no_cap_suffix() {
        assert!(!has_capability_name("MyObject"));
        assert!(!has_capability_name("Captain")); // "Cap" is not a suffix
        assert!(!has_capability_name(""));
    }

    // ── is_capability / is_hot_potato lookup tests ──────────────────────

    #[test]
    fn is_capability_direct() {
        let table = make_table(&[("0xabc", "m", "AdminCap", PermissionKind::Capability)]);
        let ty = make_type("0xabc", "m", "AdminCap");
        assert!(is_capability(&ty, &table));
        assert!(!is_hot_potato(&ty, &table));
    }

    #[test]
    fn is_hot_potato_direct() {
        let table = make_table(&[("0xabc", "m", "ProofReceipt", PermissionKind::HotPotato)]);
        let ty = make_type("0xabc", "m", "ProofReceipt");
        assert!(is_hot_potato(&ty, &table));
        assert!(!is_capability(&ty, &table));
    }

    #[test]
    fn lookup_through_immutable_reference() {
        let table = make_table(&[("0x1", "auth", "WriteCap", PermissionKind::Capability)]);
        let inner = make_type("0x1", "auth", "WriteCap");
        let ty = norm::Type::Reference(false, Box::new(inner));
        assert!(is_capability(&ty, &table));
    }

    #[test]
    fn lookup_through_mutable_reference() {
        let table = make_table(&[("0x5", "hp", "Receipt", PermissionKind::HotPotato)]);
        let inner = make_type("0x5", "hp", "Receipt");
        let ty = norm::Type::Reference(true, Box::new(inner));
        assert!(is_hot_potato(&ty, &table));
    }

    #[test]
    fn unknown_type_returns_false() {
        let table = make_table(&[("0xabc", "m", "AdminCap", PermissionKind::Capability)]);
        let ty = make_type("0xabc", "m", "SomethingElse");
        assert!(!is_capability(&ty, &table));
        assert!(!is_hot_potato(&ty, &table));
    }

    #[test]
    fn non_datatype_returns_false() {
        let table = make_table(&[("0xabc", "m", "AdminCap", PermissionKind::Capability)]);
        assert!(!is_capability(&norm::Type::U64, &table));
        assert!(!is_hot_potato(&norm::Type::Bool, &table));
    }

    // ── Display impls ───────────────────────────────────────────────────

    #[test]
    fn display_permission_kind() {
        assert_eq!(PermissionKind::Capability.to_string(), "Capability");
        assert_eq!(PermissionKind::HotPotato.to_string(), "HotPotato");
    }

    #[test]
    fn display_permission_type_id() {
        let id = PermissionTypeId {
            module_id: norm::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: Symbol::from("my_mod"),
            },
            type_name: Symbol::from("AdminCap"),
        };
        assert_eq!(id.to_string(), "0xabc::my_mod::AdminCap");
    }
}

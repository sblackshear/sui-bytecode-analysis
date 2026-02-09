// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Object metadata static analysis for Move packages on Sui.
//!
//! Discovers ownership, singleton, and dynamic-field metadata for every object
//! type (struct with `key` ability) declared by a package. Operates on compiled
//! bytecode using the stackless bytecode representation.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Result, bail};
use move_binary_format::CompiledModule;
use move_binary_format::normalized as norm;
use move_core_types::account_address::AccountAddress;
use move_model_2::{compiled_model::Model, model::ModelConfig};
use move_stackless_bytecode_2::ast::{DataOp, Instruction, LocalOp, RValue, RegId, Trivial};
use move_symbol_pool::Symbol;

use crate::call_graph::CallGraph;
use crate::entrypoints;

// ── Data structures ─────────────────────────────────────────────────────────

/// Identifies an object type (struct with `key` ability) without generics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectTypeId {
    pub module_id: norm::ModuleId<Symbol>,
    pub type_name: Symbol,
}

impl std::fmt::Display for ObjectTypeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}::{}::{}",
            self.module_id.address.to_hex_literal(),
            self.module_id.name.as_str(),
            self.type_name.as_str(),
        )
    }
}

/// How an object can be owned / transferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ownership {
    Owned,
    Immutable,
    Shared,
    Party,
    Receive,
}

impl std::fmt::Display for Ownership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owned => write!(f, "Owned"),
            Self::Immutable => write!(f, "Immutable"),
            Self::Shared => write!(f, "Shared"),
            Self::Party => write!(f, "Party"),
            Self::Receive => write!(f, "Receive"),
        }
    }
}

/// Metadata discovered for a single object type.
#[derive(Debug, Clone)]
pub struct ObjectMetadata {
    pub ownership: BTreeSet<Ownership>,
    pub singleton: bool,
    pub dynamic_fields: bool,
}

/// The result of analyzing a package: a table mapping each object type to its metadata.
pub type ObjectMetadataTable = BTreeMap<ObjectTypeId, ObjectMetadata>;

// ── Constants ───────────────────────────────────────────────────────────────

/// 0x2 — the Sui framework address.
pub(crate) fn sui_addr() -> AccountAddress {
    AccountAddress::from_hex_literal("0x2").unwrap()
}

// ── Step 2: Collect object types from CompiledModule ────────────────────────

/// Collect all struct types with `key` ability from compiled modules.
fn collect_object_types(modules: &[CompiledModule]) -> BTreeSet<ObjectTypeId> {
    let mut object_types = BTreeSet::new();

    for module in modules {
        let self_id = module.self_id();
        let module_id = norm::ModuleId {
            address: *self_id.address(),
            name: Symbol::from(self_id.name().as_str()),
        };

        for struct_def in module.struct_defs() {
            let handle = module.datatype_handle_at(struct_def.struct_handle);
            if handle.abilities.has_key() {
                let type_name = Symbol::from(module.identifier_at(handle.name).as_str());
                object_types.insert(ObjectTypeId {
                    module_id,
                    type_name,
                });
            }
        }
    }

    object_types
}

/// Build a fast lookup set: (address, module_name, type_name).
type ObjectTypeLookup = BTreeSet<(AccountAddress, Symbol, Symbol)>;

fn build_lookup(object_types: &BTreeSet<ObjectTypeId>) -> ObjectTypeLookup {
    object_types
        .iter()
        .map(|ot| (ot.module_id.address, ot.module_id.name, ot.type_name))
        .collect()
}

/// Check whether a normalized `Type<Symbol>` refers to a declared object type.
fn type_matches_object(ty: &norm::Type<Symbol>, lookup: &ObjectTypeLookup) -> Option<ObjectTypeId> {
    match ty {
        norm::Type::Datatype(dt) => {
            let key = (dt.module.address, dt.module.name, dt.name);
            if lookup.contains(&key) {
                Some(ObjectTypeId {
                    module_id: dt.module.clone(),
                    type_name: dt.name,
                })
            } else {
                None
            }
        }
        norm::Type::Reference(_, inner) => type_matches_object(inner, lookup),
        _ => None,
    }
}

// ── Step 3: Build infrastructure ────────────────────────────────────────────

type FunctionId = crate::call_graph::FunctionId;

/// Identify init functions: private functions named "init".
fn find_init_functions(modules: &[CompiledModule]) -> BTreeSet<FunctionId> {
    let mut inits = BTreeSet::new();

    for module in modules {
        let self_id = module.self_id();
        let module_id = norm::ModuleId {
            address: *self_id.address(),
            name: Symbol::from(self_id.name().as_str()),
        };

        for func_def in module.function_defs() {
            let handle = module.function_handle_at(func_def.function);
            let name_str = module.identifier_at(handle.name).as_str();
            if name_str == "init"
                && matches!(
                    func_def.visibility,
                    move_binary_format::file_format::Visibility::Private
                )
            {
                inits.insert((module_id, Symbol::from(name_str)));
            }
        }
    }

    inits
}

/// Compute transitive callee set for a function (including the function itself).
fn transitive_closure(func: &FunctionId, call_graph: &CallGraph) -> BTreeSet<FunctionId> {
    let mut set = BTreeSet::new();
    set.insert(*func);
    for callee in call_graph.transitive_callees(func) {
        set.insert(callee);
    }
    set
}

// ── Step 4: Ownership analysis ──────────────────────────────────────────────

/// Ownership transfer functions at 0x2::transfer.
pub(crate) struct TransferSpec {
    pub(crate) name: &'static str,
    pub(crate) ownership: Ownership,
    /// Which argument index carries the object type.
    pub(crate) arg_index: usize,
    /// Whether the arg type is wrapped (e.g. `Receiving<T>` → unwrap type_arguments[0]).
    pub(crate) unwrap: bool,
}

pub(crate) const TRANSFER_SPECS: &[TransferSpec] = &[
    TransferSpec {
        name: "transfer",
        ownership: Ownership::Owned,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "public_transfer",
        ownership: Ownership::Owned,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "freeze_object",
        ownership: Ownership::Immutable,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "public_freeze_object",
        ownership: Ownership::Immutable,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "share_object",
        ownership: Ownership::Shared,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "public_share_object",
        ownership: Ownership::Shared,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "party_transfer",
        ownership: Ownership::Party,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "public_party_transfer",
        ownership: Ownership::Party,
        arg_index: 0,
        unwrap: false,
    },
    TransferSpec {
        name: "receive",
        ownership: Ownership::Receive,
        arg_index: 1,
        unwrap: true,
    },
    TransferSpec {
        name: "public_receive",
        ownership: Ownership::Receive,
        arg_index: 1,
        unwrap: true,
    },
];

/// Analyze ownership for all object types across reachable functions.
fn analyze_ownership(
    stackless: &move_stackless_bytecode_2::ast::StacklessBytecode,
    reachable: &BTreeSet<FunctionId>,
    lookup: &ObjectTypeLookup,
) -> BTreeMap<ObjectTypeId, BTreeSet<Ownership>> {
    let mut result: BTreeMap<ObjectTypeId, BTreeSet<Ownership>> = BTreeMap::new();
    let sui = sui_addr();

    for package in &stackless.packages {
        for (_module_name, module) in &package.modules {
            for (_func_name, func) in &module.functions {
                let func_id: FunctionId = (
                    norm::ModuleId {
                        address: package.address,
                        name: module.name,
                    },
                    func.name,
                );

                if !reachable.contains(&func_id) {
                    continue;
                }

                for (_label, block) in &func.basic_blocks {
                    for instr in &block.instructions {
                        if let Instruction::AssignReg {
                            lhs: _,
                            rhs: RValue::Call { target, args },
                        } = instr
                        {
                            if target.0.address != sui || target.0.name.as_str() != "transfer" {
                                continue;
                            }

                            let fn_name = target.1.as_str();

                            for spec in TRANSFER_SPECS {
                                if fn_name != spec.name {
                                    continue;
                                }

                                if let Some(Trivial::Register(reg)) = args.get(spec.arg_index) {
                                    let ty: &norm::Type<Symbol> = &reg.ty;

                                    let obj_type = if spec.unwrap {
                                        // Unwrap Receiving<T> → T
                                        unwrap_type_arg(ty, lookup)
                                    } else {
                                        type_matches_object(ty, lookup)
                                    };

                                    if let Some(ot) = obj_type {
                                        result.entry(ot).or_default().insert(spec.ownership);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    result
}

/// Unwrap a type like `Receiving<T>` to get T, then check if T matches an object type.
fn unwrap_type_arg(ty: &norm::Type<Symbol>, lookup: &ObjectTypeLookup) -> Option<ObjectTypeId> {
    match ty {
        norm::Type::Datatype(dt) => {
            if let Some(inner) = dt.type_arguments.first() {
                type_matches_object(inner, lookup)
            } else {
                None
            }
        }
        norm::Type::Reference(_, inner) => unwrap_type_arg(inner, lookup),
        _ => None,
    }
}

// ── Step 5: Singleton analysis ──────────────────────────────────────────────

/// For each function, collect the set of object types packed.
fn collect_pack_sites(
    stackless: &move_stackless_bytecode_2::ast::StacklessBytecode,
    lookup: &ObjectTypeLookup,
) -> BTreeMap<FunctionId, BTreeSet<ObjectTypeId>> {
    let mut pack_map: BTreeMap<FunctionId, BTreeSet<ObjectTypeId>> = BTreeMap::new();

    for package in &stackless.packages {
        for (_module_name, module) in &package.modules {
            for (_func_name, func) in &module.functions {
                let func_id: FunctionId = (
                    norm::ModuleId {
                        address: package.address,
                        name: module.name,
                    },
                    func.name,
                );

                for (_label, block) in &func.basic_blocks {
                    for instr in &block.instructions {
                        if let Instruction::AssignReg {
                            lhs: _,
                            rhs:
                                RValue::Data {
                                    op: DataOp::Pack(struct_ref),
                                    ..
                                },
                        } = instr
                        {
                            let key = (
                                struct_ref.struct_.defining_module.address,
                                struct_ref.struct_.defining_module.name,
                                struct_ref.struct_.name,
                            );
                            if lookup.contains(&key) {
                                pack_map.entry(func_id).or_default().insert(ObjectTypeId {
                                    module_id: struct_ref.struct_.defining_module.clone(),
                                    type_name: struct_ref.struct_.name,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    pack_map
}

/// Determine which object types are singletons.
///
/// A type is a singleton if it is packed only in a module's `init` function
/// (or its transitive callees) and not in any non-init entrypoint's reachable set.
fn analyze_singletons(
    pack_map: &BTreeMap<FunctionId, BTreeSet<ObjectTypeId>>,
    init_functions: &BTreeSet<FunctionId>,
    entrypoints: &BTreeSet<FunctionId>,
    call_graph: &CallGraph,
) -> BTreeSet<ObjectTypeId> {
    let mut singletons = BTreeSet::new();

    // Collect types packed in init reachable sets.
    let mut init_packed: BTreeSet<ObjectTypeId> = BTreeSet::new();
    for init_fn in init_functions {
        let reachable = transitive_closure(init_fn, call_graph);
        for func_id in &reachable {
            if let Some(types) = pack_map.get(func_id) {
                init_packed.extend(types.iter().cloned());
            }
        }
    }

    // Collect types packed in non-init entrypoint reachable sets.
    let non_init_entrypoints: BTreeSet<_> =
        entrypoints.difference(init_functions).copied().collect();

    let mut non_init_packed: BTreeSet<ObjectTypeId> = BTreeSet::new();
    for ep in &non_init_entrypoints {
        let reachable = transitive_closure(ep, call_graph);
        for func_id in &reachable {
            if let Some(types) = pack_map.get(func_id) {
                non_init_packed.extend(types.iter().cloned());
            }
        }
    }

    // A type is singleton if packed in init but not in any non-init entrypoint.
    for ot in &init_packed {
        if !non_init_packed.contains(ot) {
            singletons.insert(ot.clone());
        }
    }

    singletons
}

// ── Step 6: Dynamic field analysis ──────────────────────────────────────────

/// Analyze dynamic field usage via register-level UID tracking.
fn analyze_dynamic_fields(
    stackless: &move_stackless_bytecode_2::ast::StacklessBytecode,
    reachable: &BTreeSet<FunctionId>,
    lookup: &ObjectTypeLookup,
) -> BTreeSet<ObjectTypeId> {
    let mut dyn_field_types = BTreeSet::new();
    let sui = sui_addr();

    for package in &stackless.packages {
        for (_module_name, module) in &package.modules {
            for (_func_name, func) in &module.functions {
                let func_id: FunctionId = (
                    norm::ModuleId {
                        address: package.address,
                        name: module.name,
                    },
                    func.name,
                );

                if !reachable.contains(&func_id) {
                    continue;
                }

                // Per-function register/local tracking
                let mut reg_tracking: HashMap<RegId, ObjectTypeId> = HashMap::new();
                let mut local_tracking: HashMap<usize, ObjectTypeId> = HashMap::new();

                // Iterate basic blocks in label order (entry block first)
                let mut labels: Vec<_> = func.basic_blocks.keys().copied().collect();
                labels.sort();

                for label in labels {
                    let block = &func.basic_blocks[&label];
                    for instr in &block.instructions {
                        match instr {
                            // Rule 1: BorrowField on UID field → track the register
                            Instruction::AssignReg {
                                lhs,
                                rhs:
                                    RValue::Data {
                                        op:
                                            DataOp::MutBorrowField(field_ref)
                                            | DataOp::ImmBorrowField(field_ref),
                                        ..
                                    },
                            } => {
                                if is_uid_field(field_ref, &sui) {
                                    let struct_key = (
                                        field_ref.struct_.defining_module.address,
                                        field_ref.struct_.defining_module.name,
                                        field_ref.struct_.name,
                                    );
                                    if lookup.contains(&struct_key) {
                                        if let Some(reg) = lhs.first() {
                                            reg_tracking.insert(
                                                reg.name,
                                                ObjectTypeId {
                                                    module_id: field_ref
                                                        .struct_
                                                        .defining_module
                                                        .clone(),
                                                    type_name: field_ref.struct_.name,
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                            // Rule 2: StoreLoc from tracked register → track the local
                            Instruction::StoreLoc {
                                loc,
                                value: Trivial::Register(reg),
                            } => {
                                if let Some(ot) = reg_tracking.get(&reg.name) {
                                    local_tracking.insert(*loc, ot.clone());
                                }
                            }
                            // Rule 3: Load from tracked local → track the register
                            Instruction::AssignReg {
                                lhs,
                                rhs:
                                    RValue::Local {
                                        op: LocalOp::Move | LocalOp::Copy | LocalOp::Borrow(_),
                                        arg,
                                    },
                            } => {
                                if let Some(ot) = local_tracking.get(arg) {
                                    if let Some(reg) = lhs.first() {
                                        reg_tracking.insert(reg.name, ot.clone());
                                    }
                                }
                            }
                            // Rule 4: Call to dynamic_field::add or dynamic_object_field::add
                            Instruction::AssignReg {
                                lhs: _,
                                rhs: RValue::Call { target, args },
                            } => {
                                if target.0.address == sui
                                    && (target.0.name.as_str() == "dynamic_field"
                                        || target.0.name.as_str() == "dynamic_object_field")
                                    && target.1.as_str() == "add"
                                {
                                    if let Some(Trivial::Register(reg)) = args.first() {
                                        if let Some(ot) = reg_tracking.get(&reg.name) {
                                            dyn_field_types.insert(ot.clone());
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    dyn_field_types
}

/// Check if a FieldRef points to a field of type `0x2::object::UID`.
fn is_uid_field(field_ref: &norm::FieldRef<Symbol>, sui: &AccountAddress) -> bool {
    match &field_ref.field.type_ {
        norm::Type::Datatype(dt) => {
            dt.module.address == *sui
                && dt.module.name.as_str() == "object"
                && dt.name.as_str() == "UID"
        }
        _ => false,
    }
}

// ── Step 7: Public API ──────────────────────────────────────────────────────

/// Analyze a package's compiled modules for object metadata.
///
/// Returns a table mapping each object type (struct with `key` ability) to its
/// ownership, singleton, and dynamic field metadata.
pub fn analyze(modules: &[CompiledModule]) -> Result<ObjectMetadataTable> {
    // Step 2: Collect object types.
    let object_types = collect_object_types(modules);
    if object_types.is_empty() {
        return Ok(ObjectMetadataTable::new());
    }
    let lookup = build_lookup(&object_types);

    // Step 3: Build model, call graph, entrypoints.
    let address_map = BTreeMap::new();
    let config = ModelConfig {
        allow_missing_dependencies: true,
    };
    let model = Model::from_compiled_with_config(config, &address_map, modules.to_vec());
    let call_graph = CallGraph::from_model(&model);
    let visibility = entrypoints::extract_visibility(modules);
    let mut all_entrypoints = entrypoints::compute_entrypoints(&visibility, &call_graph);

    // Add init functions to entrypoints set.
    let init_functions = find_init_functions(modules);
    all_entrypoints.extend(init_functions.iter().copied());

    // Compute reachable function set.
    let mut entrypoint_reachable = BTreeSet::new();
    for ep in &all_entrypoints {
        entrypoint_reachable.insert(*ep);
        for callee in call_graph.transitive_callees(ep) {
            entrypoint_reachable.insert(callee);
        }
    }

    // Build stackless bytecode.
    let stackless = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        move_stackless_bytecode_2::from_model(&model, false)
    })) {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(panic) => {
            let msg = panic
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            bail!("stackless bytecode translator panicked: {msg}");
        }
    };

    // Step 4: Ownership analysis.
    let ownership_map = analyze_ownership(&stackless, &entrypoint_reachable, &lookup);

    // Step 5: Singleton analysis.
    let pack_map = collect_pack_sites(&stackless, &lookup);
    let singletons = analyze_singletons(&pack_map, &init_functions, &all_entrypoints, &call_graph);

    // Step 6: Dynamic field analysis.
    let dyn_field_types = analyze_dynamic_fields(&stackless, &entrypoint_reachable, &lookup);

    // Assemble results.
    let mut table = ObjectMetadataTable::new();
    for ot in &object_types {
        table.insert(
            ot.clone(),
            ObjectMetadata {
                ownership: ownership_map.get(ot).cloned().unwrap_or_default(),
                singleton: singletons.contains(ot),
                dynamic_fields: dyn_field_types.contains(ot),
            },
        );
    }

    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_type_matches_object_basic() {
        let mut lookup = ObjectTypeLookup::new();
        let addr = AccountAddress::from_hex_literal("0xabc").unwrap();
        let mod_name = Symbol::from("my_module");
        let type_name = Symbol::from("MyObject");
        lookup.insert((addr, mod_name, type_name));

        let ty = norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: addr,
                name: mod_name,
            },
            name: type_name,
            type_arguments: vec![],
        }));

        let result = type_matches_object(&ty, &lookup);
        assert!(result.is_some());
        let ot = result.unwrap();
        assert_eq!(ot.module_id.address, addr);
        assert_eq!(ot.type_name, type_name);
    }

    #[test]
    fn test_type_matches_object_no_match() {
        let lookup = ObjectTypeLookup::new();
        let addr = AccountAddress::from_hex_literal("0xabc").unwrap();

        let ty = norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: addr,
                name: Symbol::from("mod"),
            },
            name: Symbol::from("NotAnObject"),
            type_arguments: vec![],
        }));

        assert!(type_matches_object(&ty, &lookup).is_none());
    }

    #[test]
    fn test_type_matches_object_through_reference() {
        let mut lookup = ObjectTypeLookup::new();
        let addr = AccountAddress::from_hex_literal("0x1").unwrap();
        let mod_name = Symbol::from("m");
        let type_name = Symbol::from("Obj");
        lookup.insert((addr, mod_name, type_name));

        let inner = norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: addr,
                name: mod_name,
            },
            name: type_name,
            type_arguments: vec![],
        }));
        let ty = norm::Type::Reference(true, Box::new(inner));

        assert!(type_matches_object(&ty, &lookup).is_some());
    }

    #[test]
    fn test_type_matches_ignores_type_args() {
        let mut lookup = ObjectTypeLookup::new();
        let addr = AccountAddress::from_hex_literal("0x5").unwrap();
        let mod_name = Symbol::from("generic_mod");
        let type_name = Symbol::from("GenericObj");
        lookup.insert((addr, mod_name, type_name));

        let ty = norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: addr,
                name: mod_name,
            },
            name: type_name,
            type_arguments: vec![norm::Type::U64],
        }));

        assert!(type_matches_object(&ty, &lookup).is_some());
    }

    #[test]
    fn test_unwrap_type_arg() {
        let mut lookup = ObjectTypeLookup::new();
        let addr = AccountAddress::from_hex_literal("0xabc").unwrap();
        let mod_name = Symbol::from("my_module");
        let type_name = Symbol::from("MyObject");
        lookup.insert((addr, mod_name, type_name));

        // Simulate Receiving<MyObject>
        let inner = norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: addr,
                name: mod_name,
            },
            name: type_name,
            type_arguments: vec![],
        }));
        let receiving = norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: sui_addr(),
                name: Symbol::from("transfer"),
            },
            name: Symbol::from("Receiving"),
            type_arguments: vec![inner],
        }));

        let result = unwrap_type_arg(&receiving, &lookup);
        assert!(result.is_some());
        assert_eq!(result.unwrap().type_name.as_str(), "MyObject");
    }

    #[test]
    fn test_is_uid_field() {
        use std::rc::Rc;

        let sui = sui_addr();

        let uid_ty = norm::Type::Datatype(Box::new(norm::Datatype {
            module: norm::ModuleId {
                address: sui,
                name: Symbol::from("object"),
            },
            name: Symbol::from("UID"),
            type_arguments: vec![],
        }));

        let field = Rc::new(norm::Field {
            name: Symbol::from("id"),
            type_: uid_ty,
        });

        let struct_ = Rc::new(norm::Struct {
            defining_module: norm::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: Symbol::from("my_module"),
            },
            name: Symbol::from("MyObject"),
            abilities: move_binary_format::file_format::AbilitySet::EMPTY,
            type_parameters: vec![],
            fields: norm::Fields(Default::default()),
        });

        let field_ref = norm::FieldRef {
            struct_,
            field,
            instantiation: Rc::new(vec![]),
        };

        assert!(is_uid_field(&field_ref, &sui));
    }

    #[test]
    fn test_is_uid_field_non_uid() {
        use std::rc::Rc;

        let sui = sui_addr();

        let non_uid_ty = norm::Type::U64;

        let field = Rc::new(norm::Field {
            name: Symbol::from("value"),
            type_: non_uid_ty,
        });

        let struct_ = Rc::new(norm::Struct {
            defining_module: norm::ModuleId {
                address: AccountAddress::from_hex_literal("0xabc").unwrap(),
                name: Symbol::from("my_module"),
            },
            name: Symbol::from("MyObject"),
            abilities: move_binary_format::file_format::AbilitySet::EMPTY,
            type_parameters: vec![],
            fields: norm::Fields(Default::default()),
        });

        let field_ref = norm::FieldRef {
            struct_,
            field,
            instantiation: Rc::new(vec![]),
        };

        assert!(!is_uid_field(&field_ref, &sui));
    }

    #[test]
    fn test_object_type_id_display() {
        let ot = ObjectTypeId {
            module_id: norm::ModuleId {
                address: AccountAddress::from_hex_literal("0x2").unwrap(),
                name: Symbol::from("coin"),
            },
            type_name: Symbol::from("Coin"),
        };
        assert!(ot.to_string().ends_with("::coin::Coin"));
    }
}

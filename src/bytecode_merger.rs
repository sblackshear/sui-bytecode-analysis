// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Merges compiled test modules with original bytecode implementations.
//!
//! This module takes test functions from a compiled stub module and merges them
//! into the original bytecode module, creating a combined module that can be
//! executed by the Move VM.

use anyhow::{Context, Result, bail};
use move_binary_format::{
    CompiledModule,
    file_format::{
        AddressIdentifierIndex, Bytecode, CodeUnit, ConstantPoolIndex, DatatypeHandleIndex,
        EnumDefInstantiationIndex, EnumDefinitionIndex, FieldHandleIndex, FieldInstantiationIndex,
        FunctionDefinition, FunctionDefinitionIndex, FunctionHandle, FunctionHandleIndex,
        FunctionInstantiationIndex, IdentifierIndex, ModuleHandleIndex, Signature, SignatureIndex,
        SignatureToken, StructDefInstantiationIndex, StructDefinitionIndex, VariantHandleIndex,
        VariantInstantiationHandleIndex,
    },
};
use std::collections::BTreeMap;

/// Merges test functions from a compiled test module into an original bytecode module.
pub struct BytecodeMerger {
    /// The base module (starts as clone of original, gets modified)
    base: CompiledModule,
    /// The test module containing test function definitions
    tests: CompiledModule,
}

/// Maps indices from the test module to indices in the merged module.
#[derive(Default)]
struct IndexRemap {
    identifiers: BTreeMap<IdentifierIndex, IdentifierIndex>,
    signatures: BTreeMap<SignatureIndex, SignatureIndex>,
    address_identifiers: BTreeMap<AddressIdentifierIndex, AddressIdentifierIndex>,
    constants: BTreeMap<ConstantPoolIndex, ConstantPoolIndex>,
    module_handles: BTreeMap<ModuleHandleIndex, ModuleHandleIndex>,
    datatype_handles: BTreeMap<DatatypeHandleIndex, DatatypeHandleIndex>,
    function_handles: BTreeMap<FunctionHandleIndex, FunctionHandleIndex>,
    field_handles: BTreeMap<FieldHandleIndex, FieldHandleIndex>,
    struct_defs: BTreeMap<StructDefinitionIndex, StructDefinitionIndex>,
    enum_defs: BTreeMap<EnumDefinitionIndex, EnumDefinitionIndex>,
    function_instantiations: BTreeMap<FunctionInstantiationIndex, FunctionInstantiationIndex>,
    struct_def_instantiations: BTreeMap<StructDefInstantiationIndex, StructDefInstantiationIndex>,
    field_instantiations: BTreeMap<FieldInstantiationIndex, FieldInstantiationIndex>,
    enum_def_instantiations: BTreeMap<EnumDefInstantiationIndex, EnumDefInstantiationIndex>,
    variant_handles: BTreeMap<VariantHandleIndex, VariantHandleIndex>,
    variant_instantiation_handles:
        BTreeMap<VariantInstantiationHandleIndex, VariantInstantiationHandleIndex>,
}

impl BytecodeMerger {
    /// Create a new merger from an original module and a compiled test module.
    ///
    /// The modules must have the same module ID (address and name).
    pub fn new(original: CompiledModule, tests: CompiledModule) -> Result<Self> {
        if original.self_id() != tests.self_id() {
            bail!(
                "Module ID mismatch: original is {}, tests is {}",
                original.self_id(),
                tests.self_id()
            );
        }

        Ok(Self {
            base: original,
            tests,
        })
    }

    /// Merge the test functions into the original module.
    pub fn merge(mut self) -> Result<CompiledModule> {
        // Find test functions (functions in tests that don't exist in original)
        let test_func_indices = self.find_test_functions();

        if test_func_indices.is_empty() {
            return Ok(self.base);
        }

        // Build index remapping by merging all pools
        let remap = self.build_remap()?;

        // Add test functions to the base module
        for func_def_idx in test_func_indices {
            self.add_test_function(func_def_idx, &remap)?;
        }

        Ok(self.base)
    }

    /// Find functions in the test module that don't exist in the original.
    fn find_test_functions(&self) -> Vec<FunctionDefinitionIndex> {
        // Build set of function names in original module
        let original_func_names: std::collections::HashSet<_> = self
            .base
            .function_defs()
            .iter()
            .map(|def| {
                let handle = self.base.function_handle_at(def.function);
                self.base.identifier_at(handle.name).to_string()
            })
            .collect();

        // Find functions in test module that aren't in original
        self.tests
            .function_defs()
            .iter()
            .enumerate()
            .filter_map(|(idx, def)| {
                let handle = self.tests.function_handle_at(def.function);
                let name = self.tests.identifier_at(handle.name).to_string();
                if original_func_names.contains(&name) {
                    None
                } else {
                    Some(FunctionDefinitionIndex(idx as u16))
                }
            })
            .collect()
    }

    /// Build the index remapping by merging pools from test module into base.
    fn build_remap(&mut self) -> Result<IndexRemap> {
        let mut remap = IndexRemap::default();

        // Collect test module data first to avoid borrow checker issues
        let test_identifiers: Vec<_> = self.tests.identifiers().to_vec();
        let test_address_identifiers: Vec<_> = self.tests.address_identifiers().to_vec();
        let test_constants: Vec<_> = self.tests.constant_pool().to_vec();
        let test_signatures: Vec<_> = self.tests.signatures().to_vec();
        let test_module_handles: Vec<_> = self.tests.module_handles().to_vec();
        let test_datatype_handles: Vec<_> = self.tests.datatype_handles().to_vec();
        let test_field_handles: Vec<_> = self.tests.field_handles().to_vec();
        let test_function_handles: Vec<_> = self.tests.function_handles().to_vec();
        let test_function_instantiations: Vec<_> = self.tests.function_instantiations().to_vec();
        let test_struct_def_instantiations: Vec<_> = self.tests.struct_def_instantiations.to_vec();
        let test_field_instantiations: Vec<_> = self.tests.field_instantiations().to_vec();
        let test_enum_def_instantiations: Vec<_> = self.tests.enum_def_instantiations.to_vec();
        let test_variant_handles: Vec<_> = self.tests.variant_handles().to_vec();
        let test_variant_instantiation_handles: Vec<_> =
            self.tests.variant_instantiation_handles().to_vec();
        let num_struct_defs = self.tests.struct_defs().len();
        let num_enum_defs = self.tests.enum_defs().len();

        // Merge identifiers
        for (test_idx, ident) in test_identifiers.iter().enumerate() {
            let base_idx = self.find_or_add_identifier(ident.as_str());
            remap
                .identifiers
                .insert(IdentifierIndex(test_idx as u16), base_idx);
        }

        // Merge address identifiers
        for (test_idx, addr) in test_address_identifiers.iter().enumerate() {
            let base_idx = self.find_or_add_address_identifier(*addr);
            remap
                .address_identifiers
                .insert(AddressIdentifierIndex(test_idx as u16), base_idx);
        }

        // Merge constants
        for (test_idx, constant) in test_constants.into_iter().enumerate() {
            let base_idx = self.find_or_add_constant(constant);
            remap
                .constants
                .insert(ConstantPoolIndex(test_idx as u16), base_idx);
        }

        // Merge signatures - need to remap first
        for (test_idx, sig) in test_signatures.into_iter().enumerate() {
            let remapped_sig = Self::remap_signature_static(&sig, &remap);
            let base_idx = self.find_or_add_signature(remapped_sig);
            remap
                .signatures
                .insert(SignatureIndex(test_idx as u16), base_idx);
        }

        // Merge module handles
        for (test_idx, handle) in test_module_handles.iter().enumerate() {
            let remapped_handle = move_binary_format::file_format::ModuleHandle {
                address: *remap
                    .address_identifiers
                    .get(&handle.address)
                    .context("Missing address identifier in remap")?,
                name: *remap
                    .identifiers
                    .get(&handle.name)
                    .context("Missing identifier in remap")?,
            };
            let base_idx = self.find_or_add_module_handle(remapped_handle);
            remap
                .module_handles
                .insert(ModuleHandleIndex(test_idx as u16), base_idx);
        }

        // Merge datatype handles
        for (test_idx, handle) in test_datatype_handles.into_iter().enumerate() {
            let remapped_handle = move_binary_format::file_format::DatatypeHandle {
                module: *remap
                    .module_handles
                    .get(&handle.module)
                    .context("Missing module handle in remap")?,
                name: *remap
                    .identifiers
                    .get(&handle.name)
                    .context("Missing identifier in remap")?,
                abilities: handle.abilities,
                type_parameters: handle.type_parameters,
            };
            let base_idx = self.find_or_add_datatype_handle(remapped_handle);
            remap
                .datatype_handles
                .insert(DatatypeHandleIndex(test_idx as u16), base_idx);
        }

        // Map struct definitions (these should exist in original)
        for test_idx in 0..num_struct_defs {
            remap.struct_defs.insert(
                StructDefinitionIndex(test_idx as u16),
                StructDefinitionIndex(test_idx as u16),
            );
        }

        // Map enum definitions
        for test_idx in 0..num_enum_defs {
            remap.enum_defs.insert(
                EnumDefinitionIndex(test_idx as u16),
                EnumDefinitionIndex(test_idx as u16),
            );
        }

        // Merge field handles
        for (test_idx, handle) in test_field_handles.iter().enumerate() {
            let remapped_handle = move_binary_format::file_format::FieldHandle {
                owner: *remap
                    .struct_defs
                    .get(&handle.owner)
                    .unwrap_or(&handle.owner),
                field: handle.field,
            };
            let base_idx = self.find_or_add_field_handle(remapped_handle);
            remap
                .field_handles
                .insert(FieldHandleIndex(test_idx as u16), base_idx);
        }

        // Merge function handles
        for (test_idx, handle) in test_function_handles.into_iter().enumerate() {
            let remapped_handle = FunctionHandle {
                module: *remap
                    .module_handles
                    .get(&handle.module)
                    .context("Missing module handle in remap")?,
                name: *remap
                    .identifiers
                    .get(&handle.name)
                    .context("Missing identifier in remap")?,
                parameters: *remap
                    .signatures
                    .get(&handle.parameters)
                    .context("Missing parameters signature in remap")?,
                return_: *remap
                    .signatures
                    .get(&handle.return_)
                    .context("Missing return signature in remap")?,
                type_parameters: handle.type_parameters,
            };
            let base_idx = self.find_or_add_function_handle(remapped_handle);
            remap
                .function_handles
                .insert(FunctionHandleIndex(test_idx as u16), base_idx);
        }

        // Merge function instantiations
        for (test_idx, inst) in test_function_instantiations.iter().enumerate() {
            let remapped_inst = move_binary_format::file_format::FunctionInstantiation {
                handle: *remap
                    .function_handles
                    .get(&inst.handle)
                    .context("Missing function handle in remap")?,
                type_parameters: *remap
                    .signatures
                    .get(&inst.type_parameters)
                    .context("Missing type parameters signature in remap")?,
            };
            let base_idx = self.find_or_add_function_instantiation(remapped_inst);
            remap
                .function_instantiations
                .insert(FunctionInstantiationIndex(test_idx as u16), base_idx);
        }

        // Merge struct def instantiations
        for (test_idx, inst) in test_struct_def_instantiations.iter().enumerate() {
            let remapped_inst = move_binary_format::file_format::StructDefInstantiation {
                def: *remap.struct_defs.get(&inst.def).unwrap_or(&inst.def),
                type_parameters: *remap
                    .signatures
                    .get(&inst.type_parameters)
                    .context("Missing type parameters signature in remap")?,
            };
            let base_idx = self.find_or_add_struct_def_instantiation(remapped_inst);
            remap
                .struct_def_instantiations
                .insert(StructDefInstantiationIndex(test_idx as u16), base_idx);
        }

        // Merge field instantiations
        for (test_idx, inst) in test_field_instantiations.iter().enumerate() {
            let remapped_inst = move_binary_format::file_format::FieldInstantiation {
                handle: *remap
                    .field_handles
                    .get(&inst.handle)
                    .unwrap_or(&inst.handle),
                type_parameters: *remap
                    .signatures
                    .get(&inst.type_parameters)
                    .context("Missing type parameters signature in remap")?,
            };
            let base_idx = self.find_or_add_field_instantiation(remapped_inst);
            remap
                .field_instantiations
                .insert(FieldInstantiationIndex(test_idx as u16), base_idx);
        }

        // Merge enum def instantiations
        for (test_idx, inst) in test_enum_def_instantiations.iter().enumerate() {
            let remapped_inst = move_binary_format::file_format::EnumDefInstantiation {
                def: *remap.enum_defs.get(&inst.def).unwrap_or(&inst.def),
                type_parameters: *remap
                    .signatures
                    .get(&inst.type_parameters)
                    .context("Missing type parameters signature in remap")?,
            };
            let base_idx = self.find_or_add_enum_def_instantiation(remapped_inst);
            remap
                .enum_def_instantiations
                .insert(EnumDefInstantiationIndex(test_idx as u16), base_idx);
        }

        // Merge variant handles
        for (test_idx, handle) in test_variant_handles.iter().enumerate() {
            let remapped_handle = move_binary_format::file_format::VariantHandle {
                enum_def: *remap
                    .enum_defs
                    .get(&handle.enum_def)
                    .unwrap_or(&handle.enum_def),
                variant: handle.variant,
            };
            let base_idx = self.find_or_add_variant_handle(remapped_handle);
            remap
                .variant_handles
                .insert(VariantHandleIndex(test_idx as u16), base_idx);
        }

        // Merge variant instantiation handles
        for (test_idx, handle) in test_variant_instantiation_handles.iter().enumerate() {
            let remapped_handle = move_binary_format::file_format::VariantInstantiationHandle {
                enum_def: *remap
                    .enum_def_instantiations
                    .get(&handle.enum_def)
                    .unwrap_or(&handle.enum_def),
                variant: handle.variant,
            };
            let base_idx = self.find_or_add_variant_instantiation_handle(remapped_handle);
            remap
                .variant_instantiation_handles
                .insert(VariantInstantiationHandleIndex(test_idx as u16), base_idx);
        }

        Ok(remap)
    }

    /// Add a test function from the test module to the base module.
    fn add_test_function(
        &mut self,
        func_def_idx: FunctionDefinitionIndex,
        remap: &IndexRemap,
    ) -> Result<()> {
        let func_def = self.tests.function_defs()[func_def_idx.0 as usize].clone();

        let remapped_def = FunctionDefinition {
            function: *remap
                .function_handles
                .get(&func_def.function)
                .context("Missing function handle in remap")?,
            visibility: func_def.visibility,
            is_entry: func_def.is_entry,
            acquires_global_resources: func_def
                .acquires_global_resources
                .iter()
                .map(|idx| *remap.struct_defs.get(idx).unwrap_or(idx))
                .collect(),
            code: func_def
                .code
                .as_ref()
                .map(|code| Self::remap_code_unit_static(code, remap)),
        };

        self.base.function_defs.push(remapped_def);

        Ok(())
    }

    fn remap_code_unit_static(code: &CodeUnit, remap: &IndexRemap) -> CodeUnit {
        CodeUnit {
            locals: *remap.signatures.get(&code.locals).unwrap_or(&code.locals),
            code: code
                .code
                .iter()
                .map(|instr| Self::remap_bytecode_static(instr, remap))
                .collect(),
            jump_tables: code
                .jump_tables
                .iter()
                .map(|jt| move_binary_format::file_format::VariantJumpTable {
                    head_enum: *remap.enum_defs.get(&jt.head_enum).unwrap_or(&jt.head_enum),
                    jump_table: jt.jump_table.clone(),
                })
                .collect(),
        }
    }

    fn remap_bytecode_static(instr: &Bytecode, remap: &IndexRemap) -> Bytecode {
        use Bytecode::*;
        match instr {
            // Instructions with no indices to remap
            Pop | Ret | LdTrue | LdFalse | ReadRef | WriteRef | FreezeRef | Add | Sub | Mul
            | Mod | Div | BitOr | BitAnd | Xor | Shl | Shr | Or | And | Not | Eq | Neq | Lt
            | Gt | Le | Ge | Abort | Nop | CastU8 | CastU16 | CastU32 | CastU64 | CastU128
            | CastU256 => instr.clone(),

            // Control flow (no remapping needed for code offsets)
            BrTrue(offset) => BrTrue(*offset),
            BrFalse(offset) => BrFalse(*offset),
            Branch(offset) => Branch(*offset),

            // Literals (no remapping needed)
            LdU8(v) => LdU8(*v),
            LdU16(v) => LdU16(*v),
            LdU32(v) => LdU32(*v),
            LdU64(v) => LdU64(*v),
            LdU128(v) => LdU128(v.clone()),
            LdU256(v) => LdU256(v.clone()),

            // Constant pool
            LdConst(idx) => LdConst(*remap.constants.get(idx).unwrap_or(idx)),

            // Local operations (no remapping needed for local indices)
            CopyLoc(idx) => CopyLoc(*idx),
            MoveLoc(idx) => MoveLoc(*idx),
            StLoc(idx) => StLoc(*idx),
            MutBorrowLoc(idx) => MutBorrowLoc(*idx),
            ImmBorrowLoc(idx) => ImmBorrowLoc(*idx),

            // Function calls
            Call(idx) => Call(*remap.function_handles.get(idx).unwrap_or(idx)),
            CallGeneric(idx) => CallGeneric(*remap.function_instantiations.get(idx).unwrap_or(idx)),

            // Struct operations
            Pack(idx) => Pack(*remap.struct_defs.get(idx).unwrap_or(idx)),
            PackGeneric(idx) => {
                PackGeneric(*remap.struct_def_instantiations.get(idx).unwrap_or(idx))
            }
            Unpack(idx) => Unpack(*remap.struct_defs.get(idx).unwrap_or(idx)),
            UnpackGeneric(idx) => {
                UnpackGeneric(*remap.struct_def_instantiations.get(idx).unwrap_or(idx))
            }

            // Field operations
            MutBorrowField(idx) => MutBorrowField(*remap.field_handles.get(idx).unwrap_or(idx)),
            MutBorrowFieldGeneric(idx) => {
                MutBorrowFieldGeneric(*remap.field_instantiations.get(idx).unwrap_or(idx))
            }
            ImmBorrowField(idx) => ImmBorrowField(*remap.field_handles.get(idx).unwrap_or(idx)),
            ImmBorrowFieldGeneric(idx) => {
                ImmBorrowFieldGeneric(*remap.field_instantiations.get(idx).unwrap_or(idx))
            }

            // Vector operations
            VecPack(sig_idx, n) => VecPack(*remap.signatures.get(sig_idx).unwrap_or(sig_idx), *n),
            VecLen(sig_idx) => VecLen(*remap.signatures.get(sig_idx).unwrap_or(sig_idx)),
            VecImmBorrow(sig_idx) => {
                VecImmBorrow(*remap.signatures.get(sig_idx).unwrap_or(sig_idx))
            }
            VecMutBorrow(sig_idx) => {
                VecMutBorrow(*remap.signatures.get(sig_idx).unwrap_or(sig_idx))
            }
            VecPushBack(sig_idx) => VecPushBack(*remap.signatures.get(sig_idx).unwrap_or(sig_idx)),
            VecPopBack(sig_idx) => VecPopBack(*remap.signatures.get(sig_idx).unwrap_or(sig_idx)),
            VecUnpack(sig_idx, n) => {
                VecUnpack(*remap.signatures.get(sig_idx).unwrap_or(sig_idx), *n)
            }
            VecSwap(sig_idx) => VecSwap(*remap.signatures.get(sig_idx).unwrap_or(sig_idx)),

            // Enum/variant operations
            PackVariant(idx) => PackVariant(*remap.variant_handles.get(idx).unwrap_or(idx)),
            PackVariantGeneric(idx) => {
                PackVariantGeneric(*remap.variant_instantiation_handles.get(idx).unwrap_or(idx))
            }
            UnpackVariant(idx) => UnpackVariant(*remap.variant_handles.get(idx).unwrap_or(idx)),
            UnpackVariantImmRef(idx) => {
                UnpackVariantImmRef(*remap.variant_handles.get(idx).unwrap_or(idx))
            }
            UnpackVariantMutRef(idx) => {
                UnpackVariantMutRef(*remap.variant_handles.get(idx).unwrap_or(idx))
            }
            UnpackVariantGeneric(idx) => {
                UnpackVariantGeneric(*remap.variant_instantiation_handles.get(idx).unwrap_or(idx))
            }
            UnpackVariantGenericImmRef(idx) => UnpackVariantGenericImmRef(
                *remap.variant_instantiation_handles.get(idx).unwrap_or(idx),
            ),
            UnpackVariantGenericMutRef(idx) => UnpackVariantGenericMutRef(
                *remap.variant_instantiation_handles.get(idx).unwrap_or(idx),
            ),

            // Variant switch uses jump table index which is local to the code unit
            VariantSwitch(idx) => VariantSwitch(*idx),

            // Deprecated global operations (still need to handle for older bytecode)
            ExistsDeprecated(idx) => ExistsDeprecated(*remap.struct_defs.get(idx).unwrap_or(idx)),
            ExistsGenericDeprecated(idx) => {
                ExistsGenericDeprecated(*remap.struct_def_instantiations.get(idx).unwrap_or(idx))
            }
            MoveFromDeprecated(idx) => {
                MoveFromDeprecated(*remap.struct_defs.get(idx).unwrap_or(idx))
            }
            MoveFromGenericDeprecated(idx) => {
                MoveFromGenericDeprecated(*remap.struct_def_instantiations.get(idx).unwrap_or(idx))
            }
            MoveToDeprecated(idx) => MoveToDeprecated(*remap.struct_defs.get(idx).unwrap_or(idx)),
            MoveToGenericDeprecated(idx) => {
                MoveToGenericDeprecated(*remap.struct_def_instantiations.get(idx).unwrap_or(idx))
            }
            MutBorrowGlobalDeprecated(idx) => {
                MutBorrowGlobalDeprecated(*remap.struct_defs.get(idx).unwrap_or(idx))
            }
            MutBorrowGlobalGenericDeprecated(idx) => MutBorrowGlobalGenericDeprecated(
                *remap.struct_def_instantiations.get(idx).unwrap_or(idx),
            ),
            ImmBorrowGlobalDeprecated(idx) => {
                ImmBorrowGlobalDeprecated(*remap.struct_defs.get(idx).unwrap_or(idx))
            }
            ImmBorrowGlobalGenericDeprecated(idx) => ImmBorrowGlobalGenericDeprecated(
                *remap.struct_def_instantiations.get(idx).unwrap_or(idx),
            ),
        }
    }

    fn remap_signature_static(sig: &Signature, remap: &IndexRemap) -> Signature {
        Signature(
            sig.0
                .iter()
                .map(|token| Self::remap_signature_token_static(token, remap))
                .collect(),
        )
    }

    fn remap_signature_token_static(token: &SignatureToken, remap: &IndexRemap) -> SignatureToken {
        use SignatureToken::*;
        match token {
            Bool | U8 | U16 | U32 | U64 | U128 | U256 | Address | Signer => token.clone(),
            TypeParameter(idx) => TypeParameter(*idx),
            Vector(inner) => Vector(Box::new(Self::remap_signature_token_static(inner, remap))),
            Reference(inner) => {
                Reference(Box::new(Self::remap_signature_token_static(inner, remap)))
            }
            MutableReference(inner) => {
                MutableReference(Box::new(Self::remap_signature_token_static(inner, remap)))
            }
            Datatype(idx) => Datatype(*remap.datatype_handles.get(idx).unwrap_or(idx)),
            DatatypeInstantiation(inst) => {
                let (idx, type_args) = &**inst;
                DatatypeInstantiation(Box::new((
                    *remap.datatype_handles.get(idx).unwrap_or(idx),
                    type_args
                        .iter()
                        .map(|t| Self::remap_signature_token_static(t, remap))
                        .collect(),
                )))
            }
        }
    }

    // Helper methods to find or add items to pools

    fn find_or_add_identifier(&mut self, ident: &str) -> IdentifierIndex {
        for (idx, existing) in self.base.identifiers().iter().enumerate() {
            if existing.as_str() == ident {
                return IdentifierIndex(idx as u16);
            }
        }
        let idx = self.base.identifiers().len() as u16;
        self.base
            .identifiers
            .push(move_core_types::identifier::Identifier::new(ident).unwrap());
        IdentifierIndex(idx)
    }

    fn find_or_add_address_identifier(
        &mut self,
        addr: move_core_types::account_address::AccountAddress,
    ) -> AddressIdentifierIndex {
        for (idx, existing) in self.base.address_identifiers().iter().enumerate() {
            if existing == &addr {
                return AddressIdentifierIndex(idx as u16);
            }
        }
        let idx = self.base.address_identifiers().len() as u16;
        self.base.address_identifiers.push(addr);
        AddressIdentifierIndex(idx)
    }

    fn find_or_add_constant(
        &mut self,
        constant: move_binary_format::file_format::Constant,
    ) -> ConstantPoolIndex {
        for (idx, existing) in self.base.constant_pool().iter().enumerate() {
            if existing == &constant {
                return ConstantPoolIndex(idx as u16);
            }
        }
        let idx = self.base.constant_pool().len() as u16;
        self.base.constant_pool.push(constant);
        ConstantPoolIndex(idx)
    }

    fn find_or_add_signature(&mut self, sig: Signature) -> SignatureIndex {
        for (idx, existing) in self.base.signatures().iter().enumerate() {
            if existing == &sig {
                return SignatureIndex(idx as u16);
            }
        }
        let idx = self.base.signatures().len() as u16;
        self.base.signatures.push(sig);
        SignatureIndex(idx)
    }

    fn find_or_add_module_handle(
        &mut self,
        handle: move_binary_format::file_format::ModuleHandle,
    ) -> ModuleHandleIndex {
        for (idx, existing) in self.base.module_handles().iter().enumerate() {
            if existing == &handle {
                return ModuleHandleIndex(idx as u16);
            }
        }
        let idx = self.base.module_handles().len() as u16;
        self.base.module_handles.push(handle);
        ModuleHandleIndex(idx)
    }

    fn find_or_add_datatype_handle(
        &mut self,
        handle: move_binary_format::file_format::DatatypeHandle,
    ) -> DatatypeHandleIndex {
        for (idx, existing) in self.base.datatype_handles().iter().enumerate() {
            if existing == &handle {
                return DatatypeHandleIndex(idx as u16);
            }
        }
        let idx = self.base.datatype_handles().len() as u16;
        self.base.datatype_handles.push(handle);
        DatatypeHandleIndex(idx)
    }

    fn find_or_add_function_handle(&mut self, handle: FunctionHandle) -> FunctionHandleIndex {
        // First try exact match
        for (idx, existing) in self.base.function_handles().iter().enumerate() {
            if existing == &handle {
                return FunctionHandleIndex(idx as u16);
            }
        }

        // For functions in the same module (self-module), match by name only
        // This handles the case where the stub's function handle has different
        // signature indices but represents the same function
        let self_module_idx = ModuleHandleIndex(0); // Module handle 0 is always self
        if handle.module == self_module_idx {
            let handle_name = self.base.identifier_at(handle.name);
            for (idx, existing) in self.base.function_handles().iter().enumerate() {
                if existing.module == self_module_idx {
                    let existing_name = self.base.identifier_at(existing.name);
                    if existing_name == handle_name {
                        return FunctionHandleIndex(idx as u16);
                    }
                }
            }
        }

        let idx = self.base.function_handles().len() as u16;
        self.base.function_handles.push(handle);
        FunctionHandleIndex(idx)
    }

    fn find_or_add_field_handle(
        &mut self,
        handle: move_binary_format::file_format::FieldHandle,
    ) -> FieldHandleIndex {
        for (idx, existing) in self.base.field_handles().iter().enumerate() {
            if existing == &handle {
                return FieldHandleIndex(idx as u16);
            }
        }
        let idx = self.base.field_handles().len() as u16;
        self.base.field_handles.push(handle);
        FieldHandleIndex(idx)
    }

    fn find_or_add_function_instantiation(
        &mut self,
        inst: move_binary_format::file_format::FunctionInstantiation,
    ) -> FunctionInstantiationIndex {
        for (idx, existing) in self.base.function_instantiations().iter().enumerate() {
            if existing == &inst {
                return FunctionInstantiationIndex(idx as u16);
            }
        }
        let idx = self.base.function_instantiations().len() as u16;
        self.base.function_instantiations.push(inst);
        FunctionInstantiationIndex(idx)
    }

    fn find_or_add_struct_def_instantiation(
        &mut self,
        inst: move_binary_format::file_format::StructDefInstantiation,
    ) -> StructDefInstantiationIndex {
        for (idx, existing) in self.base.struct_def_instantiations.iter().enumerate() {
            if existing == &inst {
                return StructDefInstantiationIndex(idx as u16);
            }
        }
        let idx = self.base.struct_def_instantiations.len() as u16;
        self.base.struct_def_instantiations.push(inst);
        StructDefInstantiationIndex(idx)
    }

    fn find_or_add_field_instantiation(
        &mut self,
        inst: move_binary_format::file_format::FieldInstantiation,
    ) -> FieldInstantiationIndex {
        for (idx, existing) in self.base.field_instantiations().iter().enumerate() {
            if existing == &inst {
                return FieldInstantiationIndex(idx as u16);
            }
        }
        let idx = self.base.field_instantiations().len() as u16;
        self.base.field_instantiations.push(inst);
        FieldInstantiationIndex(idx)
    }

    fn find_or_add_enum_def_instantiation(
        &mut self,
        inst: move_binary_format::file_format::EnumDefInstantiation,
    ) -> EnumDefInstantiationIndex {
        for (idx, existing) in self.base.enum_def_instantiations.iter().enumerate() {
            if existing == &inst {
                return EnumDefInstantiationIndex(idx as u16);
            }
        }
        let idx = self.base.enum_def_instantiations.len() as u16;
        self.base.enum_def_instantiations.push(inst);
        EnumDefInstantiationIndex(idx)
    }

    fn find_or_add_variant_handle(
        &mut self,
        handle: move_binary_format::file_format::VariantHandle,
    ) -> VariantHandleIndex {
        for (idx, existing) in self.base.variant_handles().iter().enumerate() {
            if existing == &handle {
                return VariantHandleIndex(idx as u16);
            }
        }
        let idx = self.base.variant_handles().len() as u16;
        self.base.variant_handles.push(handle);
        VariantHandleIndex(idx)
    }

    fn find_or_add_variant_instantiation_handle(
        &mut self,
        handle: move_binary_format::file_format::VariantInstantiationHandle,
    ) -> VariantInstantiationHandleIndex {
        for (idx, existing) in self.base.variant_instantiation_handles().iter().enumerate() {
            if existing == &handle {
                return VariantInstantiationHandleIndex(idx as u16);
            }
        }
        let idx = self.base.variant_instantiation_handles().len() as u16;
        self.base.variant_instantiation_handles.push(handle);
        VariantInstantiationHandleIndex(idx)
    }
}

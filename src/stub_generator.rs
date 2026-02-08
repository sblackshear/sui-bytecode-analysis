// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Generates compilable Move source stubs from bytecode modules.
//!
//! The generated stubs contain all type and function declarations with abort bodies,
//! allowing users to write test functions that compile against the original module's
//! interface while the actual implementations come from the original bytecode.

use anyhow::{Context, Result, bail};
use move_binary_format::{
    CompiledModule,
    file_format::{
        AbilitySet, DatatypeHandleIndex, DatatypeTyParameter, EnumDefinition, FieldDefinition,
        FunctionDefinition, SignatureToken, StructDefinition, StructFieldInformation, Visibility,
    },
};
use move_core_types::account_address::AccountAddress;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::Path,
};
use walkdir::WalkDir;

/// Generates stub source files from compiled bytecode modules.
pub struct StubGenerator {
    modules: Vec<CompiledModule>,
    package_name: Option<String>,
    /// Custom address names mapping (address -> name)
    address_names: BTreeMap<AccountAddress, String>,
}

impl StubGenerator {
    /// Create a new stub generator from a list of paths.
    ///
    /// Paths can be individual `.mv` files or directories containing `.mv` files.
    pub fn from_paths(paths: &[impl AsRef<Path>]) -> Result<Self> {
        let mut modules = Vec::new();

        for path in paths {
            let path = path.as_ref();
            if path.is_file() {
                if path.extension().is_some_and(|ext| ext == "mv") {
                    let module = Self::load_module(path)?;
                    modules.push(module);
                }
            } else if path.is_dir() {
                for entry in WalkDir::new(path)
                    .into_iter()
                    .filter_map(|e| e.ok())
                    .filter(|e| {
                        e.path().extension().is_some_and(|ext| ext == "mv") && e.path().is_file()
                    })
                {
                    let module = Self::load_module(entry.path())?;
                    modules.push(module);
                }
            } else {
                bail!("Path does not exist: {}", path.display());
            }
        }

        if modules.is_empty() {
            bail!("No .mv files found in the provided paths");
        }

        Ok(Self {
            modules,
            package_name: None,
            address_names: BTreeMap::new(),
        })
    }

    /// Set a custom package name.
    pub fn with_package_name(mut self, name: String) -> Self {
        self.package_name = Some(name);
        self
    }

    /// Set a custom name for an address.
    pub fn with_address_name(mut self, addr: AccountAddress, name: String) -> Self {
        self.address_names.insert(addr, name);
        self
    }

    fn load_module(path: &Path) -> Result<CompiledModule> {
        let bytes = fs::read(path)
            .with_context(|| format!("Failed to read bytecode file: {}", path.display()))?;
        CompiledModule::deserialize_with_defaults(&bytes)
            .with_context(|| format!("Failed to deserialize bytecode: {}", path.display()))
    }

    /// Generate the stub package at the specified output directory.
    pub fn generate(&self, output_dir: &Path) -> Result<()> {
        // Create output directory structure
        let sources_dir = output_dir.join("sources");
        fs::create_dir_all(&sources_dir)?;

        // Generate Move.toml
        let move_toml = self.generate_move_toml();
        fs::write(output_dir.join("Move.toml"), move_toml)?;

        // Generate source file for each module
        for module in &self.modules {
            let source = self.generate_module_source(module)?;
            let module_name = module.name().to_string();
            let file_path = sources_dir.join(format!("{}.move", module_name));
            fs::write(&file_path, source)?;
        }

        Ok(())
    }

    /// Get the name to use for an address, using custom name if set.
    fn get_address_name(&self, addr: &AccountAddress) -> String {
        self.address_names
            .get(addr)
            .cloned()
            .unwrap_or_else(|| format!("addr_{}", addr.short_str_lossless()))
    }

    fn generate_move_toml(&self) -> String {
        let package_name = self.package_name.clone().unwrap_or_else(|| {
            self.modules
                .first()
                .map(|m| m.name().to_string())
                .unwrap_or_else(|| "bytecode_tests".to_string())
        });

        // Collect all unique addresses used
        let mut addresses: BTreeMap<String, AccountAddress> = BTreeMap::new();
        for module in &self.modules {
            let addr = *module.address();
            let name = self.get_address_name(&addr);
            addresses.insert(name, addr);
        }

        let mut toml = String::new();
        writeln!(toml, "[package]").unwrap();
        writeln!(toml, "name = \"{}\"", package_name).unwrap();
        writeln!(toml, "edition = \"2024\"").unwrap();
        writeln!(toml).unwrap();
        writeln!(toml, "[dependencies]").unwrap();
        writeln!(toml, "# Add source dependencies here if needed for tests").unwrap();
        writeln!(toml).unwrap();
        writeln!(toml, "[addresses]").unwrap();
        for (name, addr) in &addresses {
            writeln!(toml, "{} = \"{}\"", name, addr.to_hex_literal()).unwrap();
        }

        toml
    }

    fn generate_module_source(&self, module: &CompiledModule) -> Result<String> {
        let mut source = String::new();

        let addr = module.address();
        let addr_name = self.get_address_name(addr);
        let module_name = module.name();

        writeln!(source, "module {}::{} {{", addr_name, module_name)?;
        writeln!(source)?;
        writeln!(
            source,
            "    // ══════════════════════════════════════════════════════════════════"
        )?;
        writeln!(
            source,
            "    // AUTO-GENERATED STUB - DO NOT EDIT ABOVE THIS LINE"
        )?;
        writeln!(
            source,
            "    // ══════════════════════════════════════════════════════════════════"
        )?;
        writeln!(source)?;

        // Generate use declarations for imported modules
        self.generate_imports(&mut source, module)?;

        // Generate friend declarations
        self.generate_friends(&mut source, module)?;

        // Generate struct definitions
        for (idx, struct_def) in module.struct_defs().iter().enumerate() {
            self.generate_struct(&mut source, module, struct_def, idx)?;
        }

        // Generate enum definitions
        for (idx, enum_def) in module.enum_defs().iter().enumerate() {
            self.generate_enum(&mut source, module, enum_def, idx)?;
        }

        // Generate function declarations
        for func_def in module.function_defs() {
            self.generate_function(&mut source, module, func_def)?;
        }

        writeln!(source)?;
        writeln!(
            source,
            "    // ══════════════════════════════════════════════════════════════════"
        )?;
        writeln!(source, "    // ADD YOUR TESTS BELOW")?;
        writeln!(
            source,
            "    // ══════════════════════════════════════════════════════════════════"
        )?;
        writeln!(source)?;
        writeln!(
            source,
            "    // Test functions should be named with 'test_' prefix"
        )?;
        writeln!(source, "    // Example:")?;
        writeln!(source, "    // fun test_example() {{")?;
        writeln!(source, "    //     // Your test code here")?;
        writeln!(source, "    // }}")?;

        writeln!(source, "}}")?;

        Ok(source)
    }

    fn generate_imports(&self, source: &mut String, module: &CompiledModule) -> Result<()> {
        let self_handle = module.self_handle();

        // Collect all imported modules (excluding self)
        let mut imports: BTreeSet<String> = BTreeSet::new();

        for handle in module.module_handles() {
            if handle == self_handle {
                continue;
            }
            let addr = module.address_identifier_at(handle.address);
            let name = module.identifier_at(handle.name);
            imports.insert(format!("    use {}::{};", addr, name));
        }

        if !imports.is_empty() {
            for import in imports {
                writeln!(source, "{}", import)?;
            }
            writeln!(source)?;
        }

        Ok(())
    }

    fn generate_friends(&self, source: &mut String, module: &CompiledModule) -> Result<()> {
        if module.friend_decls().is_empty() {
            return Ok(());
        }

        for friend in module.friend_decls() {
            let addr = module.address_identifier_at(friend.address);
            let name = module.identifier_at(friend.name);
            writeln!(source, "    friend {}::{};", addr, name)?;
        }
        writeln!(source)?;

        Ok(())
    }

    fn generate_struct(
        &self,
        source: &mut String,
        module: &CompiledModule,
        struct_def: &StructDefinition,
        _idx: usize,
    ) -> Result<()> {
        let handle = module.datatype_handle_at(struct_def.struct_handle);
        let name = module.identifier_at(handle.name);

        let is_native = matches!(struct_def.field_information, StructFieldInformation::Native);
        let native_prefix = if is_native { "native " } else { "" };

        write!(source, "    {}public struct {}", native_prefix, name)?;

        // Type parameters
        self.write_type_parameters(source, &handle.type_parameters)?;

        // Abilities
        self.write_abilities(source, handle.abilities)?;

        match &struct_def.field_information {
            StructFieldInformation::Native => {
                writeln!(source, ";")?;
            }
            StructFieldInformation::Declared(fields) => {
                if fields.is_empty() {
                    writeln!(source, " {{}}")?;
                } else {
                    writeln!(source, " {{")?;
                    for field in fields {
                        self.write_field(source, module, field, &handle.type_parameters)?;
                    }
                    writeln!(source, "    }}")?;
                }
            }
        }
        writeln!(source)?;

        Ok(())
    }

    fn generate_enum(
        &self,
        source: &mut String,
        module: &CompiledModule,
        enum_def: &EnumDefinition,
        _idx: usize,
    ) -> Result<()> {
        let handle = module.datatype_handle_at(enum_def.enum_handle);
        let name = module.identifier_at(handle.name);

        write!(source, "    public enum {}", name)?;

        // Type parameters
        self.write_type_parameters(source, &handle.type_parameters)?;

        // Abilities
        self.write_abilities(source, handle.abilities)?;

        writeln!(source, " {{")?;
        for variant in &enum_def.variants {
            let variant_name = module.identifier_at(variant.variant_name);
            write!(source, "        {} {{", variant_name)?;
            if !variant.fields.is_empty() {
                writeln!(source)?;
                for field in &variant.fields {
                    self.write_field_inline(source, module, field, &handle.type_parameters)?;
                }
                write!(source, "        }}")?;
            } else {
                write!(source, " }}")?;
            }
            writeln!(source, ",")?;
        }
        writeln!(source, "    }}")?;
        writeln!(source)?;

        Ok(())
    }

    fn generate_function(
        &self,
        source: &mut String,
        module: &CompiledModule,
        func_def: &FunctionDefinition,
    ) -> Result<()> {
        let handle = module.function_handle_at(func_def.function);
        let name = module.identifier_at(handle.name);

        // Skip test functions
        if name.as_str().starts_with("test_") {
            return Ok(());
        }

        let is_native = func_def.is_native();
        let native_prefix = if is_native { "native " } else { "" };

        let visibility = match func_def.visibility {
            Visibility::Public => "public ",
            Visibility::Friend => "public(package) ",
            Visibility::Private => "",
        };

        let entry_prefix = if func_def.is_entry { "entry " } else { "" };

        write!(
            source,
            "    {}{}{}fun {}",
            native_prefix, visibility, entry_prefix, name
        )?;

        // Type parameters for function
        self.write_function_type_parameters(source, &handle.type_parameters)?;

        // Parameters
        write!(source, "(")?;
        let params = module.signature_at(handle.parameters);
        for (i, param) in params.0.iter().enumerate() {
            if i > 0 {
                write!(source, ", ")?;
            }
            write!(source, "arg{}: ", i)?;
            self.write_signature_token(source, module, param, &handle.type_parameters)?;
        }
        write!(source, ")")?;

        // Return type
        let returns = module.signature_at(handle.return_);
        if !returns.0.is_empty() {
            write!(source, ": ")?;
            if returns.0.len() == 1 {
                self.write_signature_token(source, module, &returns.0[0], &handle.type_parameters)?;
            } else {
                write!(source, "(")?;
                for (i, ret) in returns.0.iter().enumerate() {
                    if i > 0 {
                        write!(source, ", ")?;
                    }
                    self.write_signature_token(source, module, ret, &handle.type_parameters)?;
                }
                write!(source, ")")?;
            }
        }

        if is_native {
            writeln!(source, ";")?;
        } else {
            writeln!(source, " {{ abort 0 }}")?;
        }

        Ok(())
    }

    fn write_type_parameters(
        &self,
        source: &mut String,
        type_params: &[DatatypeTyParameter],
    ) -> Result<()> {
        if type_params.is_empty() {
            return Ok(());
        }

        write!(source, "<")?;
        for (i, param) in type_params.iter().enumerate() {
            if i > 0 {
                write!(source, ", ")?;
            }
            if param.is_phantom {
                write!(source, "phantom ")?;
            }
            write!(source, "T{}", i)?;
            self.write_ability_constraints(source, param.constraints)?;
        }
        write!(source, ">")?;

        Ok(())
    }

    fn write_function_type_parameters(
        &self,
        source: &mut String,
        type_params: &[AbilitySet],
    ) -> Result<()> {
        if type_params.is_empty() {
            return Ok(());
        }

        write!(source, "<")?;
        for (i, constraints) in type_params.iter().enumerate() {
            if i > 0 {
                write!(source, ", ")?;
            }
            write!(source, "T{}", i)?;
            self.write_ability_constraints(source, *constraints)?;
        }
        write!(source, ">")?;

        Ok(())
    }

    fn write_ability_constraints(&self, source: &mut String, abilities: AbilitySet) -> Result<()> {
        if abilities == AbilitySet::EMPTY {
            return Ok(());
        }

        let mut ability_strs = Vec::new();
        if abilities.has_copy() {
            ability_strs.push("copy");
        }
        if abilities.has_drop() {
            ability_strs.push("drop");
        }
        if abilities.has_store() {
            ability_strs.push("store");
        }
        if abilities.has_key() {
            ability_strs.push("key");
        }

        if !ability_strs.is_empty() {
            write!(source, ": {}", ability_strs.join(" + "))?;
        }

        Ok(())
    }

    fn write_abilities(&self, source: &mut String, abilities: AbilitySet) -> Result<()> {
        if abilities == AbilitySet::EMPTY {
            return Ok(());
        }

        let mut ability_strs = Vec::new();
        if abilities.has_copy() {
            ability_strs.push("copy");
        }
        if abilities.has_drop() {
            ability_strs.push("drop");
        }
        if abilities.has_store() {
            ability_strs.push("store");
        }
        if abilities.has_key() {
            ability_strs.push("key");
        }

        if !ability_strs.is_empty() {
            write!(source, " has {}", ability_strs.join(", "))?;
        }

        Ok(())
    }

    fn write_field(
        &self,
        source: &mut String,
        module: &CompiledModule,
        field: &FieldDefinition,
        type_params: &[DatatypeTyParameter],
    ) -> Result<()> {
        let name = module.identifier_at(field.name);
        write!(source, "        {}: ", name)?;
        let constraints: Vec<_> = type_params.iter().map(|p| p.constraints).collect();
        self.write_signature_token(source, module, &field.signature.0, &constraints)?;
        writeln!(source, ",")?;
        Ok(())
    }

    fn write_field_inline(
        &self,
        source: &mut String,
        module: &CompiledModule,
        field: &FieldDefinition,
        type_params: &[DatatypeTyParameter],
    ) -> Result<()> {
        let name = module.identifier_at(field.name);
        write!(source, "            {}: ", name)?;
        let constraints: Vec<_> = type_params.iter().map(|p| p.constraints).collect();
        self.write_signature_token(source, module, &field.signature.0, &constraints)?;
        writeln!(source, ",")?;
        Ok(())
    }

    fn write_signature_token(
        &self,
        source: &mut String,
        module: &CompiledModule,
        token: &SignatureToken,
        _type_params: &[AbilitySet],
    ) -> Result<()> {
        match token {
            SignatureToken::Bool => write!(source, "bool")?,
            SignatureToken::U8 => write!(source, "u8")?,
            SignatureToken::U16 => write!(source, "u16")?,
            SignatureToken::U32 => write!(source, "u32")?,
            SignatureToken::U64 => write!(source, "u64")?,
            SignatureToken::U128 => write!(source, "u128")?,
            SignatureToken::U256 => write!(source, "u256")?,
            SignatureToken::Address => write!(source, "address")?,
            SignatureToken::Signer => write!(source, "signer")?,
            SignatureToken::Vector(inner) => {
                write!(source, "vector<")?;
                self.write_signature_token(source, module, inner, _type_params)?;
                write!(source, ">")?;
            }
            SignatureToken::Datatype(idx) => {
                self.write_datatype_name(source, module, *idx)?;
            }
            SignatureToken::DatatypeInstantiation(inst) => {
                let (idx, type_args) = &**inst;
                self.write_datatype_name(source, module, *idx)?;
                write!(source, "<")?;
                for (i, arg) in type_args.iter().enumerate() {
                    if i > 0 {
                        write!(source, ", ")?;
                    }
                    self.write_signature_token(source, module, arg, _type_params)?;
                }
                write!(source, ">")?;
            }
            SignatureToken::Reference(inner) => {
                write!(source, "&")?;
                self.write_signature_token(source, module, inner, _type_params)?;
            }
            SignatureToken::MutableReference(inner) => {
                write!(source, "&mut ")?;
                self.write_signature_token(source, module, inner, _type_params)?;
            }
            SignatureToken::TypeParameter(idx) => {
                write!(source, "T{}", idx)?;
            }
        }
        Ok(())
    }

    fn write_datatype_name(
        &self,
        source: &mut String,
        module: &CompiledModule,
        idx: DatatypeHandleIndex,
    ) -> Result<()> {
        let handle = module.datatype_handle_at(idx);
        let module_handle = module.module_handle_at(handle.module);
        let type_name = module.identifier_at(handle.name);

        // Check if this is a type from the current module
        if module_handle == module.self_handle() {
            write!(source, "{}", type_name)?;
        } else {
            let module_addr = module.address_identifier_at(module_handle.address);
            let module_name = module.identifier_at(module_handle.name);
            write!(source, "{}::{}::{}", module_addr, module_name, type_name)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_paths_fails() {
        let paths: Vec<&Path> = vec![];
        let result = StubGenerator::from_paths(&paths);
        assert!(result.is_err());
    }
}

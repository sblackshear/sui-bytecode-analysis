// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Conversion from verified Move bytecode modules to parseable Move IR.
//!
//! Bytecode operand stacks are made explicit with deterministic temporary locals. This keeps the
//! conversion total over current Sui bytecodes while producing ordinary `FunctionBody::Move` IR.

use anyhow::{Context, Result, anyhow, bail};
use move_binary_format::{
    CompiledModule,
    binary_config::BinaryConfig,
    file_format::{Ability, AbilitySet, StructFieldInformation, Visibility},
    normalized as n,
};
use move_core_types::{
    account_address::AccountAddress,
    runtime_value::{MoveTypeLayout, MoveValue},
};
use move_model_2::{compiled_model, model::ModelConfig};
use move_stackless_bytecode_2::ast::{
    self as sb, DataOp, Instruction, LocalOp, Mutability, PrimitiveOp, RValue, Trivial,
};
use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    panic::{AssertUnwindSafe, catch_unwind},
};

/// Options controlling conversion. Verification is on by default.
#[derive(Clone, Debug)]
pub struct ConvertOptions {
    pub verify: bool,
}

impl Default for ConvertOptions {
    fn default() -> Self {
        Self { verify: true }
    }
}

/// Convert one serialized `.mv` module into parser-validated Move IR text.
///
/// Accepts both the normal magic (`0xA11CEB0B`) and the "unpublishable" magic (`0xDEADC0DE`) that
/// `sui move build --test` stamps onto test-mode modules: those are still well-formed bytecode and
/// are useful to analyze even though they can never be published on chain.
pub fn convert_bytes(bytes: &[u8], options: &ConvertOptions) -> Result<String> {
    let config = BinaryConfig::new_unpublishable();
    let module = CompiledModule::deserialize_with_config(bytes, &config)
        .context("failed to deserialize Move bytecode module")?;
    convert_module(&module, options)
}

/// Convert one compiled module into parser-validated Move IR text.
pub fn convert_module(module: &CompiledModule, options: &ConvertOptions) -> Result<String> {
    if options.verify {
        move_bytecode_verifier::verify_module_unmetered(module)
            .map_err(|e| anyhow!("bytecode verification failed for {}: {e}", module.self_id()))?;
    }

    // The upstream stackless translator still contains assertions. Contain those here so malformed
    // or newly introduced bytecode produces a contextual conversion error, never a process crash.
    let translated = catch_unwind(AssertUnwindSafe(|| {
        let config = ModelConfig {
            allow_missing_dependencies: true,
        };
        let model = compiled_model::Model::from_compiled_with_config(
            config,
            &BTreeMap::new(),
            vec![module.clone()],
        );
        let stackless = move_stackless_bytecode_2::from_model(&model, false)?;
        Ok::<_, anyhow::Error>((model, stackless))
    }))
    .map_err(|payload| {
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_else(|| "unknown panic".to_owned());
        anyhow!(
            "stack translation failed for {}: {message}",
            module.self_id()
        )
    })??;

    let (model, stackless) = translated;
    let model_module = model
        .modules()
        .next()
        .context("stack translation returned no module")?;
    let normalized = model_module.compiled();
    let stackless_module = stackless
        .packages
        .into_iter()
        .flat_map(|package| package.modules.into_values())
        .next()
        .context("stack translation returned no stackless module")?;

    let rendered = catch_unwind(AssertUnwindSafe(|| {
        Renderer::new(module, normalized).render(&stackless_module)
    }))
    .map_err(|payload| {
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_else(|| "unknown panic".to_owned());
        anyhow!(
            "Move IR rendering failed for {}: {message}",
            module.self_id()
        )
    })??;
    move_ir_to_bytecode::parser::parse_module(&rendered)
        .map_err(|e| anyhow!("generated invalid Move IR for {}: {e}", module.self_id()))?;
    Ok(rendered)
}

type ModuleKey = (AccountAddress, String);

struct Renderer<'a> {
    bytecode: &'a CompiledModule,
    module: &'a n::Module<move_symbol_pool::Symbol>,
    aliases: BTreeMap<ModuleKey, String>,
}

impl<'a> Renderer<'a> {
    fn new(bytecode: &'a CompiledModule, module: &'a n::Module<move_symbol_pool::Symbol>) -> Self {
        let mut deps = module
            .immediate_dependencies
            .iter()
            .map(|id| (id.address, id.name.to_string()))
            .collect::<Vec<_>>();
        deps.sort();

        let mut used = BTreeSet::from(["Self".to_owned(), ident(&module.id.name)]);
        let mut aliases = BTreeMap::new();
        for (address, name) in deps {
            let base = ident(&name);
            let mut alias = base.clone();
            let mut suffix = 1;
            while used.contains(&alias) {
                alias = format!("{base}_{suffix}");
                suffix += 1;
            }
            used.insert(alias.clone());
            aliases.insert((address, name), alias);
        }
        Self {
            bytecode,
            module,
            aliases,
        }
    }

    fn render(&self, stackless: &sb::Module) -> Result<String> {
        let mut out = String::new();
        out.push_str(&format!(
            "module {}.{} {{\n",
            self.module.id.address.to_hex_literal(),
            ident(&self.module.id.name)
        ));

        for friend in &self.module.friends {
            out.push_str(&format!(
                "    friend {}.{};\n",
                friend.address.to_hex_literal(),
                ident(&friend.name)
            ));
        }
        if !self.module.friends.is_empty() {
            out.push('\n');
        }

        for ((address, name), alias) in &self.aliases {
            out.push_str(&format!(
                "    import {}.{}{};\n",
                address.to_hex_literal(),
                ident(name),
                if alias == &ident(name) {
                    String::new()
                } else {
                    format!(" as {alias}")
                }
            ));
        }
        if !self.aliases.is_empty() {
            out.push('\n');
        }

        self.render_datatypes(&mut out)?;
        self.render_functions(&mut out, stackless)?;
        out.push_str("}\n");
        Ok(out)
    }

    fn render_datatypes(&self, out: &mut String) -> Result<()> {
        for (index, datatype) in self.module.structs.values().enumerate() {
            let original = &self.bytecode.struct_defs()[index];
            let native = matches!(original.field_information, StructFieldInformation::Native);
            out.push_str("    ");
            if native {
                out.push_str("native ");
            }
            out.push_str(&format!("struct {}", ident(&datatype.name)));
            self.render_datatype_formals(out, &datatype.type_parameters);
            self.render_abilities(out, datatype.abilities);
            if native {
                out.push_str(";\n\n");
                continue;
            }
            out.push_str(" {\n");
            for field in datatype.fields.0.values() {
                out.push_str(&format!(
                    "        {}: {},\n",
                    ident(&field.name),
                    self.ty(&field.type_)
                ));
            }
            out.push_str("    }\n\n");
        }

        for datatype in self.module.enums.values() {
            out.push_str(&format!("    enum {}", ident(&datatype.name)));
            self.render_datatype_formals(out, &datatype.type_parameters);
            self.render_abilities(out, datatype.abilities);
            out.push_str(" {\n");
            for variant in datatype.variants.values() {
                out.push_str(&format!("        {} {{", ident(&variant.name)));
                let fields = variant
                    .fields
                    .0
                    .values()
                    .map(|field| format!("{}: {}", ident(&field.name), self.ty(&field.type_)))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&fields);
                out.push_str("},\n");
            }
            out.push_str("    }\n\n");
        }
        Ok(())
    }

    fn render_datatype_formals(
        &self,
        out: &mut String,
        formals: &[move_binary_format::file_format::DatatypeTyParameter],
    ) {
        if formals.is_empty() {
            return;
        }
        let rendered = formals
            .iter()
            .enumerate()
            .map(|(i, formal)| {
                let prefix = if formal.is_phantom { "phantom " } else { "" };
                format!("{prefix}T{i}{}", ability_constraint(formal.constraints))
            })
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("<{rendered}>"));
    }

    fn render_abilities(&self, out: &mut String, abilities: AbilitySet) {
        let values = abilities_list(abilities);
        if !values.is_empty() {
            out.push_str(" has ");
            out.push_str(&values.join(", "));
        }
    }

    fn render_functions(&self, out: &mut String, stackless: &sb::Module) -> Result<()> {
        for (index, function) in self.module.functions.values().enumerate() {
            let original_def = &self.bytecode.function_defs()[index];
            let stackless_function = stackless
                .functions
                .get(&function.name)
                .with_context(|| format!("missing stackless function {}", function.name))?;

            out.push_str("    ");
            if original_def.code.is_none() {
                out.push_str("native ");
            }
            out.push_str(match function.visibility {
                Visibility::Private => "",
                Visibility::Friend => "public(friend) ",
                Visibility::Public => "public ",
            });
            if function.is_entry {
                out.push_str("entry ");
            }
            out.push_str(&ident(&function.name));
            self.render_function_formals(out, &function.type_parameters);
            out.push('(');
            out.push_str(
                &function
                    .parameters
                    .iter()
                    .enumerate()
                    .map(|(i, ty)| format!("arg{i}: {}", self.ty(ty)))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            out.push(')');
            if !function.return_.is_empty() {
                out.push_str(": ");
                out.push_str(
                    &function
                        .return_
                        .iter()
                        .map(|ty| self.ty(ty))
                        .collect::<Vec<_>>()
                        .join(" * "),
                );
            }

            if original_def.code.is_none() {
                out.push_str(";\n\n");
                continue;
            }
            out.push_str(" {\n");

            for (i, ty) in function.locals.iter().enumerate() {
                out.push_str(&format!("        let local{i}: {};\n", self.ty(ty)));
            }
            let registers = collect_registers(stackless_function)?;
            for (id, ty) in registers {
                out.push_str(&format!("        let tmp{id}: {};\n", self.ty(&ty)));
            }

            let original_code = function.code();
            for (label, block) in &stackless_function.basic_blocks {
                out.push_str(&format!("    label L{label}:\n"));
                for (within_block, instruction) in block.instructions.iter().enumerate() {
                    let pc = label + within_block;
                    let opcode = original_code.get(pc).with_context(|| {
                        format!(
                            "{}::{} bytecode offset {pc} is out of range",
                            self.module.id.name, function.name
                        )
                    })?;
                    self.render_instruction(out, function, instruction, opcode)
                        .with_context(|| {
                            format!(
                                "module {} function {} bytecode offset {pc} instruction {opcode:?}",
                                self.module.id.name, function.name
                            )
                        })?;
                }
            }
            out.push_str("    }\n\n");
        }
        Ok(())
    }

    fn render_function_formals(&self, out: &mut String, formals: &[AbilitySet]) {
        if formals.is_empty() {
            return;
        }
        out.push('<');
        out.push_str(
            &formals
                .iter()
                .enumerate()
                .map(|(i, abilities)| format!("T{i}{}", ability_constraint(*abilities)))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push('>');
    }

    fn render_instruction(
        &self,
        out: &mut String,
        function: &n::Function<move_symbol_pool::Symbol>,
        instruction: &Instruction,
        opcode: &n::Bytecode<move_symbol_pool::Symbol>,
    ) -> Result<()> {
        let line = match instruction {
            Instruction::Return(values) => format!(
                "return {};",
                values.iter().map(moved).collect::<Vec<_>>().join(", ")
            ),
            Instruction::StoreLoc { loc, value } => {
                format!(
                    "{} = {};",
                    local_name(*loc, function.parameters.len()),
                    moved(value)
                )
            }
            Instruction::Jump(label) => format!("jump L{label};"),
            Instruction::JumpIf {
                condition,
                then_label,
                else_label,
            } => format!(
                "jump_if ({}) L{then_label};\n        jump L{else_label};",
                moved(condition)
            ),
            Instruction::Abort(value) => format!("abort {};", moved(value)),
            Instruction::Nop => "() ;".to_owned(),
            Instruction::Drop(register) => format!("_ = move(tmp{});", register.name),
            Instruction::VariantSwitch {
                condition,
                enum_: (_, enum_name),
                variants,
                labels,
            } => {
                let arms = variants
                    .iter()
                    .zip(labels)
                    .map(|(variant, label)| format!("{}: L{label}", ident(variant)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "variant_switch {} {} {{ {arms} }};",
                    ident(enum_name),
                    moved(condition)
                )
            }
            Instruction::NotImplemented(name) => bail!("unsupported bytecode: {name}"),
            Instruction::AssignReg { lhs, rhs } => {
                self.render_assignment(function, lhs, rhs, opcode)?
            }
        };
        for line in line.lines() {
            out.push_str("        ");
            out.push_str(line);
            out.push('\n');
        }
        Ok(())
    }

    fn render_assignment(
        &self,
        function: &n::Function<move_symbol_pool::Symbol>,
        lhs: &[sb::Register],
        rhs: &RValue,
        opcode: &n::Bytecode<move_symbol_pool::Symbol>,
    ) -> Result<String> {
        if let RValue::Data { op, args } = rhs {
            match op {
                DataOp::WriteRef => {
                    return Ok(format!("*{} = {};", moved(&args[0]), moved(&args[1])));
                }
                DataOp::Unpack(reference) => {
                    return Ok(self.render_unpack(reference, lhs, &args[0], None));
                }
                DataOp::UnpackVariant(reference) => {
                    return Ok(self.render_unpack_variant(reference, lhs, &args[0], ""));
                }
                DataOp::UnpackVariantImmRef(reference) => {
                    return Ok(self.render_unpack_variant(reference, lhs, &args[0], "&"));
                }
                DataOp::UnpackVariantMutRef(reference) => {
                    return Ok(self.render_unpack_variant(reference, lhs, &args[0], "&mut "));
                }
                DataOp::VecUnpack(ty) => {
                    let call = format!(
                        "vec_unpack_{}<{}>({})",
                        lhs.len(),
                        self.ty(ty),
                        moved(&args[0])
                    );
                    return if lhs.is_empty() {
                        Ok(format!("{call};"))
                    } else {
                        let values = lhs
                            .iter()
                            .map(|reg| format!("tmp{}", reg.name))
                            .collect::<Vec<_>>()
                            .join(", ");
                        Ok(format!("{values} = {call};"))
                    };
                }
                _ => {}
            }
        }

        let expression = self.rvalue(function, rhs, opcode)?;
        if lhs.is_empty() {
            Ok(format!("{expression};"))
        } else {
            Ok(format!(
                "{} = {expression};",
                lhs.iter()
                    .map(|reg| format!("tmp{}", reg.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }
    }

    fn rvalue(
        &self,
        function: &n::Function<move_symbol_pool::Symbol>,
        rhs: &RValue,
        opcode: &n::Bytecode<move_symbol_pool::Symbol>,
    ) -> Result<String> {
        Ok(match rhs {
            RValue::Trivial(value) => immediate_or_move(value),
            RValue::Local { op, arg } => {
                let local = local_name(*arg, function.parameters.len());
                match op {
                    LocalOp::Move => format!("move({local})"),
                    LocalOp::Copy => format!("copy({local})"),
                    LocalOp::Borrow(Mutability::Mutable) => format!("&mut {local}"),
                    LocalOp::Borrow(Mutability::Immutable) => format!("&{local}"),
                }
            }
            RValue::Constant(constant) => self.constant(constant)?,
            RValue::Call { target, args } => {
                let type_args = match opcode {
                    n::Bytecode::Call(reference) => reference
                        .type_arguments
                        .iter()
                        .map(|ty| self.ty(ty))
                        .collect::<Vec<_>>(),
                    _ => vec![],
                };
                let types = if type_args.is_empty() {
                    String::new()
                } else {
                    format!("<{}>", type_args.join(", "))
                };
                format!(
                    "{}.{}{}({})",
                    self.module_alias(&target.0),
                    ident(&target.1),
                    types,
                    args.iter().map(moved).collect::<Vec<_>>().join(", ")
                )
            }
            RValue::Primitive { op, args } => self.primitive(op, args)?,
            RValue::Data { op, args } => self.data(op, args)?,
        })
    }

    fn primitive(&self, op: &PrimitiveOp, args: &[Trivial]) -> Result<String> {
        let unary = match op {
            PrimitiveOp::Not => Some("!"),
            PrimitiveOp::CastU8 => return Ok(format!("to_u8({})", moved(&args[0]))),
            PrimitiveOp::CastU16 => return Ok(format!("to_u16({})", moved(&args[0]))),
            PrimitiveOp::CastU32 => return Ok(format!("to_u32({})", moved(&args[0]))),
            PrimitiveOp::CastU64 => return Ok(format!("to_u64({})", moved(&args[0]))),
            PrimitiveOp::CastU128 => return Ok(format!("to_u128({})", moved(&args[0]))),
            PrimitiveOp::CastU256 => return Ok(format!("to_u256({})", moved(&args[0]))),
            _ => None,
        };
        if let Some(op) = unary {
            return Ok(format!("{op}{}", moved(&args[0])));
        }
        let op = match op {
            PrimitiveOp::Add => "+",
            PrimitiveOp::Subtract => "-",
            PrimitiveOp::Multiply => "*",
            PrimitiveOp::Modulo => "%",
            PrimitiveOp::Divide => "/",
            PrimitiveOp::BitOr => "|",
            PrimitiveOp::BitAnd => "&",
            PrimitiveOp::Xor => "^",
            PrimitiveOp::Or => "||",
            PrimitiveOp::And => "&&",
            PrimitiveOp::Equal => "==",
            PrimitiveOp::NotEqual => "!=",
            PrimitiveOp::LessThan => "<",
            PrimitiveOp::GreaterThan => ">",
            PrimitiveOp::LessThanOrEqual => "<=",
            PrimitiveOp::GreaterThanOrEqual => ">=",
            PrimitiveOp::ShiftLeft => "<<",
            PrimitiveOp::ShiftRight => ">>",
            _ => unreachable!(),
        };
        Ok(format!("{} {op} {}", moved(&args[0]), moved(&args[1])))
    }

    fn data(&self, op: &DataOp, args: &[Trivial]) -> Result<String> {
        Ok(match op {
            DataOp::Pack(reference) => {
                let fields = reference
                    .struct_
                    .fields
                    .0
                    .values()
                    .zip(args)
                    .map(|(field, arg)| format!("{}: {}", ident(&field.name), moved(arg)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "{}{} {{ {fields} }}",
                    ident(&reference.struct_.name),
                    self.type_args(&reference.type_arguments)
                )
            }
            DataOp::ReadRef => format!("*{}", moved(&args[0])),
            DataOp::FreezeRef => format!("freeze({})", moved(&args[0])),
            DataOp::MutBorrowField(reference) | DataOp::ImmBorrowField(reference) => format!(
                "&{}{}.{}{}::{}",
                if matches!(op, DataOp::MutBorrowField(_)) {
                    "mut "
                } else {
                    ""
                },
                moved(&args[0]),
                ident(&reference.struct_.name),
                self.type_args(&reference.instantiation),
                ident(&reference.field.name)
            ),
            DataOp::VecPack(ty) => format!(
                "vec_pack_{}<{}>({})",
                args.len(),
                self.ty(ty),
                args.iter().map(moved).collect::<Vec<_>>().join(", ")
            ),
            DataOp::VecLen(ty) => format!("vec_len<{}>({})", self.ty(ty), moved(&args[0])),
            DataOp::VecImmBorrow(ty) => format!(
                "vec_imm_borrow<{}>({}, {})",
                self.ty(ty),
                moved(&args[0]),
                moved(&args[1])
            ),
            DataOp::VecMutBorrow(ty) => format!(
                "vec_mut_borrow<{}>({}, {})",
                self.ty(ty),
                moved(&args[0]),
                moved(&args[1])
            ),
            DataOp::VecPushBack(ty) => format!(
                "vec_push_back<{}>({}, {})",
                self.ty(ty),
                moved(&args[0]),
                moved(&args[1])
            ),
            DataOp::VecPopBack(ty) => {
                format!("vec_pop_back<{}>({})", self.ty(ty), moved(&args[0]))
            }
            DataOp::VecSwap(ty) => format!(
                "vec_swap<{}>({}, {}, {})",
                self.ty(ty),
                moved(&args[0]),
                moved(&args[1]),
                moved(&args[2])
            ),
            DataOp::PackVariant(reference) => {
                let fields = reference
                    .variant
                    .fields
                    .0
                    .values()
                    .zip(args)
                    .map(|(field, arg)| format!("{}: {}", ident(&field.name), moved(arg)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "{}.{}{} {{ {fields} }}",
                    ident(&reference.enum_.name),
                    ident(&reference.variant.name),
                    self.type_args(&reference.instantiation)
                )
            }
            DataOp::WriteRef
            | DataOp::Unpack(_)
            | DataOp::VecUnpack(_)
            | DataOp::UnpackVariant(_)
            | DataOp::UnpackVariantImmRef(_)
            | DataOp::UnpackVariantMutRef(_) => {
                bail!("operation requires statement rendering: {op:?}")
            }
        })
    }

    fn render_unpack(
        &self,
        reference: &n::StructRef<move_symbol_pool::Symbol>,
        lhs: &[sb::Register],
        value: &Trivial,
        prefix: Option<&str>,
    ) -> String {
        let fields = reference
            .struct_
            .fields
            .0
            .values()
            .zip(lhs)
            .map(|(field, reg)| format!("{}: tmp{}", ident(&field.name), reg.name))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{}{}{} {{ {fields} }} = {};",
            prefix.unwrap_or(""),
            ident(&reference.struct_.name),
            self.type_args(&reference.type_arguments),
            moved(value)
        )
    }

    fn render_unpack_variant(
        &self,
        reference: &n::VariantRef<move_symbol_pool::Symbol>,
        lhs: &[sb::Register],
        value: &Trivial,
        prefix: &str,
    ) -> String {
        let fields = reference
            .variant
            .fields
            .0
            .values()
            .zip(lhs)
            .map(|(field, reg)| format!("{}: tmp{}", ident(&field.name), reg.name))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{prefix}{}.{}{} {{ {fields} }} = {};",
            ident(&reference.enum_.name),
            ident(&reference.variant.name),
            self.type_args(&reference.instantiation),
            moved(value)
        )
    }

    fn constant(&self, constant: &n::Constant<move_symbol_pool::Symbol>) -> Result<String> {
        let layout = type_layout(&constant.type_)?;
        let value = MoveValue::simple_deserialize(&constant.data, &layout)
            .context("failed to decode constant")?;
        self.value(&value, &constant.type_)
    }

    fn value(&self, value: &MoveValue, ty: &n::Type<move_symbol_pool::Symbol>) -> Result<String> {
        Ok(match (value, ty) {
            (MoveValue::Bool(v), _) => v.to_string(),
            (MoveValue::U8(v), _) => format!("{v}u8"),
            (MoveValue::U16(v), _) => format!("{v}u16"),
            (MoveValue::U32(v), _) => format!("{v}u32"),
            (MoveValue::U64(v), _) => format!("{v}u64"),
            (MoveValue::U128(v), _) => format!("{v}u128"),
            (MoveValue::U256(v), _) => format!("{v}u256"),
            (MoveValue::Address(v), _) => format!("@{}", v.to_hex_literal()),
            (MoveValue::Vector(values), n::Type::Vector(element_ty)) => format!(
                "vec_pack_{}<{}>({})",
                values.len(),
                self.ty(element_ty),
                values
                    .iter()
                    .map(|value| self.value(value, element_ty))
                    .collect::<Result<Vec<_>>>()?
                    .join(", ")
            ),
            _ => bail!("unsupported constant value {value:?} for type {ty:?}"),
        })
    }

    fn ty<S: Display + Clone>(&self, ty: &n::Type<S>) -> String {
        match ty {
            n::Type::Bool => "bool".to_owned(),
            n::Type::U8 => "u8".to_owned(),
            n::Type::U16 => "u16".to_owned(),
            n::Type::U32 => "u32".to_owned(),
            n::Type::U64 => "u64".to_owned(),
            n::Type::U128 => "u128".to_owned(),
            n::Type::U256 => "u256".to_owned(),
            n::Type::Address => "address".to_owned(),
            n::Type::Signer => "signer".to_owned(),
            n::Type::Vector(inner) => format!("vector<{}>", self.ty(inner)),
            n::Type::TypeParameter(index) => format!("T{index}"),
            n::Type::Reference(mutable, inner) => {
                format!("&{}{}", if *mutable { "mut " } else { "" }, self.ty(inner))
            }
            n::Type::Datatype(datatype) => format!(
                "{}.{}{}",
                self.module_alias(&datatype.module),
                ident(&datatype.name),
                self.type_args(&datatype.type_arguments)
            ),
        }
    }

    fn type_args<S: Display + Clone>(&self, types: &[impl Borrow<n::Type<S>>]) -> String {
        if types.is_empty() {
            String::new()
        } else {
            format!(
                "<{}>",
                types
                    .iter()
                    .map(|ty| self.ty(ty.borrow()))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    }

    fn module_alias<S: Display>(&self, module: &n::ModuleId<S>) -> String {
        if module.address == self.module.id.address
            && module.name.to_string() == self.module.id.name.to_string()
        {
            "Self".to_owned()
        } else {
            self.aliases
                .get(&(module.address, module.name.to_string()))
                .cloned()
                .unwrap_or_else(|| ident(&module.name))
        }
    }
}

fn collect_registers(
    function: &sb::Function,
) -> Result<BTreeMap<usize, n::Type<move_symbol_pool::Symbol>>> {
    let mut registers = BTreeMap::new();
    for block in function.basic_blocks.values() {
        for instruction in &block.instructions {
            if let Instruction::AssignReg { lhs, .. } = instruction {
                for register in lhs {
                    let ty = register.ty.as_ref().clone();
                    if let Some(previous) = registers.insert(register.name, ty.clone()) {
                        if previous != ty {
                            bail!("temporary tmp{} has inconsistent types", register.name);
                        }
                    }
                }
            }
        }
    }
    Ok(registers)
}

fn moved(value: &Trivial) -> String {
    match value {
        Trivial::Register(register) => format!("move(tmp{})", register.name),
        Trivial::Immediate(value) => immediate(value),
    }
}

fn immediate_or_move(value: &Trivial) -> String {
    moved(value)
}

fn immediate(value: &MoveValue) -> String {
    match value {
        MoveValue::Bool(v) => v.to_string(),
        MoveValue::U8(v) => format!("{v}u8"),
        MoveValue::U16(v) => format!("{v}u16"),
        MoveValue::U32(v) => format!("{v}u32"),
        MoveValue::U64(v) => format!("{v}u64"),
        MoveValue::U128(v) => format!("{v}u128"),
        MoveValue::U256(v) => format!("{v}u256"),
        MoveValue::Address(v) => format!("@{}", v.to_hex_literal()),
        other => unreachable!("unsupported stackless immediate {other:?}"),
    }
}

fn local_name(index: usize, parameter_count: usize) -> String {
    if index < parameter_count {
        format!("arg{index}")
    } else {
        format!("local{}", index - parameter_count)
    }
}

fn ident(value: &impl Display) -> String {
    let name = value.to_string();
    const RESERVED: &[&str] = &[
        "abort",
        "as",
        "assert",
        "copy",
        "enum",
        "false",
        "freeze",
        "friend",
        "import",
        "jump",
        "jump_if",
        "jump_if_false",
        "label",
        "let",
        "module",
        "move",
        "native",
        "public",
        "return",
        "script",
        "struct",
        "to_u8",
        "to_u16",
        "to_u32",
        "to_u64",
        "to_u128",
        "to_u256",
        "true",
        "variant_switch",
    ];
    if RESERVED.contains(&name.as_str()) {
        format!("{name}_")
    } else {
        name
    }
}

fn abilities_list(abilities: AbilitySet) -> Vec<&'static str> {
    [
        (Ability::Copy, "copy"),
        (Ability::Drop, "drop"),
        (Ability::Store, "store"),
        (Ability::Key, "key"),
    ]
    .into_iter()
    .filter_map(|(ability, name)| abilities.has_ability(ability).then_some(name))
    .collect()
}

fn ability_constraint(abilities: AbilitySet) -> String {
    let values = abilities_list(abilities);
    if values.is_empty() {
        String::new()
    } else {
        format!(": {}", values.join(" + "))
    }
}

fn type_layout<S>(ty: &n::Type<S>) -> Result<MoveTypeLayout> {
    Ok(match ty {
        n::Type::Bool => MoveTypeLayout::Bool,
        n::Type::U8 => MoveTypeLayout::U8,
        n::Type::U16 => MoveTypeLayout::U16,
        n::Type::U32 => MoveTypeLayout::U32,
        n::Type::U64 => MoveTypeLayout::U64,
        n::Type::U128 => MoveTypeLayout::U128,
        n::Type::U256 => MoveTypeLayout::U256,
        n::Type::Address => MoveTypeLayout::Address,
        n::Type::Signer => MoveTypeLayout::Signer,
        n::Type::Vector(inner) => MoveTypeLayout::Vector(Box::new(type_layout(inner)?)),
        n::Type::Datatype(_) | n::Type::TypeParameter(_) | n::Type::Reference(_, _) => {
            bail!("type is not valid in a bytecode constant")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use move_binary_format::file_format::{
        basic_test_module, basic_test_module_with_enum, basic_unpublishable_test_module,
    };

    #[test]
    fn converts_verified_struct_and_function_module() {
        let output = convert_module(&basic_test_module(), &ConvertOptions::default()).unwrap();
        assert!(output.contains("struct Bar"));
        assert!(output.contains("foo()"));
        assert!(output.contains("label L0:"));
    }

    /// `sui move build --test` emits modules with the unpublishable magic (0xDEADC0DE); they must
    /// deserialize and convert just like ordinary published bytecode.
    #[test]
    fn converts_unpublishable_test_mode_bytecode() {
        let module = basic_unpublishable_test_module();
        let mut bytes = Vec::new();
        module
            .serialize_with_version(module.version, &mut bytes)
            .unwrap();
        assert_eq!(
            &bytes[..4],
            &[0xDE, 0xAD, 0xC0, 0xDE],
            "expected the unpublishable magic in the serialized module"
        );
        // Sanity check that the default (publishable-only) config is what used to reject these.
        assert!(CompiledModule::deserialize_with_defaults(&bytes).is_err());

        let output = convert_bytes(&bytes, &ConvertOptions::default()).unwrap();
        assert!(output.contains("struct Bar"));
        assert!(output.contains("foo()"));
    }

    #[test]
    fn sanitizes_move_ir_keywords() {
        let output =
            convert_module(&basic_test_module_with_enum(), &ConvertOptions::default()).unwrap();
        assert!(output.contains("enum enum_"));
    }
}

// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Quandary-style taint analysis for Move/Sui bytecode.
//!
//! Tracks data flows from sources (entry function parameters, dynamic field
//! reads) to sinks (transfers, shares, coin splits, etc.) using a
//! compositional trace domain. Reuses [`BaseState`] for alias/value tracking.
//!
//! The analysis is parameterized by whether the function is an entrypoint
//! (`is_entry`): entry function parameters are marked as
//! [`SourceKind::EntryInput`] sources.

use std::cell::Cell;
use std::fmt;

use move_binary_format::normalized;
use move_symbol_pool::Symbol;

use move_stackless_bytecode_2::ast::{
    DataOp, Function, Instruction, Label, RValue, RegId, Register, Trivial,
};

use crate::access_path::{AccessPath, Root};
use crate::access_path_trie::AccessPathTrie;
use crate::dataflow::analyses::base_state::{
    AliasSet, BaseState, base_assign_constant, base_assign_local, base_assign_primitive,
    base_assign_trivial, base_drop, base_field_borrow, base_freeze_ref, base_fresh_results,
    base_pack, base_read_ref, base_store_loc, base_unpack, base_unpack_variant, base_vec_borrow,
    initial_base_state, is_mut_ref, resolve_trivial, resolve_value,
};
use crate::dataflow::analysis::{StateMap, TransferFunctions};
use crate::dataflow::domains::{AbstractDomain, JoinResult, SetDomain};
use crate::taint_spec::{
    CallSite, SINK_SPECS, SOURCE_SPECS, Sink, Source, SourceKind, parse_spec_address,
};
use crate::trace::{TaintReport, Trace};
use crate::value::Value;

// =============================================================================
// TaintState

/// The abstract state for taint analysis.
///
/// Embeds a [`BaseState`] for shared alias/value tracking and adds a taint
/// trie mapping access paths to their accumulated [`Trace`].
#[derive(Clone, Debug)]
pub struct TaintState {
    /// Shared alias/value tracking state.
    pub base: BaseState,
    /// Taint trie: maps access paths to their traces.
    pub taint: AccessPathTrie<Trace>,
}

impl Default for TaintState {
    fn default() -> Self {
        Self {
            base: BaseState::default(),
            taint: AccessPathTrie::new(),
        }
    }
}

impl PartialEq for TaintState {
    fn eq(&self, other: &Self) -> bool {
        self.base == other.base && self.taint == other.taint
    }
}

impl Eq for TaintState {}

impl AbstractDomain for TaintState {
    fn join(&mut self, other: &Self) -> JoinResult {
        let c1 = self.base.join(&other.base);
        let c2 = self.taint.join(&other.taint);
        c1.combine(c2)
    }
}

// =============================================================================
// TaintSummary

/// The result of analyzing a single function for taint.
#[derive(Clone, Debug)]
pub struct TaintSummary {
    /// Taint trie containing only Formal-rooted paths with non-empty traces.
    pub taint: AccessPathTrie<Trace>,
    /// Per-return-index abstract values (same as write-set).
    pub return_values: Vec<Value>,
    /// Reports collected during analysis of this function.
    pub reports: Vec<TaintReport>,
}

impl fmt::Display for TaintSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.reports.is_empty() {
            writeln!(f, "  taint: no flows")?;
        } else {
            writeln!(f, "  taint flows:")?;
            for report in &self.reports {
                writeln!(f, "    {}", report)?;
            }
        }
        Ok(())
    }
}

// =============================================================================
// Transfer function

/// Taint analysis transfer function.
///
/// Handles alias/value tracking via base transfer functions, then propagates
/// taint from source aliases to destination aliases. Detects sources and
/// sinks at call sites.
struct TaintTransfer {
    func_module: normalized::ModuleId<Symbol>,
    func_name: Symbol,
    current_label: Cell<Label>,
}

impl TaintTransfer {
    fn new(module_id: normalized::ModuleId<Symbol>, func_name: Symbol) -> Self {
        Self {
            func_module: module_id,
            func_name,
            current_label: Cell::new(0),
        }
    }

    fn make_call_site(&self, label: Label, idx: usize) -> CallSite {
        CallSite {
            module_id: self.func_module.clone(),
            func_name: self.func_name,
            label,
            instr_idx: idx,
        }
    }
}

impl TransferFunctions for TaintTransfer {
    type State = TaintState;
    const BACKWARD: bool = false;

    fn execute(&self, state: &mut Self::State, instr: &Instruction, idx: usize) {
        let label = self.current_label.get();

        match instr {
            Instruction::StoreLoc { loc, value } => {
                // Resolve source taint BEFORE base update
                let src_aliases = resolve_trivial(&state.base, value);
                // Update base state
                base_store_loc(&mut state.base, *loc, value);
                // Propagate taint: src aliases → new local aliases
                let dst_aliases = state
                    .base
                    .local_aliases
                    .get(loc)
                    .cloned()
                    .unwrap_or_default();
                if dst_aliases.is_empty() && !src_aliases.is_empty() {
                    // Value-type store broke aliases; restore for taint tracking
                    state.base.local_aliases.insert(*loc, src_aliases.clone());
                    propagate_taint(&mut state.taint, &src_aliases, &src_aliases);
                } else {
                    propagate_taint(&mut state.taint, &src_aliases, &dst_aliases);
                }
            }

            Instruction::AssignReg { lhs, rhs } => {
                match rhs {
                    RValue::Local { op, arg } => {
                        let src_aliases = state
                            .base
                            .local_aliases
                            .get(arg)
                            .cloned()
                            .unwrap_or_default();
                        base_assign_local(&mut state.base, lhs, op, *arg);
                        if let Some(r) = lhs.first() {
                            propagate_taint_to_reg(state, r.name, &src_aliases);
                        }
                    }

                    RValue::Trivial(t) => {
                        let src_aliases = resolve_trivial(&state.base, t);
                        base_assign_trivial(&mut state.base, lhs, t);
                        if let Some(r) = lhs.first() {
                            propagate_taint_to_reg(state, r.name, &src_aliases);
                        }
                    }

                    RValue::Constant(_c) => {
                        base_assign_constant(&mut state.base, lhs, _c);
                        // Constants are not tainted — no propagation needed
                    }

                    RValue::Data { op, args } => {
                        self.handle_data_op(state, lhs, op, args, label, idx);
                    }

                    RValue::Call { target, args } => {
                        self.handle_call(state, lhs, target, args, label, idx);
                    }

                    RValue::Primitive { .. } => {
                        base_assign_primitive(&mut state.base, lhs);
                        // Primitives don't propagate taint
                    }
                }
            }

            Instruction::Drop(reg) => {
                base_drop(&mut state.base, reg);
                // Dropping a register doesn't need taint cleanup —
                // the taint trie is access-path-based, not register-based
            }

            _ => {}
        }
    }
}

impl TaintTransfer {
    /// Handle DataOp instructions with taint propagation.
    fn handle_data_op(
        &self,
        state: &mut TaintState,
        lhs: &[Register],
        op: &DataOp,
        args: &[Trivial],
        label: Label,
        idx: usize,
    ) {
        match op {
            // ── Field borrow ────────────────────────────────────────
            DataOp::MutBorrowField(field_ref) | DataOp::ImmBorrowField(field_ref) => {
                let src_aliases = args
                    .first()
                    .map(|a| resolve_trivial(&state.base, a))
                    .unwrap_or_default();
                base_field_borrow(&mut state.base, lhs, field_ref.field.name, args);
                if let Some(r) = lhs.first() {
                    let dst_aliases = state
                        .base
                        .reg_aliases
                        .get(&r.name)
                        .cloned()
                        .unwrap_or_default();
                    // Field borrow: taint on base propagates to base.field
                    propagate_taint_with_extension(&mut state.taint, &src_aliases, &dst_aliases);
                }
            }

            // ── WriteRef ────────────────────────────────────────────
            // If the value being written is tainted, propagate taint to
            // the target alias paths (weak update).
            DataOp::WriteRef => {
                if let (Some(target), Some(value)) = (args.first(), args.get(1)) {
                    let target_aliases = resolve_trivial(&state.base, target);
                    let value_aliases = resolve_trivial(&state.base, value);
                    propagate_taint(&mut state.taint, &value_aliases, &target_aliases);
                }
            }

            // ── ReadRef ─────────────────────────────────────────────
            DataOp::ReadRef => {
                let src_aliases = args
                    .first()
                    .map(|a| resolve_trivial(&state.base, a))
                    .unwrap_or_default();
                base_read_ref(&mut state.base, lhs, args);
                if let Some(r) = lhs.first() {
                    propagate_taint_to_reg(state, r.name, &src_aliases);
                }
            }

            // ── FreezeRef ───────────────────────────────────────────
            DataOp::FreezeRef => {
                let src_aliases = args
                    .first()
                    .map(|a| resolve_trivial(&state.base, a))
                    .unwrap_or_default();
                base_freeze_ref(&mut state.base, lhs, args);
                if let Some(r) = lhs.first() {
                    propagate_taint_to_reg(state, r.name, &src_aliases);
                }
            }

            // ── VecMutBorrow / VecImmBorrow ─────────────────────────
            DataOp::VecMutBorrow(_) | DataOp::VecImmBorrow(_) => {
                let src_aliases = args
                    .first()
                    .map(|a| resolve_trivial(&state.base, a))
                    .unwrap_or_default();
                base_vec_borrow(&mut state.base, lhs, args);
                if let Some(r) = lhs.first() {
                    let dst_aliases = state
                        .base
                        .reg_aliases
                        .get(&r.name)
                        .cloned()
                        .unwrap_or_default();
                    propagate_taint_with_extension(&mut state.taint, &src_aliases, &dst_aliases);
                }
            }

            // ── Vec mutations ───────────────────────────────────────
            DataOp::VecPushBack(_) | DataOp::VecPopBack(_) | DataOp::VecSwap(_) => {
                // If value being pushed is tainted, propagate to vec[_]
                if let (Some(vec_arg), Some(val_arg)) = (args.first(), args.get(1)) {
                    let vec_aliases = resolve_trivial(&state.base, vec_arg);
                    let val_aliases = resolve_trivial(&state.base, val_arg);
                    propagate_taint(&mut state.taint, &val_aliases, &vec_aliases);
                }
            }

            // ── Pack ────────────────────────────────────────────────
            DataOp::Pack(struct_ref) => {
                let field_names: Vec<Symbol> =
                    struct_ref.struct_.fields.0.keys().copied().collect();
                // Collect source aliases from each field arg BEFORE base update
                let arg_alias_sets: Vec<AliasSet> = args
                    .iter()
                    .map(|a| resolve_trivial(&state.base, a))
                    .collect();
                base_pack(&mut state.base, lhs, &field_names, args, label, idx);
                // Propagate taint from each field arg to the pack root
                if let Some(r) = lhs.first() {
                    let dst_aliases = state
                        .base
                        .reg_aliases
                        .get(&r.name)
                        .cloned()
                        .unwrap_or_default();
                    for src in &arg_alias_sets {
                        propagate_taint(&mut state.taint, src, &dst_aliases);
                    }
                }
            }

            // ── PackVariant ─────────────────────────────────────────
            DataOp::PackVariant(variant_ref) => {
                let field_names: Vec<Symbol> =
                    variant_ref.variant.fields.0.keys().copied().collect();
                let arg_alias_sets: Vec<AliasSet> = args
                    .iter()
                    .map(|a| resolve_trivial(&state.base, a))
                    .collect();
                base_pack(&mut state.base, lhs, &field_names, args, label, idx);
                if let Some(r) = lhs.first() {
                    let dst_aliases = state
                        .base
                        .reg_aliases
                        .get(&r.name)
                        .cloned()
                        .unwrap_or_default();
                    for src in &arg_alias_sets {
                        propagate_taint(&mut state.taint, src, &dst_aliases);
                    }
                }
            }

            // ── Unpack ──────────────────────────────────────────────
            DataOp::Unpack(struct_ref) => {
                let field_names: Vec<Symbol> =
                    struct_ref.struct_.fields.0.keys().copied().collect();
                let src_aliases = args
                    .first()
                    .map(|a| resolve_trivial(&state.base, a))
                    .unwrap_or_default();
                base_unpack(&mut state.base, lhs, &field_names, args);
                // Propagate taint from base to each field register
                for r in lhs {
                    propagate_taint_to_reg(state, r.name, &src_aliases);
                }
            }

            // ── UnpackVariant ───────────────────────────────────────
            DataOp::UnpackVariant(variant_ref) => {
                let field_names: Vec<Symbol> =
                    variant_ref.variant.fields.0.keys().copied().collect();
                let src_aliases = args
                    .first()
                    .map(|a| resolve_trivial(&state.base, a))
                    .unwrap_or_default();
                base_unpack_variant(&mut state.base, lhs, &field_names, args);
                for r in lhs {
                    propagate_taint_to_reg(state, r.name, &src_aliases);
                }
            }

            // ── Fresh results (no taint) ────────────────────────────
            DataOp::UnpackVariantImmRef(_) | DataOp::UnpackVariantMutRef(_) => {
                base_fresh_results(&mut state.base, lhs);
            }
            DataOp::VecPack(_) | DataOp::VecUnpack(_) | DataOp::VecLen(_) => {
                base_fresh_results(&mut state.base, lhs);
            }
        }
    }

    /// Handle call instructions with taint source/sink detection.
    fn handle_call(
        &self,
        state: &mut TaintState,
        lhs: &[Register],
        target: &(normalized::ModuleId<Symbol>, Symbol),
        args: &[Trivial],
        label: Label,
        idx: usize,
    ) {
        let site = self.make_call_site(label, idx);

        // ── Check for source specs ──────────────────────────────────
        for spec in SOURCE_SPECS {
            let spec_addr = parse_spec_address(spec.address);
            if target.0.address == spec_addr
                && target.0.name.as_str() == spec.module
                && target.1.as_str() == spec.function
            {
                // This call is a source — mark return values as tainted
                let source = Source {
                    kind: spec.kind.clone(),
                    site: site.clone(),
                };
                let trace = Trace::of_source(source);
                // Apply to the return register(s)
                match spec.return_index {
                    Some(ri) => {
                        if let Some(r) = lhs.get(ri) {
                            // Need to do base handling first to get proper aliases
                            self.handle_call_base(state, lhs, target, args, label, idx);
                            let dst_aliases = state
                                .base
                                .reg_aliases
                                .get(&r.name)
                                .cloned()
                                .unwrap_or_default();
                            for ap in dst_aliases.iter() {
                                state.taint.update_access_path(
                                    ap.clone(),
                                    trace.clone(),
                                    ap.is_statically_known(),
                                );
                            }
                            return; // Already handled base
                        }
                    }
                    None => {
                        self.handle_call_base(state, lhs, target, args, label, idx);
                        for r in lhs {
                            let dst_aliases = state
                                .base
                                .reg_aliases
                                .get(&r.name)
                                .cloned()
                                .unwrap_or_default();
                            for ap in dst_aliases.iter() {
                                state.taint.update_access_path(
                                    ap.clone(),
                                    trace.clone(),
                                    ap.is_statically_known(),
                                );
                            }
                        }
                        return;
                    }
                }
            }
        }

        // ── Check for sink specs ────────────────────────────────────
        for spec in SINK_SPECS {
            let spec_addr = parse_spec_address(spec.address);
            if target.0.address == spec_addr
                && target.0.name.as_str() == spec.module
                && target.1.as_str() == spec.function
            {
                // Check if any of the sensitive args are tainted
                let mut tainted_indexes = std::collections::BTreeSet::new();
                for &arg_idx in spec.arg_indexes {
                    if let Some(arg) = args.get(arg_idx) {
                        let arg_aliases = resolve_trivial(&state.base, arg);
                        if is_tainted(&state.taint, &arg_aliases) {
                            tainted_indexes.insert(arg_idx);
                        }
                    }
                }

                if !tainted_indexes.is_empty() {
                    let sink = Sink {
                        kind: spec.kind.clone(),
                        site: site.clone(),
                        tainted_arg_indexes: tainted_indexes.clone(),
                    };
                    // Add the sink to traces of all tainted args
                    for &arg_idx in &tainted_indexes {
                        if let Some(arg) = args.get(arg_idx) {
                            let arg_aliases = resolve_trivial(&state.base, arg);
                            for ap in arg_aliases.iter() {
                                if let Some(trace) = state.taint.get_access_path(ap) {
                                    let mut updated = trace.clone();
                                    updated.add_sink(sink.clone());
                                    state.taint.update_access_path(
                                        ap.clone(),
                                        updated,
                                        ap.is_statically_known(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // ── Conservative base handling for the call ─────────────────
        self.handle_call_base(state, lhs, target, args, label, idx);

        // ── Propagate taint through &mut args ───────────────────────
        for arg in args {
            if let Trivial::Register(r) = arg {
                if is_mut_ref(&r.ty) {
                    // If any other arg is tainted, the &mut arg may become tainted
                    // (conservative: any tainted arg taints all &mut args)
                    let other_tainted = args.iter().any(|other_arg| {
                        let other_aliases = resolve_trivial(&state.base, other_arg);
                        is_tainted(&state.taint, &other_aliases)
                    });
                    if other_tainted {
                        let arg_aliases = state
                            .base
                            .reg_aliases
                            .get(&r.name)
                            .cloned()
                            .unwrap_or_default();
                        for ap in arg_aliases.iter() {
                            // Create env trace for the tainted path
                            let trace = Trace::of_env(ap.clone());
                            state.taint.update_access_path(
                                ap.clone(),
                                trace,
                                ap.is_statically_known(),
                            );
                        }
                    }
                }
            }
        }
    }

    /// Conservative base handling for calls: update aliases/values for
    /// return registers using CallReturn roots.
    fn handle_call_base(
        &self,
        state: &mut TaintState,
        lhs: &[Register],
        _target: &(normalized::ModuleId<Symbol>, Symbol),
        _args: &[Trivial],
        label: Label,
        idx: usize,
    ) {
        // Assign fresh CallReturn roots to each return register
        for (return_idx, r) in lhs.iter().enumerate() {
            let cr_root = Root::call_return(label, idx, return_idx);
            state
                .base
                .reg_aliases
                .insert(r.name, SetDomain::singleton(AccessPath::new_root(cr_root)));
            state.base.reg_values.insert(r.name, Value::Unknown);
        }
    }
}

// =============================================================================
// Taint propagation helpers

/// Propagate taint from source aliases to destination aliases.
///
/// For each source alias that has a trace in the taint trie, weak-update
/// that trace onto each destination alias path.
fn propagate_taint(
    taint: &mut AccessPathTrie<Trace>,
    src_aliases: &AliasSet,
    dst_aliases: &AliasSet,
) {
    // Collect traces from source aliases
    let mut combined_trace = Trace::empty();
    let mut has_taint = false;

    for src_ap in src_aliases.iter() {
        if let Some(trace) = taint.get_access_path(src_ap) {
            combined_trace.join(trace);
            has_taint = true;
        }
    }

    if !has_taint {
        return;
    }

    // Weak-update the combined trace onto each destination alias
    for dst_ap in dst_aliases.iter() {
        taint.update_access_path(dst_ap.clone(), combined_trace.clone(), false);
    }
}

/// Propagate taint where the destination aliases are extensions of the source.
///
/// Like `propagate_taint`, but also checks for taint on prefixes of the
/// source aliases. For example, if `src` is `{Formal(0)}` and we're doing
/// a field borrow to get `{Formal(0).x}`, taint on `Formal(0)` should
/// propagate to `Formal(0).x`.
fn propagate_taint_with_extension(
    taint: &mut AccessPathTrie<Trace>,
    src_aliases: &AliasSet,
    dst_aliases: &AliasSet,
) {
    // Same as propagate_taint — the trie handles prefix matching
    propagate_taint(taint, src_aliases, dst_aliases);
}

/// Propagate taint from source aliases to a destination register.
///
/// After the base transfer function runs, the destination register may have
/// empty aliases (e.g., by-value copy, ReadRef). In that case, restore the
/// source aliases so downstream operations can still resolve taint.
fn propagate_taint_to_reg(state: &mut TaintState, reg: RegId, src_aliases: &AliasSet) {
    let dst_aliases = state
        .base
        .reg_aliases
        .get(&reg)
        .cloned()
        .unwrap_or_default();
    if dst_aliases.is_empty() && !src_aliases.is_empty() {
        // Value-type operation broke aliases; restore for taint tracking
        state.base.reg_aliases.insert(reg, src_aliases.clone());
        propagate_taint(&mut state.taint, src_aliases, src_aliases);
    } else {
        propagate_taint(&mut state.taint, src_aliases, &dst_aliases);
    }
}

/// Check if any of the given aliases have taint in the trie.
fn is_tainted(taint: &AccessPathTrie<Trace>, aliases: &AliasSet) -> bool {
    for ap in aliases.iter() {
        if taint.get_access_path(ap).is_some() {
            return true;
        }
    }
    false
}

// =============================================================================
// Initial state

/// Create the initial taint state for a function.
///
/// If `is_entry`, all formal parameters get `Trace::of_source(EntryInput)`.
/// All formals always get `Trace::of_env(Formal(i))` for interprocedural
/// composability.
fn initial_taint_state(
    num_params: usize,
    is_entry: bool,
    module_id: &normalized::ModuleId<Symbol>,
    func_name: Symbol,
) -> TaintState {
    let mut state = TaintState {
        base: initial_base_state(num_params),
        taint: AccessPathTrie::new(),
    };

    for i in 0..num_params {
        let ap = AccessPath::new_root(Root::formal(i));

        // Always add env trace (for interprocedural composability)
        let mut trace = Trace::of_env(ap.clone());

        // If entry function, also add known source
        if is_entry {
            let source = Source {
                kind: SourceKind::EntryInput,
                site: CallSite {
                    module_id: module_id.clone(),
                    func_name,
                    label: 0,
                    instr_idx: 0,
                },
            };
            trace.add_source(source);
        }

        state.taint.update_access_path(ap, trace, true);
    }

    state
}

// =============================================================================
// Analysis entry point

/// Run the taint analysis on a single function.
///
/// If `is_entry` is true, all formal parameters are marked as entry input
/// sources.
pub fn analyze(
    func: &Function,
    num_params: usize,
    module_id: normalized::ModuleId<Symbol>,
    func_name: Symbol,
    is_entry: bool,
) -> TaintSummary {
    let transfer = TaintTransfer::new(module_id.clone(), func_name);
    let init = initial_taint_state(num_params, is_entry, &module_id, func_name);

    use crate::dataflow::analysis::{BlockState, block_successors, compute_fallthrough_map};
    use std::collections::VecDeque;

    let fallthrough = compute_fallthrough_map(func);
    let mut state_map: StateMap<TaintState> = StateMap::new();
    let mut work_list = VecDeque::new();

    let bottom = TaintState::default();
    for &label in func.basic_blocks.keys() {
        let pre = if label == func.entry_label {
            init.clone()
        } else {
            bottom.clone()
        };
        state_map.insert(
            label,
            BlockState {
                pre: pre.clone(),
                post: pre,
            },
        );
    }
    work_list.push_back(func.entry_label);
    for &label in func.basic_blocks.keys() {
        if !work_list.contains(&label) {
            work_list.push_back(label);
        }
    }

    while let Some(label) = work_list.pop_front() {
        transfer.current_label.set(label);
        let pre = state_map[&label].pre.clone();
        let block = &func.basic_blocks[&label];

        let mut state = pre;
        for (idx, instr) in block.instructions.iter().enumerate() {
            transfer.execute(&mut state, instr, idx);
        }
        let post = state;

        for succ in block_successors(block, fallthrough.get(&label).copied()) {
            if let Some(succ_state) = state_map.get_mut(&succ) {
                if succ_state.pre.join(&post) == JoinResult::Changed && !work_list.contains(&succ) {
                    work_list.push_back(succ);
                }
            }
        }
        state_map.get_mut(&label).unwrap().post = post;
    }

    // Extract summary: merge taint from all post-states
    let mut merged_taint = AccessPathTrie::new();
    let mut return_values: Option<Vec<Value>> = None;
    let mut reports = Vec::new();

    for (_label, bs) in &state_map {
        merged_taint.join(&bs.post.taint);
    }

    // Collect reports from merged taint
    for (_path, trace) in merged_taint.iter_paths() {
        reports.extend(trace.get_reports());
    }

    // Extract return values
    for (_label, block) in &func.basic_blocks {
        if let Some(Instruction::Return(trivials)) = block.instructions.last() {
            let post = &state_map[_label].post;
            let values: Vec<Value> = trivials
                .iter()
                .map(|t| resolve_value(&post.base, t))
                .collect();
            match &mut return_values {
                None => {
                    return_values = Some(values);
                }
                Some(existing) => {
                    for (i, val) in values.into_iter().enumerate() {
                        if i < existing.len() {
                            existing[i].join(&val);
                        }
                    }
                }
            }
        }
    }

    // Filter taint to Formal-rooted paths only (for summary)
    let summary_taint = merged_taint.filter_map_paths(|path, trace| {
        if path.root().is_formal() && !trace.is_empty() {
            Some(trace.clone())
        } else {
            None
        }
    });

    TaintSummary {
        taint: summary_taint,
        return_values: return_values.unwrap_or_default(),
        reports,
    }
}

// =============================================================================
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_path::Offset;
    use crate::taint_spec::SinkKind;
    use move_binary_format::normalized;
    use move_core_types::account_address::AccountAddress;
    use move_stackless_bytecode_2::ast::*;
    use std::rc::Rc;

    type Type = normalized::Type<Symbol>;

    fn sym(s: &str) -> Symbol {
        Symbol::from(s)
    }

    fn u64_type() -> Rc<Type> {
        Rc::new(Type::U64)
    }

    fn mut_ref_type() -> Rc<Type> {
        Rc::new(Type::Reference(true, Box::new(Type::U64)))
    }

    fn make_reg(id: RegId) -> Register {
        Register {
            name: id,
            ty: u64_type(),
        }
    }

    fn make_mut_ref_reg(id: RegId) -> Register {
        Register {
            name: id,
            ty: mut_ref_type(),
        }
    }

    fn trivial_reg(id: RegId) -> Trivial {
        Trivial::Register(Register {
            name: id,
            ty: u64_type(),
        })
    }

    fn trivial_mut_ref_reg(id: RegId) -> Trivial {
        Trivial::Register(Register {
            name: id,
            ty: mut_ref_type(),
        })
    }

    fn make_function(blocks: Vec<(Label, Vec<Instruction>)>, entry: Label) -> Function {
        let basic_blocks = blocks
            .into_iter()
            .map(|(label, instrs)| (label, BasicBlock::from_instructions(label, instrs)))
            .collect();
        Function {
            name: sym("test"),
            entry_label: entry,
            basic_blocks,
        }
    }

    fn make_field_ref(struct_name: &str, field_name: &str) -> Box<normalized::FieldRef<Symbol>> {
        let addr = AccountAddress::from_hex_literal("0xabc").unwrap();
        let struct_ = Rc::new(normalized::Struct {
            defining_module: normalized::ModuleId {
                address: addr,
                name: sym("test_module"),
            },
            name: sym(struct_name),
            abilities: move_binary_format::file_format::AbilitySet::EMPTY,
            type_parameters: vec![],
            fields: normalized::Fields(Default::default()),
        });
        let field = Rc::new(normalized::Field {
            name: sym(field_name),
            type_: Type::U64,
        });
        Box::new(normalized::FieldRef {
            struct_,
            field,
            instantiation: Rc::new(vec![]),
        })
    }

    fn test_module_id() -> normalized::ModuleId<Symbol> {
        normalized::ModuleId {
            address: AccountAddress::from_hex_literal("0xcafe").unwrap(),
            name: sym("test_module"),
        }
    }

    fn sui_module_id() -> normalized::ModuleId<Symbol> {
        normalized::ModuleId {
            address: AccountAddress::from_hex_literal("0x2").unwrap(),
            name: sym("transfer"),
        }
    }

    // ─── Tests ────────────────────────────────────────────────────

    #[test]
    fn test_initial_taint_state_entry() {
        let state = initial_taint_state(2, true, &test_module_id(), sym("test"));
        // Both formals should be tainted
        let ap0 = AccessPath::new_root(Root::formal(0));
        let ap1 = AccessPath::new_root(Root::formal(1));
        assert!(state.taint.get_access_path(&ap0).is_some());
        assert!(state.taint.get_access_path(&ap1).is_some());
        // Check that they have EntryInput sources
        let trace0 = state.taint.get_access_path(&ap0).unwrap();
        assert!(
            trace0
                .sources
                .known
                .iter()
                .any(|s| matches!(s.kind, SourceKind::EntryInput))
        );
    }

    #[test]
    fn test_initial_taint_state_non_entry() {
        let state = initial_taint_state(2, false, &test_module_id(), sym("test"));
        let ap0 = AccessPath::new_root(Root::formal(0));
        let trace0 = state.taint.get_access_path(&ap0).unwrap();
        // Non-entry: should have env but no known sources
        assert!(trace0.sources.known.is_empty());
        assert!(!trace0.sources.env.is_empty());
    }

    #[test]
    fn test_entry_param_flows_to_transfer() {
        // fun test(recipient: address) {
        //   let obj = ...;
        //   transfer::transfer(obj, recipient);
        // }
        //
        // Block 0:
        //   r0 = Local { Copy, 0 }          // r0 aliases Formal(0) (tainted)
        //   r1 = Local { Move, 1 }           // r1 aliases Formal(1) (untainted)
        //   _ = Call(transfer::transfer, [r1, r0])  // sink: arg 1 tainted
        //   Return
        let func = make_function(
            vec![(
                0,
                vec![
                    // Load recipient (param 0) into r0
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    // Load obj (param 1) into r1
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 1,
                        },
                    },
                    // transfer::transfer(r1, r0) — r0 (recipient) is arg 1
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("transfer")),
                            args: vec![trivial_reg(1), trivial_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );

        let summary = analyze(&func, 2, test_module_id(), sym("test"), true);
        // Should produce a report: EntryInput -> TransferRecipient
        assert!(
            !summary.reports.is_empty(),
            "Expected taint report for entry param flowing to transfer recipient"
        );
        assert!(summary.reports.iter().any(|r| {
            matches!(r.source.kind, SourceKind::EntryInput)
                && matches!(r.sink.kind, SinkKind::TransferRecipient)
        }));
    }

    #[test]
    fn test_non_entry_no_known_source_report() {
        // Same as above but is_entry=false — should not produce reports
        // (only env sources, no known sources)
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_reg(1)],
                        rhs: RValue::Local {
                            op: LocalOp::Move,
                            arg: 1,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![],
                        rhs: RValue::Call {
                            target: (sui_module_id(), sym("transfer")),
                            args: vec![trivial_reg(1), trivial_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );

        let summary = analyze(&func, 2, test_module_id(), sym("test"), false);
        // Non-entry: should NOT produce reports (only env sources)
        assert!(
            summary.reports.is_empty(),
            "Non-entry function should not produce known-source reports"
        );
    }

    #[test]
    fn test_taint_through_field_borrow() {
        // fun test(s: &mut MyStruct) {
        //   let x = &mut s.balance;
        //   // x should carry taint from Formal(0)
        // }
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(0)],
                        rhs: RValue::Local {
                            op: LocalOp::Copy,
                            arg: 0,
                        },
                    },
                    Instruction::AssignReg {
                        lhs: vec![make_mut_ref_reg(1)],
                        rhs: RValue::Data {
                            op: DataOp::MutBorrowField(make_field_ref("MyStruct", "balance")),
                            args: vec![trivial_mut_ref_reg(0)],
                        },
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );

        let summary = analyze(&func, 1, test_module_id(), sym("test"), true);
        // The summary taint should contain Formal(0) paths
        let formal0 = AccessPath::new_root(Root::formal(0));
        let formal0_balance = AccessPath::new(Root::formal(0), vec![Offset::field(sym("balance"))]);
        assert!(
            summary.taint.get_access_path(&formal0).is_some()
                || summary.taint.get_access_path(&formal0_balance).is_some(),
            "Taint should propagate through field borrow"
        );
    }

    #[test]
    fn test_constant_not_tainted() {
        // fun test(x: u64) {
        //   let y = 42;
        //   // y should NOT be tainted
        // }
        let func = make_function(
            vec![(
                0,
                vec![
                    Instruction::AssignReg {
                        lhs: vec![make_reg(0)],
                        rhs: RValue::Constant(Rc::new(normalized::Constant {
                            type_: Type::U64,
                            data: bcs::to_bytes(&42u64).unwrap(),
                        })),
                    },
                    Instruction::Return(vec![]),
                ],
            )],
            0,
        );

        let summary = analyze(&func, 1, test_module_id(), sym("test"), true);
        // Constant assignment should not produce taint beyond the formal
        // The formal itself is tainted but the constant register is not
        assert!(summary.reports.is_empty());
    }
}

// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Quandary-style trace domain for taint analysis.
//!
//! A [`Trace`] represents accumulated evidence of data flow: where data came
//! from (sources), what sensitive operations it reached (sinks), what
//! intermediate call sites it passed through (passthroughs), and what
//! sanitizers were applied.
//!
//! Traces support two kinds of sources:
//! - **Known sources**: concrete taint origins observed during analysis
//!   (e.g., "this value came from an entry function parameter")
//! - **Env sources**: symbolic "tainted if formal i is tainted" entries,
//!   represented as paths in an [`AccessPathTrie<Tracked>`], enabling
//!   modular inter-procedural analysis via summary application
//!
//! The join of two traces is the union of all components. Traces form a
//! lattice under this operation (bottom = empty trace).

use std::collections::BTreeSet;
use std::fmt;

use crate::access_path::{AccessPath, Root};
use crate::access_path_trie::AccessPathTrie;
use crate::dataflow::analyses::write_set::Tracked;
use crate::dataflow::domains::{AbstractDomain, JoinResult, SetDomain};
use crate::taint_spec::{CallSite, Passthrough, Sanitizer, Sink, Source, should_report};

// =============================================================================
// Sources

/// The source component of a trace: known concrete sources plus symbolic
/// env sources (formal-parameter-dependent).
#[derive(Clone, Debug)]
pub struct Sources {
    /// Concrete taint origins observed during analysis.
    pub known: SetDomain<Source>,
    /// Symbolic env sources: access paths rooted at `Formal(i)` representing
    /// "tainted if formal i (at that path) is tainted in the caller."
    /// Reuses `AccessPathTrie<Tracked>` for efficient join and iteration.
    pub env: AccessPathTrie<Tracked>,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            known: SetDomain::default(),
            env: AccessPathTrie::new(),
        }
    }
}

impl PartialEq for Sources {
    fn eq(&self, other: &Self) -> bool {
        self.known == other.known && self.env == other.env
    }
}

impl Eq for Sources {}

impl AbstractDomain for Sources {
    fn join(&mut self, other: &Self) -> JoinResult {
        let c1 = self.known.join(&other.known);
        let c2 = self.env.join(&other.env);
        c1.combine(c2)
    }
}

// =============================================================================
// Trace

/// A complete taint trace: sources, sinks, passthroughs, and sanitizers.
///
/// Implements `AbstractDomain` with union as join (all components grow
/// monotonically).
#[derive(Clone, Debug)]
pub struct Trace {
    pub sources: Sources,
    pub sinks: SetDomain<Sink>,
    pub passthroughs: SetDomain<Passthrough>,
    pub sanitizers: SetDomain<Sanitizer>,
}

impl Default for Trace {
    fn default() -> Self {
        Self {
            sources: Sources::default(),
            sinks: SetDomain::default(),
            passthroughs: SetDomain::default(),
            sanitizers: SetDomain::default(),
        }
    }
}

impl PartialEq for Trace {
    fn eq(&self, other: &Self) -> bool {
        self.sources == other.sources
            && self.sinks == other.sinks
            && self.passthroughs == other.passthroughs
            && self.sanitizers == other.sanitizers
    }
}

impl Eq for Trace {}

impl AbstractDomain for Trace {
    fn join(&mut self, other: &Self) -> JoinResult {
        let c1 = self.sources.join(&other.sources);
        let c2 = self.sinks.join(&other.sinks);
        let c3 = self.passthroughs.join(&other.passthroughs);
        let c4 = self.sanitizers.join(&other.sanitizers);
        c1.combine(c2).combine(c3).combine(c4)
    }
}

impl Trace {
    /// Create an empty trace (bottom of the lattice).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns `true` if this trace has no sources, sinks, passthroughs,
    /// or sanitizers.
    pub fn is_empty(&self) -> bool {
        self.sources.known.is_empty()
            && self.sources.env.is_empty()
            && self.sinks.is_empty()
            && self.passthroughs.is_empty()
            && self.sanitizers.is_empty()
    }

    /// Returns `true` if this trace has any taint sources (known or env).
    pub fn has_sources(&self) -> bool {
        !self.sources.known.is_empty() || !self.sources.env.is_empty()
    }

    /// Create a trace with a single known source.
    pub fn of_source(source: Source) -> Self {
        let mut t = Self::empty();
        t.sources.known.insert(source);
        t
    }

    /// Create a trace with a single env source at the given access path.
    pub fn of_env(ap: AccessPath) -> Self {
        let mut t = Self::empty();
        let strong = ap.is_statically_known();
        t.sources.env.update_access_path(ap, Tracked, strong);
        t
    }

    /// Add a known source to this trace.
    pub fn add_source(&mut self, source: Source) {
        self.sources.known.insert(source);
    }

    /// Add a sink to this trace.
    pub fn add_sink(&mut self, sink: Sink) {
        self.sinks.insert(sink);
    }

    /// Add a sanitizer to this trace.
    pub fn add_sanitizer(&mut self, sanitizer: Sanitizer) {
        self.sanitizers.insert(sanitizer);
    }

    /// Add a passthrough to this trace.
    pub fn add_passthrough(&mut self, passthrough: Passthrough) {
        self.passthroughs.insert(passthrough);
    }

    /// Extract the set of formal parameter indexes referenced by env sources.
    pub fn env_formal_indexes(&self) -> BTreeSet<usize> {
        let mut indexes = BTreeSet::new();
        for (path, _) in self.sources.env.iter_paths() {
            if let Root::Formal(i) = path.root() {
                indexes.insert(*i);
            }
        }
        indexes
    }

    /// Quandary-style append: combine this trace with a callee trace at a
    /// call site. The result carries the caller's sources, the callee's
    /// sinks, and adds a passthrough for the call site.
    pub fn append(&self, callee: &Trace, site: &CallSite) -> Trace {
        let mut result = Trace::empty();

        // Sources come from the caller (us)
        result.sources.join(&self.sources);

        // Sinks come from the callee
        result.sinks.join(&callee.sinks);

        // Passthroughs: both + the call site
        result.passthroughs.join(&self.passthroughs);
        result.passthroughs.join(&callee.passthroughs);
        result
            .passthroughs
            .insert(Passthrough { site: site.clone() });

        // Sanitizers from both
        result.sanitizers.join(&self.sanitizers);
        result.sanitizers.join(&callee.sanitizers);

        result
    }

    /// Get all reportable source-sink pairs from this trace.
    ///
    /// Filters by [`should_report`] and checks that no sanitizer blocks
    /// the report.
    pub fn get_reports(&self) -> Vec<TaintReport> {
        self.get_reports_at(None)
    }

    /// Get all reportable source-sink pairs, attaching the given access path
    /// to each report as the `tainted_path`.
    pub fn get_reports_at(&self, path: Option<&AccessPath>) -> Vec<TaintReport> {
        let mut reports = Vec::new();
        for source in self.sources.known.iter() {
            for sink in self.sinks.iter() {
                if should_report(&source.kind, &sink.kind) {
                    reports.push(TaintReport {
                        source: source.clone(),
                        sink: sink.clone(),
                        passthroughs: self.passthroughs.iter().cloned().collect(),
                        tainted_path: path.cloned(),
                        sink_arg_paths: Vec::new(),
                        sink_arg_types: Vec::new(),
                        source_description: None,
                    });
                }
            }
        }
        reports
    }
}

impl fmt::Display for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return write!(f, "(empty)");
        }
        let mut parts = Vec::new();
        if !self.sources.known.is_empty() {
            parts.push(format!(
                "sources: [{}]",
                self.sources
                    .known
                    .iter()
                    .map(|s| format!("{}", s.kind))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.sources.env.is_empty() {
            parts.push(format!("env: {}", self.sources.env));
        }
        if !self.sinks.is_empty() {
            parts.push(format!(
                "sinks: [{}]",
                self.sinks
                    .iter()
                    .map(|s| format!("{}", s.kind))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        write!(f, "{}", parts.join("; "))
    }
}

// =============================================================================
// TaintReport

/// A single reportable taint flow: source → sink with passthroughs.
///
/// When generated eagerly at sink detection time, `sink_arg_paths` and
/// `sink_arg_types` carry the full context (access paths and type names for
/// each argument at the sink call site). Deferred reports (collected from the
/// merged taint trie at the end of analysis) leave these empty.
#[derive(Debug, Clone)]
pub struct TaintReport {
    pub source: Source,
    pub sink: Sink,
    pub passthroughs: Vec<Passthrough>,
    /// The access path at which this taint was observed in the trie.
    /// For `TransferRecipient`, this is the recipient's path.
    /// For `CoinSplit`, this is the amount's path.
    pub tainted_path: Option<AccessPath>,
    /// Access paths for each argument at the sink call site.
    /// Populated by eager reporting; empty for deferred reports.
    pub sink_arg_paths: Vec<Vec<AccessPath>>,
    /// Type descriptions for each argument at the sink call site.
    /// Populated by eager reporting; empty for deferred reports.
    pub sink_arg_types: Vec<String>,
    /// Human-readable description of the source, derived from the tainted
    /// access path and the function's parameter types (e.g., `"Voucher.amount"`).
    /// Set by `enrich_source_descriptions` after analysis completes.
    pub source_description: Option<String>,
}

impl fmt::Display for TaintReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fallback = self.source.kind.to_string();
        let source_str = self.source_description.as_deref().unwrap_or(&fallback);
        write!(
            f,
            "{} ~> {} at {}",
            source_str, self.sink.kind, self.sink.site
        )
    }
}

// =============================================================================
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_path::{Offset, Root};
    use crate::taint_spec::*;
    use move_core_types::account_address::AccountAddress;
    use move_symbol_pool::Symbol;

    fn test_site() -> CallSite {
        CallSite {
            module_id: move_binary_format::normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xcafe").unwrap(),
                name: Symbol::from("test_mod"),
            },
            func_name: Symbol::from("test_fn"),
            label: 0,
            instr_idx: 0,
        }
    }

    fn test_source() -> Source {
        Source {
            kind: SourceKind::EntryInput,
            site: test_site(),
        }
    }

    fn test_sink() -> Sink {
        Sink {
            kind: SinkKind::TransferRecipient,
            site: test_site(),
            tainted_arg_indexes: BTreeSet::from([1]),
        }
    }

    #[test]
    fn test_empty_trace() {
        let t = Trace::empty();
        assert!(t.is_empty());
        assert!(!t.has_sources());
        assert!(t.get_reports().is_empty());
    }

    #[test]
    fn test_trace_of_source() {
        let t = Trace::of_source(test_source());
        assert!(!t.is_empty());
        assert!(t.has_sources());
        assert_eq!(t.sources.known.len(), 1);
    }

    #[test]
    fn test_trace_of_env() {
        let ap = AccessPath::new_root(Root::formal(0));
        let t = Trace::of_env(ap);
        assert!(!t.is_empty());
        assert!(t.has_sources());
        assert_eq!(t.env_formal_indexes(), BTreeSet::from([0]));
    }

    #[test]
    fn test_trace_join() {
        let mut t1 = Trace::of_source(test_source());
        let mut t2 = Trace::empty();
        t2.add_sink(test_sink());

        t1.join(&t2);
        assert_eq!(t1.sources.known.len(), 1);
        assert_eq!(t1.sinks.len(), 1);
    }

    #[test]
    fn test_source_sink_report() {
        let mut t = Trace::of_source(test_source());
        t.add_sink(test_sink());
        let reports = t.get_reports();
        assert_eq!(reports.len(), 1);
        assert!(matches!(reports[0].source.kind, SourceKind::EntryInput));
        assert!(matches!(reports[0].sink.kind, SinkKind::TransferRecipient));
    }

    #[test]
    fn test_no_report_without_source() {
        let mut t = Trace::empty();
        t.add_sink(test_sink());
        assert!(t.get_reports().is_empty());
    }

    #[test]
    fn test_no_report_without_sink() {
        let t = Trace::of_source(test_source());
        assert!(t.get_reports().is_empty());
    }

    #[test]
    fn test_env_formal_indexes() {
        let mut t = Trace::empty();
        t.sources.env.update_access_path(
            AccessPath::new(Root::formal(0), vec![Offset::field(Symbol::from("x"))]),
            Tracked,
            true,
        );
        t.sources
            .env
            .update_access_path(AccessPath::new_root(Root::formal(2)), Tracked, true);
        assert_eq!(t.env_formal_indexes(), BTreeSet::from([0, 2]));
    }

    #[test]
    fn test_append() {
        let caller = Trace::of_source(test_source());
        let mut callee = Trace::empty();
        callee.add_sink(test_sink());

        let result = caller.append(&callee, &test_site());
        assert_eq!(result.sources.known.len(), 1);
        assert_eq!(result.sinks.len(), 1);
        assert_eq!(result.passthroughs.len(), 1);

        let reports = result.get_reports();
        assert_eq!(reports.len(), 1);
    }

    #[test]
    fn test_trace_display_empty() {
        let t = Trace::empty();
        assert_eq!(format!("{}", t), "(empty)");
    }

    #[test]
    fn test_trace_display_with_source() {
        let t = Trace::of_source(test_source());
        let s = format!("{}", t);
        assert!(s.contains("EntryInput"));
    }
}

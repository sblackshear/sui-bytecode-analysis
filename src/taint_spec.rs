// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Taint analysis specification types and declarative tables.
//!
//! Defines the source, sink, sanitizer, and passthrough types used by the
//! Quandary-style taint analysis. Also provides declarative spec tables
//! ([`SOURCE_SPECS`], [`SINK_SPECS`]) following the same pattern as
//! [`TRANSFER_SPECS`](crate::object_metadata::TRANSFER_SPECS).

use std::collections::BTreeSet;
use std::fmt;

use move_binary_format::normalized;
use move_core_types::account_address::AccountAddress;
use move_stackless_bytecode_2::ast::Label;
use move_symbol_pool::Symbol;

// =============================================================================
// Address formatting

/// Truncate a full package address to a short prefix for display.
///
/// Short addresses like `0x0`, `0x1`, `0x2` are returned as-is.
/// Longer addresses (>10 chars in hex literal form) are truncated to
/// `0x` + first 4 hex digits (e.g., `0x2b71`).
pub fn short_hex_literal(addr: &AccountAddress) -> String {
    let hex = addr.to_hex_literal();
    if hex.len() > 10 {
        // "0x" prefix + first 4 hex digits
        format!("{}…", &hex[..6])
    } else {
        hex
    }
}

// =============================================================================
// Call site identifier

/// A specific call site within a function, used to identify where a source,
/// sink, sanitizer, or passthrough was observed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallSite {
    pub module_id: normalized::ModuleId<Symbol>,
    pub func_name: Symbol,
    pub label: Label,
    pub instr_idx: usize,
}

impl fmt::Display for CallSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}::{}::{}:B{}:{}",
            short_hex_literal(&self.module_id.address),
            self.module_id.name.as_str(),
            self.func_name.as_str(),
            self.label,
            self.instr_idx,
        )
    }
}

// =============================================================================
// Source

/// What kind of taint source was observed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceKind {
    /// Entry function parameter (user-controlled input).
    EntryInput,
    /// Value read from a dynamic field (untrusted child).
    DynamicFieldRead,
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryInput => write!(f, "EntryInput"),
            Self::DynamicFieldRead => write!(f, "DynamicFieldRead"),
        }
    }
}

/// A taint source: where tainted data originates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub kind: SourceKind,
    pub site: CallSite,
}

// =============================================================================
// Sink

/// What kind of sensitive sink was detected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SinkKind {
    /// `transfer::transfer` / `public_transfer` — recipient arg.
    TransferRecipient,
    /// `transfer::freeze_object` / `public_freeze_object`.
    FreezeObject,
    /// `transfer::share_object` / `public_share_object`.
    ShareObject,
    /// Pack instruction (object creation from tainted data).
    ObjectCreation,
    /// Unpack instruction (object destruction).
    ObjectDestruction,
    /// `coin::split` / `balance::split` — amount arg.
    CoinSplit,
}

impl fmt::Display for SinkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransferRecipient => write!(f, "TransferRecipient"),
            Self::FreezeObject => write!(f, "FreezeObject"),
            Self::ShareObject => write!(f, "ShareObject"),
            Self::ObjectCreation => write!(f, "ObjectCreation"),
            Self::ObjectDestruction => write!(f, "ObjectDestruction"),
            Self::CoinSplit => write!(f, "CoinSplit"),
        }
    }
}

/// A taint sink: where tainted data flows to a sensitive operation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sink {
    pub kind: SinkKind,
    pub site: CallSite,
    /// Which argument indexes at this call site are tainted.
    pub tainted_arg_indexes: BTreeSet<usize>,
}

// =============================================================================
// Sanitizer

/// What kind of sanitizer was applied.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SanitizerKind {
    /// Generic validation check.
    Validation,
}

/// A sanitizer that blocks taint propagation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sanitizer {
    pub kind: SanitizerKind,
    pub site: CallSite,
}

// =============================================================================
// Passthrough

/// A call site that taint passes through without being consumed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Passthrough {
    pub site: CallSite,
}

// =============================================================================
// Declarative spec tables

/// Specification for a function that acts as a taint source.
pub struct SourceSpec {
    pub address: &'static str,
    pub module: &'static str,
    pub function: &'static str,
    /// Which return index carries the tainted value (None = all returns).
    pub return_index: Option<usize>,
    pub kind: SourceKind,
}

/// Specification for a function that acts as a taint sink.
pub struct SinkSpec {
    pub address: &'static str,
    pub module: &'static str,
    pub function: &'static str,
    /// Which argument indexes are sensitive.
    pub arg_indexes: &'static [usize],
    pub kind: SinkKind,
}

/// Sources: functions whose return values introduce taint.
///
/// Note: `EntryInput` sources are not in this table — they are handled at
/// initial state creation time (all entry function parameters are tainted).
pub const SOURCE_SPECS: &[SourceSpec] = &[
    SourceSpec {
        address: "0x2",
        module: "dynamic_field",
        function: "borrow",
        return_index: Some(0),
        kind: SourceKind::DynamicFieldRead,
    },
    SourceSpec {
        address: "0x2",
        module: "dynamic_field",
        function: "borrow_mut",
        return_index: Some(0),
        kind: SourceKind::DynamicFieldRead,
    },
];

/// Sinks: functions where tainted arguments indicate a security-relevant flow.
pub const SINK_SPECS: &[SinkSpec] = &[
    // transfer::transfer(obj, recipient) — recipient is arg 1
    SinkSpec {
        address: "0x2",
        module: "transfer",
        function: "transfer",
        arg_indexes: &[1],
        kind: SinkKind::TransferRecipient,
    },
    SinkSpec {
        address: "0x2",
        module: "transfer",
        function: "public_transfer",
        arg_indexes: &[1],
        kind: SinkKind::TransferRecipient,
    },
    // freeze_object(obj) — arg 0
    SinkSpec {
        address: "0x2",
        module: "transfer",
        function: "freeze_object",
        arg_indexes: &[0],
        kind: SinkKind::FreezeObject,
    },
    SinkSpec {
        address: "0x2",
        module: "transfer",
        function: "public_freeze_object",
        arg_indexes: &[0],
        kind: SinkKind::FreezeObject,
    },
    // share_object(obj) — arg 0
    SinkSpec {
        address: "0x2",
        module: "transfer",
        function: "share_object",
        arg_indexes: &[0],
        kind: SinkKind::ShareObject,
    },
    SinkSpec {
        address: "0x2",
        module: "transfer",
        function: "public_share_object",
        arg_indexes: &[0],
        kind: SinkKind::ShareObject,
    },
    // coin::split(coin, amount) — amount is arg 1
    SinkSpec {
        address: "0x2",
        module: "coin",
        function: "split",
        arg_indexes: &[1],
        kind: SinkKind::CoinSplit,
    },
    // balance::split(balance, amount) — amount is arg 1
    SinkSpec {
        address: "0x2",
        module: "balance",
        function: "split",
        arg_indexes: &[1],
        kind: SinkKind::CoinSplit,
    },
];

// =============================================================================
// Reporting

/// Determine whether a source-sink pair should be reported.
///
/// Returns `true` if the source kind flowing into the sink kind represents
/// a meaningful security-relevant data flow.
pub fn should_report(source: &SourceKind, sink: &SinkKind) -> bool {
    match (source, sink) {
        // Entry input flowing to any sink is always reportable
        (SourceKind::EntryInput, _) => true,
        // Dynamic field reads flowing to transfers/shares/freezes are interesting
        (SourceKind::DynamicFieldRead, SinkKind::TransferRecipient) => true,
        (SourceKind::DynamicFieldRead, SinkKind::FreezeObject) => true,
        (SourceKind::DynamicFieldRead, SinkKind::ShareObject) => true,
        (SourceKind::DynamicFieldRead, SinkKind::CoinSplit) => true,
        // Dynamic field reads flowing to Pack/Unpack are less interesting
        (SourceKind::DynamicFieldRead, SinkKind::ObjectCreation) => false,
        (SourceKind::DynamicFieldRead, SinkKind::ObjectDestruction) => false,
    }
}

/// Helper to parse a hex address from a spec table entry.
pub fn parse_spec_address(addr: &str) -> AccountAddress {
    AccountAddress::from_hex_literal(addr).expect("invalid spec address")
}

// =============================================================================
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_report_entry_input() {
        assert!(should_report(
            &SourceKind::EntryInput,
            &SinkKind::TransferRecipient
        ));
        assert!(should_report(
            &SourceKind::EntryInput,
            &SinkKind::FreezeObject
        ));
        assert!(should_report(
            &SourceKind::EntryInput,
            &SinkKind::ShareObject
        ));
        assert!(should_report(
            &SourceKind::EntryInput,
            &SinkKind::ObjectCreation
        ));
        assert!(should_report(
            &SourceKind::EntryInput,
            &SinkKind::ObjectDestruction
        ));
        assert!(should_report(&SourceKind::EntryInput, &SinkKind::CoinSplit));
    }

    #[test]
    fn test_should_report_dynamic_field_read() {
        assert!(should_report(
            &SourceKind::DynamicFieldRead,
            &SinkKind::TransferRecipient
        ));
        assert!(should_report(
            &SourceKind::DynamicFieldRead,
            &SinkKind::CoinSplit
        ));
        assert!(!should_report(
            &SourceKind::DynamicFieldRead,
            &SinkKind::ObjectCreation
        ));
        assert!(!should_report(
            &SourceKind::DynamicFieldRead,
            &SinkKind::ObjectDestruction
        ));
    }

    #[test]
    fn test_call_site_display() {
        let site = CallSite {
            module_id: normalized::ModuleId {
                address: AccountAddress::from_hex_literal("0xcafe").unwrap(),
                name: Symbol::from("my_module"),
            },
            func_name: Symbol::from("transfer_to"),
            label: 2,
            instr_idx: 5,
        };
        let s = format!("{}", site);
        assert!(s.contains("my_module"));
        assert!(s.contains("transfer_to"));
        assert!(s.contains("B2"));
        assert!(s.contains("5"));
    }

    #[test]
    fn test_source_specs_not_empty() {
        assert!(!SOURCE_SPECS.is_empty());
        assert!(SOURCE_SPECS.iter().all(|s| s.address == "0x2"));
    }

    #[test]
    fn test_sink_specs_not_empty() {
        assert!(!SINK_SPECS.is_empty());
        assert!(SINK_SPECS.iter().all(|s| s.address == "0x2"));
    }

    #[test]
    fn test_parse_spec_address() {
        let addr = parse_spec_address("0x2");
        assert_eq!(addr, AccountAddress::from_hex_literal("0x2").unwrap());
    }
}

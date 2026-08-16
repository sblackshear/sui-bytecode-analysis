// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! A static-analysis suite for Sui Move packages, operating directly on
//! compiled bytecode (`.mv` files) with no source required.
//!
//! The crate has two halves:
//!
//! **Static analyses** ([`dataflow`], [`object_metadata`], [`entrypoints`],
//! [`permission_objects`], [`call_graph`]) answer security questions about a
//! package: what objects it defines and how they move, what acts as an access
//! key, what each function writes and under what guards, and whether
//! user-controlled inputs can reach sensitive operations. These are built on a
//! generic dataflow engine ([`dataflow::analysis`]) with reusable abstract
//! domains ([`access_path`], [`access_path_trie`], [`value`]).
//!
//! **Bytecode test runner** ([`StubGenerator`], [`BytecodeMerger`],
//! [`BytecodeTestRunner`]) runs Move unit tests against original compiled
//! bytecode:
//!
//! 1. Use [`StubGenerator`] to create a stub package from `.mv` files
//! 2. Write test functions in the generated stub source files
//! 3. Use [`BytecodeTestRunner`] to execute tests against the original bytecode

pub mod access_path;
pub mod access_path_trie;
pub mod bytecode_merger;
pub mod call_graph;
pub mod corpus;
pub mod dataflow;
pub mod dependency;
pub mod display;
pub mod entrypoints;
pub mod mv_to_mvir;
pub mod native_models;
pub mod object_metadata;
pub mod package_diff;
pub mod permission_objects;
pub mod runner;
pub mod stub_generator;
pub mod sui_rpc;
pub mod taint_spec;
pub mod trace;
pub mod value;

pub use bytecode_merger::BytecodeMerger;
pub use runner::{BytecodeTestRunner, TestDiagnostics};
pub use stub_generator::StubGenerator;

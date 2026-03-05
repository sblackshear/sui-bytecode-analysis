// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! A tool for running Move unit tests against compiled bytecode (.mv files).
//!
//! This crate provides functionality to:
//! 1. Generate compilable stub source files from bytecode modules
//! 2. Merge test functions with original bytecode implementations
//! 3. Execute tests against the merged bytecode
//!
//! # Workflow
//!
//! 1. Use `StubGenerator` to create a stub package from `.mv` files
//! 2. Write test functions in the generated stub source files
//! 3. Use `BytecodeTestRunner` to execute tests against the original bytecode

pub mod access_path;
pub mod access_path_trie;
pub mod bytecode_merger;
pub mod call_graph;
pub mod corpus;
pub mod dataflow;
pub mod dependency;
pub mod display;
pub mod entrypoints;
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

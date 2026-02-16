// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Test runner that executes Move tests against bytecode.
//!
//! This module orchestrates the compilation of test packages, merges test
//! functions with original bytecode, and executes tests using the Move VM.

use crate::BytecodeMerger;
use anyhow::{Context, Result, bail};
use move_binary_format::CompiledModule;
use move_command_line_common::files::MOVE_COVERAGE_MAP_EXTENSION;
use move_compiler::{
    compiled_unit::NamedCompiledModule,
    unit_test::{ModuleTestPlan, TestCase, TestPlan},
};
use move_core_types::language_storage::ModuleId;
use move_coverage::coverage_map::{CoverageMap, output_map_to_file};
use move_unit_test::test_runner::TestRunner;
use move_unit_test::vm_test_setup::DefaultVMTestSetup;
use std::io::Write;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};
use sui_move_build::BuildConfig;
use walkdir::WalkDir;

/// Diagnostics from a test run.
#[derive(Debug, Clone)]
pub struct TestDiagnostics {
    /// Number of tests that passed
    pub num_passed: usize,
    /// Number of tests that failed
    pub num_failed: usize,
    /// Whether all tests passed (num_failed == 0)
    pub all_passed: bool,
}

/// Writer that forwards to stdout and captures test result line.
struct CapturingWriter {
    num_passed: usize,
    num_failed: usize,
    buffer: String,
}

impl CapturingWriter {
    fn new() -> Self {
        Self {
            num_passed: 0,
            num_failed: 0,
            buffer: String::new(),
        }
    }

    fn parse_buffer(&mut self) {
        // Parse lines like: "Test result: OK. Total tests: 2; passed: 2; failed: 0"
        for line in self.buffer.lines() {
            if line.contains("Test result:") && line.contains("Total tests:") {
                if let Some(passed_str) = line.split("passed: ").nth(1)
                    && let Some(passed) = passed_str.split(';').next()
                {
                    self.num_passed = passed.trim().parse().unwrap_or(0);
                }
                if let Some(failed_str) = line.split("failed: ").nth(1) {
                    self.num_failed = failed_str.trim().parse().unwrap_or(0);
                }
            }
        }
    }
}

impl Write for CapturingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Forward to stdout
        std::io::stdout().write_all(buf)?;

        // Accumulate in buffer and parse
        if let Ok(s) = std::str::from_utf8(buf) {
            self.buffer.push_str(s);
            self.parse_buffer();
        }

        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().flush()
    }
}

/// Runs Move unit tests against compiled bytecode.
pub struct BytecodeTestRunner {
    /// Original bytecode modules keyed by module ID
    original_modules: BTreeMap<ModuleId, CompiledModule>,
    /// Path to the test package
    test_package_path: PathBuf,
}

impl BytecodeTestRunner {
    /// Create a new test runner.
    ///
    /// # Arguments
    /// * `bytecode_paths` - Paths to `.mv` files or directories containing them
    /// * `test_package` - Path to the test package directory (contains Move.toml)
    pub fn new(bytecode_paths: &[impl AsRef<Path>], test_package: PathBuf) -> Result<Self> {
        let original_modules = Self::load_bytecode_modules(bytecode_paths)?;

        if !test_package.join("Move.toml").exists() {
            bail!(
                "Test package path does not contain Move.toml: {}",
                test_package.display()
            );
        }

        Ok(Self {
            original_modules,
            test_package_path: test_package,
        })
    }

    /// Load all bytecode modules from the given paths.
    fn load_bytecode_modules(
        paths: &[impl AsRef<Path>],
    ) -> Result<BTreeMap<ModuleId, CompiledModule>> {
        let mut modules = BTreeMap::new();

        for path in paths {
            let path = path.as_ref();
            if path.is_file() {
                if path.extension().is_some_and(|ext| ext == "mv") {
                    let module = Self::load_module(path)?;
                    modules.insert(module.self_id(), module);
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
                    modules.insert(module.self_id(), module);
                }
            } else {
                bail!("Path does not exist: {}", path.display());
            }
        }

        if modules.is_empty() {
            bail!("No .mv files found in the provided paths");
        }

        Ok(modules)
    }

    fn load_module(path: &Path) -> Result<CompiledModule> {
        let bytes = fs::read(path)
            .with_context(|| format!("Failed to read bytecode file: {}", path.display()))?;
        CompiledModule::deserialize_with_defaults(&bytes)
            .with_context(|| format!("Failed to deserialize bytecode: {}", path.display()))
    }

    /// Run the tests.
    ///
    /// # Arguments
    /// * `filter` - Optional regex filter for test names
    /// * `threads` - Number of threads (0 = auto)
    /// * `coverage` - Whether to collect coverage information
    ///
    /// # Returns
    /// Test diagnostics including number of tests run and pass/fail status
    pub fn run(
        &self,
        filter: Option<&str>,
        threads: usize,
        coverage: bool,
    ) -> Result<TestDiagnostics> {
        // Step 1: Compile the test package to get test plan and compiled modules
        let (test_plan, compiled_test_modules) = self.compile_test_package()?;

        // Step 2: Merge test functions with original bytecode
        let merged_modules = self.merge_modules(&compiled_test_modules)?;

        // Step 3: Build execution plan with merged modules
        let execution_plan = self.build_execution_plan(test_plan, merged_modules)?;

        // Step 4: Set up coverage tracing if requested
        let trace_path = self.test_package_path.join(".trace");
        let coverage_map_path = self
            .test_package_path
            .join(".coverage_map")
            .with_extension(MOVE_COVERAGE_MAP_EXTENSION);

        // Clean up any existing trace file
        let cleanup_trace = || {
            if coverage && trace_path.exists() {
                let _ = std::fs::remove_file(&trace_path);
            }
        };
        cleanup_trace();

        // Set VM tracking environment variable if coverage is enabled
        if coverage {
            unsafe { std::env::set_var("MOVE_VM_TRACE", &trace_path) };
        }

        // Prepare trace_location for TestRunner
        let trace_location = if coverage {
            Some(trace_path.to_string_lossy().to_string())
        } else {
            None
        };

        // Step 5: Run tests using move-unit-test's TestRunner
        let num_threads = if threads == 0 {
            num_cpus::get()
        } else {
            threads
        };

        let mut runner = TestRunner::new(
            1_000_000, // execution_bound
            num_threads,
            true,           // report_stacktrace_on_abort
            None,           // prng_seed
            100,            // num_iters
            false,          // deterministic_generation
            trace_location, // trace_location
            execution_plan,
            DefaultVMTestSetup::legacy_default(),
        )?;

        if let Some(f) = filter {
            runner.filter(f)?;
        }

        let writer = Mutex::new(CapturingWriter::new());
        let results = runner.run(&writer)?;

        // summarize() prints the results (including counts) to our capturing writer
        let all_passed = results.summarize(&writer)?;

        // Extract the captured statistics
        let captured = writer.into_inner().unwrap();
        let num_passed = captured.num_passed;
        let num_failed = captured.num_failed;

        // Generate coverage map if coverage was requested and tests passed
        if coverage {
            if all_passed && trace_path.exists() {
                let coverage_map = CoverageMap::from_trace_file(&trace_path);
                output_map_to_file(&coverage_map_path, &coverage_map)
                    .context("Failed to write coverage map")?;
                println!("Coverage map written to: {}", coverage_map_path.display());
            } else if !all_passed {
                println!("Skipping coverage map generation due to test failures");
            }
            cleanup_trace();
        }

        Ok(TestDiagnostics {
            num_passed,
            num_failed,
            all_passed,
        })
    }

    /// Compile the test package using sui-move-build and extract the test plan.
    fn compile_test_package(&self) -> Result<(TestPlan, Vec<NamedCompiledModule>)> {
        // Use sui-move-build's BuildConfig with test mode enabled
        let mut build_config = BuildConfig::new_for_testing();
        build_config.config.test_mode = true;

        // Build the package synchronously
        let compiled_package = build_config
            .build(&self.test_package_path)
            .context("Failed to compile test package")?;

        // Build test plan and named modules
        let mut module_tests: BTreeMap<ModuleId, ModuleTestPlan> = BTreeMap::new();
        let mut module_info: BTreeMap<ModuleId, NamedCompiledModule> = BTreeMap::new();
        let mut compiled_modules: Vec<NamedCompiledModule> = Vec::new();

        for unit in &compiled_package.package.root_compiled_units {
            // CompiledUnit is an alias for NamedCompiledModule
            let named_module = unit.unit.clone();
            let module_id = named_module.module.self_id();

            // Extract test functions from the module
            let tests = Self::extract_test_functions(&named_module);
            if !tests.is_empty() {
                let test_plan = ModuleTestPlan {
                    module_id: module_id.clone(),
                    tests,
                };
                module_tests.insert(module_id.clone(), test_plan);
            }

            module_info.insert(module_id, named_module.clone());
            compiled_modules.push(named_module);
        }

        // Collect all dependencies: compiled package's dependencies + original modules
        // For dependencies that have original bytecode, merge original implementations
        // into the stub to preserve stub's test helpers while using real implementations
        let mut bytecode_deps_map: BTreeMap<ModuleId, CompiledModule> = BTreeMap::new();

        // Add dependencies from the compiled package
        // If we have original bytecode for a module, merge original implementations into stub
        for unit in &compiled_package.package.deps_compiled_units {
            let stub_module = unit.1.unit.module.clone();
            let module_id = stub_module.self_id();

            if let Some(original) = self.original_modules.get(&module_id) {
                // Merge stub's extra functions (e.g., test helpers) into original
                // Original is base (real implementations), stub provides extra test functions
                let merger = BytecodeMerger::new(original.clone(), stub_module)?;
                let merged = merger.merge()?;
                bytecode_deps_map.insert(module_id, merged);
            } else {
                bytecode_deps_map.insert(module_id, stub_module);
            }
        }

        // Add any original modules that aren't also in deps (shouldn't happen normally)
        for (module_id, module) in &self.original_modules {
            if !bytecode_deps_map.contains_key(module_id) {
                bytecode_deps_map.insert(module_id.clone(), module.clone());
            }
        }

        let bytecode_deps: Vec<CompiledModule> = bytecode_deps_map.into_values().collect();

        // Get mapped files from the compiled package
        let mapped_files = compiled_package.package.file_map.clone();

        let test_plan = TestPlan {
            mapped_files,
            module_tests,
            module_info,
            bytecode_deps_modules: bytecode_deps,
        };

        Ok((test_plan, compiled_modules))
    }

    /// Extract test functions from a compiled module.
    fn extract_test_functions(module: &NamedCompiledModule) -> BTreeMap<String, TestCase> {
        let mut tests = BTreeMap::new();

        for func_def in module.module.function_defs() {
            let handle = module.module.function_handle_at(func_def.function);
            let name = module.module.identifier_at(handle.name).to_string();

            // Simple heuristic: functions starting with "test_" are tests
            if name.starts_with("test_") {
                let test_case = TestCase {
                    test_name: name.clone(),
                    arguments: Vec::new(),
                    expected_failure: None,
                };
                tests.insert(name, test_case);
            }
        }

        tests
    }

    /// Merge compiled test modules with original bytecode.
    fn merge_modules(
        &self,
        compiled_tests: &[NamedCompiledModule],
    ) -> Result<BTreeMap<ModuleId, CompiledModule>> {
        let mut merged = BTreeMap::new();

        for named_module in compiled_tests {
            let module_id = named_module.module.self_id();

            // Check if we have original bytecode for this module
            if let Some(original) = self.original_modules.get(&module_id) {
                // Merge test functions into original
                let merger = BytecodeMerger::new(original.clone(), named_module.module.clone())?;
                let merged_module = merger.merge()?;
                merged.insert(module_id, merged_module);
            } else {
                // No original bytecode, use test module as-is
                // This might be a helper module defined only for tests
                merged.insert(module_id, named_module.module.clone());
            }
        }

        // Add any original modules that weren't in the test package
        for (module_id, module) in &self.original_modules {
            if !merged.contains_key(module_id) {
                merged.insert(module_id.clone(), module.clone());
            }
        }

        Ok(merged)
    }

    /// Build the final test plan with merged modules.
    fn build_execution_plan(
        &self,
        mut test_plan: TestPlan,
        merged_modules: BTreeMap<ModuleId, CompiledModule>,
    ) -> Result<TestPlan> {
        // Update module_info with merged modules
        for (module_id, module) in merged_modules {
            if let Some(info) = test_plan.module_info.get_mut(&module_id) {
                info.module = module;
            }
        }

        // Remove modules that are in module_info from bytecode_deps to avoid duplicates
        let module_info_ids: std::collections::HashSet<_> =
            test_plan.module_info.keys().cloned().collect();
        test_plan
            .bytecode_deps_modules
            .retain(|m| !module_info_ids.contains(&m.self_id()));

        Ok(test_plan)
    }
}

// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for sui-bytecode-test.
//!
//! Each test:
//! 1. Compiles an original Move package to bytecode using sui-move-build
//! 2. Generates stubs from the bytecode
//! 3. Applies a patch to add test functions
//! 4. Runs the tests against the original bytecode

use anyhow::{Context, Result};
use std::{fs, path::Path, path::PathBuf};
use sui_bytecode_test::{BytecodeTestRunner, StubGenerator};
use sui_move_build::BuildConfig;
use tempfile::TempDir;

/// Creates a Move package from a source file.
fn create_package(source_path: &Path, package_dir: &Path) -> Result<()> {
    let sources_dir = package_dir.join("sources");
    fs::create_dir_all(&sources_dir)?;

    // Copy the source file
    let source_name = source_path.file_name().unwrap();
    let dest_path = sources_dir.join(source_name);
    fs::copy(source_path, &dest_path)?;

    // Create Move.toml
    let move_toml = r#"[package]
name = "test_package"
edition = "2024.beta"

[dependencies]
Sui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/testnet" }

[addresses]
example = "0x0"
"#;
    fs::write(package_dir.join("Move.toml"), move_toml)?;

    Ok(())
}

/// Compiles a Move package to bytecode using sui-move-build.
fn compile_to_bytecode(package_dir: &Path, output_dir: &Path) -> Result<Vec<PathBuf>> {
    let build_config = BuildConfig::new_for_testing();

    let compiled_package = build_config
        .build(package_dir)
        .context("Failed to compile package")?;

    let mut bytecode_paths = Vec::new();
    for module in compiled_package.get_modules() {
        let module_name = module.name().to_string();
        let bytecode_path = output_dir.join(format!("{}.mv", module_name));

        let mut bytes = vec![];
        module.serialize_with_version(module.version, &mut bytes)?;
        fs::write(&bytecode_path, &bytes)?;

        bytecode_paths.push(bytecode_path);
    }

    Ok(bytecode_paths)
}

/// Applies a patch file to the generated stub.
fn apply_patch(stub_dir: &Path, patch_path: &Path) -> Result<()> {
    let patch_content = fs::read_to_string(patch_path)?;

    // Find the stub file to patch (assumes single module for now)
    let sources_dir = stub_dir.join("sources");
    let mut stub_file = None;
    for entry in fs::read_dir(&sources_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "move") {
            stub_file = Some(path);
            break;
        }
    }
    let stub_file = stub_file.context("No stub file found")?;

    let stub_content = fs::read_to_string(&stub_file)?;
    let patched_content = apply_simple_patch(&stub_content, &patch_content)?;
    fs::write(&stub_file, patched_content)?;

    Ok(())
}

/// Simple patch application that replaces the test section.
fn apply_simple_patch(original: &str, patch: &str) -> Result<String> {
    let marker = "// ADD YOUR TESTS BELOW";
    let marker_pos = original
        .find(marker)
        .context("Could not find test marker in stub")?;

    let header_end = original[marker_pos..]
        .find('\n')
        .map(|p| marker_pos + p + 1)
        .unwrap_or(marker_pos + marker.len());

    let mut new_test_code = String::new();
    let mut in_additions = false;
    for line in patch.lines() {
        if line.starts_with("@@") {
            in_additions = true;
            continue;
        }
        if in_additions {
            if line.starts_with('+') && !line.starts_with("+++") {
                new_test_code.push_str(&line[1..]);
                new_test_code.push('\n');
            } else if line.starts_with('-') || line.starts_with("---") {
                continue;
            }
        }
    }

    let mut result = String::new();
    result.push_str(&original[..header_end]);
    result.push_str("    // ══════════════════════════════════════════════════════════════════\n\n");
    result.push_str(&new_test_code);
    result.push_str("}\n");

    Ok(result)
}

/// Creates a Move package with custom Move.toml content.
fn create_package_with_toml(
    source_path: &Path,
    package_dir: &Path,
    move_toml_content: &str,
) -> Result<()> {
    let sources_dir = package_dir.join("sources");
    fs::create_dir_all(&sources_dir)?;

    // Copy the source file
    let source_name = source_path.file_name().unwrap();
    let dest_path = sources_dir.join(source_name);
    fs::copy(source_path, &dest_path)?;

    // Write custom Move.toml
    fs::write(package_dir.join("Move.toml"), move_toml_content)?;

    Ok(())
}

/// Test: Module with private function access via bytecode merging.
///
/// Tests that:
/// 1. We can call a private function from a test (via bytecode merging)
/// 2. The test runner correctly detects #[test] annotated functions
/// 3. Tests execute and pass successfully
#[test]
fn test_private_function_access() -> Result<()> {
    let test_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/e2e_tests/init_test");

    let orig_source = test_dir.join("example.orig.move");
    let patch_file = test_dir.join("test_additions.patch");

    // Create temp directories
    let temp_dir = TempDir::new()?;
    let package_dir = temp_dir.path().join("package");
    let bytecode_dir = temp_dir.path().join("bytecode");
    let stub_dir = temp_dir.path().join("stubs");
    fs::create_dir_all(&bytecode_dir)?;

    // Step 1: Create a proper package and compile to bytecode
    create_package(&orig_source, &package_dir)?;
    let bytecode_paths =
        compile_to_bytecode(&package_dir, &bytecode_dir).context("Failed to compile package")?;

    assert!(!bytecode_paths.is_empty(), "No bytecode generated");

    // Step 2: Generate stubs from bytecode
    let generator = StubGenerator::from_paths(&bytecode_paths)?;
    generator.generate(&stub_dir)?;

    assert!(
        stub_dir.join("Move.toml").exists(),
        "Move.toml not generated"
    );
    assert!(stub_dir.join("sources").exists(), "sources dir not generated");

    // Step 3: Apply patch to add tests (includes one intentional failure)
    apply_patch(&stub_dir, &patch_file).context("Failed to apply patch")?;

    // Step 4: Run tests against original bytecode
    let runner = BytecodeTestRunner::new(&bytecode_paths, stub_dir)?;
    let diagnostics = runner.run(None, 1, false)?;

    // Verify tests were run and all passed
    assert!(
        diagnostics.num_passed > 0,
        "No tests were run (expected at least 2)"
    );
    assert_eq!(
        diagnostics.num_failed, 0,
        "Expected all tests to pass, but {} failed",
        diagnostics.num_failed
    );
    assert!(
        diagnostics.all_passed,
        "Expected all_passed to be true"
    );
    assert_eq!(
        diagnostics.num_passed, 2,
        "Expected exactly 2 tests (test_private_function_returns_42 and test_increment_works)"
    );

    Ok(())
}

/// Test: Cross-package testing with #[test_only] helper exposed via stub.
///
/// Tests that:
/// 1. A stub can expose a public #[test_only] function that calls private functions
/// 2. A separate test package can depend on the stub and use the helper
/// 3. The bytecode merger correctly merges real implementations with stub helpers
/// 4. Tests execute successfully using merged bytecode
#[test]
fn test_cross_package_with_test_only_helper() -> Result<()> {
    let test_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/e2e_tests/cross_package_test");

    let library_source = test_dir.join("library.orig.move");
    let stub_patch = test_dir.join("stub_additions.patch");
    let test_me_source = test_dir.join("test_me.move");

    // Create temp directories
    let temp_dir = TempDir::new()?;
    let library_package_dir = temp_dir.path().join("library_package");
    let bytecode_dir = temp_dir.path().join("bytecode");
    let stub_dir = temp_dir.path().join("stubs");
    let test_me_dir = temp_dir.path().join("test_me");
    fs::create_dir_all(&bytecode_dir)?;

    // Step 1: Create library package and compile to bytecode
    // Use a non-zero address to avoid Sui's automatic address remapping
    let library_toml = r#"[package]
name = "library"
edition = "2024.beta"

[dependencies]
Sui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/testnet" }

[addresses]
library = "0xCAFE"
"#;
    create_package_with_toml(&library_source, &library_package_dir, library_toml)?;
    let bytecode_paths = compile_to_bytecode(&library_package_dir, &bytecode_dir)
        .context("Failed to compile library package")?;

    assert!(!bytecode_paths.is_empty(), "No bytecode generated");

    // Step 2: Generate stubs from bytecode with package name "library"
    // Also set the address name so the module is `library::vault` not `addr_cafe::vault`
    let library_addr =
        move_core_types::account_address::AccountAddress::from_hex_literal("0xCAFE").unwrap();
    let generator = StubGenerator::from_paths(&bytecode_paths)?
        .with_package_name("library".to_string())
        .with_address_name(library_addr, "library".to_string());
    generator.generate(&stub_dir)?;

    // Step 3: Apply patch to add #[test_only] helper to stub
    apply_patch(&stub_dir, &stub_patch).context("Failed to apply stub patch")?;

    // Remove any lock files from stub to avoid version conflicts
    let _ = fs::remove_file(stub_dir.join("Move.lock"));

    // Step 4: Create test_me package that depends on the stub
    let test_me_sources = test_me_dir.join("sources");
    fs::create_dir_all(&test_me_sources)?;
    fs::copy(&test_me_source, test_me_sources.join("test_me.move"))?;

    // Create Move.toml for test_me with dependency on the stub
    // Use override = true to resolve framework version conflicts between test_me and the stub
    // Don't define library address here since it comes from the dependency
    let test_me_toml = format!(
        r#"[package]
name = "test_me"
edition = "2024.beta"

[dependencies]
Sui = {{ git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/testnet", override = true }}
MoveStdlib = {{ git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/move-stdlib", rev = "framework/testnet", override = true }}
library = {{ local = "{}" }}

[addresses]
test_me = "0x0"
"#,
        stub_dir.display()
    );
    fs::write(test_me_dir.join("Move.toml"), test_me_toml)?;

    // Step 5: Run tests from test_me against original library bytecode
    let runner = BytecodeTestRunner::new(&bytecode_paths, test_me_dir)?;
    let diagnostics = runner.run(None, 1, false)?;

    // Verify tests were run and all passed
    assert!(
        diagnostics.num_passed > 0,
        "No tests were run (expected at least 3)"
    );
    assert_eq!(
        diagnostics.num_failed, 0,
        "Expected all tests to pass, but {} failed",
        diagnostics.num_failed
    );
    assert!(
        diagnostics.all_passed,
        "Expected all_passed to be true"
    );
    assert_eq!(
        diagnostics.num_passed, 3,
        "Expected exactly 3 tests (test_default_vault_has_correct_secret, test_custom_vault_with_test_helper, test_wrong_secret_fails)"
    );

    Ok(())
}

/// Test: Coverage recording.
///
/// Tests that:
/// 1. Coverage flag creates .coverage_map.mvcov file
/// 2. Coverage is only generated when tests pass
/// 3. Trace file is cleaned up after coverage generation
#[test]
fn test_coverage_recording() -> Result<()> {
    let test_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/e2e_tests/init_test");

    let orig_source = test_dir.join("example.orig.move");
    let patch_file = test_dir.join("test_additions.patch");

    // Create temp directories
    let temp_dir = TempDir::new()?;
    let package_dir = temp_dir.path().join("package");
    let bytecode_dir = temp_dir.path().join("bytecode");
    let stub_dir = temp_dir.path().join("stubs");
    fs::create_dir_all(&bytecode_dir)?;

    // Step 1: Create a proper package and compile to bytecode
    create_package(&orig_source, &package_dir)?;
    let bytecode_paths =
        compile_to_bytecode(&package_dir, &bytecode_dir).context("Failed to compile package")?;

    // Step 2: Generate stubs from bytecode
    let generator = StubGenerator::from_paths(&bytecode_paths)?;
    generator.generate(&stub_dir)?;

    // Step 3: Apply patch to add tests
    apply_patch(&stub_dir, &patch_file).context("Failed to apply patch")?;

    // Step 4: Run tests with coverage enabled
    let runner = BytecodeTestRunner::new(&bytecode_paths, stub_dir.clone())?;
    let diagnostics = runner.run(None, 1, true)?;

    // Verify tests passed
    assert!(diagnostics.all_passed, "Tests should pass");

    // Verify coverage map was created
    let coverage_map_path = stub_dir.join(".coverage_map.mvcov");
    assert!(
        coverage_map_path.exists(),
        "Coverage map file should exist at {}",
        coverage_map_path.display()
    );

    // Verify trace file was cleaned up
    let trace_path = stub_dir.join(".trace");
    assert!(
        !trace_path.exists(),
        "Trace file should be cleaned up after coverage generation"
    );

    // Verify coverage map is not empty
    let coverage_data = fs::read(&coverage_map_path)?;
    assert!(
        !coverage_data.is_empty(),
        "Coverage map file should not be empty"
    );

    Ok(())
}

# sui-bytecode-test

A tool for writing and running Move unit tests against compiled bytecode (`.mv` files) without requiring the original source code.

## What is this?

`sui-bytecode-test` allows you to test Move modules when you only have their compiled bytecode. This is useful for:

- **Testing published packages**: Write tests for modules already deployed on-chain
- **Testing third-party libraries**: Verify behavior of dependencies without their source
- **Regression testing**: Ensure bytecode behavior remains consistent across updates
- **Integration testing**: Test against production bytecode while developing

## How it works

The tool generates Move source "stubs" from bytecode that contain all the type and function signatures. You write tests in these stubs, and the tool merges your test functions with the original bytecode implementations to run them.

```
Bytecode (.mv) → Generate Stubs → Write Tests → Run Against Original Bytecode
```

## Installation

```bash
cargo install --path crates/sui-bytecode-test
```

Or use directly via cargo:

```bash
cargo run -p sui-bytecode-test -- <command>
```

## Quick Start

### 1. Generate stubs from bytecode

Suppose you have a compiled module `vault.mv`:

```bash
sui-bytecode-test generate-stubs \
    --input ./bytecode/vault.mv \
    --output ./my-tests/
```

This creates a Move package at `./my-tests/` with:
- `Move.toml` - Package manifest
- `sources/vault.move` - Stub with all declarations

The generated stub looks like:

```move
module library::vault {
    // ══════════════════════════════════════════════════════════════════
    // AUTO-GENERATED STUB - DO NOT EDIT ABOVE THIS LINE
    // ══════════════════════════════════════════════════════════════════

    public struct Vault has drop { /* fields omitted */ }

    public fun new(): Vault { abort 0 }
    public fun check_secret(vault: &Vault, guess: u64): bool { abort 0 }

    // ══════════════════════════════════════════════════════════════════
    // ADD YOUR TESTS BELOW
    // ══════════════════════════════════════════════════════════════════

}
```

### 2. Write your tests

Edit `my-tests/sources/vault.move` and add tests below the marker:

```move
module library::vault {
    // ... auto-generated declarations above ...

    // ══════════════════════════════════════════════════════════════════
    // ADD YOUR TESTS BELOW
    // ══════════════════════════════════════════════════════════════════

    #[test]
    fun test_new_vault_has_default_secret() {
        let vault = new();
        // The vault should accept secret 12345
        assert!(check_secret(&vault, 12345), 0);
    }

    #[test]
    fun test_wrong_secret_rejected() {
        let vault = new();
        // Wrong secrets should be rejected
        assert!(!check_secret(&vault, 0), 1);
    }
}
```

**Important**: Tests must use the `#[test]` attribute to be detected by the test runner.

### 3. Run tests

```bash
sui-bytecode-test test \
    --bytecode ./bytecode/ \
    --package ./my-tests/
```

Output:

```
[ PASS    ] library::vault::test_new_vault_has_default_secret
[ PASS    ] library::vault::test_wrong_secret_rejected

Test result: OK. Total tests: 2; passed: 2; failed: 0
```

The tests execute using the **real implementations** from the original bytecode, not the `abort 0` stubs!

## Advanced Usage

### Testing private functions

Private functions aren't directly accessible from tests, but you can create `#[test_only]` helpers in your stub:

```move
module library::vault {
    // ... declarations ...

    #[test_only]
    fun create_custom_vault(secret: u64): Vault {
        // This calls the private create_vault function
        create_vault(secret)
    }

    #[test]
    fun test_custom_secret() {
        let vault = create_custom_vault(99999);
        assert!(check_secret(&vault, 99999), 0);
    }
}
```

The bytecode merger will combine your test helper with the real `create_vault` implementation.

### Cross-package testing

You can create a separate test package that depends on the generated stub:

**Step 1**: Generate stubs with a specific package name:

```bash
sui-bytecode-test generate-stubs \
    --input ./bytecode/vault.mv \
    --output ./vault-stubs/
```

Edit `vault-stubs/sources/vault.move` to add `#[test_only]` helpers (but no tests):

```move
module library::vault {
    // ... declarations ...

    #[test_only]
    public fun create_vault_for_testing(secret: u64): Vault {
        create_vault(secret)
    }
}
```

**Step 2**: Create a separate test package that depends on the stub:

`my-tests/Move.toml`:
```toml
[package]
name = "my-tests"
edition = "2024.beta"

[dependencies]
Sui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/testnet" }
vault = { local = "../vault-stubs" }

[addresses]
my_tests = "0x0"
```

`my-tests/sources/vault_tests.move`:
```move
module my_tests::vault_tests {
    use library::vault;

    #[test]
    fun test_custom_vault() {
        let vault = vault::create_vault_for_testing(42);
        assert!(vault::check_secret(&vault, 42), 0);
    }
}
```

**Step 3**: Run tests:

```bash
sui-bytecode-test test \
    --bytecode ./bytecode/vault.mv \
    --package ./my-tests/
```

The test runner will merge the original bytecode with both the stub's helpers and your test package's tests.

### Filtering tests

Run only tests matching a pattern:

```bash
sui-bytecode-test test \
    --bytecode ./bytecode/ \
    --package ./my-tests/ \
    --filter "custom"
```

### Controlling parallelism

```bash
sui-bytecode-test test \
    --bytecode ./bytecode/ \
    --package ./my-tests/ \
    --threads 4
```

Use `--threads 0` for automatic detection (default).

## Example: Testing a Published Module

Suppose you want to test a module published on Sui testnet:

**1. Download the bytecode** (using Sui CLI or API):

```bash
sui client object <PACKAGE_ID> --json > package.json
# Extract bytecode modules from the JSON
```

**2. Generate stubs**:

```bash
sui-bytecode-test generate-stubs \
    --input ./downloaded-modules/ \
    --output ./my-tests/
```

**3. Add any necessary dependencies** to `my-tests/Move.toml`:

```toml
[dependencies]
Sui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/testnet" }
```

**4. Write tests** in the generated stubs

**5. Run tests**:

```bash
sui-bytecode-test test \
    --bytecode ./downloaded-modules/ \
    --package ./my-tests/
```

## Command Reference

### `generate-stubs`

Generate Move source stubs from bytecode.

```bash
sui-bytecode-test generate-stubs \
    --input <PATH>... \       # Input .mv files or directories
    --output <PATH>            # Output directory for stub package
```

**Options**:
- `--input` / `-i`: One or more paths to `.mv` files or directories containing them (recursive search)
- `--output` / `-o`: Directory where the stub package will be created

### `test`

Run tests against bytecode.

```bash
sui-bytecode-test test \
    --bytecode <PATH>... \     # Original .mv files or directories
    --package <PATH> \         # Test package directory
    [--filter <PATTERN>] \     # Optional test name filter (regex)
    [--threads <N>]            # Number of threads (0 = auto)
```

**Options**:
- `--bytecode`: Paths to original `.mv` files or directories (provides real implementations)
- `--package`: Path to test package directory (must contain `Move.toml`)
- `--filter`: Optional regex pattern to filter test names
- `--threads`: Number of parallel threads (default: 0 = auto-detect)

## Limitations

- **Bytecode only**: You need the compiled `.mv` files. Source-only packages must be compiled first.
- **Address consistency**: The stub package must use the same addresses as the original bytecode.
- **Framework dependencies**: Tests requiring Sui framework features need appropriate dependencies in `Move.toml`.
- **Test attributes required**: Tests must use `#[test]` attributes; simple `test_` prefix is not sufficient.

## FAQ

**Q: Can I test modules I don't have source code for?**

A: Yes! That's the primary use case. You only need the `.mv` bytecode files.

**Q: Do I need to recompile the original package?**

A: No. The tool works with existing compiled bytecode. You only compile your test code.

**Q: Can tests access private functions?**

A: Not directly, but you can create `#[test_only]` wrapper functions in the stub that call private functions. The bytecode merger gives these wrappers access to the real implementations.

**Q: What if the bytecode uses a different edition than my tests?**

A: The stub generator detects the edition from bytecode metadata. Make sure your test package uses a compatible edition in `Move.toml`.

**Q: Can I test multiple modules together?**

A: Yes! Provide multiple `.mv` files or a directory to `generate-stubs`, and all modules will be included in the stub package.

---

## Implementation Details

For those interested in how the tool works internally:

### Architecture

The tool consists of three main components:

1. **Stub Generator** (`src/stub_generator.rs`)
   - Deserializes `.mv` files using `move-binary-format`
   - Extracts types, functions, and signatures
   - Generates compilable Move source with `abort 0` bodies
   - Creates a valid Move package with `Move.toml`

2. **Bytecode Merger** (`src/bytecode_merger.rs`)
   - Combines original bytecode with compiled test functions
   - Remaps pool indices (identifiers, signatures, constants, handles)
   - Adds test function definitions to the original module
   - Produces merged bytecode that passes the verifier

3. **Test Runner** (`src/runner.rs`)
   - Compiles test package using `sui-move-build`
   - Merges test bytecode with original implementations
   - Executes tests using `move-unit-test`'s `TestRunner`
   - Returns diagnostics (pass/fail counts)

### Bytecode Merging

The merger works by:

1. Starting with the original module as the base (contains real implementations)
2. Identifying new functions in the test module (those not in original)
3. Adding required pool entries (identifiers, signatures, etc.) to the base
4. Remapping all bytecode indices to reference the merged pools
5. Appending test function definitions to the base module

This preserves the original implementations while adding test functions to the same module, giving tests full access to private functions.

### Dependencies

- `sui-move-build`: Compiles test packages using Sui's Move compiler
- `move-binary-format`: Bytecode serialization/deserialization
- `move-unit-test`: Test runner infrastructure
- `move-compiler`: Test plan extraction
- `move-core-types`: Module IDs, addresses, identifiers

### Testing

The crate includes end-to-end tests that verify:
- Private function access via bytecode merging
- Cross-package testing with `#[test_only]` helpers
- Test execution with real bytecode implementations

Run tests:
```bash
cargo test -p sui-bytecode-test
```

## Contributing

Contributions welcome! Please ensure:
- All tests pass: `cargo test -p sui-bytecode-test`
- Code passes clippy: `cargo clippy -p sui-bytecode-test -- -D warnings`
- New features include tests

## License

Copyright (c) Mysten Labs, Inc.
SPDX-License-Identifier: Apache-2.0

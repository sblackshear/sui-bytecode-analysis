# UpgradeCap Function Call Analyzer

## Overview

`analyze-upgradecap-calls` is a bytecode analysis tool that identifies Move functions with `UpgradeCap` parameters that **never pass** the UpgradeCap to any function in the `sui::package` module. These functions are potential optimization candidates since they declare an UpgradeCap parameter but don't use sui::package functionality.

## Usage

```bash
cargo run --bin analyze-upgradecap-calls -- \
  --corpus-root /path/to/packages \
  --output results.csv \
  --verbose
```

### Arguments

- `--corpus-root`: Root directory containing compiled Move packages (default: `/Users/shb/sui-packages/packages/mainnet_most_used`)
- `--output`: CSV output file path (default: `upgradecap_no_package_calls.csv`)
- `--verbose`: Enable verbose output with statistics

## How It Works

The tool performs the following analysis:

1. **Package Discovery**: Recursively scans the corpus root for directories containing `bytecode_modules/`
2. **Module Analysis**: For each `.mv` bytecode file:
   - Deserializes the compiled Move module
   - Examines all function definitions
3. **UpgradeCap Detection**: Identifies function parameters of type:
   - `0x2::package::UpgradeCap` (by value)
   - `&0x2::package::UpgradeCap` (immutable reference)
   - `&mut 0x2::package::UpgradeCap` (mutable reference)
4. **Function Call Analysis**: For functions with UpgradeCap parameters:
   - Scans bytecode for `Call` and `CallGeneric` instructions
   - Checks if any calls target `0x2::package::*` functions
   - Conservative approach: assumes any call to sui::package means the cap is used
5. **Output**: Functions that DON'T call sui::package are written to CSV

## Output Format

CSV with columns:
- **Package ID**: Hex address of the package (e.g., `0x9339df909...`)
- **Module Name**: Name of the Move module
- **Function Name**: Name of the function
- **Signature**: Full function signature including visibility, parameters, and return types

Example:
```csv
Package ID,Module Name,Function Name,Signature
0x9339df...,pawtato,initialize_after_upgrade,"public entry fun initialize_after_upgrade(&0x2::package::UpgradeCap, &mut 0x2::tx_context::TxContext)"
```

## Analysis Results

When run on mainnet's most-used packages:
- **Total functions analyzed**: 93,076
- **Functions with UpgradeCap parameters**: 126
- **Functions NOT calling sui::package**: 108 (85.71%)
- **Functions that DO call sui::package**: 18 (14.29%)

This indicates that **85.71% of functions** with UpgradeCap parameters don't actually use sui::package module functions, suggesting optimization opportunities.

## Interpretation

Functions in the output CSV fall into several categories:

1. **Unused UpgradeCap**: The parameter exists but is never used
2. **Authorization Only**: The UpgradeCap is used for access control but not for upgrade operations
3. **Storage/Transfer**: The UpgradeCap is stored, transferred, or wrapped but not used with sui::package
4. **False Positives**: Indirect usage where the cap is passed to a helper function that then calls sui::package (not detected by this tool)

## Limitations

1. **Conservative Detection**: Any call to `0x2::package::*` is assumed to use the UpgradeCap, even if it's not passed as an argument
2. **No Interprocedural Analysis**: Indirect usage through helper functions is not detected
3. **Generic Type Parameters**: UpgradeCap passed as generic `T` won't be detected
4. **Native Functions**: Functions without bytecode are skipped

## Implementation Details

- **Language**: Rust
- **Dependencies**:
  - `move-binary-format` - bytecode deserialization
  - `clap` - CLI argument parsing
  - `csv` - CSV output generation
  - `walkdir` - package discovery
- **Pattern**: Based on `analyze-key-params.rs` structure

## Related Files

- Binary: `src/bin/analyze-upgradecap-calls.rs`
- Cargo.toml entry: `[[bin]]` section
- Reference implementation: `src/bin/analyze-key-params.rs`

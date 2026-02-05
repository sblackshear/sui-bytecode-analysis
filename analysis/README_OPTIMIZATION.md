# Bytecode Testing Corpus Optimization

This directory contains optimized subsets of the bytecode testing corpus for cost-effective benchmarking.

## Quick Start

### Extract a subset for testing

```bash
# Extract top 50 functions for quick testing
python3 extract_subset.py 50

# This creates: key_analysis_top_50.csv
```

### Regenerate all optimizations

```bash
# Re-run the full optimization pipeline
python3 sort_and_deduplicate.py

# This regenerates:
# - key_analysis_sorted.csv (all functions sorted by complexity)
# - key_analysis_deduplicated.csv (601 unique functions)
# - token_analysis_report.md (detailed analysis)
# - subset_stats.csv (token counts for different subset sizes)
```

## Files Overview

### Input Files
- `key_analysis_with_sources.csv` - Original analysis with all 961 functions
- `key_analysis_with_sources_file_stats.csv` - Token counts for each source file

### Generated Files
- `key_analysis_sorted.csv` - All 961 functions sorted by key inputs (descending)
- `key_analysis_deduplicated.csv` - 601 unique functions (47.9% token reduction)
- `token_analysis_report.md` - Detailed analysis and recommendations
- `subset_stats.csv` - Token counts for top 10/50/100/200 subsets
- `OPTIMIZATION_SUMMARY.md` - High-level summary of results

### Helper Scripts
- `sort_and_deduplicate.py` - Main optimization pipeline
- `extract_subset.py` - Extract top N functions from deduplicated corpus

## Optimization Results

### Token Savings

| Dataset | Functions | Tokens | Size (MB) | % of Original |
|---------|-----------|--------|-----------|---------------|
| Original | 961 | 11,185,572 | 25.80 | 100% |
| Deduplicated | 601 | 5,822,447 | 13.42 | 52.1% |
| Top 200 | 200 | 3,683,569 | 8.39 | 32.9% |
| Top 100 | 100 | 2,675,694 | 5.93 | 23.9% |
| Top 50 | 50 | 1,838,731 | 3.97 | 16.4% |
| Top 10 | 10 | 511,291 | 1.00 | 4.6% |

### De-duplication Strategy

Functions are deduplicated by keeping the variant with the highest "Key Inputs" count for each unique function name. This ensures:

1. Most complex function signatures are retained
2. ~48% token reduction while maintaining coverage
3. 360 duplicate functions eliminated (156 unique names had multiple packages)

Example:
- `swap_router::swap_exact_x_to_y` had 19 instances → kept 1 (highest complexity)
- `stonker::aaf6cc9d45ba0185f` had 18 instances → kept 1 (highest complexity)

## Recommended Usage

### For Quick Iteration (Top 10-50)
- Fast feedback loop
- Validates decompiler on highly complex functions
- 4-16% of original token cost

```bash
python3 extract_subset.py 10  # or 50
```

### For Balanced Testing (Top 100-200)
- Good coverage of complexity spectrum
- Reasonable token costs
- 24-33% of original token cost

```bash
python3 extract_subset.py 100  # or 200
```

### For Comprehensive Coverage (Full Deduplicated)
- Maximum unique function coverage
- 48% token reduction vs original
- Use `key_analysis_deduplicated.csv` directly

## Understanding the Corpus

### Top 10 Most Complex Functions

1. **x::u** (28 key inputs) - Complex DeFi lending with multiple oracle price feeds
2. **game::attack_owned_turf** (24 key inputs) - Game battle system with extensive state
3. **alphafi_navi_sui_stsui_pool::user_withdraw** (22 key inputs) - Multi-protocol DeFi withdrawal
4. **stonker::aaf6cc9d45ba0185f** (19 key inputs) - Cross-DEX swap aggregation
5. **alphafi_navi_pool_v2::user_withdraw_with_three_swaps** (18 key inputs) - Cascading swap withdrawal
6. **pawtato_repairs::start_repair** (17 key inputs) - Game crafting with 9 different resources
7. **alphafi_navi_pool::user_withdraw_with_three_swaps** (17 key inputs) - Multi-swap withdrawal v1
8. **alphafi_bluefin_type_1_pool::user_withdraw_v2** (16 key inputs) - Cross-protocol liquidity
9. **alphafi_bluefin_stsui_first_pool::user_withdraw** (16 key inputs) - Staked SUI operations
10. **protocol_fees::collect_fees_12_coins** (16 key inputs) - Multi-coin fee collection

These functions represent the most complex bytecode signatures in the Sui ecosystem and provide excellent test coverage for bytecode verification.

## Development Workflow

1. **Initial testing**: Start with top 10-50 to validate basic functionality
2. **Iterative development**: Use top 100-200 for comprehensive testing during development
3. **Final validation**: Run full deduplicated set (601 functions) before merging
4. **Production benchmarks**: Use full deduplicated set for performance measurements

## Customization

To create custom subsets:

```python
# Example: Extract top 75 functions
python3 extract_subset.py 75
```

To filter by specific criteria, modify `sort_and_deduplicate.py` or create a custom script using the same CSV structure.

## File Format

All CSV files use the same structure:

```csv
Package ID,Function Name,Key Inputs,Signature,Source File
```

- **Package ID**: Sui package address
- **Function Name**: Format `module::function`
- **Key Inputs**: Count of key inputs (mutable references, special types)
- **Signature**: Full function signature
- **Source File**: Path to decompiled Move source

## Questions?

See `OPTIMIZATION_SUMMARY.md` for detailed results and `token_analysis_report.md` for token analysis.

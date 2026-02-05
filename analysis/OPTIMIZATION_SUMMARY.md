# Bytecode Testing Corpus Optimization Summary

## Overview

Successfully optimized the bytecode testing corpus by sorting functions by complexity (key inputs) and de-duplicating to reduce token costs for benchmarking.

## Results

### De-duplication Statistics
- **Original functions:** 961
- **After de-duplication:** 601 unique functions
- **Duplicates removed:** 360 functions (37.5%)
- **Token reduction:** 47.9% (from 11,185,572 to 5,822,447 tokens)
- **Size reduction:** 48.0% (from 25.80 MB to 13.42 MB)

### Key Findings

The de-duplication strategy (keeping the variant with highest key inputs for each function name) was highly effective:

1. **Major Duplicates Eliminated:**
   - `swap_router::swap_exact_x_to_y`: 19 instances → 1 instance
   - `stonker::aaf6cc9d45ba0185f`: 18 instances → 1 instance
   - `aftermath::swap_a2b`: 13 instances → 1 instance

2. **Retained Most Complex Variants:**
   - The kept variants have the highest key input counts
   - Ensures benchmark covers most complex function signatures

### Recommended Corpus Sizes

Based on token analysis, here are recommended subsets for different testing scenarios:

| Use Case | Subset Size | Functions | Tokens | % of Original | File |
|----------|-------------|-----------|---------|---------------|------|
| **Quick iteration** | Top 10 | 10 | 511,291 | 4.6% | Top 10 from deduplicated CSV |
| **Quick testing** | Top 50 | 50 | 1,838,731 | 16.4% | Top 50 from deduplicated CSV |
| **Balanced testing** | Top 100 | 100 | 2,675,694 | 23.9% | Top 100 from deduplicated CSV |
| **Comprehensive testing** | Top 200 | 200 | 3,683,569 | 32.9% | Top 200 from deduplicated CSV |
| **Full coverage** | All unique | 601 | 5,822,447 | 52.1% | Full deduplicated CSV |

## Generated Files

1. **key_analysis_sorted.csv** - All 961 functions sorted by key inputs (descending)
2. **key_analysis_deduplicated.csv** - 601 unique functions (duplicates removed)
3. **token_analysis_report.md** - Detailed analysis with top 10 functions
4. **subset_stats.csv** - Quick reference for subset token counts

## Top 10 Most Complex Functions

The deduplicated corpus starts with these highly complex functions:

1. `x::u` (28 key inputs) - Complex lending/oracle operation
2. `game::attack_owned_turf` (24 key inputs) - Game battle system
3. `alphafi_navi_sui_stsui_pool::user_withdraw` (22 key inputs) - DeFi pool withdrawal
4. `stonker::aaf6cc9d45ba0185f` (19 key inputs) - Cross-DEX swap aggregation
5. `alphafi_navi_pool_v2::user_withdraw_with_three_swaps` (18 key inputs) - Multi-swap withdrawal
6. `pawtato_repairs::start_repair` (17 key inputs) - Game crafting system
7. `alphafi_navi_pool::user_withdraw_with_three_swaps` (17 key inputs) - Multi-swap withdrawal v1
8. `alphafi_bluefin_type_1_pool::user_withdraw_v2` (16 key inputs) - DeFi pool withdrawal
9. `alphafi_bluefin_stsui_first_pool::user_withdraw` (16 key inputs) - Staked SUI withdrawal
10. `protocol_fees::collect_fees_12_coins` (16 key inputs) - Multi-coin fee collection

## Implementation Details

### De-duplication Strategy
- **Method:** For each unique function name (module::function), keep only the variant with the highest "Key Inputs" value
- **Rationale:** Functions with more key inputs represent more complex signatures and are more interesting for testing bytecode verification
- **Grouping:** Functions grouped by "Function Name" column (format: `module::function`)
- **Sorting:** Final output sorted by key inputs (descending) for easy subset selection

### Tool Usage

The optimization script is located at `sort_and_deduplicate.py` and can be re-run at any time:

```bash
python3 sort_and_deduplicate.py
```

This will regenerate all output files based on the current `key_analysis_with_sources.csv`.

## Next Steps

For benchmarking:

1. **Start with Top 10-50** for quick validation that the decompiler works on complex functions
2. **Scale to Top 100-200** for more comprehensive testing while keeping token costs reasonable
3. **Use full deduplicated set (601)** for final validation before production deployment

The ~48% token reduction from de-duplication makes the full corpus much more cost-effective for benchmarking while maintaining excellent coverage of complex function signatures.

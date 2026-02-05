# Token Analysis for Bytecode Testing Benchmark

## Original Dataset
- Functions: 961
- Total tokens: 11,185,572
- Total size: 25.80 MB

## After De-duplication (Keep Highest Key Input)
- Functions: 601
- Unique source files: 601
- Total tokens: 5,822,447
- Total size: 13.42 MB
- Token reduction: 47.9%

## Subset Analysis

| Subset | Functions | Unique Files | Tokens | Size (MB) | % of Original |
|--------|-----------|--------------|---------|-----------|---------------|
| Top 10 | 10 | 10 | 511,291 | 1.00 | 4.6% |
| Top 50 | 50 | 50 | 1,838,731 | 3.97 | 16.4% |
| Top 100 | 100 | 100 | 2,675,694 | 5.93 | 23.9% |
| Top 200 | 200 | 200 | 3,683,569 | 8.39 | 32.9% |

## Recommendations

- **For quick iteration:** Use top 10-50 functions (~0.5-2% of tokens)
- **For balanced testing:** Use top 100-200 functions (~5-10% of tokens)
- **For comprehensive coverage:** Use full deduplicated set (48% token reduction)

## Top 10 Functions by Key Inputs

| Rank | Function Name | Key Inputs | Package ID |
|------|---------------|------------|------------|
| 1 | x::u | 28 | 0x703835ce7a4e30... |
| 2 | game::attack_owned_turf | 24 | 0x81445dc6974de1... |
| 3 | alphafi_navi_sui_stsui_pool::user_withdraw | 22 | 0xf9125a97db7cfa... |
| 4 | stonker::aaf6cc9d45ba0185f | 19 | 0xf62a8b95f27ae4... |
| 5 | alphafi_navi_pool_v2::user_withdraw_with_three_swaps | 18 | 0xe7965a17ebb314... |
| 6 | pawtato_repairs::start_repair | 17 | 0x4b52587d94a821... |
| 7 | alphafi_navi_pool::user_withdraw_with_three_swaps | 17 | 0x4b820b4f09db1f... |
| 8 | alphafi_bluefin_type_1_pool::user_withdraw_v2 | 16 | 0x5769fdace205e2... |
| 9 | alphafi_bluefin_stsui_first_pool::user_withdraw | 16 | 0x36d6d7a6861290... |
| 10 | protocol_fees::collect_fees_12_coins | 16 | 0xc4049b2d1cc0f6... |

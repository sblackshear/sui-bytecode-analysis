# Bytecode Key Parameter Analysis Results

## Overview
Analysis of 1000 most-used packages from Sui mainnet to identify functions with the most `key`-ability input parameters.

## Execution Summary
- **Total packages analyzed**: 1000
- **Packages with key params**: 961
- **Packages without key params**: 39
- **Total modules analyzed**: 6,169
- **Total functions analyzed**: 93,076
- **Execution time**: ~2.3 seconds

## Top Functions by Key Parameter Count

### Functions with 28 Key Parameters
1. `0xf094588d14a21b15ff9eadf63f95f86e857961f8539e5ff7ac4f912fd9d48ffa::x::u`
2. `0x703835ce7a4e30225831d328affecc83b026d9fc4e3dd4b755e2b6e9ce5fe353::x::u`

### Functions with 25 Key Parameters
1. `0xab7e520dd3c4ee2a9d66183348b2ff750617a9e2d2a91deb07857f609e577219::x::u`

### Functions with 24 Key Parameters
1. `0x81445dc6974de17112c7dd5976c563913f9ec1cfc4039c870ac1556149ed7448::game::attack_owned_turf`
2. `0x54a96d233f754afe62ad0e8b600b977d3f819be8b8c125391d135c3a4419332e::game::attack_owned_turf`

## Key Count Distribution

| Key Count | Number of Packages |
|-----------|-------------------|
| 1         | 153               |
| 2         | 112               |
| 3         | 122               |
| 4         | 135               |
| 5         | 113               |
| 6         | 88                |
| 7         | 97                |
| 8         | 62                |
| 9         | 26                |
| 10        | 39                |
| 11        | 11                |
| 12        | 25                |
| 13        | 23                |
| 14        | 1                 |
| 15        | 2                 |
| 16        | 17                |
| 17        | 5                 |
| 18        | 1                 |
| 19        | 1                 |
| 22        | 1                 |
| 24        | 2                 |
| 25        | 1                 |
| 28        | 2                 |

## Notable Findings

1. **High Parameter Counts**: Some functions accept up to 28 objects with `key` ability, primarily involving price oracles and multi-asset operations.

2. **Common Patterns**: 
   - DeFi protocols often pass multiple price feed objects (`PriceInfoObject`)
   - Gaming applications pass multiple NFT or game state objects
   - Cross-protocol operations require many capability and config objects

3. **Standard Library**: The Sui standard library (0x2) has functions like `kiosk::lock` with 4 key parameters.

## Output Format

The full results are available in `key_analysis.csv` with the following format:
```csv
Package ID,Function Name,Key Inputs,Signature
```

Each row represents the function with the most `key` parameters in that package.

## Implementation Notes

- Only counted input parameters (not return types)
- References to `key` types count as `key` (e.g., `&Object` counts if `Object` has `key`)
- Generic type parameters only count if explicitly constrained (e.g., `T: key`)
- Instantiated generics use polymorphic ability checking per Move bytecode semantics

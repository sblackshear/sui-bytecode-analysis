#!/usr/bin/env python3
"""
Sort and de-duplicate bytecode test functions to optimize token costs.

This script:
1. Sorts functions by key input count (descending)
2. De-duplicates by keeping the function with highest key inputs for each function name
3. Generates token analysis for various subset sizes
"""

import csv
import sys
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Tuple


def read_csv(filepath: str) -> List[Dict[str, str]]:
    """Read CSV file and return list of rows as dictionaries."""
    with open(filepath, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        return list(reader)


def write_csv(filepath: str, rows: List[Dict[str, str]], fieldnames: List[str]):
    """Write list of dictionaries to CSV file."""
    with open(filepath, 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def sort_by_key_inputs(analysis_file: str, output_file: str) -> List[Dict[str, str]]:
    """Sort functions by Key Inputs (descending) and write to output file."""
    print(f"Reading {analysis_file}...")
    rows = read_csv(analysis_file)

    print(f"Sorting {len(rows)} functions by Key Inputs...")
    sorted_rows = sorted(rows, key=lambda x: int(x['Key Inputs']), reverse=True)

    fieldnames = ['Package ID', 'Function Name', 'Key Inputs', 'Signature', 'Source File']
    write_csv(output_file, sorted_rows, fieldnames)
    print(f"Wrote sorted data to {output_file}")

    return sorted_rows


def deduplicate_functions(sorted_rows: List[Dict[str, str]], output_file: str) -> List[Dict[str, str]]:
    """De-duplicate by keeping highest Key Inputs for each function name."""
    print(f"\nDe-duplicating {len(sorted_rows)} functions...")

    # Group by function name
    function_groups = defaultdict(list)
    for row in sorted_rows:
        function_name = row['Function Name']
        function_groups[function_name].append(row)

    # Keep only the first (highest key inputs) for each function name
    deduplicated = []
    duplicates_removed = 0

    for function_name, group in function_groups.items():
        deduplicated.append(group[0])  # Already sorted, so first is highest
        if len(group) > 1:
            duplicates_removed += len(group) - 1

    # Sort deduplicated list by key inputs again to maintain order
    deduplicated_sorted = sorted(deduplicated, key=lambda x: int(x['Key Inputs']), reverse=True)

    fieldnames = ['Package ID', 'Function Name', 'Key Inputs', 'Signature', 'Source File']
    write_csv(output_file, deduplicated_sorted, fieldnames)

    print(f"Removed {duplicates_removed} duplicate functions")
    print(f"Kept {len(deduplicated_sorted)} unique functions")
    print(f"Wrote deduplicated data to {output_file}")

    return deduplicated_sorted


def load_file_stats(file_stats_csv: str) -> Dict[str, Tuple[int, int]]:
    """Load file statistics: returns dict of {filepath: (size_bytes, tokens)}."""
    stats = {}
    rows = read_csv(file_stats_csv)
    for row in rows:
        filepath = row['Source File']
        size_bytes = int(row['Size (bytes)'])
        tokens = int(row['Tokens'])
        stats[filepath] = (size_bytes, tokens)
    return stats


def analyze_subset(rows: List[Dict[str, str]], file_stats: Dict[str, Tuple[int, int]],
                   subset_size: int) -> Dict[str, any]:
    """Analyze token counts for a subset of functions."""
    subset = rows[:subset_size]
    unique_files = set(row['Source File'] for row in subset)

    total_bytes = 0
    total_tokens = 0

    for filepath in unique_files:
        if filepath in file_stats:
            size_bytes, tokens = file_stats[filepath]
            total_bytes += size_bytes
            total_tokens += tokens
        else:
            print(f"Warning: No stats found for {filepath}")

    return {
        'functions': len(subset),
        'unique_files': len(unique_files),
        'total_bytes': total_bytes,
        'total_tokens': total_tokens,
        'size_mb': total_bytes / (1024 * 1024)
    }


def generate_token_analysis(deduplicated_rows: List[Dict[str, str]],
                            file_stats_csv: str,
                            output_report: str,
                            original_count: int,
                            original_tokens: int,
                            original_size_mb: float):
    """Generate comprehensive token analysis report."""
    print(f"\nGenerating token analysis...")

    file_stats = load_file_stats(file_stats_csv)

    # Analyze full deduplicated set
    full_analysis = analyze_subset(deduplicated_rows, file_stats, len(deduplicated_rows))

    # Analyze subsets
    subset_sizes = [10, 50, 100, 200]
    subset_analyses = {}

    for size in subset_sizes:
        if size <= len(deduplicated_rows):
            subset_analyses[size] = analyze_subset(deduplicated_rows, file_stats, size)

    # Write report
    with open(output_report, 'w') as f:
        f.write("# Token Analysis for Bytecode Testing Benchmark\n\n")

        f.write("## Original Dataset\n")
        f.write(f"- Functions: {original_count:,}\n")
        f.write(f"- Total tokens: {original_tokens:,}\n")
        f.write(f"- Total size: {original_size_mb:.2f} MB\n\n")

        f.write("## After De-duplication (Keep Highest Key Input)\n")
        f.write(f"- Functions: {full_analysis['functions']:,}\n")
        f.write(f"- Unique source files: {full_analysis['unique_files']:,}\n")
        f.write(f"- Total tokens: {full_analysis['total_tokens']:,}\n")
        f.write(f"- Total size: {full_analysis['size_mb']:.2f} MB\n")

        tokens_reduction = ((original_tokens - full_analysis['total_tokens']) / original_tokens) * 100
        f.write(f"- Token reduction: {tokens_reduction:.1f}%\n\n")

        f.write("## Subset Analysis\n\n")
        f.write("| Subset | Functions | Unique Files | Tokens | Size (MB) | % of Original |\n")
        f.write("|--------|-----------|--------------|---------|-----------|---------------|\n")

        for size in subset_sizes:
            if size in subset_analyses:
                analysis = subset_analyses[size]
                pct_of_original = (analysis['total_tokens'] / original_tokens) * 100
                f.write(f"| Top {size} | {analysis['functions']:,} | {analysis['unique_files']:,} | "
                       f"{analysis['total_tokens']:,} | {analysis['size_mb']:.2f} | {pct_of_original:.1f}% |\n")

        f.write("\n## Recommendations\n\n")
        f.write("- **For quick iteration:** Use top 10-50 functions (~0.5-2% of tokens)\n")
        f.write("- **For balanced testing:** Use top 100-200 functions (~5-10% of tokens)\n")
        f.write("- **For comprehensive coverage:** Use full deduplicated set "
               f"({tokens_reduction:.0f}% token reduction)\n\n")

        f.write("## Top 10 Functions by Key Inputs\n\n")
        f.write("| Rank | Function Name | Key Inputs | Package ID |\n")
        f.write("|------|---------------|------------|------------|\n")

        for i, row in enumerate(deduplicated_rows[:10], 1):
            func_name = row['Function Name']
            key_inputs = row['Key Inputs']
            pkg_id = row['Package ID'][:16] + "..."  # Truncate for readability
            f.write(f"| {i} | {func_name} | {key_inputs} | {pkg_id} |\n")

    print(f"Wrote token analysis report to {output_report}")

    # Also write subset stats CSV
    subset_stats_file = 'subset_stats.csv'
    with open(subset_stats_file, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['Subset', 'Functions', 'Unique Files',
                                                'Tokens', 'Size (MB)', '% of Original'])
        writer.writeheader()

        for size in subset_sizes:
            if size in subset_analyses:
                analysis = subset_analyses[size]
                pct_of_original = (analysis['total_tokens'] / original_tokens) * 100
                writer.writerow({
                    'Subset': f'Top {size}',
                    'Functions': analysis['functions'],
                    'Unique Files': analysis['unique_files'],
                    'Tokens': analysis['total_tokens'],
                    'Size (MB)': f"{analysis['size_mb']:.2f}",
                    '% of Original': f"{pct_of_original:.1f}%"
                })

    print(f"Wrote subset statistics to {subset_stats_file}")


def main():
    # File paths
    base_dir = Path(__file__).parent
    analysis_file = base_dir / "key_analysis_with_sources.csv"
    file_stats_file = base_dir / "key_analysis_with_sources_file_stats.csv"

    sorted_file = base_dir / "key_analysis_sorted.csv"
    deduplicated_file = base_dir / "key_analysis_deduplicated.csv"
    report_file = base_dir / "token_analysis_report.md"

    # Check input files exist
    if not analysis_file.exists():
        print(f"Error: {analysis_file} not found")
        sys.exit(1)

    if not file_stats_file.exists():
        print(f"Error: {file_stats_file} not found")
        sys.exit(1)

    # Step 1: Sort by key inputs
    sorted_rows = sort_by_key_inputs(str(analysis_file), str(sorted_file))

    # Step 2: De-duplicate
    deduplicated_rows = deduplicate_functions(sorted_rows, str(deduplicated_file))

    # Calculate original stats
    original_count = len(sorted_rows)
    file_stats = load_file_stats(str(file_stats_file))
    original_tokens = sum(tokens for _, tokens in file_stats.values())
    original_size_mb = sum(size for size, _ in file_stats.values()) / (1024 * 1024)

    # Step 3: Generate token analysis
    generate_token_analysis(
        deduplicated_rows,
        str(file_stats_file),
        str(report_file),
        original_count,
        original_tokens,
        original_size_mb
    )

    print("\n✓ Complete! Generated files:")
    print(f"  - {sorted_file}")
    print(f"  - {deduplicated_file}")
    print(f"  - {report_file}")
    print(f"  - subset_stats.csv")


if __name__ == "__main__":
    main()

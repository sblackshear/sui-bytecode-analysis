#!/usr/bin/env python3
"""
Extract a subset of functions from the deduplicated corpus.

Usage:
    python3 extract_subset.py <size>

Example:
    python3 extract_subset.py 50
    # Creates key_analysis_top_50.csv
"""

import csv
import sys
from pathlib import Path


def extract_subset(input_file: str, output_file: str, size: int):
    """Extract top N rows from CSV."""
    with open(input_file, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        subset = rows[:size]

    fieldnames = ['Package ID', 'Function Name', 'Key Inputs', 'Signature', 'Source File']
    with open(output_file, 'w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(subset)

    print(f"Extracted top {size} functions to {output_file}")
    print(f"Functions in subset: {len(subset)}")

    # Show summary
    unique_files = set(row['Source File'] for row in subset)
    print(f"Unique source files: {len(unique_files)}")


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 extract_subset.py <size>")
        print("Example: python3 extract_subset.py 50")
        sys.exit(1)

    try:
        size = int(sys.argv[1])
    except ValueError:
        print(f"Error: '{sys.argv[1]}' is not a valid number")
        sys.exit(1)

    base_dir = Path(__file__).parent
    input_file = base_dir / "key_analysis_deduplicated.csv"
    output_file = base_dir / f"key_analysis_top_{size}.csv"

    if not input_file.exists():
        print(f"Error: {input_file} not found")
        print("Please run sort_and_deduplicate.py first")
        sys.exit(1)

    extract_subset(str(input_file), str(output_file), size)


if __name__ == "__main__":
    main()

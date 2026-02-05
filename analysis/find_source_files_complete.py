#!/usr/bin/env python3
import csv
import os
import glob
from pathlib import Path
from collections import defaultdict

try:
    import tiktoken
    TIKTOKEN_AVAILABLE = True
except ImportError:
    TIKTOKEN_AVAILABLE = False
    print("WARNING: tiktoken not available. Install with: pip install tiktoken")

def find_package_dir(package_id, base_path):
    """Find the package directory given a full package ID."""
    # Get the first 4 characters (e.g., "0xa5")
    short_prefix = package_id[:4]

    # Get the rest of the ID (skip first 2 hex digits after "0x")
    # e.g., 0xa5a0c25c... -> a0c25c...
    remainder = package_id[4:]  # Skip "0xa5", keep the rest

    # Look in mainnet directory
    mainnet_path = os.path.join(base_path, "mainnet", short_prefix, remainder)

    if os.path.exists(mainnet_path):
        return mainnet_path

    return None

def find_function_in_files(package_dir, module_name, function_name):
    """Find which source file contains the given function."""
    decompiled_output = os.path.join(package_dir, "decompiled_output")

    if not os.path.exists(decompiled_output):
        return None

    # Search all .move files
    move_files = glob.glob(os.path.join(decompiled_output, "**", "*.move"), recursive=True)

    for move_file in move_files:
        try:
            with open(move_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

                # Check if this is the right module by looking for "module ... module_name"
                if f"module" in content and module_name in content:
                    # Check if the function is defined in this file
                    # Look for patterns like "public fun function_name" or "public entry fun function_name"
                    if f"fun {function_name}" in content or f"fun {function_name}(" in content:
                        return move_file
        except Exception as e:
            # Silently skip files that can't be read
            continue

    return None

def count_tokens(content, encoding):
    """Count tokens in content using tiktoken."""
    if not TIKTOKEN_AVAILABLE:
        return 0
    try:
        tokens = encoding.encode(content)
        return len(tokens)
    except Exception as e:
        print(f"Error counting tokens: {e}")
        return 0

def process_csv(input_csv, output_csv, base_path):
    """Process the CSV and add source file information."""
    results = []

    # Track file stats
    file_cache = {}  # Cache file contents to avoid reading the same file multiple times
    file_sizes = defaultdict(int)  # Track unique file sizes
    file_tokens = defaultdict(int)  # Track unique file tokens

    # Initialize tiktoken encoding
    encoding = None
    if TIKTOKEN_AVAILABLE:
        encoding = tiktoken.get_encoding("cl100k_base")  # GPT-4 encoding

    total_rows = 0
    found_count = 0
    not_found_count = 0
    package_not_found_count = 0

    print("Processing CSV file...")
    print("=" * 80)

    with open(input_csv, 'r', encoding='utf-8') as infile:
        reader = csv.DictReader(infile)

        for i, row in enumerate(reader):
            total_rows += 1

            if i % 100 == 0:
                print(f"Progress: {i} rows processed...")

            package_id = row['Package ID']
            function_name_full = row['Function Name']

            # Parse module::function
            if '::' in function_name_full:
                parts = function_name_full.split('::')
                module_name = parts[0]
                function_name = parts[1] if len(parts) > 1 else ""
            else:
                module_name = function_name_full
                function_name = ""

            # Find the package directory
            package_dir = find_package_dir(package_id, base_path)

            if package_dir:
                source_file = find_function_in_files(package_dir, module_name, function_name)
                if source_file:
                    found_count += 1

                    # Track file size and tokens (only once per unique file)
                    if source_file not in file_cache:
                        try:
                            with open(source_file, 'r', encoding='utf-8', errors='ignore') as f:
                                content = f.read()
                                file_cache[source_file] = content

                            # Get file size
                            file_size = os.path.getsize(source_file)
                            file_sizes[source_file] = file_size

                            # Count tokens
                            if encoding:
                                token_count = count_tokens(content, encoding)
                                file_tokens[source_file] = token_count
                        except Exception as e:
                            print(f"Error reading file {source_file}: {e}")
                else:
                    not_found_count += 1
                    source_file = "NOT_FOUND"
            else:
                package_not_found_count += 1
                source_file = "PACKAGE_NOT_FOUND"

            # Add source file to the row
            row['Source File'] = source_file
            results.append(row)

    print(f"\nProcessed {total_rows} total rows")
    print(f"  Found: {found_count}")
    print(f"  Not found (function): {not_found_count}")
    print(f"  Not found (package): {package_not_found_count}")
    print("=" * 80)

    # Write output
    if results:
        with open(output_csv, 'w', encoding='utf-8', newline='') as outfile:
            fieldnames = list(results[0].keys())
            writer = csv.DictWriter(outfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)

        print(f"\nWrote {len(results)} rows to {output_csv}")

    # Calculate totals
    print("\n" + "=" * 80)
    print("FILE STATISTICS")
    print("=" * 80)
    print(f"Unique source files found: {len(file_sizes)}")

    total_bytes = sum(file_sizes.values())
    print(f"Total size: {total_bytes:,} bytes ({total_bytes / 1024 / 1024:.2f} MB)")

    if TIKTOKEN_AVAILABLE and file_tokens:
        total_tokens = sum(file_tokens.values())
        print(f"Total tokens (tiktoken cl100k_base): {total_tokens:,}")
        print(f"Average tokens per file: {total_tokens / len(file_tokens):.0f}")

    # Write detailed file stats
    stats_file = output_csv.replace('.csv', '_file_stats.csv')
    with open(stats_file, 'w', encoding='utf-8', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Source File', 'Size (bytes)', 'Tokens'])
        for file_path in sorted(file_sizes.keys()):
            size = file_sizes[file_path]
            tokens = file_tokens.get(file_path, 0) if TIKTOKEN_AVAILABLE else 0
            writer.writerow([file_path, size, tokens])

    print(f"\nDetailed file statistics written to: {stats_file}")

    return results, file_sizes, file_tokens

if __name__ == "__main__":
    input_csv = "/Users/shb/sui/crates/sui-bytecode-test/key_analysis.csv"
    output_csv = "/Users/shb/sui/crates/sui-bytecode-test/key_analysis_with_sources.csv"
    base_path = "/Users/shb/sui-packages/packages"

    # Process all rows
    results, file_sizes, file_tokens = process_csv(input_csv, output_csv, base_path)

    print("\n" + "=" * 80)
    print("COMPLETE!")
    print("=" * 80)

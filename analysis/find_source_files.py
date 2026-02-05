#!/usr/bin/env python3
import csv
import os
import glob
from pathlib import Path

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
            print(f"Error reading {move_file}: {e}")
            continue

    return None

def process_csv(input_csv, output_csv, base_path, limit=5):
    """Process the CSV and add source file information."""
    results = []

    with open(input_csv, 'r', encoding='utf-8') as infile:
        reader = csv.DictReader(infile)

        for i, row in enumerate(reader):
            if limit and i >= limit:
                break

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

            print(f"\nProcessing {i+1}: {package_id[:10]}... {function_name_full}")

            # Find the package directory
            package_dir = find_package_dir(package_id, base_path)

            if package_dir:
                print(f"  Found package dir: {package_dir}")
                source_file = find_function_in_files(package_dir, module_name, function_name)
                if source_file:
                    print(f"  Found source: {source_file}")
                else:
                    print(f"  Source file not found")
                    source_file = "NOT_FOUND"
            else:
                print(f"  Package directory not found")
                source_file = "PACKAGE_NOT_FOUND"

            # Add source file to the row
            row['Source File'] = source_file
            results.append(row)

    # Write output
    if results:
        with open(output_csv, 'w', encoding='utf-8', newline='') as outfile:
            fieldnames = list(results[0].keys())
            writer = csv.DictWriter(outfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)

        print(f"\n\nWrote {len(results)} rows to {output_csv}")

    return results

if __name__ == "__main__":
    input_csv = "/Users/shb/sui/crates/sui-bytecode-test/key_analysis.csv"
    output_csv = "/Users/shb/sui/crates/sui-bytecode-test/key_analysis_with_sources_test.csv"
    base_path = "/Users/shb/sui-packages/packages"

    # Process first 5 rows as a test
    results = process_csv(input_csv, output_csv, base_path, limit=5)

    print("\n" + "="*80)
    print("SAMPLE RESULTS:")
    print("="*80)
    for r in results:
        print(f"{r['Function Name']}")
        print(f"  -> {r['Source File']}")

# sui-bytecode-analysis

A static analysis tool for Sui Move packages. Operates on compiled bytecode (`.mv` files) — no source code required.

## Static analyses

The tool runs six analyses, each answering a different security question about a package.

### Object metadata

**What objects does this package define, and how can they move around?**

In Sui, every struct with the `key` ability is an on-chain object. The object metadata analysis identifies all such types and determines, from bytecode, how each one can be owned or transferred:

- **Owned** — transferred to a specific address; only that address can use it
- **Shared** — accessible by anyone on-chain (highest-risk category — shared objects are the ones most likely to have confused-deputy or reentrancy-adjacent bugs)
- **Immutable** — frozen forever; no one can mutate it
- **Party** — transferred via `transfer::public_receive`, meaning another object must "receive" it
- **Receive** — the object is the one doing the receiving (it holds a `Receiving<T>` argument)

It also flags whether a type is a **singleton** (created exactly once, usually in `init`) and whether it holds **dynamic fields** (which can introduce type-confusion risks since dynamic field keys/values are not tracked by the type system).

### Permission objects

**What types act as access keys or proof-of-work tokens?**

Sui packages use two patterns to gate access to privileged operations:

- **Capabilities** — structs whose name ends in `Cap` or `Capability`. These are typically required as reference arguments to sensitive functions (e.g. `AdminCap`). Whoever holds one can call the guarded function. The analysis identifies all capability types so you can quickly find what permissions exist and who might have them.

- **Hot potatoes** — structs with *no* abilities (cannot be stored, copied, or dropped). Because they must be consumed in the same transaction they're created in, they act as a proof that some prior step completed. Common for flash loans, commit-reveal schemes, and multi-step protocols. A hot potato that leaks out of an expected call sequence is a potential vulnerability.

### Entrypoints

**What is the external attack surface?**

The entrypoint analysis identifies every `public` and `entry` function — the functions callable from outside the package (either by transactions or by other packages). Package-internal (`public(package)`) and private functions are excluded.

For each entrypoint, the analysis reports the full type signature with resolved parameter types (not generic placeholders), which gives a clear picture of what inputs callers control.

### Write-set analysis

**What does each function actually write, and what guards protect those writes?**

The write-set analysis tracks which fields and objects a function (and its transitive callees) may modify, expressed as **access paths** relative to the function's parameters (e.g. `p0.balance`, `p1.admin`). It also tracks **ownership flows**: which objects get transferred/shared/frozen, and to where.

Crucially, it tracks **guards** — the conditions under which each write occurs. A guard can be:
- **Unconditional** — the write always happens
- **Known condition** — the write only happens when a specific boolean expression holds (e.g. a capability check or an `assert!`)
- **Unknown condition** — something gates the write but the analysis couldn't resolve it statically

This lets you quickly distinguish "this function always overwrites the admin field" from "this function overwrites the admin field only if the caller passes an `AdminCap`".

The default mode is **interprocedural** (summary-based, propagating write effects across call boundaries). Use `--intraprocedural` for a conservative per-function approximation.

### Taint analysis

**Can user-controlled inputs reach sensitive operations?**

The taint analysis tracks data flow from *sources* to *sinks* across the entire call graph.

**Sources** (where attacker-controlled data enters):
- Entry function parameters — anything a transaction submitter provides directly
- Values read from dynamic fields — since dynamic field types are erased, these are conservatively treated as untrusted

**Sinks** (sensitive operations we care about):
- `transfer` / `public_transfer` recipient argument — can the attacker control who receives an object?
- `share_object` / `freeze_object` — can the attacker force an object into a shared or frozen state?
- Object creation (`pack`) and destruction (`unpack`) — is a new object being created from tainted data?
- `coin::split` / `balance::split` amount — can the attacker control how much is split off?

A taint report means: there is a data-flow path from an untrusted input to one of these sensitive operations. Not every taint flow is a bug, but each one warrants manual review.

The analysis is interprocedural by default, following call edges to see how taint propagates through helper functions.

### Permission-check

**Do entrypoints actually inspect the permission objects they take?**

For every entrypoint (`public` or `entry` function) that takes a permission object (capability or hot potato) as a parameter, the permission-check analysis verifies that each field of that object is read and that the read value flows into the condition of an `assert!` on at least one path. Fields named `id` or `dummy_field` are excluded. A field that never reaches an abort-gating condition is reported as unchecked — a hint that the function may accept *any* instance of the capability type without inspecting its scope, tier, or other restrictions.

The analysis is **interprocedural**: it tracks the provenance of each value back to the formal parameter (and field) it derives from, and computes a per-function summary (bottom-up over the call graph) of which parameter fields flow into an abort. This lets it see checks performed inside helper functions — whether the entrypoint forwards the whole permission object to an asserting helper (versioned wrappers, `assert_valid`-style checks, config-table lookups, script wrappers) or asserts on a value returned by a field accessor (`assert!(cap.get_id() == obj.id)`). Hot potatoes are scoped to their **consumption** (by-value) sites: a function that takes one by reference is reading or parsing it, not discharging it, so accessor helpers are not treated as check sites. Remaining flags are dominated by data-carrying fields that no code asserts by design (e.g. the payload of a signature-verified Wormhole VAA) rather than genuinely unchecked capabilities (see `docs/limitations.md`).

---

## Binaries

| Binary | Description |
|---|---|
| `sui-bytecode-analysis` | Main CLI: Move IR conversion, stub generation, testing, package analysis |
| `validate-corpus` | Run analyses over many packages; check for crashes and regressions |
| `check-deps` | Report whether a corpus is dependency-closed |

---

## `sui-bytecode-analysis`

### `mv-to-mvir`

Convert verified Move bytecode into deterministic, parser-validated Move IR:

```
sui-bytecode-analysis mv-to-mvir <INPUT>... \
    [--output <PATH>] \
    [--check]
```

Inputs may be `.mv` files or directories searched recursively. A single result is printed to
stdout when `--output` is omitted. Multiple inputs require an output directory unless `--check` is
used. Check mode performs conversion and production-parser validation without writing files, which
makes it suitable for corpus crash checks.

### `generate-stubs`

Generate Move source stubs from compiled bytecode. Stubs contain all type and function signatures with `abort 0` bodies, and can be used as a base for writing tests.

```
sui-bytecode-analysis generate-stubs \
    --input <PATH>... \
    --output <PATH> \
    [--name <PACKAGE_NAME>]
```

**Options:**
- `--input` / `-i` — One or more `.mv` files or directories (searched recursively)
- `--output` / `-o` — Output directory; a Move package is created here with `Move.toml` and generated sources
- `--name` — Optional package name override (defaults to the first module's name)

---

### `test`

Run Move unit tests against original compiled bytecode. Test functions are compiled from the stub package, then merged with the real bytecode implementations before execution — so tests run against the actual logic, not the `abort 0` stubs.

```
sui-bytecode-analysis test \
    --bytecode <PATH>... \
    --package <PATH> \
    [--filter <REGEX>] \
    [--threads <N>] \
    [--coverage]
```

**Options:**
- `--bytecode` — Original `.mv` files or directories (provides real implementations)
- `--package` — Path to test package directory (must contain `Move.toml`)
- `--filter` — Regex to filter test names
- `--threads` — Number of parallel threads (0 = auto-detect, default)
- `--coverage` — Collect coverage information

**How it works:**

```
Bytecode (.mv) → Generate Stubs → Write Tests → Run Against Original Bytecode
```

Test functions in the stub package are bytecode-merged with the real implementations, giving tests access to private functions. Only functions annotated with `#[test]` are executed.

---

### `summarize-package`

Analyze a single package and print:
- **Object metadata** — every struct with `key` ability: ownership modes (Owned/Immutable/Shared/Party/Receive), singleton status, and whether the type uses dynamic fields
- **Permission objects** — capabilities (structs ending in `Cap`/`Capability`) and hot potatoes (structs with no abilities)
- **Entrypoints** — `public` and `entry` functions with their write-sets and ownership flows, showing which parameters/fields are written and how objects are transferred
- **Taint flows** — data-flow paths from user-controlled inputs to sensitive sinks (object transfers, capability checks)

```
sui-bytecode-analysis summarize-package \
    --path <PKG_DIR> \
    [--all-functions] \
    [--intraprocedural] \
    [--no-taint] \
    [--corpus-root <PATH>] \
    [--dataset <NAME>]
```

**Options:**
- `--path` / `-p` — Package directory containing a `bytecode_modules/` subdirectory
- `--all-functions` — Show all functions, not just entrypoints and `init`
- `--intraprocedural` — Use intraprocedural write-set analysis instead of the default interprocedural (summary-based) analysis
- `--no-taint` — Skip taint analysis
- `--corpus-root` — Root of the package corpus for automatic dependency resolution. If omitted, the tool attempts to auto-detect the corpus layout from `--path`. Without a corpus, only the target package's modules are loaded (cross-package calls may be unresolved).
- `--dataset` — Dataset subdirectory within `--corpus-root` (default: `mainnet_most_used`)

**Corpus auto-detection:** If `--path` matches the corpus layout (`{corpus_root}/{dataset}/0xNN/{pkg_id}/`), dependencies are resolved automatically without passing `--corpus-root`.

**Example output:**

```
=== Object Metadata ===
vault::Vault
  Ownership: Owned
  Singleton: false
  Dynamic fields: false

=== Permission Objects ===
vault::AdminCap
  Kind: Capability

=== Entrypoints ===
vault::deposit(vault: &mut Vault, coin: Coin<SUI>, ctx: &mut TxContext)
  Writes: p0.balance
  Ownership flows: (none)

=== Taint Flows ===
vault::withdraw:
  p1 (AdminCap) -> transfer::public_transfer(p0, ...)
```

---

### `summarize-upgrades`

Fetch two versions of a package from the Sui network and show what changed between them: modules added/removed, types added/removed, functions added/removed/disabled, and bytecode-level diffs for changed functions.

```
sui-bytecode-analysis summarize-upgrades \
    --before <PACKAGE_ID> \
    --after <PACKAGE_ID> \
    [--network mainnet|testnet|devnet]
```

**Options:**
- `--before` — Object ID of the older package version
- `--after` — Object ID of the newer package version
- `--network` — Target Sui network (default: `mainnet`)

The command verifies that both IDs are in the same upgrade lineage and that `--before` is an older version than `--after` before fetching bytecode.

---

### `package-versions`

List all on-chain versions of a package by querying Sui's gRPC API.

```
sui-bytecode-analysis package-versions \
    --package-id <ID> \
    [--network mainnet|testnet|devnet] \
    [--page-size <N>] \
    [--max-results <N>]
```

**Options:**
- `--package-id` — Package object ID (e.g. `0xabc...`)
- `--network` — Target Sui network (default: `mainnet`)
- `--page-size` — Number of records per page (default: 50)
- `--max-results` — Cap the total results returned (all versions if omitted)

Output is a table of `package_id`, `version`, `digest`, and `previous_tx`.

---

## `validate-corpus`

Batch-processes a corpus of packages to check for crashes and regressions. Runs in parallel using Rayon.

```
cargo run --release --bin validate-corpus -- \
    --corpus-root <PATH> \
    [--dataset <NAME>] \
    [--analyses call-graphs,dataflow,entrypoints,object-metadata,permission-check] \
    [--generate] \
    [--output-dir <PATH>] \
    [--filter <PREFIX>] \
    [--intraprocedural] \
    [--no-taint]
```

**Options:**
- `--corpus-root` — Root of the packages directory (required; may also be set via the `SUI_PACKAGES_ROOT` environment variable)
- `--dataset` — Dataset subdirectory (default: `mainnet_most_used`)
- `--analyses` — Comma-separated list of analyses to run. Valid values: `call-graphs`, `dataflow`, `entrypoints`, `object-metadata`, `permission-check`. Defaults to all five.
- `--generate` — Write extracted call graphs as `call_graph_generated.json` in each package directory. Requires `--analyses call-graphs`.
- `--output-dir` — Alternate output directory when using `--generate`
- `--filter` — Process only packages whose ID starts with this prefix (e.g. `0x00`)
- `--intraprocedural` — Use per-function write-set analysis instead of the default interprocedural
- `--no-taint` — Skip taint analysis (which runs by default alongside `dataflow`)
- `--dump-findings` — Write per-finding permission-check results as JSONL to the given path (one line per flagged entrypoint); a triage aid for inspecting false positives

**Analyses:**
- `call-graphs` — Extracts per-module call graphs and compares against `call_graph.json` reference files if present
- `dataflow` — Runs liveness, reaching-definitions, write-set, and (by default) taint analyses
- `entrypoints` — Identifies all public/entry functions across each package
- `object-metadata` — Discovers object types, ownership modes, singletons, and dynamic-field usage
- `permission-check` — Checks that entrypoints taking permission objects (capabilities / hot potatoes) assert on their fields

**Example:**

```
time cargo run --release --bin validate-corpus -- \
    --dataset mainnet_most_used
```

---

## `check-deps`

Reports how many packages in a corpus have their full transitive dependency closure present, and which dependencies are missing.

```
cargo run --release --bin check-deps -- \
    --corpus-root <PATH> \
    [--dataset <NAME>] \
    [--filter <PREFIX>] \
    [--verbose]
```

**Options:**
- `--corpus-root` — Root of the packages directory (required; may also be set via the `SUI_PACKAGES_ROOT` environment variable)
- `--dataset` — Dataset to check (default: `mainnet_most_used`)
- `--filter` — Process only packages with IDs starting with this prefix
- `--verbose` — Print per-package missing-dependency breakdown

Output includes:
- Total packages, how many are dependency-closed, how many are incomplete
- All unique missing dependency addresses ranked by how many packages need them
- Whether each missing address is available in the `mainnet` fallback corpus

---

## Corpus layout

The tools expect packages organized as:

```
{corpus_root}/{dataset}/0xNN/{package_id}/bytecode_modules/*.mv
```

Where `0xNN` is a two-hex-digit prefix directory used for sharding (e.g. `0x00`, `0x1a`).

---

## Building

```bash
cargo build --release
```

## Running tests

```bash
cargo test
```

## License

Copyright (c) Mysten Labs, Inc.
SPDX-License-Identifier: Apache-2.0

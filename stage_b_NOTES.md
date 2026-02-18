# Stage B Notes — Intraprocedural Taint Analysis

## What was done
Implemented Quandary-style intraprocedural taint analysis with CLI integration.

## New files

### `src/taint_spec.rs` (350 lines)
Taint analysis specification types and declarative tables.

#### Key types
- `CallSite` — identifies a specific instruction in a function
- `SourceKind` — `EntryInput`, `DynamicFieldRead`
- `SinkKind` — `TransferRecipient`, `FreezeObject`, `ShareObject`, `ObjectCreation`, `ObjectDestruction`, `CoinSplit`
- `Source`, `Sink`, `Sanitizer`, `Passthrough` structs
- `SourceSpec`, `SinkSpec` — declarative spec table entries

#### Constants
- `SOURCE_SPECS` — `dynamic_field::borrow`, `dynamic_field::borrow_mut`
- `SINK_SPECS` — `transfer::transfer`, `transfer::public_transfer`, `transfer::freeze_object`, `transfer::public_freeze_object`, `transfer::share_object`, `transfer::public_share_object`, `coin::split`, `balance::split`

#### Functions
- `should_report(source, sink) -> bool` — filtering matrix
- `parse_spec_address(addr) -> AccountAddress` — hex literal parse helper

### `src/trace.rs` (434 lines)
Quandary-style trace domain for taint analysis.

#### Key types
- `Sources { known: SetDomain<Source>, env: AccessPathTrie<Tracked> }`
  - `known`: concrete taint origins
  - `env`: symbolic "tainted if formal i is tainted" entries
- `Trace { sources, sinks, passthroughs, sanitizers }`
  - Implements `AbstractDomain` with union join
- `TaintReport { source, sink, passthroughs }` — reportable flow

#### Key methods
- `Trace::of_source(source)` — trace with single known source
- `Trace::of_env(ap)` — trace with single env source at access path
- `Trace::append(callee, site)` — Quandary-style caller-callee join
- `Trace::get_reports()` — extract all reportable source-sink pairs

### `src/dataflow/analyses/taint.rs` (~1100 lines)
Full intraprocedural taint transfer function and analysis driver.

#### Key types
- `TaintState { base: BaseState, taint: AccessPathTrie<Trace> }`
- `TaintSummary { taint: AccessPathTrie<Trace>, return_values: Vec<Value>, reports: Vec<TaintReport> }`
- `TaintTransfer` — implements `TransferFunctions`

#### Analysis flow
1. `initial_taint_state()` creates initial state:
   - All formals get `Trace::of_env(Formal(i))` for interprocedural composability
   - Entry function formals also get `Trace::of_source(EntryInput)`
2. Fixpoint iteration via worklist algorithm
3. Summary extraction: filter to Formal-rooted paths, collect reports

#### Transfer function design
- **Before** each base transfer: resolve source aliases
- **Call** base transfer (updates aliases/values in BaseState)
- **After**: propagate taint from source aliases to destination aliases
- `propagate_taint_to_reg()` handles value-type copies (where base state breaks aliases, taint analysis restores them)

#### Source/Sink detection
- `handle_call()` checks SOURCE_SPECS and SINK_SPECS against call target
- Sources: mark return registers as tainted
- Sinks: check if sensitive arguments are tainted, add Sink to their traces
- Conservative &mut arg taint propagation for unknown calls

## Modified files

### `src/dataflow/analyses/mod.rs`
- Added `pub mod taint;`

### `src/lib.rs`
- Added `pub mod taint_spec;` and `pub mod trace;`

### `src/main.rs`
- Added `--taint` flag to `SummarizePackage` command
- Added taint analysis invocation (intraprocedural, per-function)
- Added `=== Taint Flows ===` output section

## Key design decisions for Stage C

1. **Env sources** enable modular inter-procedural analysis: callee summaries
   contain `Trace::of_env(Formal(i))` paths that can be resolved against
   caller arguments via summary application.

2. **Summary application** should:
   - For each env source `Formal(i)` in callee taint, resolve arg i's taint in caller
   - Replace env sources with caller's concrete sources
   - Propagate sinks from callee to caller's traces
   - Use `Trace::append()` to add passthrough entries

3. **Interprocedural driver** should follow `analyze_interprocedural` pattern:
   - Process functions in reverse topological order (callees before callers)
   - Store `TaintSummary` per function
   - Apply callee summaries at call sites

4. **Value-type alias restoration**: The `propagate_taint_to_reg` pattern
   (restoring source aliases when base state breaks them for value copies)
   is critical. Stage C's summary application must also handle this.

5. **Deduplication**: Reports can be duplicated across functions in interprocedural
   mode. The driver should deduplicate before display.

## Test results
226 library tests pass (7 new taint tests), zero warnings.

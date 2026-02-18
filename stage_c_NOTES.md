# Stage C Notes — Interprocedural Taint Analysis

## What was done
Added interprocedural taint analysis with summary application and
mainnet corpus validation.

## Changes to `src/dataflow/analyses/taint.rs` (+272 lines)

### New imports
- `std::collections::BTreeMap`, `Offset`
- `call_graph::{CallGraph, FunctionId, TopologicalItem}`
- `StacklessBytecode`

### `TaintTransfer` now holds summaries
```rust
struct TaintTransfer<'a> {
    func_module: ...,
    func_name: Symbol,
    current_label: Cell<Label>,
    summaries: Option<&'a BTreeMap<FunctionId, TaintSummary>>,
}
```

### `apply_taint_summary` (new function, ~90 lines)
Follows the write-set `apply_summary` pattern:
1. Build arg_aliases and arg_values from caller state
2. For each Formal(i)-rooted path in callee taint:
   - Resolve env sources: look up Formal(j) in caller's taint → pull known sources
   - Copy known sources, sinks, passthroughs, sanitizers from callee
   - Map Formal(i) to caller's arg aliases with offset substitution
   - Weak-update resolved trace onto caller's taint trie
3. Bind return values (Env → alias, other → Pack root)

### `substitute_offset` (new helper)
Same pattern as write-set: fields pass through, vector/dynamic field
indexes get value substitution.

### `handle_call` now applies summaries
Between sink detection and conservative fallback:
```rust
let callee_id = (target.0.clone(), target.1);
if let Some(summaries) = self.summaries {
    if let Some(summary) = summaries.get(&callee_id) {
        apply_taint_summary(state, summary, args, lhs, label, idx);
        return;
    }
}
```

### `analyze` signature updated
```rust
pub fn analyze(
    func, num_params, module_id, func_name, is_entry,
    summaries: Option<&BTreeMap<FunctionId, TaintSummary>>,
) -> TaintSummary
```

### `analyze_taint_interprocedural` (new function, ~70 lines)
```rust
pub fn analyze_taint_interprocedural(
    stackless, call_graph, param_counts, entry_functions,
) -> BTreeMap<FunctionId, TaintSummary>
```
Same bottom-up iteration pattern as `write_set::analyze_interprocedural`:
- Builds func_lookup map from stackless bytecode
- Iterates call_graph.topological_order()
- Single functions get analyzed with available summaries
- Recursive SCCs get sequential analysis with partial summaries

## Changes to `src/main.rs` (+63 lines, -36 lines)
- `--taint` flag now uses interprocedural by default
- Added `analyze_taint_interprocedural` call with call graph + entry functions
- Falls back to intraprocedural when `--intraprocedural` flag is set
- Refactored display to iterate summaries and filter by non-empty reports

## Validation results
- 226 library tests pass, zero warnings
- Mainnet corpus (mainnet_most_used): 996/996 packages pass, zero crashes
- Wall time: ~54 seconds
- Taint flows detected on real packages:
  - EntryInput → CoinSplit (user-controlled coin split amounts)
  - EntryInput → TransferRecipient (user-controlled transfer recipients)
  - EntryInput → ShareObject (entry-controlled object sharing)
  - Interprocedural flows across function boundaries (e.g., withdraw → withdraw_with_proof)

## All three stages complete
| Stage | Commit | Files added/modified |
|-------|--------|---------------------|
| A | Extract BaseState | base_state.rs (+483), write_set.rs (-310) |
| B | Intraprocedural taint | taint_spec.rs (+350), trace.rs (+434), taint.rs (+1100), main.rs |
| C | Interprocedural taint | taint.rs (+272), main.rs (+63/-36) |

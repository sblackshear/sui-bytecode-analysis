# Plan: Add `Value::Env(AccessPath)` for environment-captured values

## Context

When a function parameter is used as a dynamic field key or vector index but never reassigned, the analysis currently records `Unknown` (`_`) because parameters start with no value information. This produces imprecise paths like `o/{_}` when `o/{Env(Formal(1))}` would be correct. The `Env(AccessPath)` variant represents "the value at this access path as it existed at function entry" — deterministic per call, enabling strong updates and precise field tracking.

This also lays groundwork for future interprocedural summary application (binding caller state to callee summaries).

## Changes

### 1. `src/value.rs` — Add `Env` variant

Add `use crate::access_path::AccessPath;` import.

Add variant between `Constant` and `Unknown` (preserving derived `Ord` where `Constant < Env < Unknown`):
```rust
pub enum Value {
    Constant(Constant),
    Env(AccessPath),
    Unknown,
}
```

Update `AbstractDomain::join`:
```rust
(Value::Env(a), Value::Env(b)) if a == b => JoinResult::Unchanged,
```
(All other cross-kind/different-value joins already fall through to Unknown.)

Add predicate `is_deterministic()` → `!self.is_unknown()` (true for both Constant and Env).

Update Display: `Value::Env(ap) => write!(f, "Env({})", ap)` — yields `Env(Formal(1))` in offset contexts.

Add unit tests for Env join semantics, display, ordering.

### 2. `src/access_path.rs` — Treat `Env` as statically known

Change `Offset::is_statically_known()` to use `!v.is_unknown()` instead of `v.is_constant()`:
```rust
Self::VectorIndex(v) | Self::DynamicField(v) | Self::DynamicObjectField(v) => {
    !v.is_unknown()
}
```

This is the semantic core: Env values are deterministic per call, so offsets carrying them support strong updates.

### 3. `src/dataflow/analyses/write_set.rs` — Initialize params with `Env`

Update `initial_state()` to set `local_values[i] = Value::Env(AccessPath::new_root(Root::formal(i)))` for each parameter.

No other code changes needed — the existing `resolve_value`, `StoreLoc`, `AssignReg` logic propagates values correctly. Key behaviors:
- Unmodified param flows through Move/Copy/Store → Env propagates
- Reassigned param gets overwritten by StoreLoc → Env replaced naturally
- `key_is_unknown` check in `handle_dynamic_field_call` correctly returns `false` for Env
- `MutBorrowField` wildcard check `VectorIndex(v) if v.is_unknown()` correctly returns `false` for Env

Update unit test `test_unknown_index_weak_update` → `test_param_index_env_update` to expect `Env(Formal(1))` instead of `Unknown`.

### 4. `src/access_path_trie.rs` — No code changes

Trie widening already handles Env correctly:
- Two different Env values in same-kind offsets → `with_unknown_value()` collapses to Unknown
- Single Env value → preserved

## Snapshot Impact

**Changed** (parameter keys/indices now tracked precisely):

`write_set_tests__write_set_dynamic_fields.snap` — ALL 11 functions:
- `/{_}` → `/{Env(Formal(1))}` for add/remove/remove_if_exists
- `/{_}/*` → `/{Env(Formal(1))}.field` for borrow_mut+field (wildcard eliminated)

`write_set_tests__write_set_vectors.snap` — 5 functions:
- `set_element`: `[_]` → `[Env(Formal(1))]`
- `mutate_element_field`: `[_]/*` → `[Env(Formal(1))].x`
- `mutate_nested_field`, `mutate_multiple_fields`, `mutate_field_via_ref`: similar precision gains
- `push`, `pop`, `swap_elems`, `read_element`: UNCHANGED (use VecPushBack/PopBack/Swap → always `[_]`)

`write_set_tests__write_set_constant_values.snap` — 4 functions:
- `df_add_runtime_key`: `/{_}` → `/{Env(Formal(1))}`
- `dof_add_runtime_key`: `/{_}` → `/{Env(Formal(1))}`
- `vec_set_runtime_index`: `[_]` → `[Env(Formal(1))]`
- `vec_mutate_field_runtime_index`: `[_]/*` → `[Env(Formal(1))].x`
- All constant-key functions: UNCHANGED

**Did NOT change**: field_writes, conditionals, loops, calls, ownership, read_ref snapshots.

## Verification

1. `cargo build` — confirms compilation (type recursion through Vec is safe)
2. `cargo test` — identifies failing snapshot tests
3. `cargo insta test --accept` — review and accept updated snapshots
4. Run against real packages: `cargo run --bin main -- /path/to/package` — verify output shows `Env(Formal(1))` instead of `_` for param-keyed fields

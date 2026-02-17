# Stage A Notes — Shared Alias/Value Substrate

## What was done
Extracted `BaseState` and base transfer functions from `write_set.rs` into
`src/dataflow/analyses/base_state.rs`.

## New file: `src/dataflow/analyses/base_state.rs` (483 lines)

### Key types
- `AliasSet = SetDomain<AccessPath>` — re-exported from here
- `BaseState` — 4 maps: `local_aliases`, `reg_aliases`, `reg_values`, `local_values`
  - Implements `Default`, `Clone`, `Debug`, `PartialEq`, `Eq`, `AbstractDomain`
- `HasBaseState` trait — `base()` and `base_mut()` accessors
  - `BaseState` itself implements `HasBaseState`

### Public helpers
- `resolve_trivial(base: &BaseState, t: &Trivial) -> AliasSet`
- `resolve_value(base: &BaseState, t: &Trivial) -> Value`
- `is_mut_ref(ty: &Type) -> bool`
- `is_by_value(ty: &Type) -> bool`
- `initial_base_state(num_params: usize) -> BaseState`

### Base transfer functions (free functions)
Each takes `&mut BaseState` and handles alias/value updates:

| Function | Handles |
|----------|---------|
| `base_store_loc` | `StoreLoc { loc, value }` |
| `base_assign_local` | `AssignReg { rhs: Local { op, arg } }` — dispatches Move/Borrow/Copy |
| `base_assign_local_move_borrow` | Move/Borrow: propagate aliases+values |
| `base_assign_local_copy` | Copy: by-value breaks aliasing, refs propagate |
| `base_assign_trivial` | `AssignReg { rhs: Trivial(t) }` |
| `base_assign_constant` | `AssignReg { rhs: Constant(c) }` |
| `base_assign_primitive` | `AssignReg { rhs: Primitive { .. } }` |
| `base_drop` | `Drop(reg)` |
| `base_field_borrow` | `MutBorrowField/ImmBorrowField` — extends aliases with `.field`, handles wildcard/vec-unknown edge cases |
| `base_read_ref` | `ReadRef` — breaks aliasing (deep copy), copies value |
| `base_freeze_ref` | `FreezeRef` — pass through aliases |
| `base_vec_borrow` | `VecMutBorrow/VecImmBorrow` — extends with `[v]` |
| `base_pack` | `Pack/PackVariant` — Pack root + Record value |
| `base_unpack` | `Unpack` — destructures with alias propagation |
| `base_unpack_variant` | `UnpackVariant` — values only, no alias propagation |
| `base_fresh_results` | `VecPack/VecUnpack/VecLen/UnpackVariantRef` — empty aliases |

## Changes to `write_set.rs`

### `WriteSetState` now embeds `BaseState`
```rust
pub struct WriteSetState {
    pub base: BaseState,          // was: 4 separate map fields
    pub writes: AccessPathTrie<Tracked>,
    pub ownership_flows: BTreeMap<Ownership, SetDomain<(AccessPath, Type)>>,
}
```

### Access pattern
All alias/value access goes through `state.base.xxx` (e.g., `state.base.reg_aliases`).
Resolve calls use `resolve_trivial(&state.base, ...)`.

### Write-set-specific operations retained inline
- `WriteRef`: resolves target aliases via base, then calls `record_writes`
- `VecPushBack/VecPopBack/VecSwap`: resolves vec aliases, then `record_writes_with_offset`
- `handle_call` (entire method): still uses `state.base` for alias resolution
  but handles writes, ownership, summaries, and call-return roots itself
- `apply_summary`: uses `state.base` for arg resolution and return-value binding

## Key design decisions for Stage B

1. **Taint analysis should create `TaintState { base: BaseState, taint: TaintDomain }`**
   and call the same base transfer functions.

2. **For taint propagation**, the taint analysis should:
   - Resolve aliases BEFORE calling the base transfer function (to get source taint info)
   - Call the base transfer function (to update aliases/values)
   - Use the updated aliases for destination taint mapping

3. **BaseTransfer functions are void** — they don't return result enums.
   The taint analysis matches on the instruction type and does its own
   pre/post-call taint propagation. This avoids coupling the base layer
   to analysis-specific result types.

4. **Call handling**: The taint analysis will need its own `handle_call`
   that checks for source/sink patterns and propagates taint. It can
   still use `resolve_trivial(&state.base, ...)` for alias resolution.

## Test results
All 203 library tests pass with no warnings.

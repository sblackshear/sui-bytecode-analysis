# Plan: Add "Wraps" Tracking via Value Domain Extension

## Context

In `create_auction(p0: &mut AuctionRegistry, p1: SuinsRegistration, ...)`, p1 is packed into an Auction struct and stored into p0 via `dynamic_field::add`. The analysis shows writes to `p0.{_}` and `p1` independently but doesn't capture: **p1 flows INTO p0**. We want:

```
wraps:
  p1 (into p0.{_})
```

## Approach: Extend Value with Struct Variant

Instead of adding separate `formal_sources` maps, extend the **existing value domain** to track provenance through `Pack` operations. Add a `Value::Struct(BTreeMap<Symbol, Value>)` variant so that field-level values survive packing.

### How it works, by example

**Example 1 — Direct wrap via Pack + dynamic_field::add:**
```move
/// p1 is packed into a Wrapper, then added as a dynamic field of p0.
/// Expected: wraps: p1 (into p0.{key})
public fun wrap_direct(p0: &mut Registry, p1: SomeObj) {
    //  After MoveLoc:     reg_values[r_p1] = Env(Formal(1))
    //  After Pack:        reg_values[r_wrapper] = Struct { inner: Env(Formal(1)) }
    let wrapper = Wrapper { inner: p1 };
    //  At dynamic_field::add: value arg has Struct containing Env(Formal(1))
    //  → record wraps:
    //	p1 -> p0{key}[inner]
    dynamic_field::add(&mut p0.id, b"key", wrapper);
}
```

**Example 2 — Wrap through option::some (generic call) + Pack:**
```move
/// p1 passes through option::some (a single-arg call), then Pack,
/// then dynamic_field::add.
/// Expected: wraps: p1 (into p0.{_})
public fun create_auction(
    p0: &mut AuctionRegistry,
    p1: SuinsRegistration,
    price: u64,
    duration: u64,
    ctx: &mut TxContext,
) {
    //  reg_values[r_p1] = Env(Formal(1))
    //  Call option::some(r_p1):
    //    single by-value arg → propagate value to return
    //    reg_values[r_opt] = Env(Formal(1))
    let opt = option::some(p1);
    //  Pack(Auction, ..., r_opt, ...):
    //    reg_values[r_auction] = Struct { domain: Env(Formal(1)), ... }
    let auction = Auction { domain: opt, price, duration, ... };
    //  dynamic_field::add: value's Struct contains Env(Formal(1))
    //    uid resolves to Formal(0).id → parent = Formal(0).{_}
    //    → record wraps[1] = { Formal(0).{_} }
    dynamic_field::add(&mut p0.id, new_id, auction);
}
```

**Example 3 — Wrap via option::fill (modeled call):**
```move
/// p1 is stored into p0's optional field via option::fill.
/// Expected: wraps: p1 (into p0.inner[0])
public fun fill_field(p0: &mut Container, p1: SomeObj) {
    //  reg_values[r_p1] = Env(Formal(1))
    //  option::fill(&mut p0.inner, r_p1):
    //    value arg has Env(Formal(1)), dest aliases Formal(0).inner + [0]
    //    → record wraps[1] = { Formal(0).inner[0] }
    option::fill(&mut p0.inner, p1);
}
```

**Example 4 — No wraps for transfer (not a wrap, it's an ownership flow):**
```move
/// p1 is transferred to sender — captured as an ownership flow, not a wrap.
/// Expected: wraps: (none), Owned: SomeObj (from p0)
public fun send_obj(p0: SomeObj, ctx: &mut TxContext) {
    transfer::transfer(p0, tx_context::sender(ctx));
}
```

**Example 5 — No wraps for void destruction:**
```move
/// p1 is consumed by a void call — destroyed, not wrapped.
/// Expected: wraps: (none)
public fun destroy_obj(p1: SomeObj) {
    some_module::destroy(p1);  // void call, value lost
}
```

**Example 6 — Multiple wraps into one object:**
```move
/// Both p1 and p2 are wrapped into p0 via separate dynamic field adds.
/// Expected: wraps: p1 (into p0.{key1}), p2 (into p0.{key2})
public fun wrap_two(p0: &mut Registry, p1: ObjA, p2: ObjB) {
    dynamic_field::add(&mut p0.id, key1, p1);
    dynamic_field::add(&mut p0.id, key2, p2);
}
```

## Files to Modify

1. **`src/value.rs`** — Add `Struct` variant, update join/display/predicates
2. **`src/dataflow/analyses/write_set.rs`** — Pack/Unpack value propagation, generic call heuristic, wraps recording, summary extraction
3. **`src/main.rs`** — Output formatting

## Implementation Steps

### Step 1: Add `Value::Struct` variant (`src/value.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Constant(Constant),
    Env(AccessPath),
    /// Sparse field-level values from a Pack operation.
    /// Only fields with non-Unknown values are stored.
    /// An empty map is normalized to Unknown instead.
    Struct(BTreeMap<Symbol, Value>),
    Unknown,
}
```

Add `use std::collections::BTreeMap;` (Symbol already imported).

**Sparse representation:** Only fields with non-Unknown values are materialized. Unknown fields are simply absent. An empty BTreeMap is normalized to `Value::Unknown`.

**Join — field-by-field (more precise than all-or-nothing):**
```rust
(Value::Struct(a), Value::Struct(b)) => {
    // Keep only fields present in both with compatible values.
    // Missing in one side = Unknown → joined result drops the field.
    let mut result = BTreeMap::new();
    for (key, val_a) in a {
        if let Some(val_b) = b.get(key) {
            let mut joined = val_a.clone();
            joined.join(val_b);
            if !joined.is_unknown() {
                result.insert(*key, joined);
            }
        }
    }
    if result.is_empty() {
        *self = Value::Unknown;
        JoinResult::Changed
    } else {
        let new_val = Value::Struct(result);
        if *self == new_val {
            JoinResult::Unchanged
        } else {
            *self = new_val;
            JoinResult::Changed
        }
    }
}
// Struct join non-Struct: falls through to catch-all → Unknown
```

Other updates:
- `is_unknown()`: Struct is never unknown (empty Structs are normalized away)
- `is_deterministic()`: Struct is deterministic if all stored field values are
- `Display`: e.g. `{a: Env(Formal(1))}`
- `env_formal_indices(&self) -> BTreeSet<TempIndex>`: recursively collects Formal indices from Env values

### Step 2: Pack creates Struct values (`write_set.rs` ~line 530)

Change `DataOp::Pack(_)` to `DataOp::Pack(struct_ref)`. Extract field names from `struct_ref.struct_.fields.0.keys()`, pair with each arg's `resolve_value`, and create `Value::Struct(fields)`:

```rust
DataOp::Pack(struct_ref) => {
    if let Some(r) = lhs.first() {
        let pack_root = Root::pack(label, idx);
        state.reg_aliases.insert(
            r.name,
            SetDomain::singleton(AccessPath::new_root(pack_root)),
        );
        // Build sparse Struct value: only non-Unknown fields
        let field_names: Vec<Symbol> =
            struct_ref.struct_.fields.0.keys().copied().collect();
        let mut fields = BTreeMap::new();
        for (i, fname) in field_names.into_iter().enumerate() {
            let val = args.get(i)
                .map(|a| resolve_value(state, a))
                .unwrap_or(Value::Unknown);
            if !val.is_unknown() {
                fields.insert(fname, val);
            }
        }
        let pack_value = if fields.is_empty() {
            Value::Unknown
        } else {
            Value::Struct(fields)
        };
        state.reg_values.insert(r.name, pack_value);
    }
    // ... rest unchanged (skip(1) registers)
}
```

`PackVariant` stays as-is (Unknown value) — enum variants are less common for wraps.

### Step 3: Unpack decomposes Struct values (`write_set.rs` ~line 546)

In the Unpack handler, if the base's value is `Struct`, extract per-field values:

```rust
DataOp::Unpack(struct_ref) => {
    if let Some(base) = args.first() {
        let base_aliases = resolve_trivial(state, base);
        let base_value = resolve_value(state, base);
        let field_names: Vec<Symbol> =
            struct_ref.struct_.fields.0.keys().copied().collect();
        for (i, r) in lhs.iter().enumerate() {
            // Aliases: as before
            if let Some(&fname) = field_names.get(i) {
                // ... existing alias extension ...
                // Value: extract from Struct if available
                let field_val = match &base_value {
                    Value::Struct(fields) => {
                        fields.get(&fname).cloned().unwrap_or(Value::Unknown)
                    }
                    _ => Value::Unknown,
                };
                state.reg_values.insert(r.name, field_val);
            } else {
                // ... existing fallback ...
                state.reg_values.insert(r.name, Value::Unknown);
            }
        }
    }
    // ... else branch unchanged
}
```

### Step 4: Generic call single-arg heuristic (`write_set.rs` ~line 615)

In `handle_call`, after the dynamic_field and option early returns, before assigning CallReturn roots:

```rust
// Collect the single by-value arg's value (if exactly one).
let mut by_value_values: Vec<Value> = Vec::new();
for arg in args {
    if let Trivial::Register(r) = arg {
        if is_by_value(&r.ty) {
            by_value_values.push(
                state.reg_values.get(&r.name).cloned().unwrap_or(Value::Unknown)
            );
        }
    }
}
let propagated_value = if by_value_values.len() == 1 {
    by_value_values.into_iter().next().unwrap()
} else {
    Value::Unknown
};
```

Then when assigning CallReturn roots:
```rust
for (return_idx, r) in lhs.iter().enumerate() {
    let cr_root = Root::call_return(label, idx, return_idx);
    state.reg_aliases.insert(r.name, SetDomain::singleton(AccessPath::new_root(cr_root)));
    state.reg_values.insert(r.name, propagated_value.clone());
}
```

### Step 5: Add `wraps` to WriteSetState + FunctionSummary (`write_set.rs`)

Add to `WriteSetState`:
```rust
pub wraps: BTreeMap<TempIndex, SetDomain<AccessPath>>,
```

Update `Default`, `PartialEq`, `AbstractDomain::join` (same pointwise-union pattern as `ownership_flows`).

Add to `FunctionSummary`:
```rust
pub wraps: BTreeMap<TempIndex, SetDomain<AccessPath>>,
```

Add helper:
```rust
fn record_wraps(
    wraps: &mut BTreeMap<TempIndex, SetDomain<AccessPath>>,
    value: &Value,
    dest_aliases: &AliasSet,
) {
    let formals = value.env_formal_indices();
    if formals.is_empty() { return; }
    for dest_path in dest_aliases.iter() {
        if let Root::Formal(dest_idx) = dest_path.root() {
            for &src_idx in &formals {
                if src_idx != *dest_idx {
                    wraps.entry(src_idx).or_default().insert(dest_path.clone());
                }
            }
        }
    }
}
```

### Step 6: Record wraps at storage points (`write_set.rs`)

**dynamic_field::add** (~line 715, "add"|"internal_add" arm):
```rust
if let Some(value_arg) = args.get(2) {
    let value_val = resolve_value(state, value_arg);
    record_wraps(&mut state.wraps, &value_val, &parent_dynamic);
}
```

**option::fill** (~line 848):
```rust
if let Some(value_arg) = args.get(1) {
    let value_val = resolve_value(state, value_arg);
    let dest: AliasSet = opt_aliases.iter().map(|ap| {
        let mut ext = ap.clone();
        ext.add_offset(index_zero.clone());
        ext
    }).collect();
    record_wraps(&mut state.wraps, &value_val, &dest);
}
```

**option::swap / swap_or_fill**: Same pattern as fill for the value arg (args[1]).

**WriteRef** (~line 446): Record wraps from value (args[1]) into target (args[0]):
```rust
if let (Some(target), Some(value_arg)) = (args.first(), args.get(1)) {
    let target_aliases = resolve_trivial(state, target);
    let value_val = resolve_value(state, value_arg);
    record_wraps(&mut state.wraps, &value_val, &target_aliases);
}
```

**VecPushBack** (~line 518): Record wraps from pushed value into vec path + [_].

### Step 7: Extract wraps in `analyze()` (~line 996)

Same merge pattern as ownership_flows:
```rust
let mut wraps: BTreeMap<TempIndex, SetDomain<AccessPath>> = BTreeMap::new();
for (_label, bs) in &state_map {
    for (idx, set) in &bs.post.wraps {
        match wraps.get_mut(idx) {
            Some(my) => { my.join(set); }
            None => { wraps.insert(*idx, set.clone()); }
        }
    }
}
FunctionSummary { writes, ownership_flows, wraps }
```

### Step 8: Output formatting (`src/main.rs` ~line 403)

After writes section, before ownership flows:
```rust
if !summary.wraps.is_empty() {
    let mut formal_wraps: Vec<_> = summary.wraps.iter()
        .flat_map(|(src, dests)| dests.iter().map(move |d| (*src, d.clone())))
        .filter(|(_, d)| format!("{}", d).starts_with("Formal("))
        .collect();
    if !formal_wraps.is_empty() {
        println!("  wraps:");
        for (src_idx, dest) in &formal_wraps {
            println!("    p{} (into {})", src_idx, format_path(&format!("{}", dest)));
        }
    }
}
```

## Verification

```bash
cargo test
cargo run --release --bin sui-bytecode-analysis -- summarize-package \
  --path ~/sui-packages/packages/mainnet/0xda/f58abc5d6cb67d75d2fb7836a0ffb394d94f7a003be60ff54ef42716b985ea/
```

Expected for `create_auction`: `wraps: p1 (into p0.{_})`.
Other functions should not show spurious wraps.

# Implementation Plan: Add Record Type to Value Domain

## Overview

Extend the `Value` domain with a new `Record` variant to track statically known key/value pairs from struct and enum Pack/Unpack operations. This enables precise tracking of constant values flowing into and out of structured data.

## Background

Currently, Pack/Unpack operations produce/consume `Value::Unknown`, losing precision. If we pack a struct with constant fields and later unpack it, we can't track that those constants flow through the struct. This limits our ability to track constants used as dynamic field keys or vector indices.

## Design Goals

1. **Add `Value::Record`** variant containing a map of field names to `Value`s
2. **Track partial information**: Record may contain a subset of fields (only those we're tracking)
3. **Prevent Unknown redundancy**: NEVER store `Value::Unknown` in a Record's fields (assertion)
4. **Handle joins correctly**: When joining Records with different field values, widen those fields to Unknown and remove them
5. **Support both structs and enums**: Record abstracts over both (enum variants are just field sets)

## Implementation Steps

### 1. Extend Value Domain (src/value.rs)

**Changes to `Value` enum:**
```rust
pub enum Value {
    Constant(Constant),
    Env(AccessPath),
    FreshUID(BytecodeLoc),
    Record(BTreeMap<Symbol, Value>),  // NEW
    Unknown,
}
```

**Add helper methods:**
- `Value::empty_record()` - creates empty Record
- `Value::record_with_field(field, value)` - creates Record with single field
- `Value::is_record()` - predicate check
- `Value::as_record()` / `Value::as_record_mut()` - accessor methods
- `Value::record_get_field(&self, field: Symbol) -> Option<&Value>`
- `Value::record_insert_field(&mut self, field: Symbol, value: Value)` with assertion

**Assertions:**
- In `record_insert_field`, assert `!value.is_unknown()` - NEVER allow Unknown in Record
- Document this invariant clearly in comments

**Join logic for Records:**
```rust
// Pseudocode:
(Record(m1), Record(m2)) => {
    let mut result = BTreeMap::new();
    for field in (m1.keys() ∪ m2.keys()) {
        match (m1.get(field), m2.get(field)) {
            (Some(v1), Some(v2)) => {
                let mut joined = v1.clone();
                if joined.join(v2) == JoinResult::Unchanged {
                    result.insert(field, joined); // Same value - keep it
                }
                // Different values -> widen to Unknown -> don't insert (violates invariant)
            }
            (Some(v), None) | (None, Some(v)) => {
                // Field only on one side -> not present on other -> drop it
            }
            (None, None) => unreachable!(),
        }
    }
    if result == m1 {
        JoinResult::Unchanged
    } else {
        *self = Value::Record(result);
        JoinResult::Changed
    }
}
```

**Display implementation:**
- Format as `{field1: value1, field2: value2, ...}`
- Empty record: `{}`

**Ordering:**
- Place Record between FreshUID and Unknown: `Constant < Env < FreshUID < Record < Unknown`

### 2. Update Pack Operations (src/dataflow/analyses/write_set.rs)

**Current behavior (line ~536-549):**
```rust
DataOp::Pack(_) | DataOp::PackVariant(_) => {
    // Creates Pack root, assigns Value::Unknown
}
```

**New behavior:**
```rust
DataOp::Pack(struct_ref) | DataOp::PackVariant(variant_ref) => {
    if let Some(r) = lhs.first() {
        // Still create Pack root for aliasing
        let pack_root = Root::pack(label, idx);
        state.reg_aliases.insert(r.name, SetDomain::singleton(AccessPath::new_root(pack_root)));

        // NEW: Build Record from packed arguments
        let mut record = BTreeMap::new();
        let field_names = get_field_names(struct_ref or variant_ref);
        for (i, arg) in args.iter().enumerate() {
            if let Some(&field_name) = field_names.get(i) {
                let value = resolve_value(state, arg);
                // Only insert if deterministic (not Unknown)
                if !value.is_unknown() {
                    record.insert(field_name, value);
                }
            }
        }
        state.reg_values.insert(r.name, Value::Record(record));
    }
    // Clear remaining lhs registers as before
}
```

**Helper function needed:**
```rust
fn get_field_names(struct_or_variant_ref) -> Vec<Symbol> {
    // Extract field names from struct or variant
}
```

### 3. Update Unpack Operations (src/dataflow/analyses/write_set.rs)

**Current behavior (line ~551-579):**
```rust
DataOp::Unpack(struct_ref) => {
    // Creates field aliases, assigns Value::Unknown to all fields
}
```

**New behavior:**
```rust
DataOp::Unpack(struct_ref) => {
    if let Some(base) = args.first() {
        let base_aliases = resolve_trivial(state, base);
        let base_value = resolve_value(state, base);  // NEW
        let field_names: Vec<Symbol> = struct_ref.struct_.fields.0.keys().copied().collect();

        for (i, r) in lhs.iter().enumerate() {
            if let Some(&fname) = field_names.get(i) {
                // Alias handling (unchanged)
                let extended: AliasSet = base_aliases.iter()
                    .map(|ap| { let mut ext = ap.clone(); ext.add_offset(Offset::field(fname)); ext })
                    .collect();
                state.reg_aliases.insert(r.name, extended);

                // NEW: Value handling
                let field_value = if let Value::Record(ref map) = base_value {
                    // If base is a Record and has this field, extract it
                    map.get(&fname).cloned().unwrap_or(Value::Unknown)
                } else {
                    // Otherwise return Unknown (could be Env, Constant, etc.)
                    Value::Unknown
                };
                state.reg_values.insert(r.name, field_value);
            } else {
                state.reg_aliases.insert(r.name, AliasSet::default());
                state.reg_values.insert(r.name, Value::Unknown);
            }
        }
    } else {
        // No base arg - clear everything
        for r in lhs {
            state.reg_aliases.insert(r.name, AliasSet::default());
            state.reg_values.insert(r.name, Value::Unknown);
        }
    }
}
```

**Handle UnpackVariant similarly:**
```rust
DataOp::UnpackVariant(variant_ref) => {
    // Similar logic to Unpack, but extract field names from variant
}
```

### 4. Update Field Reads (src/dataflow/analyses/write_set.rs)

**Find BorrowField operations** (likely around line 400-500) and update to read from Record:

```rust
DataOp::BorrowField(fname, _) | DataOp::BorrowFieldMut(fname, _) => {
    if let Some(base) = args.first() {
        let base_value = resolve_value(state, base);

        // Alias handling (existing)
        // ...

        // NEW: Value handling
        let field_value = if let Value::Record(ref map) = base_value {
            map.get(fname).cloned().unwrap_or(Value::Unknown)
        } else {
            Value::Unknown
        };

        if let Some(r) = lhs.first() {
            state.reg_values.insert(r.name, field_value);
        }
    }
}
```

### 5. Update Field Writes via WriteRef

**When writing through a reference, if we can trace back to a Record, update it:**

This is complex - may require tracking which Records are being mutated. For MVP, we can be conservative:
- Field writes still produce Unknown for the written field
- Reading back will return Unknown
- This is sound but loses precision in mutation scenarios

**Alternative (more precise but complex):**
- Track inverse mapping: Register -> (Record location in state)
- On WriteRef, update the Record in place
- Requires careful handling of aliasing

**Decision: Start conservative (writes produce Unknown), optimize later if needed.**

### 6. Handle Mutating Writes to Record Fields

**Test scenario:** `x.f = 7; let y = x.f;` - should read back 7, not Unknown.

**Approach:**
When we see a field write like `x.f = value`:
1. Find the Record for `x` in `local_values` or `reg_values`
2. If it exists and is a Record, update the field in place
3. Otherwise, treat conservatively

**Implementation location:** In `handle_write_ref` in write_set.rs

```rust
fn handle_write_ref(&self, state: &mut WriteSetState, target_reg: RegId, source_trivial: &Trivial) {
    // Existing write tracking...

    // NEW: If target resolves to a field of a Record, update it
    if let Some(target_aliases) = state.reg_aliases.get(&target_reg) {
        // Check if any alias is a field of a tracked local/register
        for alias in target_aliases.iter() {
            if let Some((base_root, field_offset)) = extract_base_and_field(alias) {
                // Find the Record containing this field
                let base_value = match base_root {
                    Root::Local(i) => state.local_values.get_mut(&i),
                    Root::Formal(i) => state.local_values.get_mut(&i),  // if tracked
                    _ => None,
                };

                if let Some(Value::Record(map)) = base_value {
                    let new_value = resolve_value(state, source_trivial);
                    if !new_value.is_unknown() {
                        map.insert(field_offset, new_value);
                    } else {
                        map.remove(&field_offset);  // Remove Unknown fields
                    }
                }
            }
        }
    }
}
```

### 7. Comprehensive Testing

**Test files to create** (in tests/write_set_fixtures/sources/):

#### `records.move` - Main test file

```move
module test_addr::records {
    use sui::dynamic_field;
    use sui::object;

    public struct MyObj has store, drop {
        f: u64,
        g: u64,
    }

    public struct Container has key {
        id: object::UID,
    }

    // Test 1: Constant flowing into struct, later used to index dynamic field
    // Expected: Formal(1)/{7}
    public fun pack_const_to_df(container: &mut Container) {
        let obj = MyObj { f: 7, g: 2 };
        dynamic_field::add(&mut container.id, obj.f, 100);
    }

    // Test 2: Constant flowing out of struct via unpack
    // Expected: Formal(1)/{7}
    public fun unpack_const_to_df(container: &mut Container) {
        let obj = MyObj { f: 7, g: 2 };
        let MyObj { f, g: _ } = obj;
        dynamic_field::add(&mut container.id, f, 100);
    }

    // Test 3: Pack struct, mutate field, read back
    // Expected: Formal(1)/{42}
    public fun pack_mutate_read(container: &mut Container) {
        let mut obj = MyObj { f: 7, g: 2 };
        obj.f = 42;
        dynamic_field::add(&mut container.id, obj.f, 100);
    }

    // Test 4: Nested structs
    public struct Outer has store, drop {
        inner: MyObj,
        x: u64,
    }

    // Expected: Formal(1)/{5}
    public fun nested_struct_const(container: &mut Container) {
        let inner = MyObj { f: 5, g: 10 };
        let outer = Outer { inner, x: 1 };
        dynamic_field::add(&mut container.id, outer.inner.f, 100);
    }

    // Test 5: Branch join - field with same value
    // Expected: Formal(2)/{7}
    public fun branch_same_field(flag: bool, container: &mut Container) {
        let obj = if (flag) {
            MyObj { f: 7, g: 2 }
        } else {
            MyObj { f: 7, g: 10 }
        };
        // After branch: f is known (7), g is unknown
        dynamic_field::add(&mut container.id, obj.f, 100);
    }

    // Test 6: Branch join - field with different values
    // Expected: Formal(2)/{_} (widened to unknown)
    public fun branch_diff_field(flag: bool, container: &mut Container) {
        let obj = if (flag) {
            MyObj { f: 5, g: 2 }
        } else {
            MyObj { f: 7, g: 10 }
        };
        // After branch: both f and g are unknown
        dynamic_field::add(&mut container.id, obj.f, 100);
    }
}
```

#### `enum_records.move` - Enum variant tests

```move
module test_addr::enum_records {
    use sui::dynamic_field;
    use sui::object;

    public struct Container has key {
        id: object::UID,
    }

    public enum Status has store, drop {
        Active { priority: u64 },
        Pending { timeout: u64 },
    }

    // Test 1: Pack enum variant with constant
    // Expected: Formal(1)/{10}
    public fun enum_const_to_df(container: &mut Container) {
        let status = Status::Active { priority: 10 };
        match (status) {
            Status::Active { priority } => {
                dynamic_field::add(&mut container.id, priority, 100);
            },
            _ => {},
        }
    }

    // Test 2: Branch with same variant but different field values
    public fun enum_branch_diff_values(flag: bool, container: &mut Container) {
        let status = if (flag) {
            Status::Active { priority: 5 }
        } else {
            Status::Active { priority: 10 }
        };
        match (status) {
            Status::Active { priority } => {
                // priority should be unknown after join
                dynamic_field::add(&mut container.id, priority, 100);
            },
            _ => {},
        }
    }
}
```

**Snapshot test expectations:**
- Each function should have a corresponding `.exp` file showing the precise dynamic field keys
- Use `cargo insta test` to run snapshot tests
- Review each snapshot diff carefully

### 8. Edge Cases to Handle

1. **Empty Record**: `{}` - valid, represents struct with no tracked fields
2. **Record join with non-Record**: `Record({f: 5}) ⊔ Unknown = Unknown`
3. **Partial Records joining**: `{f: 5, g: 10} ⊔ {f: 5, h: 20} = {f: 5}` (keep only common fields with same value)
4. **Reference to Record field**: Borrowing a field should read from Record
5. **Unknown in arguments**: When packing with Unknown arg, don't insert that field
6. **Move semantics**: After moving a Record, it should no longer be accessible (handled by alias tracking)

### 9. Documentation Updates

**Update src/value.rs module doc comment:**
- Explain Record variant
- Document the "no Unknown in Record" invariant
- Give examples of Record usage

**Update README.md or docs/ if significant:**
- Mention Record tracking capability
- Explain precision improvements for struct/enum constants

## Testing Strategy

1. **Unit tests** (src/value.rs):
   - Record creation, field access
   - Join logic for Records (same fields, different fields, partial overlap)
   - Assertions fire when trying to insert Unknown

2. **Snapshot tests** (tests/write_set_fixtures):
   - All scenarios listed above in records.move and enum_records.move
   - Verify precise dynamic field keys in output

3. **Regression tests**:
   - Run full test suite: `cargo test`
   - Run mainnet corpus: `cargo run --release --bin validate-corpus -- --dataset-path <path>`

## Pre-commit Checklist

Before any commit:
1. ✅ Check git status - only commit related changes
2. ✅ Remove debug prints/temporary code
3. ✅ Run `cargo fmt`
4. ✅ Run `cargo test` - all tests pass
5. ✅ Review snapshot diffs carefully

## Pre-PR Checklist

1. ✅ Complete all pre-commit items
2. ✅ Run mainnet corpus validation (should have zero crashes)
3. ✅ Document significant design decisions in this plan or code comments

## Implementation Order

1. ✅ Explore codebase (completed)
2. **Add Record variant to Value** (src/value.rs)
   - Add enum variant
   - Add helper methods
   - Add join logic
   - Add Display impl
   - Add unit tests
3. **Update Pack operations** (write_set.rs)
   - Modify DataOp::Pack handler
   - Modify DataOp::PackVariant handler
4. **Update Unpack operations** (write_set.rs)
   - Modify DataOp::Unpack handler
   - Modify DataOp::UnpackVariant handler
5. **Update field operations** (write_set.rs)
   - BorrowField / BorrowFieldMut
   - WriteRef to update Records
6. **Write tests** (tests/write_set_fixtures/sources/)
   - Create records.move
   - Create enum_records.move
7. **Format, test, validate**
   - cargo fmt
   - cargo test
   - Fix any issues
8. **Commit and push**

## Open Questions / Decisions Made

1. **Q: Should we track all fields or only constants?**
   - A: Track any deterministic value (Constant, Env, FreshUID), not just Constant

2. **Q: How to handle field mutations?**
   - A: Track via WriteRef - update Record in place if possible, conservative fallback

3. **Q: What about BorrowVariantField?**
   - A: Treat same as BorrowField - variant context doesn't change navigation

4. **Q: Should Record track type information?**
   - A: No - Record is purely value abstraction, type is in access path trie

## Success Criteria

✅ All unit tests pass
✅ All snapshot tests show precise field tracking
✅ Mainnet corpus runs without crashes
✅ Code is well-documented and formatted
✅ No Unknown values ever stored in Record fields (assertions enforce this)

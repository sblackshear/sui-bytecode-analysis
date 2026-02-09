# Known Limitations

## Write-set analysis: Pack results not tracked in ownership flows

**Module:** `src/dataflow/analyses/write_set.rs`

**Issue:** When a function creates an object via `Pack` and then passes it to a
transfer/share/freeze call, the analysis cannot trace the object back to any
root. Pack instructions produce fresh values with empty alias sets, so the
ownership flow records an empty set instead of identifying the newly created
object.

**Example:**

```move
public fun create_and_share(ctx: &mut TxContext) {
    let obj = MyObj { id: object::new(ctx), data: 0 };
    transfer::share_object(obj);  // obj has no access-path root
}
```

**Expected:** `ownership_flows[Shared]` should contain a path identifying the
packed value (e.g. a `FreshValue` root or similar).

**Actual:** `ownership_flows[Shared]` is empty because the Pack result has no
aliases to any Formal or CallReturn root.

**Possible fix:** Introduce a `FreshValue { label, instr_idx }` root variant
that is assigned to Pack results, so locally constructed objects can be tracked
through ownership flows. This would let us answer "this function creates an
object and shares it" rather than only "this function shares its parameter."

**Workaround (current):** The `CallReturn` root already handles values returned
from calls (e.g. `create_pool()` → `share_object`). Only Pack-constructed
values are affected. In practice, most real-world Sui code constructs objects
inline and immediately transfers/shares them, so this limitation affects a
significant fraction of `create_and_*` patterns.

**Test case:** `tests/write_set_fixtures/sources/ownership.move::create_and_share`
— the snapshot shows `Shared: {}` where we'd want a non-empty set.

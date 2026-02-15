# Known Limitations

## FreshUID loop unsoundness

`Value::FreshUID` uses allocation-site abstraction: each `object::new()` call site is identified by its bytecode location (`BytecodeLoc`). When `object::new()` is called inside a loop, every iteration produces the same `BytecodeLoc`, so all UIDs created in that loop are merged into a single abstract value.

This means the analysis cannot distinguish between distinct objects created in different loop iterations. For example:

```move
while (i < n) {
    let uid = object::new(ctx);
    dynamic_field::add(&mut uid, i, value);
    // ... pack and transfer ...
    i = i + 1;
}
```

All UIDs from this loop map to the same `FreshUID` value, even though each iteration creates a truly distinct UID at runtime.

This is accepted as a pragmatic trade-off. Allocation-site abstraction is a standard choice in static analysis — it provides good precision for the common case (distinct call sites) while keeping the abstract domain finite and the analysis terminating. The alternative (recency abstraction or unbounded allocation tracking) would significantly complicate the domain and fixed-point computation.

## Interprocedural analysis: recursive functions

The interprocedural analysis processes functions in topological (bottom-up) order. For mutually recursive strongly connected components (SCCs), functions are analyzed sequentially with partial summaries: intra-SCC calls to functions that haven't been analyzed yet fall back to conservative handling (same as intraprocedural mode).

This means recursive functions may lose precision for calls within the SCC. For example:

```move
fun traverse(list: &mut List) {
    list.value = 1;
    if (has_next(list)) {
        traverse(next_mut(list));  // conservative: assumes all of p0 is written
    }
}
```

The self-recursive call to `traverse` would ideally produce `p0.next.value` (and transitively `p0.next.next.value`, etc.), but since `traverse`'s summary isn't available when it calls itself, the conservative fallback assumes the entire `p0.next` is written.

A fixpoint iteration over the SCC would recover this precision but adds complexity and risks non-termination without widening. The current approach is sound (never misses writes) but may over-approximate for recursive functions.

## Interprocedural analysis: return value join

When a function has multiple return paths that return different formals, the value join collapses the information:

```move
fun pick(c: bool, a: T, b: T): T {
    if (c) { a } else { b }
}
```

The return value is `join(Env(Formal(1)), Env(Formal(2))) = Unknown`, losing both aliases. A dedicated `return_aliases` field (storing the union of all possible alias sets) would preserve both, but the current `return_values: Vec<Value>` approach uses the simpler Value join which can only represent a single Env path per return position.

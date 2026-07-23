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

## Taint analysis: worklist iteration limit

The taint analysis worklist has a safety bound of `num_blocks * 50` iterations per function. This prevents non-termination on pathological functions where the `AccessPathTrie<Trace>` grows unboundedly across loop back-edges — for example, when a loop body creates new access paths (via dynamic field reads or vector borrows with loop-variant keys) that are not collapsed by widening.

The write-set analysis avoids this problem because its `Tracked` leaf domain is a unit type that converges immediately on join. The taint `Trace` domain, however, accumulates sources, sinks, and passthroughs via set union, and when combined with trie paths that grow on each iteration, the fixpoint may not be reached.

When the limit is hit, the analysis returns results based on the state computed so far. This is sound for over-approximation (no flows are invented) but may miss flows that would only appear after further iterations. In practice the limit is generous enough that well-behaved functions converge well within it; only a small number of corpus functions with deeply nested loops and dynamic field patterns hit the bound.

The proper fix is to add widening to the taint trie (e.g., collapsing access paths with distinct dynamic-field keys into a wildcard after a threshold), matching what the write-set trie already does for vector indices.

## Permission-check analysis: intraprocedural false positives

The permission-check analysis is purely intraprocedural: calls drop the tracked field tags, so `assert!`s performed inside helper functions (or via patterns like config-table lookups, versioned wrappers, or witness types) are invisible to it. On the `mainnet_most_used` corpus this flags roughly 57% of permission-taking entrypoints (25,872 of 45,318), the large majority of which are believed to be false positives from those patterns. Making the analysis interprocedural (or whitelisting known-assert helpers) would cut the noise substantially.

## Interprocedural analysis: return value join

When a function has multiple return paths that return different formals, the value join collapses the information:

```move
fun pick(c: bool, a: T, b: T): T {
    if (c) { a } else { b }
}
```

The return value is `join(Env(Formal(1)), Env(Formal(2))) = Unknown`, losing both aliases. A dedicated `return_aliases` field (storing the union of all possible alias sets) would preserve both, but the current `return_values: Vec<Value>` approach uses the simpler Value join which can only represent a single Env path per return position.

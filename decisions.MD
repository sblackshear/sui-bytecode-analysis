# Design Decisions

## Widening in the Access Path Trie Join

Widening is implemented in a non-standard way: it is driven inside the `join`
operation of `AccessPathTrie` rather than by the abstract interpreter's
fixpoint loop.

When two trie nodes are joined, offsets of the same kind but carrying different
constant values (e.g., `DynamicField(Constant("x"))` and
`DynamicField(Constant("y"))`) are collapsed into a single offset with
`Value::Unknown`. This effectively widens "on the spot" whenever the trie
detects diverging constant keys, without the interpreter needing to track
iteration counts or apply a widening operator between fixpoint rounds.

**Advantage:** This allows more precision. Every distinct constant value that a
write might flow through is kept in the trie as long as the set of constants
remains finite. A function that writes to dynamic fields `"a"`, `"b"`, and `"c"`
will produce three separate trie branches — each with a strong update — rather
than immediately collapsing to a single `Unknown` key.

**Risk:** This may become a scalability barrier. If a program writes through a
large but still finite set of constant keys, the trie can grow proportionally.
In the future we may want a more aggressive widening strategy — for example,
collapsing to `Unknown` once the number of sibling branches of the same offset
kind exceeds a threshold.

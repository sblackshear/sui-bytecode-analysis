# Abstract Domains

This document describes the three core abstract domains used by the dataflow analyses: access paths, the access path trie, and the value domain.

## Access Paths

An **access path** uniquely identifies a memory cell as a *root* followed by zero or more *offsets*.

**Roots** anchor a path to a known origin:

| Root | Meaning |
|------|---------|
| `Formal(i)` | The i-th parameter of the current function |
| `Local(i)` | The i-th local variable |
| `Return(i)` | The i-th return value |
| `CallReturn{label, instr_idx, return_idx}` | A value returned from a specific call site |
| `Pack{label, instr_idx}` | A value freshly constructed by a Pack instruction |

**Offsets** navigate from the root into nested structure:

| Offset | Syntax | Example |
|--------|--------|---------|
| `Field(name)` | `.name` | `Formal(0).balance` |
| `VectorIndex(value)` | `[v]` | `Formal(0)[2]` or `Formal(0)[_]` |
| `DynamicField(value)` | `/{v}` | `Formal(0)/{true}` |
| `DynamicObjectField(value)` | `/{v}` | `Formal(0)/{_}` |
| `Wildcard` | `/*` | `Formal(0)/{_}/*` |

Vector index, dynamic field, and dynamic object field offsets carry a `Value` (see below). When the value is a known constant or environment-captured reference, the offset identifies a specific cell and enables **strong updates**. When unknown (`_`), the offset is imprecise and only **weak updates** are sound.

`is_statically_known()` returns true for a path when every offset uniquely identifies its target — all fields are statically known, and all value-carrying offsets hold a deterministic (non-unknown) value.

This is a Sui-specific simplification of the Move stackless bytecode access path abstraction: no global storage roots (Sui has no `move_to`/`move_from`), fields identified by name rather than position, and first-class support for Sui dynamic fields.

## Access Path Trie

The **access path trie** (`AccessPathTrie<T>`) is a prefix tree that compactly maps access paths to data of type `T` (any `AbstractDomain`). The top level maps `Root`s to subtrees; each subtree node has children keyed by `Offset` and optionally carries a data payload.

**Updates** come in two flavors:
- **Strong update** (`strong = true`): overwrites the data and clears all children beneath the target node. Sound only when the path uniquely identifies a single cell.
- **Weak update** (`strong = false`): joins new data with any existing data at the node. Required when the path may refer to multiple cells (e.g., unknown vector index).

**Join** merges two tries pointwise — matching nodes have their data joined, and new branches are copied in. After merging children, a **widening pass** runs: if a node has multiple children of the same value-carrying kind (e.g., `VectorIndex(0)` and `VectorIndex(1)`), they are collapsed into a single child with `Value::Unknown` (e.g., `VectorIndex(_)`). This ensures termination of the fixed-point iteration when loops write to different constant indices across iterations.

Widening only applies to value-carrying offset kinds (`VectorIndex`, `DynamicField`, `DynamicObjectField`). `Field` offsets are never collapsed since each field name is a distinct cell.

## Value Domain

The **value domain** (`Value`) tracks what is known about a register or variable at a program point. It has four variants forming a flat lattice with `Unknown` at the top:

```
          Unknown              (top — nothing known)
        /    |    \
Constant    Env    FreshUID    (precise — deterministic per execution)
```

- **`Constant(c)`** — the value is a compile-time literal. `Constant` covers `Bool`, `Num` (u8–u128), `U256`, and `Address`.
- **`Env(AccessPath)`** — the value equals whatever was at the given access path at function entry. For example, if parameter `p1` is used as a vector index without reassignment, it is tracked as `Env(Formal(1))`. This is deterministic per call: each invocation sees one concrete value, so strong updates remain sound.
- **`FreshUID(BytecodeLoc)`** — a fresh UID created by `object::new()` at a specific globally-unique bytecode location (module + function + block label + instruction index). Uses allocation-site abstraction: each `object::new()` call site produces a distinct abstract value, preventing false aliasing between UIDs from different call sites. Displayed as `@UID`.
- **`Unknown`** — nothing is known; the value could be anything.

**Join** follows standard lattice rules: same values are unchanged, `Unknown` absorbs everything, and any mismatch (different constants, different env paths, different UIDs, or cross-kind) widens to `Unknown`.

The key insight behind `Env` is that many Move functions pass parameters directly as keys or indices. Without `Env`, these would immediately widen to `Unknown`, forcing imprecise wildcard offsets (e.g., `Formal(0)[_]`). With `Env`, the analysis produces `Formal(0)[Env(Formal(1))]` — still parametric but deterministic, preserving strong updates and precise field tracking in the trie.

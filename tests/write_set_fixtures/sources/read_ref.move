/// Tests for the ReadRef aliasing false positive.
///
/// In Move, reading through a reference (`*ref`) produces a deep copy.
/// Modifying or consuming the copy should NOT be reported as a write to the
/// original.  The analysis currently propagates aliases through ReadRef,
/// causing false positives in every function below.
module test_addr::read_ref {
    public struct Pair has copy, drop, store {
        x: u64,
        y: u64,
    }

    // ── False positive: copy a field, then pass the copy by-value ───────

    /// Copies `p.x` through an immutable ref, then passes the copy to a
    /// helper.  The original `p` is never written.
    ///
    /// Expected (ideal):  writes = {}
    /// Actual  (current): writes includes Formal(0).x  (false positive)
    public fun copy_field_then_consume(p: &Pair): u64 {
        let v = p.x;
        use_val(v)
    }

    /// Copies the whole Pair through an immutable ref, then passes it
    /// by-value.  The original should not be written.
    ///
    /// Expected (ideal):  writes = {}
    /// Actual  (current): writes includes Formal(0)  (false positive)
    public fun copy_whole_then_consume(p: &Pair): u64 {
        let dup = *p;
        consume_pair(dup)
    }

    // ── False positive: copy a struct, then mutate the copy ─────────────

    /// Copies a Pair, mutates the copy's field, returns it.
    /// The original Formal(0) should not be written.
    ///
    /// Expected (ideal):  writes = {}
    /// Actual  (current): writes includes Formal(0).x  (false positive)
    public fun copy_then_mutate(p: &Pair): Pair {
        let mut dup = *p;
        dup.x = 999;
        dup
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    fun use_val(v: u64): u64 { v }

    fun consume_pair(p: Pair): u64 { p.x + p.y }
}

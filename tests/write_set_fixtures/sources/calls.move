/// Tests for function call handling (conservative intraprocedural).
module test_addr::calls {
    public struct Counter has key {
        id: sui::object::UID,
        value: u64,
    }

    fun helper_mut(c: &mut Counter) {
        c.value = 99;
    }

    // Expected writes: Formal(0) (conservative — &mut arg to unknown callee)
    // The analysis doesn't look into helper_mut, so it conservatively
    // assumes the entire Formal(0) may be written.
    public fun call_with_mut_ref(c: &mut Counter) {
        helper_mut(c);
    }

    fun helper_read(c: &Counter): u64 {
        c.value
    }

    // Expected writes: {} (empty)
    // Passing an immutable reference to a call doesn't generate writes.
    public fun call_with_imm_ref(c: &Counter): u64 {
        helper_read(c)
    }

    fun consume(_c: Counter) {
        abort 0
    }

    // Expected writes: Formal(0) (conservative — by-value arg consumed)
    // Passing by value conservatively marks the formal as written.
    public fun call_by_value(c: Counter) {
        consume(c);
    }
}

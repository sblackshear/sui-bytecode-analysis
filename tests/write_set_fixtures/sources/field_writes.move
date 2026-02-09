/// Tests for field write tracking.
module test_addr::field_writes {
    public struct Counter has key {
        id: sui::object::UID,
        value: u64,
    }

    public struct Pair has key {
        id: sui::object::UID,
        first: u64,
        second: u64,
    }

    public struct Nested has key {
        id: sui::object::UID,
        inner: Inner,
    }

    public struct Inner has store {
        x: u64,
    }

    // Expected writes: Formal(0).value
    // (MutBorrowField on value, then WriteRef)
    public fun set_value(c: &mut Counter, v: u64) {
        c.value = v;
    }

    // Expected writes: Formal(0).first, Formal(0).second
    // (two MutBorrowField + WriteRef pairs)
    public fun set_both(p: &mut Pair, a: u64, b: u64) {
        p.first = a;
        p.second = b;
    }

    // Expected writes: Formal(0).inner.x
    // (MutBorrowField on inner, then MutBorrowField on x, then WriteRef)
    public fun set_nested(n: &mut Nested, v: u64) {
        n.inner.x = v;
    }

    // Expected writes: {} (empty — only reads)
    public fun get_value(c: &Counter): u64 {
        c.value
    }
}

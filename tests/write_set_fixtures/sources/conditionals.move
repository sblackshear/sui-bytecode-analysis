/// Tests for conditional (if/else) write tracking.
module test_addr::conditionals {
    public struct Counter has key {
        id: sui::object::UID,
        value: u64,
    }

    // Expected writes: Formal(0).value
    // Both branches write to c.value, so the join should still show Formal(0).value.
    public fun conditional_write(c: &mut Counter, flag: bool) {
        if (flag) {
            c.value = 1;
        } else {
            c.value = 2;
        };
    }

    // Expected writes: Formal(0).value
    // Only one branch writes, but the analysis is a may-analysis (union),
    // so it should still show the write.
    public fun one_branch_write(c: &mut Counter, flag: bool) {
        if (flag) {
            c.value = 42;
        };
    }
}

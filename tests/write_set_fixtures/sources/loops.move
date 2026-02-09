/// Tests for loop write tracking.
module test_addr::loops {
    // Expected writes: Formal(0)[_]
    // The loop body pushes to the vector on each iteration.
    public fun fill_vector(v: &mut vector<u64>, n: u64) {
        let mut i = 0;
        while (i < n) {
            v.push_back(i);
            i = i + 1;
        };
    }

    public struct Counter has key {
        id: sui::object::UID,
        value: u64,
    }

    // Expected writes: Formal(0).value
    // The loop body writes to the same field on each iteration.
    public fun increment_n_times(c: &mut Counter, n: u64) {
        let mut i = 0;
        while (i < n) {
            c.value = c.value + 1;
            i = i + 1;
        };
    }
}

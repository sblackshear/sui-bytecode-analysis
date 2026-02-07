module test_addr::conditionals {
    /// Simple if/else: returns the larger of two values.
    public fun max(a: u64, b: u64): u64 {
        if (a > b) {
            a
        } else {
            b
        }
    }
}

module test_addr::loops {
    /// While loop: sum 0 + 1 + ... + (n-1).
    public fun sum_to(n: u64): u64 {
        let mut i = 0;
        let mut sum = 0;
        while (i < n) {
            sum = sum + i;
            i = i + 1;
        };
        sum
    }
}

module test_addr::calls {
    fun add(a: u64, b: u64): u64 {
        a + b
    }

    /// Calls a helper function.
    public fun double(x: u64): u64 {
        add(x, x)
    }
}

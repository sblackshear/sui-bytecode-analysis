/// Hot potatoes whose field check aborts via a no-return helper function
/// rather than a direct `assert!`/`abort` in the checking function itself.
///
/// This `fun err_foo() { abort E }` idiom is pervasive in Move packages; the
/// branch block ends in a *call* rather than an `Abort` terminator, so the
/// analysis must recognise the callee as diverging to see the check.
module test_addr::abort_helper_fn {
    public struct Receipt {
        amount: u64,
    }

    public fun mint(amount: u64): Receipt {
        Receipt { amount }
    }

    // ── Diverging helpers ───────────────────────────────────────────────────

    /// Straight-line: a single unconditional abort.
    fun err_simple() {
        abort 402
    }

    /// Nontrivial branching, but every path aborts.
    fun err_branchy(code: u64) {
        if (code == 0) {
            abort 400
        } else if (code == 1) {
            abort 401
        } else {
            abort 402
        }
    }

    /// A loop followed by an abort: no path returns.
    fun err_loop(n: u64) {
        let mut i = 0;
        while (i < n) {
            i = i + 1;
        };
        abort 403
    }

    /// Diverges only transitively, by calling another diverging helper.
    fun err_transitive() {
        err_simple()
    }

    /// NOT diverging: returns when `flag` is false.
    fun maybe_err(flag: bool) {
        if (flag) {
            abort 404
        }
    }

    // ── Consumption sites ───────────────────────────────────────────────────

    /// Control: direct `assert!`. Expected: clean.
    public fun consume_direct(r: Receipt, paid: u64) {
        let Receipt { amount } = r;
        assert!(paid == amount, 402);
    }

    /// Expected: clean — `err_simple` always aborts.
    public fun consume_via_simple(r: Receipt, paid: u64) {
        let Receipt { amount } = r;
        if (paid != amount) {
            err_simple();
        };
    }

    /// Expected: clean — `err_branchy` aborts on every path.
    public fun consume_via_branchy(r: Receipt, paid: u64) {
        let Receipt { amount } = r;
        if (paid != amount) {
            err_branchy(paid);
        };
    }

    /// Expected: clean — `err_loop` aborts on every terminating path.
    public fun consume_via_loop(r: Receipt, paid: u64) {
        let Receipt { amount } = r;
        if (paid != amount) {
            err_loop(paid);
        };
    }

    /// Expected: clean — divergence propagates through `err_transitive`.
    public fun consume_via_transitive(r: Receipt, paid: u64) {
        let Receipt { amount } = r;
        if (paid != amount) {
            err_transitive();
        };
    }

    /// Expected: `amount` flagged — `maybe_err` can return, so the branch is
    /// not an abort sink and the comparison does not gate an abort.
    public fun consume_via_maybe(r: Receipt, paid: u64) {
        let Receipt { amount } = r;
        if (paid != amount) {
            maybe_err(true);
        };
    }
}

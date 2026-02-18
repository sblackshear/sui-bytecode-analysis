/// Tests for guard tracking on writes.
module test_addr::guards {
    public struct Counter has key {
        id: sui::object::UID,
        value: u64,
        label: u64,
    }

    // Guarded write: only one branch writes.
    // Expected: p0.value guarded by p1
    public fun guarded_write(c: &mut Counter, flag: bool) {
        if (flag) {
            c.value = 42;
        };
    }

    // Both branches write the same field: guards intersect to empty = unconditional.
    // Expected: p0.value unconditional
    public fun both_branches_write(c: &mut Counter, flag: bool) {
        if (flag) {
            c.value = 1;
        } else {
            c.value = 2;
        };
    }

    // Assertion guard: assert!(c.value == 7); then write.
    // The assert produces `if (!cond) abort`, so the continuation gets the condition.
    // Expected: p0.label guarded by (p0.value == 7) (or equivalent)
    public fun assertion_guard(c: &mut Counter) {
        assert!(c.value == 7);
        c.label = 99;
    }

    // Assertion + conditional: assertion clause survives the if/else merge.
    // Expected: p0.value unconditional (both branches write), but guarded by assertion
    // Expected: p0.label guarded by assertion
    public fun assertion_then_conditional(c: &mut Counter, flag: bool) {
        assert!(c.value == 7);
        if (flag) {
            c.value = 1;
        } else {
            c.value = 2;
        };
        c.label = 99;
    }

    // Early return guard: `if (skip) { return }; c.value = 10`
    // The write is guarded by !skip.
    // Expected: p0.value guarded by !p1
    public fun early_return_guard(c: &mut Counter, skip: bool) {
        if (skip) { return };
        c.value = 10;
    }

    // Nested conditionals: `if (a) { if (b) { write } }`
    // Expected: p0.value guarded by {a, b}
    public fun nested_conditionals(c: &mut Counter, a: bool, b: bool) {
        if (a) {
            if (b) {
                c.value = 42;
            };
        };
    }

    // Mixed writes: unconditional + guarded in same function.
    // Expected: p0.value unconditional, p0.label guarded by flag
    public fun mixed_writes(c: &mut Counter, flag: bool) {
        c.value = 1;
        if (flag) {
            c.label = 2;
        };
    }

    // Comparison guard: `if (c.value < threshold) { write }`
    // Expected: p0.label guarded by (p0.value < p1)
    public fun comparison_guard(c: &mut Counter, threshold: u64) {
        if (c.value < threshold) {
            c.label = 1;
        };
    }

    // Unknown guard: call a function returning bool, branch on it.
    // The returned bool is Value::Unknown, so guard should be has_unknown=true.
    // Expected: p0.value guarded by <unknown>
    public fun unknown_guard(c: &mut Counter) {
        let result = unknown_bool();
        if (result) {
            c.value = 42;
        };
    }

    fun unknown_bool(): bool {
        // The analysis sees the call return as Unknown
        true
    }

    // ── Sender-check guards (common Sui pattern) ─────────────────────

    // `assert!(ctx.sender() == admin)` before writing.
    // Intraprocedurally ctx.sender() is an opaque call → guard has unknown.
    // Interprocedurally, the native model returns Env(ctx.sender).
    // Expected (intra): p0.value when (p1 == _)
    public fun sender_check_assert(
        c: &mut Counter,
        admin: address,
        ctx: &mut sui::tx_context::TxContext,
    ) {
        assert!(ctx.sender() == admin);
        c.value = 1;
    }

    // `if (ctx.sender() == admin) { write }` — branch form.
    // Expected (intra): p0.value when (p1 == _)
    public fun sender_check_branch(
        c: &mut Counter,
        admin: address,
        ctx: &mut sui::tx_context::TxContext,
    ) {
        if (ctx.sender() == admin) {
            c.value = 1;
        };
    }

    // `if (ctx.sender() != admin) { return }; write` — early-return form.
    // Expected (intra): p0.value when (!(p1 != _))
    public fun sender_check_early_return(
        c: &mut Counter,
        admin: address,
        ctx: &mut sui::tx_context::TxContext,
    ) {
        if (ctx.sender() != admin) { return };
        c.value = 1;
    }

    // Sender check + additional boolean guard.
    // Expected (intra): p0.value when ((true == p2) && (p1 == _))
    public fun sender_check_plus_flag(
        c: &mut Counter,
        admin: address,
        flag: bool,
        ctx: &mut sui::tx_context::TxContext,
    ) {
        assert!(ctx.sender() == admin);
        if (flag) {
            c.value = 1;
        };
    }
}

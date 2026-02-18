/// Tests for interprocedural guard propagation.
///
/// Verifies that guard conditions from callees are correctly substituted
/// (formal → actual) and combined with caller guard contexts when summaries
/// are applied across call boundaries.
module test_addr::interproc_guards {
    public struct Counter has key {
        id: sui::object::UID,
        value: u64,
        label: u64,
    }

    // ── Helpers (callees) ──────────────────────────────────────────

    /// Guarded write: only writes if `flag` is true.
    fun guarded_set(c: &mut Counter, flag: bool) {
        if (flag) {
            c.value = 42;
        };
    }

    /// Unconditional write.
    fun unconditional_set(c: &mut Counter) {
        c.value = 99;
    }

    /// Comparison guard: writes label if value < threshold.
    fun threshold_set(c: &mut Counter, threshold: u64) {
        if (c.value < threshold) {
            c.label = 1;
        };
    }

    /// Branches on an opaque boolean. Intraprocedurally, the call to
    /// opaque_bool() returns Unknown so the guard is <unknown>.
    /// Interprocedurally, opaque_bool resolves to Constant(true),
    /// so the guard becomes the trivially-true clause (true == true).
    fun resolved_guarded_set(c: &mut Counter) {
        let result = opaque_bool();
        if (result) {
            c.value = 42;
        };
    }

    fun opaque_bool(): bool { true }

    /// Inner guarded write for chaining tests.
    fun inner_guarded(c: &mut Counter, flag: bool) {
        if (flag) {
            c.value = 1;
        };
    }

    /// Middle layer: forwards to inner_guarded.
    fun middle_guarded(c: &mut Counter, flag: bool) {
        inner_guarded(c, flag);
    }

    /// Assert-based sender check + write: aborts if sender != admin, then writes.
    /// The guard from the assert attaches to the write in the callee's summary.
    fun admin_set(
        c: &mut Counter,
        admin: address,
        ctx: &mut sui::tx_context::TxContext,
    ) {
        assert!(ctx.sender() == admin);
        c.value = 1;
    }

    // ── Test entry points ──────────────────────────────────────────

    /// Caller forwards to guarded callee. Callee guard substitutes.
    /// Expected: p0.value when (true == p1)
    public fun call_guarded(c: &mut Counter, flag: bool) {
        guarded_set(c, flag);
    }

    /// Caller has its own guard, callee also guarded.
    /// Guards combine via union of clauses.
    /// Expected: p0.value when ((true == p1) && (true == p2))
    public fun caller_and_callee_guard(c: &mut Counter, outer: bool, inner: bool) {
        if (outer) {
            guarded_set(c, inner);
        };
    }

    /// Caller has guard, callee write is unconditional.
    /// Only the caller guard remains.
    /// Expected: p0.value when (true == p1)
    public fun caller_guard_unconditional_callee(c: &mut Counter, flag: bool) {
        if (flag) {
            unconditional_set(c);
        };
    }

    /// Callee guard involves field-access comparison.
    /// Expected: p0.label when (Env(p0.value) < p1)
    public fun call_threshold(c: &mut Counter, threshold: u64) {
        threshold_set(c, threshold);
    }

    /// Callee branches on an opaque call that interprocedural analysis resolves.
    /// Intraprocedurally: opaque_bool() → Unknown → <unknown> guard.
    /// Interprocedurally: opaque_bool() → Constant(true) → (true == true) guard.
    /// Expected: p0.value when (true == true)
    public fun call_resolved_guard(c: &mut Counter) {
        resolved_guarded_set(c);
    }

    /// Guard propagation through 2 call levels: A → B → C.
    /// Expected: p0.value when (true == p1)
    public fun chained_guarded(c: &mut Counter, flag: bool) {
        middle_guarded(c, flag);
    }

    /// Sender-guard assert + write in callee, propagated to caller.
    /// ctx.sender() resolves via the native model to Env(ctx.sender).
    /// Expected: p0.value when (p1 == Env(p2.sender))
    public fun call_assert_admin(
        c: &mut Counter,
        admin: address,
        ctx: &mut sui::tx_context::TxContext,
    ) {
        admin_set(c, admin, ctx);
    }

    /// Regression: FreezeRef (&mut → &) must preserve tracked values.
    /// ctx.epoch() expects &TxContext but ctx is &mut TxContext, so the
    /// compiler inserts a FreezeRef coercion. The value identity must
    /// survive the coercion for the guard to show Env(p1.epoch).
    /// Expected: p0.value when (Env(p1.epoch) < p2)
    public fun freeze_ref_epoch_guard(
        c: &mut Counter,
        ctx: &mut sui::tx_context::TxContext,
        min_epoch: u64,
    ) {
        if (ctx.epoch() < min_epoch) {
            c.value = 1;
        };
    }
}

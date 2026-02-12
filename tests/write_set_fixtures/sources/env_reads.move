/// Tests for Env value tracking through formals.
///
/// The analysis tracks formal parameters as `Env(Formal(i))` — meaning "the
/// value that was passed in at function entry." When a formal is used as a
/// vector index or dynamic field key without being reassigned, the offset
/// records the Env origin rather than Unknown, enabling strong updates.
module test_addr::env_reads {
    use sui::object;
    use sui::dynamic_field;

    public struct Registry has key {
        id: object::UID,
    }

    public struct Container has store, drop {
        index: u64,
    }

    // ── Basic env propagation ────────────────────────────────────────

    /// Formal used directly as vector index.
    /// Expected writes: p0[Env(p1)]
    public fun formal_as_vec_index(v: &mut vector<u64>, idx: u64) {
        *v.borrow_mut(idx) = 42;
    }

    /// Formal used directly as dynamic field key.
    /// Expected writes: p0.{Env(p1)}
    public fun formal_as_df_key(reg: &mut Registry, key: u64) {
        dynamic_field::add<u64, u64>(&mut reg.id, key, 100);
    }

    // ── Env through local assignment ─────────────────────────────────

    /// Formal stored in a local variable, then used as vector index.
    /// The Env value should propagate through the local assignment.
    /// Expected writes: p0[Env(p1)]
    public fun env_through_local_vec(v: &mut vector<u64>, idx: u64) {
        let i = idx;
        *v.borrow_mut(i) = 42;
    }

    /// Formal stored in a local, then used as DF key.
    /// Expected writes: p0.{Env(p1)}
    public fun env_through_local_df(reg: &mut Registry, key: u64) {
        let k = key;
        dynamic_field::add<u64, u64>(&mut reg.id, k, 100);
    }

    // ── Same env at multiple write sites ─────────────────────────────

    /// Same formal used as index for two different vector writes.
    /// Both should record the same Env(p1) precisely.
    /// Expected writes: p0[Env(p1)], p1[Env(p2)]
    public fun env_reused_two_sites(
        v1: &mut vector<u64>,
        v2: &mut vector<u64>,
        idx: u64,
    ) {
        *v1.borrow_mut(idx) = 1;
        *v2.borrow_mut(idx) = 2;
    }

    // ── Precision loss from conditional ──────────────────────────────

    /// Two different Env values meet at a join point, producing Unknown.
    /// Expected writes: p0[_]  (not Env, because the join widens)
    public fun env_join_to_unknown(
        v: &mut vector<u64>,
        a: u64,
        b: u64,
        flag: bool,
    ) {
        let idx = if (flag) { a } else { b };
        *v.borrow_mut(idx) = 42;
    }

    // ── Formal mutation invalidation ─────────────────────────────────

    /// Formal used as index, then reassigned.
    /// First use should be Env(p1), second should be constant 0.
    /// Expected writes: p0[Env(p1)], p0[0]
    public fun env_then_reassign(v: &mut vector<u64>, idx: u64) {
        *v.borrow_mut(idx) = 1;
        let idx = 0;
        *v.borrow_mut(idx) = 2;
    }

    // ── Field read does NOT produce Env ──────────────────────────────

    /// Read a field from a parameter and use as vector index.
    /// ReadRef breaks the Env chain → produces Unknown, not Env.
    /// Expected writes: p0[_]
    public fun field_read_not_env(v: &mut vector<u64>, c: &Container) {
        let i = c.index;
        *v.borrow_mut(i) = 42;
    }
}

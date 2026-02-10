/// Tests for constant value tracking through vector and dynamic field operations.
///
/// When an index or key is a compile-time constant, the analysis should produce
/// a precise offset (e.g. `[2]` instead of `[_]`, `/{5}` instead of `/{_}`),
/// enabling strong updates.
module test_addr::constant_values {
    use sui::object;
    use sui::dynamic_field;
    use sui::dynamic_object_field;

    public struct Registry has key {
        id: object::UID,
    }

    public struct Point has store, drop, copy {
        x: u64,
        y: u64,
    }

    public struct Child has key, store {
        id: object::UID,
        v: u64,
    }

    public struct Container has store {
        index: u64,
        key: u64,
    }

    // ── Constant vector indices ────────────────────────────────────────

    // Literal constant index → should produce [0]
    // Expected writes: Formal(0)[0]
    public fun vec_set_literal_index(v: &mut vector<u64>) {
        *v.borrow_mut(0) = 42;
    }

    // Another literal constant index → should produce [3]
    // Expected writes: Formal(0)[3]
    public fun vec_set_index_three(v: &mut vector<u64>) {
        *v.borrow_mut(3) = 99;
    }

    // Two different constant writes in same block → both kept (no join boundary)
    // Expected writes: Formal(0)[0], Formal(0)[1]
    public fun vec_set_two_indices(v: &mut vector<u64>) {
        *v.borrow_mut(0) = 10;
        *v.borrow_mut(1) = 20;
    }

    // Constant index via a local variable:
    //   let i = 5;
    //   *v.borrow_mut(i) = val;
    // Expected writes: Formal(0)[5]
    public fun vec_set_via_local(v: &mut vector<u64>) {
        let i = 5;
        *v.borrow_mut(i) = 77;
    }

    // Runtime parameter index → should stay [_]
    // Expected writes: Formal(0)[_]
    public fun vec_set_runtime_index(v: &mut vector<u64>, i: u64) {
        *v.borrow_mut(i) = 42;
    }

    // Constant u8 index → should produce [2] (u8 promoted to u128 Num)
    // Expected writes: Formal(0)[2]
    public fun vec_set_u8_index(v: &mut vector<u64>) {
        let i: u64 = 2;
        *v.borrow_mut(i) = 1;
    }

    // push_back always uses [_] (unknown target index)
    // Expected writes: Formal(0)[_]
    public fun vec_push_always_unknown(v: &mut vector<u64>) {
        v.push_back(42);
    }

    // ── Constant vector index + field access ─────────────────────────

    // Constant index into struct vector, then field write → precise path
    // Expected writes: Formal(0)[0].x
    public fun vec_mutate_field_const_index(v: &mut vector<Point>) {
        let p = v.borrow_mut(0);
        p.x = 42;
    }

    // Runtime index into struct vector → wildcard (unchanged behavior)
    // Expected writes: Formal(0)[_]/*
    public fun vec_mutate_field_runtime_index(v: &mut vector<Point>, i: u64) {
        let p = v.borrow_mut(i);
        p.x = 42;
    }

    // Constant index, write multiple fields → both precise
    // Expected writes: Formal(0)[1].x, Formal(0)[1].y
    public fun vec_mutate_two_fields_const(v: &mut vector<Point>) {
        let p = v.borrow_mut(1);
        p.x = 10;
        p.y = 20;
    }

    // ── Constant dynamic field keys ───────────────────────────────────

    // Literal u64 key → should produce /{5}
    // Expected writes: Formal(0)/{5}
    public fun df_add_const_key(reg: &mut Registry) {
        dynamic_field::add<u64, u64>(&mut reg.id, 5, 100);
    }

    // Runtime key → should stay /{_}
    // Expected writes: Formal(0)/{_}
    public fun df_add_runtime_key(reg: &mut Registry, key: u64, value: u64) {
        dynamic_field::add(&mut reg.id, key, value);
    }

    // Constant key for remove → should produce /{10}
    // Expected writes: Formal(0)/{10}
    public fun df_remove_const_key(reg: &mut Registry): u64 {
        dynamic_field::remove<u64, u64>(&mut reg.id, 10)
    }

    // Constant key for borrow_mut → direct write → /{7} (strong update)
    // Expected writes: Formal(0)/{7}
    public fun df_mutate_const_key(reg: &mut Registry) {
        let val = dynamic_field::borrow_mut<u64, u64>(&mut reg.id, 7);
        *val = 42;
    }

    // Boolean constant key: true
    // Expected writes: Formal(0)/{true}
    public fun df_add_bool_key(reg: &mut Registry) {
        dynamic_field::add<bool, u64>(&mut reg.id, true, 1);
    }

    // Two different constant keys in same block → both kept (no join boundary)
    // Expected writes: Formal(0)/{1}, Formal(0)/{2}
    public fun df_add_two_keys(reg: &mut Registry) {
        dynamic_field::add<u64, u64>(&mut reg.id, 1, 10);
        dynamic_field::add<u64, u64>(&mut reg.id, 2, 20);
    }

    // ── Constant dynamic object field keys ────────────────────────────

    // Constant key for dynamic object field add → /{3}
    // Expected writes: Formal(0)/{3}
    // (child is handled by the dof special-case, not treated as generic call)
    public fun dof_add_const_key(reg: &mut Registry, child: Child) {
        dynamic_object_field::add<u64, Child>(&mut reg.id, 3, child);
    }

    // Constant key for dof borrow_mut → precise field path /{42}.v (strong update)
    // Expected writes: Formal(0)/{42}.v
    public fun dof_mutate_const_key(reg: &mut Registry) {
        let child = dynamic_object_field::borrow_mut<u64, Child>(&mut reg.id, 42);
        child.v = 99;
    }

    // Runtime key for dynamic object field → /{_}
    // Expected writes: Formal(0)/{_}
    public fun dof_add_runtime_key(reg: &mut Registry, key: u64, child: Child) {
        dynamic_object_field::add(&mut reg.id, key, child);
    }

    // ── Constant key propagated through local ─────────────────────────

    // Constant key assigned to a local, then used as df key
    // Expected writes: Formal(0)/{99}
    public fun df_add_key_via_local(reg: &mut Registry) {
        let k: u64 = 99;
        dynamic_field::add<u64, u64>(&mut reg.id, k, 0);
    }

    // ── Constant propagation through fields ────────────────────────────────

    /// Store constant 5 in struct field, read it back, use as vector index.
    /// Tests that constants propagate through field read-back.
    /// Expected writes: Formal(0).index, Formal(1)[5]
    public fun field_to_vec_index(container: &mut Container, v: &mut vector<u64>) {
        container.index = 5;
        let i = container.index;
        *v.borrow_mut(i) = 42;
    }

    /// Store constant 10 in field, read it back, use as dynamic field key.
    /// Expected writes: Formal(0).key, Formal(1)/{10}
    public fun field_to_df_key(container: &mut Container, reg: &mut Registry) {
        container.key = 10;
        let k = container.key;
        dynamic_field::add<u64, u64>(&mut reg.id, k, 100);
    }

    /// Copy a constant into an object field, then transfer the object.
    /// Tests interaction between constant writes and ownership tracking.
    /// Expected writes: Formal(0).v
    /// Expected Owned: Formal(0)
    public fun copy_to_transferred_object(obj: Child, ctx: &mut TxContext) {
        let mut child = obj;
        child.v = 42;
        transfer::public_transfer(child, ctx.sender());
    }
}

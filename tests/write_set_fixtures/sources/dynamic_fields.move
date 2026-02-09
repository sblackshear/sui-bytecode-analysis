/// Tests for dynamic field write tracking.
module test_addr::dynamic_fields {
    use sui::object;
    use sui::dynamic_field;
    use sui::dynamic_object_field;
    use sui::tx_context::TxContext;

    public struct Registry has key {
        id: object::UID,
    }

    public struct Inner has store {
        f: u64,
    }

    public struct Child has key, store {
        id: object::UID,
        v: u64,
    }

    // ── dynamic_field ──────────────────────────────────────────────────

    // Expected writes: Formal(0)/{_}
    public fun df_add(reg: &mut Registry, key: u64, value: u64) {
        dynamic_field::add(&mut reg.id, key, value);
    }

    // Expected writes: Formal(0)/{_}
    public fun df_remove(reg: &mut Registry, key: u64): u64 {
        dynamic_field::remove(&mut reg.id, key)
    }

    // Expected writes: Formal(0)/{_}
    public fun df_remove_if_exists(reg: &mut Registry, key: u64): Option<u64> {
        dynamic_field::remove_if_exists(&mut reg.id, key)
    }

    // borrow_mut returns &mut aliasing Formal(0)/{_}, WriteRef writes it.
    // Expected writes: Formal(0)/{_}
    public fun df_mutate(reg: &mut Registry, key: u64) {
        let val = dynamic_field::borrow_mut<u64, u64>(&mut reg.id, key);
        *val = 42;
    }

    // borrow_mut returns &mut Inner aliasing Formal(0)/{_}.
    // MutBorrowField(.f) stays Formal(0)/{_}. WriteRef writes it.
    // Expected writes: Formal(0)/{_}
    public fun df_write_inner_field(reg: &mut Registry, key: u64) {
        let obj = dynamic_field::borrow_mut<u64, Inner>(&mut reg.id, key);
        obj.f = 42;
    }

    // ── dynamic_object_field ───────────────────────────────────────────

    // Expected writes: Formal(0)/{_obj}
    public fun dof_add(reg: &mut Registry, key: u64, child: Child) {
        dynamic_object_field::add(&mut reg.id, key, child);
    }

    // Expected writes: Formal(0)/{_obj}
    public fun dof_remove(reg: &mut Registry, key: u64): Child {
        dynamic_object_field::remove(&mut reg.id, key)
    }

    // borrow_mut returns &mut Child aliasing Formal(0)/{_obj}.
    // MutBorrowField(.v) stays Formal(0)/{_obj}. WriteRef writes it.
    // Expected writes: Formal(0)/{_obj}
    public fun dof_mutate(reg: &mut Registry, key: u64) {
        let child = dynamic_object_field::borrow_mut<u64, Child>(&mut reg.id, key);
        child.v = 99;
    }
}

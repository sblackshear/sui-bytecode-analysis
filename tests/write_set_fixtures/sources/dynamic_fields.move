/// Tests for dynamic field write tracking.
module test_addr::dynamic_fields {
    use sui::object;
    use sui::dynamic_field;
    use sui::tx_context::TxContext;

    public struct Registry has key {
        id: object::UID,
    }

    // Expected writes: Formal(0) (conservative — &mut passed to dynamic_field::add)
    // dynamic_field::add takes &mut UID, which is derived from Formal(0).id,
    // so the conservative call handling marks Formal(0) (or Formal(0).id) as written.
    public fun add_field(reg: &mut Registry, key: u64, value: u64) {
        dynamic_field::add(&mut reg.id, key, value);
    }

    // Expected writes: Formal(0) (conservative — &mut passed to dynamic_field::remove)
    public fun remove_field(reg: &mut Registry, key: u64): u64 {
        dynamic_field::remove(&mut reg.id, key)
    }
}

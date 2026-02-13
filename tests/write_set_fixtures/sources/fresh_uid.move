/// Tests for FreshUID tracking through object::new().
module test_addr::fresh_uid {
    use sui::object;
    use sui::dynamic_field;
    use sui::tx_context::TxContext;

    public struct Container has key {
        id: object::UID,
    }

    public struct Inner has store {
        value: u64,
    }

    // object::new() should produce a FreshUID value.
    // The UID is used as the dynamic field parent directly.
    public fun uid_direct_df(ctx: &mut TxContext) {
        let mut uid = object::new(ctx);
        dynamic_field::add(&mut uid, 42u64, 100u64);
        object::delete(uid);
    }

    // object::new() stored in a local, then used as df parent.
    // Expected: FreshUID propagates through local storage.
    public fun uid_local_then_df(ctx: &mut TxContext) {
        let mut uid = object::new(ctx);
        let key = 1u64;
        dynamic_field::add(&mut uid, key, Inner { value: 99 });
        object::delete(uid);
    }

    // Two distinct object::new() calls should not alias.
    // Each gets its own FreshUID with a different BytecodeLoc.
    public fun two_distinct_uids(ctx: &mut TxContext) {
        let mut uid1 = object::new(ctx);
        let mut uid2 = object::new(ctx);
        dynamic_field::add(&mut uid1, 1u64, 10u64);
        dynamic_field::add(&mut uid2, 2u64, 20u64);
        object::delete(uid1);
        object::delete(uid2);
    }

    // Pack UID into a struct, then use struct's id field for df ops.
    // Tests that FreshUID flows into the packed struct correctly.
    public fun pack_then_df(ctx: &mut TxContext) {
        let mut c = Container { id: object::new(ctx) };
        dynamic_field::add(&mut c.id, 7u64, 42u64);
        let Container { id } = c;
        object::delete(id);
    }

    // uid_to_inner extracts the ID from a UID.
    // FreshUID should propagate through the identity accessor.
    public fun uid_to_inner_then_df(ctx: &mut TxContext) {
        let mut uid = object::new(ctx);
        let _id = object::uid_to_inner(&uid);
        dynamic_field::add(&mut uid, 1u64, 100u64);
        object::delete(uid);
    }

    // uid_to_address extracts the address from a UID.
    // FreshUID should propagate through the identity accessor,
    // so the df key shows @UID instead of _ in the write set.
    public fun uid_to_address_as_key(parent: &mut object::UID, ctx: &mut TxContext) {
        let uid = object::new(ctx);
        let addr = object::uid_to_address(&uid);
        dynamic_field::add(parent, addr, 42u64);
        object::delete(uid);
    }
}

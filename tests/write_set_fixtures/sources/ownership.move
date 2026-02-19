/// Tests for ownership flow detection (transfer, share, freeze).
module test_addr::ownership {
    use sui::transfer;
    use sui::object;
    use sui::tx_context::TxContext;

    public struct MyObj has key, store {
        id: object::UID,
        data: u64,
    }

    // Expected writes: Formal(0)  (by-value arg passed to transfer)
    // Expected ownership_flows: Owned → {Formal(0)}
    public fun do_transfer(obj: MyObj, recipient: address) {
        transfer::transfer(obj, recipient);
    }

    // Expected writes: Formal(0)
    // Expected ownership_flows: Shared → {Formal(0)}
    public fun do_share(obj: MyObj) {
        transfer::share_object(obj);
    }

    // Expected writes: Formal(0)
    // Expected ownership_flows: Immutable → {Formal(0)}
    public fun do_freeze(obj: MyObj) {
        transfer::freeze_object(obj);
    }

    // Expected writes: CallReturn{...}  (the newly created object is passed by value)
    // Expected ownership_flows: Shared → {CallReturn{...}}
    // The created object gets a CallReturn root, then flows into share_object.
    public fun create_and_share(ctx: &mut TxContext) {
        let obj = MyObj {
            id: object::new(ctx),
            data: 0,
        };
        transfer::share_object(obj);
    }

    // Expected writes: Formal(0)
    // Expected ownership_flows: Owned → {Formal(0)}
    // public_transfer should behave the same as transfer for our purposes.
    public fun do_public_transfer(obj: MyObj, recipient: address) {
        transfer::public_transfer(obj, recipient);
    }

    public struct Wrapper has key, store {
        id: object::UID,
        obj: MyObj,
    }

    // Packed value is wrapped inside another freshly packed object, then shared.
    // Both Pack sites should produce roots; the outer one flows into Shared.
    public fun pack_and_wrap_share(ctx: &mut TxContext) {
        let inner = MyObj { id: object::new(ctx), data: 0 };
        let wrapper = Wrapper { id: object::new(ctx), obj: inner };
        transfer::share_object(wrapper);
    }

    // Conditional ownership: share on one branch, freeze on the other.
    // Expected ownership_flows:
    //   Shared → {Formal(0)} when p1
    //   Immutable → {Formal(0)} when (!p1)
    public fun conditional_ownership(obj: MyObj, flag: bool) {
        if (flag) {
            transfer::share_object(obj);
        } else {
            transfer::freeze_object(obj);
        };
    }
}

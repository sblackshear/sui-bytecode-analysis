/// Tests for option function models (destroy_some, extract, etc.).
module test_addr::options {
    use std::option;
    use sui::transfer;
    use sui::object;
    use sui::tx_context::TxContext;

    public struct MyObj has key, store {
        id: object::UID,
        inner: option::Option<InnerObj>,
    }

    public struct InnerObj has key, store {
        id: object::UID,
        value: u64,
    }

    // destroy_some(Option<E>) -> E  consumes by value.
    // Return value should alias Formal(0).inner[0].
    // Expected ownership_flows: Owned → {Formal(0).inner[0]}
    public fun destroy_some_then_transfer(obj: MyObj, recipient: address) {
        let MyObj { id, inner } = obj;
        object::delete(id);
        let inner_obj = option::destroy_some(inner);
        transfer::public_transfer(inner_obj, recipient);
    }

    // extract(&mut Option<E>) -> E  takes &mut, writes opt[0].
    // Return value should alias Formal(0).inner[0].
    // Expected ownership_flows: Owned → {Formal(0).inner[0]}
    public fun extract_then_transfer(obj: &mut MyObj, recipient: address) {
        let inner_obj = option::extract(&mut obj.inner);
        transfer::public_transfer(inner_obj, recipient);
    }
}

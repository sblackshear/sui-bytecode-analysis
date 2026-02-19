/// Unpack an owned Wrapper and return one of its fields.
/// Tests write-set and taint tracking through Unpack + return.
module test_addr::unpack_wrapper {
    use sui::object::{Self, UID};

    public struct Inner has key, store {
        id: UID,
        value: u64,
    }

    public struct Wrapper has key {
        id: UID,
        inner: Inner,
        tag: u64,
    }

    /// Unpack Wrapper, delete its UID, return the inner object.
    public fun unwrap_inner(w: Wrapper): Inner {
        let Wrapper { id, inner, tag: _ } = w;
        object::delete(id);
        inner
    }

    /// Unpack Wrapper, then unpack Inner too, delete both UIDs,
    /// return the primitive tag field.
    public fun unwrap_tag(w: Wrapper): u64 {
        let Wrapper { id, inner, tag } = w;
        object::delete(id);
        let Inner { id: inner_id, value: _ } = inner;
        object::delete(inner_id);
        tag
    }
}

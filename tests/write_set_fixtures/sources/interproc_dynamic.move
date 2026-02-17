/// Tests for interprocedural analysis with dynamic field borrow_mut.
///
/// When a caller does dynamic_field::borrow_mut with an unknown key, the alias
/// ends with Wildcard. Callee writes like `child.total_supply.value`
/// should NOT produce `p0.{_}.*.total_supply.value` — the Wildcard already
/// means "some unknown field within", so further offsets add no precision.
/// The correct result is `p0.{_}.*`.
module test_addr::interproc_dynamic {
    use sui::object::{Self, UID};
    use sui::dynamic_field;

    public struct Registry has key {
        id: UID,
    }

    public struct Supply has store {
        value: u64,
    }

    public struct Child has store {
        total_supply: Supply,
        active: bool,
    }

    // Inner function: writes to nested fields of a Child.
    fun mutate_child(child: &mut Child) {
        child.total_supply.value = 100;
        child.active = true;
    }

    // Returns a computed key that the analysis cannot track as a constant
    // or Env value — arithmetic on formals produces Unknown.
    fun compute_key(seed: u64): u64 {
        seed * 3 + 7
    }

    // Public function: borrows a dynamic child with an unknown key (from
    // compute_key, whose return value is Unknown), then delegates mutation.
    // Expected writes (interprocedural): p0.{_}.*
    // Bug would produce: p0.{_}.*.total_supply.value and p0.{_}.*.active
    public fun mutate_via_dynamic(reg: &mut Registry, seed: u64) {
        let key = compute_key(seed);
        let child = dynamic_field::borrow_mut<u64, Child>(&mut reg.id, key);
        mutate_child(child);
    }

    // Also test the known-key case to verify it still works correctly.
    // When key is known, field offsets SHOULD be appended (precise tracking).
    // Expected writes (interprocedural): p0.{p1}.total_supply.value, p0.{p1}.active
    public fun mutate_via_dynamic_known_key(reg: &mut Registry, key: u64) {
        let child = dynamic_field::borrow_mut<u64, Child>(&mut reg.id, key);
        mutate_child(child);
    }
}

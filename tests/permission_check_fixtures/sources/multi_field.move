/// Capability with two non-excluded fields. Only one is asserted.
module test_addr::multi_field {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
        tier: u64,
    }

    /// Asserts on `scope` but not `tier`. Expected: `tier` missing.
    public fun use_cap(cap: &AdminCap, expected: address) {
        assert!(cap.scope == expected);
    }

    /// Asserts on both `scope` and `tier`. Expected: clean.
    public fun use_cap_full(cap: &AdminCap, expected_scope: address, expected_tier: u64) {
        assert!(cap.scope == expected_scope);
        assert!(cap.tier == expected_tier);
    }
}

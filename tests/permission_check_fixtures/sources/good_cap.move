/// Positive cases: capability with a non-excluded field that is properly
/// read and asserted on.
module test_addr::good_cap {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
    }

    /// Reads `scope` and asserts equality. Expected: clean (no missing fields).
    public fun use_cap(cap: &AdminCap, expected: address) {
        assert!(cap.scope == expected);
    }
}

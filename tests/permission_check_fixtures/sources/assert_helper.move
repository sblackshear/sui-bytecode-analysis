/// Known false positive: the field is read and asserted, but inside a helper
/// function. The analysis is intraprocedural and drops tags at call
/// boundaries, so it cannot see the assert through the call.
module test_addr::assert_helper {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
    }

    /// Internal helper that reads `cap.scope` and asserts.
    fun check(cap: &AdminCap, expected: address) {
        assert!(cap.scope == expected);
    }

    /// Caller delegates the check to `check`. The field is effectively
    /// asserted, but the intraprocedural analysis flags `scope` as missing.
    public fun use_cap(cap: &AdminCap, expected: address) {
        check(cap, expected);
    }
}

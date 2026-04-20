/// Negative case: capability with a non-excluded field that is never read.
module test_addr::missing_read {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
    }

    /// Ignores `scope` entirely. Expected: `scope` reported missing.
    public fun use_cap(_cap: &AdminCap, _target: address) {
        // no-op
    }
}

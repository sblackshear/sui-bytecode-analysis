/// Mixed visibility: `public` + `entry` are entrypoints; `public(package)`
/// and private are not. The analysis should only flag the entrypoints.
module test_addr::visibility {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
    }

    /// Public entrypoint, missing read of `scope`. Expected: flagged.
    public fun pub_unchecked(_cap: &AdminCap) {
        // no-op
    }

    /// Public entrypoint with a proper assert. Expected: clean (still in
    /// the report — entrypoint with a perm-object param — but no missing
    /// fields).
    public fun pub_checked(cap: &AdminCap, expected: address) {
        assert!(cap.scope == expected);
    }

    /// `entry` function (non-public). Still an entrypoint. Expected: flagged.
    entry fun entry_unchecked(_cap: &AdminCap) {
        // no-op
    }

    /// `public(package)` — callable only from within the package, so not an
    /// entrypoint. Expected: NOT in the entrypoint-filtered report.
    public(package) fun friend_unchecked(_cap: &AdminCap) {
        // no-op
    }

    /// Private. Not an entrypoint. Expected: NOT in the entrypoint-filtered
    /// report. Needs a caller so the compiler doesn't strip it as dead code.
    fun private_unchecked(_cap: &AdminCap) {
        // no-op
    }

    /// Force-reference `private_unchecked` so it survives compilation.
    public(package) fun call_private(cap: &AdminCap) {
        private_unchecked(cap);
    }
}

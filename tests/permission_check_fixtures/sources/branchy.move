/// May-semantics case: one branch asserts, the other doesn't.
/// Under any-path semantics, this is clean.
module test_addr::branchy {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
    }

    /// Reads and asserts `scope` only when `flag` is true. Under may-semantics,
    /// at least one path asserts, so expected: clean.
    public fun use_cap(cap: &AdminCap, flag: bool, expected: address) {
        if (flag) {
            assert!(cap.scope == expected);
        }
    }
}

/// Trivial-positive case: capability has only `id` — no non-excluded fields,
/// so no check is required.
module test_addr::id_only {
    public struct AdminCap has key {
        id: sui::object::UID,
    }

    /// Expected: clean.
    public fun use_cap(_cap: &AdminCap) {
        // no-op
    }
}

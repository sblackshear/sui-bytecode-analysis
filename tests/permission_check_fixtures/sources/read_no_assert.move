/// Negative case: field is read but its value never flows into an assert.
module test_addr::read_no_assert {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
    }

    public struct Log has key, store {
        id: sui::object::UID,
        who: address,
    }

    /// Reads `cap.scope` but only stores it into a field. Expected:
    /// `scope` reported missing (no assert sink).
    public fun use_cap(cap: &AdminCap, log: &mut Log) {
        log.who = cap.scope;
    }
}

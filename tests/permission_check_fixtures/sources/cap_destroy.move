/// Capability destructor cases. A capability passed by value and torn apart by
/// `Unpack` is being destroyed, not used for authorization, so it is exempt
/// from the field-check rule — unless it is also used for authorization, or is
/// reconstructed rather than destroyed.
module test_addr::cap_destroy {
    public struct AdminCap has key {
        id: sui::object::UID,
        scope: address,
        secret: u64,
    }

    /// Pure destructor: unpacks the capability and discards its fields without
    /// reading any of them for authorization. Expected: clean (exempt).
    public fun destroy(cap: AdminCap) {
        let AdminCap { id, scope: _, secret: _ } = cap;
        sui::object::delete(id);
    }

    /// Uses the capability for authorization (asserts on `scope`) but never
    /// checks the important `secret` field, then destroys it. The destructor
    /// exemption must not hide the unchecked field. Expected: `secret` missing.
    public fun authorize_then_destroy(cap: AdminCap, expected: address) {
        assert!(cap.scope == expected);
        let AdminCap { id, scope: _, secret: _ } = cap;
        sui::object::delete(id);
    }

    /// Rotation: destroys the old capability (unpack + delete its UID) and mints
    /// a fresh replacement with a new UID. The *input* `old` is genuinely
    /// destroyed, so it stays exempt even though a new `AdminCap` is packed.
    /// (A true unpack-then-rebuild of the same object is impossible: the Sui
    /// verifier rejects reusing an unpacked `UID` in a `key` object.)
    /// Expected: clean.
    public fun rotate(old: AdminCap, ctx: &mut sui::tx_context::TxContext): AdminCap {
        let AdminCap { id, scope, secret } = old;
        sui::object::delete(id);
        AdminCap {
            id: sui::object::new(ctx),
            scope,
            secret,
        }
    }
}

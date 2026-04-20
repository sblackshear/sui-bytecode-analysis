/// Trivial-positive case: hot potato whose only field is `dummy_field`.
/// Since `dummy_field` is excluded, no check is required.
module test_addr::dummy_only {
    public struct Receipt {
        dummy_field: bool,
    }

    /// Produces the receipt; not a consumer, so not part of the check.
    public fun mint(): Receipt {
        Receipt { dummy_field: false }
    }

    /// Consumes the receipt. Expected: clean (no non-excluded fields).
    public fun consume(r: Receipt) {
        let Receipt { dummy_field: _ } = r;
    }
}

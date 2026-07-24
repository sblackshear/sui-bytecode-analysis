/// Hot potato with a real field that must be asserted on.
module test_addr::hot_potato_field {
    public struct Receipt {
        amount: u64,
    }

    public fun mint(amount: u64): Receipt {
        Receipt { amount }
    }

    /// Good: unpacks `amount` and asserts on it. Expected: clean.
    public fun consume_checked(r: Receipt, expected: u64) {
        let Receipt { amount } = r;
        assert!(amount == expected);
    }

    /// Bad: unpacks `amount` but discards it. Expected: `amount` missing.
    public fun consume_unchecked(r: Receipt) {
        let Receipt { amount: _ } = r;
    }

    /// Accessor that borrows the receipt (does not consume it). A borrowed hot
    /// potato is being read, not discharged, so this is not a check site.
    /// Expected: not flagged (excluded from the report).
    public fun amount(r: &Receipt): u64 {
        r.amount
    }
}

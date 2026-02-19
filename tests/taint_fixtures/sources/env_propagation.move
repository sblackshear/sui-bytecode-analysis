/// Minimal repro for env-source propagation through function calls.
///
/// The entry function `split_with_voucher` destructures a Voucher to
/// extract an amount, then passes it to `do_split_internal`.  Inside
/// the internal function the amount is forwarded through `compute()`
/// — a helper that performs arithmetic — before reaching `balance::split`.
///
/// Expected: the CoinSplit sink should carry an env dependency on
/// `Formal(0)` of `do_split_internal` (the amount parameter), which
/// ultimately traces back to the Voucher in the entry function.
///
/// Bug: `resolve_callee_trace` only propagates *known* sources from
/// the caller, so the env chain breaks at the `compute()` call
/// boundary inside the non-entry `do_split_internal`.
///
/// The `compute` function intentionally does arithmetic (`x * 2`)
/// so the return value is a computed Pack — NOT a simple Env alias.
/// A simple identity `fun compute(x): u64 { x }` would return
/// `Env(Formal(0))` and take the aliasing path in `apply_taint_summary`,
/// sidestepping the bug.
module test_addr::env_propagation {
    use sui::balance::{Self, Balance};

    /// Mimics a hot-potato price oracle voucher.
    public struct Voucher has drop {
        amount: u64,
    }

    /// Extract the amount from a voucher (simulates `get_price`).
    fun extract(v: Voucher): u64 {
        let Voucher { amount } = v;
        amount
    }

    /// Helper that performs actual computation so the return value
    /// is a computed Pack (not Env), forcing the non-Env path in
    /// `apply_taint_summary`.  The return taint should carry
    /// `env: {Formal(0): Tracked}`.
    fun compute(x: u64): u64 {
        x * 2
    }

    /// Non-entry internal function.  The `amount` parameter carries
    /// only env taint (Formal(0)).  After `compute(amount)`, the env
    /// chain should survive so that `balance::split` sees the taint.
    fun do_split_internal<T>(
        amount: u64,
        bal: &mut Balance<T>,
    ): Balance<T> {
        let computed = compute(amount);
        balance::split(bal, computed)
    }

    /// Entry point: extracts amount from Voucher, delegates to internal.
    /// The taint flow Voucher → extract → do_split_internal → balance::split
    /// should be fully tracked.
    public fun split_with_voucher<T>(
        voucher: Voucher,
        bal: &mut Balance<T>,
    ): Balance<T> {
        do_split_internal(extract(voucher), bal)
    }
}

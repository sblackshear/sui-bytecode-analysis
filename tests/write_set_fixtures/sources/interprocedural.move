/// Tests for interprocedural analysis.
///
/// These functions exercise cross-function summary application:
/// identity, mutation delegation, wrapping/unwrapping, chained calls,
/// and transfer delegation.
module test_addr::interprocedural {
    use sui::object::{Self, UID};
    use sui::transfer;
    use sui::tx_context::TxContext;

    public struct Obj has key, store {
        id: UID,
        value: u64,
    }

    public struct Wrapper has key {
        id: UID,
        inner: Obj,
    }


    // ── Identity ────────────────────────────────────────────────
    // Returns its argument unchanged.
    fun identity(obj: Obj): Obj {
        obj
    }

    // Calls identity then transfers. In interprocedural mode, the
    // transfer should trace back to Formal(0).
    // Expected ownership: Owned Obj (from p0)
    public fun transfer_identity(obj: Obj, recipient: address) {
        let o = identity(obj);
        transfer::transfer(o, recipient);
    }

    // ── Mutation ────────────────────────────────────────────────
    // Writes obj.value.
    fun set_value(obj: &mut Obj, v: u64) {
        obj.value = v;
    }

    // Calls set_value. In interprocedural mode, the write should
    // be Formal(0).value (not the conservative Formal(0)).
    // Expected writes: p0.value
    public fun call_set_value(obj: &mut Obj) {
        set_value(obj, 42);
    }

    // ── Wrapping ────────────────────────────────────────────────
    // Wraps an inner object. Creates a new UID.
    fun wrap(inner: Obj, ctx: &mut TxContext): Wrapper {
        Wrapper { id: object::new(ctx), inner }
    }

    // Calls wrap then transfers the wrapper. The inner Obj flows
    // through the wrapper's field.
    // Expected ownership: Owned Wrapper (created)
    public fun wrap_and_transfer(inner: Obj, recipient: address, ctx: &mut TxContext) {
        let w = wrap(inner, ctx);
        transfer::transfer(w, recipient);
    }

    // ── Destruction / unwrapping ────────────────────────────────
    // Unwraps a Wrapper, deleting the outer UID.
    fun unwrap(w: Wrapper): Obj {
        let Wrapper { id, inner } = w;
        object::delete(id);
        inner
    }

    // Unwraps then transfers the inner object.
    // Expected ownership: Owned Obj (from p0)
    public fun unwrap_and_transfer(w: Wrapper, recipient: address) {
        let obj = unwrap(w);
        transfer::transfer(obj, recipient);
    }

    // ── Chained calls ──────────────────────────────────────────
    // Three levels of call chain.
    fun double(x: u64): u64 { x * 2 }
    fun quadruple(x: u64): u64 { double(double(x)) }

    // Sets value to quadruple of input.
    fun set_quadruple(obj: &mut Obj, v: u64) {
        obj.value = quadruple(v);
    }

    // Expected writes: p0.value
    public fun call_chained(obj: &mut Obj) {
        set_quadruple(obj, 10);
    }

    // ── Transfer delegation ────────────────────────────────────
    // Delegates to transfer::transfer.
    fun send_obj(obj: Obj, recipient: address) {
        transfer::transfer(obj, recipient);
    }

    // Calls the delegation function.
    // Expected ownership: Owned Obj (from p0)
    public fun delegate_transfer(obj: Obj, recipient: address) {
        send_obj(obj, recipient);
    }

    // ── Sender-check guards (interprocedural) ────────────────────
    // ctx.sender() flows through the framework wrapper into
    // native_sender, which we model as returning Env(p0.sender).
    // The interprocedural analysis should substitute p0 → ctx,
    // producing a guard like (p1 == Env(ctx.sender)).

    // Assert form: assert!(ctx.sender() == admin); then write.
    // Expected: p0.value when (p1 == Env(p2.sender))
    public fun sender_guard_assert(
        obj: &mut Obj,
        admin: address,
        ctx: &mut TxContext,
    ) {
        assert!(ctx.sender() == admin);
        obj.value = 1;
    }

    // Early-return form: if (ctx.sender() != admin) { return };
    // Expected: p0.value when (!(p1 != Env(p2.sender)))
    public fun sender_guard_early_return(
        obj: &mut Obj,
        admin: address,
        ctx: &mut TxContext,
    ) {
        if (ctx.sender() != admin) { return };
        obj.value = 1;
    }
}

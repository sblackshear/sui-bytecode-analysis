/// Tests for Record tracking through Pack/Unpack operations.
///
/// When constants are packed into structs or unpacked from them, the analysis
/// should track field values in Records and propagate them through operations.
module test_addr::records {
    use sui::dynamic_field;
    use sui::object::{Self, UID};
    use sui::tx_context::TxContext;
    use sui::transfer;

    public struct Container has key {
        id: UID,
    }

    public struct MyObj has store, drop, copy {
        f: u64,
        g: u64,
    }

    public struct Nested has store, drop {
        inner: MyObj,
        x: u64,
    }

    // ── Test 1: Constant flowing into struct, later used to index dynamic field ──

    /// Pack struct with constant, use field as dynamic field key.
    /// Expected writes: Formal(0)/{7}
    public fun pack_const_to_df(container: &mut Container) {
        let obj = MyObj { f: 7, g: 2 };
        dynamic_field::add(&mut container.id, obj.f, 100u64);
    }

    /// Pack struct with multiple constants, use specific field.
    /// Expected writes: Formal(0)/{42}
    public fun pack_multi_const_to_df(container: &mut Container) {
        let obj = MyObj { f: 42, g: 99 };
        dynamic_field::add(&mut container.id, obj.f, 200u64);
    }

    // ── Test 2: Constant flowing out of struct via unpack ──

    /// Unpack struct and use extracted field as df key.
    /// Expected writes: Formal(0)/{7}
    public fun unpack_const_to_df(container: &mut Container) {
        let obj = MyObj { f: 7, g: 2 };
        let MyObj { f, g: _ } = obj;
        dynamic_field::add(&mut container.id, f, 100u64);
    }

    /// Unpack both fields and use both.
    /// Expected writes: Formal(0)/{5}, Formal(0)/{10}
    public fun unpack_both_fields_to_df(container: &mut Container) {
        let obj = MyObj { f: 5, g: 10 };
        let MyObj { f, g } = obj;
        dynamic_field::add(&mut container.id, f, 100u64);
        dynamic_field::add(&mut container.id, g, 200u64);
    }

    // ── Test 3: Pack struct, mutate field, read back ──

    /// Pack, mutate field, use mutated value as key.
    /// Expected writes: Formal(0).f, Formal(0)/{42}
    public fun pack_mutate_read(container: &mut Container) {
        let mut obj = MyObj { f: 7, g: 2 };
        obj.f = 42;
        dynamic_field::add(&mut container.id, obj.f, 100u64);
    }

    /// Pack, mutate both fields, use both.
    /// Expected writes: Formal(0).f, Formal(0).g, Formal(0)/{100}, Formal(0)/{200}
    public fun pack_mutate_both(container: &mut Container) {
        let mut obj = MyObj { f: 1, g: 2 };
        obj.f = 100;
        obj.g = 200;
        dynamic_field::add(&mut container.id, obj.f, 1u64);
        dynamic_field::add(&mut container.id, obj.g, 2u64);
    }

    // ── Test 4: Nested structs ──

    /// Pack nested struct with constant in inner, use inner field as key.
    /// Expected writes: Formal(0)/{5}
    public fun nested_struct_const(container: &mut Container) {
        let inner = MyObj { f: 5, g: 10 };
        let outer = Nested { inner, x: 1 };
        dynamic_field::add(&mut container.id, outer.inner.f, 100u64);
    }

    /// Pack nested, mutate inner field, read back.
    /// Expected writes: Formal(0).inner.f, Formal(0)/{99}
    public fun nested_mutate_inner(container: &mut Container) {
        let inner = MyObj { f: 5, g: 10 };
        let mut outer = Nested { inner, x: 1 };
        outer.inner.f = 99;
        dynamic_field::add(&mut container.id, outer.inner.f, 100u64);
    }

    // ── Test 5: Branch join - field with same value ──

    /// Branch where field `f` has same value on both paths, `g` differs.
    /// After join: f is known (7), g is unknown.
    /// Expected writes: Formal(1)/{7}
    public fun branch_same_field(flag: bool, container: &mut Container) {
        let obj = if (flag) {
            MyObj { f: 7, g: 2 }
        } else {
            MyObj { f: 7, g: 10 }
        };
        // obj.f should be 7 (same on both branches)
        dynamic_field::add(&mut container.id, obj.f, 100u64);
    }

    /// Branch where field `f` has same value, use `g` (should be unknown).
    /// Expected writes: Formal(1)/{_}
    public fun branch_same_f_use_g(flag: bool, container: &mut Container) {
        let obj = if (flag) {
            MyObj { f: 7, g: 2 }
        } else {
            MyObj { f: 7, g: 10 }
        };
        // obj.g should be unknown (different on branches)
        dynamic_field::add(&mut container.id, obj.g, 100u64);
    }

    // ── Test 6: Branch join - field with different values ──

    /// Branch where both fields have different values on each path.
    /// After join: both fields are unknown.
    /// Expected writes: Formal(1)/{_}
    public fun branch_diff_field(flag: bool, container: &mut Container) {
        let obj = if (flag) {
            MyObj { f: 5, g: 2 }
        } else {
            MyObj { f: 7, g: 10 }
        };
        // obj.f should be unknown (different on branches)
        dynamic_field::add(&mut container.id, obj.f, 100u64);
    }

    /// Branch where one path packs, other doesn't → unknown.
    /// Expected writes: Formal(1)/{_}
    public fun branch_pack_vs_unknown(flag: bool, container: &mut Container, fallback: MyObj) {
        let obj = if (flag) {
            MyObj { f: 7, g: 2 }
        } else {
            fallback
        };
        dynamic_field::add(&mut container.id, obj.f, 100u64);
    }

    // ── Test 7: Constants from immediates vs locals ──

    /// Pack with immediate constants.
    /// Expected writes: Formal(0)/{123}
    public fun pack_immediate_const(container: &mut Container) {
        let obj = MyObj { f: 123, g: 456 };
        dynamic_field::add(&mut container.id, obj.f, 1u64);
    }

    /// Pack with local variables holding constants.
    /// Expected writes: Formal(0)/{88}
    public fun pack_local_const(container: &mut Container) {
        let x: u64 = 88;
        let y: u64 = 99;
        let obj = MyObj { f: x, g: y };
        dynamic_field::add(&mut container.id, obj.f, 1u64);
    }

    // ── Test 8: Field read after pack ──

    /// Pack, immediately read field (no intermediate operations).
    /// Expected writes: Formal(0)/{77}
    public fun pack_then_read_field(container: &mut Container) {
        let obj = MyObj { f: 77, g: 88 };
        let val = obj.f;
        dynamic_field::add(&mut container.id, val, 1u64);
    }

    /// Pack, read via borrow (immutable).
    /// Expected writes: Formal(0)/{33}
    public fun pack_then_borrow_field(container: &mut Container) {
        let obj = MyObj { f: 33, g: 44 };
        let f_ref = &obj.f;
        dynamic_field::add(&mut container.id, *f_ref, 1u64);
    }

    // ── Test 9: Ownership tracking with Records ──

    /// Pack with constant, transfer object.
    /// Expected writes: (none, obj consumed)
    /// Expected Owned: Pack{B0,1}
    public fun pack_const_then_transfer(ctx: &mut TxContext) {
        let obj_inner = MyObj { f: 42, g: 10 };
        let container = Container { id: object::new(ctx) };
        transfer::transfer(container, ctx.sender());
    }

    /// Pack with constant, share object.
    /// Expected Shared: Pack{B0,1}
    public fun pack_const_then_share(ctx: &mut TxContext) {
        let obj_inner = MyObj { f: 42, g: 10 };
        let container = Container { id: object::new(ctx) };
        transfer::share_object(container);
    }

    // ── Test 10: Unknown field (parameter) ──

    /// Pack with parameter (unknown) in one field, constant in another.
    /// Expected writes: Formal(1)/{7}
    public fun pack_param_and_const(param: u64, container: &mut Container) {
        let obj = MyObj { f: 7, g: param };
        // f should be 7 (constant), g should be unknown (parameter)
        dynamic_field::add(&mut container.id, obj.f, 1u64);
    }

    /// Pack with parameter, use parameter field → unknown.
    /// Expected writes: Formal(1)/{_}
    public fun pack_param_use_param(param: u64, container: &mut Container) {
        let obj = MyObj { f: 7, g: param };
        dynamic_field::add(&mut container.id, obj.g, 1u64);
    }
}

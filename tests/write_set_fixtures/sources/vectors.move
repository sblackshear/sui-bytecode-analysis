/// Tests for vector operation tracking.
module test_addr::vectors {
    public struct Point has store, drop, copy {
        x: u64,
        y: u64,
    }

    public struct Container has store, drop, copy {
        data: Point,
        count: u64,
    }

    // ── Operations that modify the vector itself ────────────────────

    // Expected writes: Formal(0)[_]
    // (VecPushBack writes into the vector)
    public fun push(v: &mut vector<u64>, elem: u64) {
        v.push_back(elem);
    }

    // Expected writes: Formal(0)[_]
    // (VecPopBack modifies the vector)
    public fun pop(v: &mut vector<u64>): u64 {
        v.pop_back()
    }

    // Expected writes: Formal(0)[_]
    // (VecSwap writes into the vector)
    public fun swap_elems(v: &mut vector<u64>, i: u64, j: u64) {
        v.swap(i, j);
    }

    // Expected writes: Formal(0)[_]
    // (vec_mut_borrow gives &mut to element, WriteRef through it)
    public fun set_element(v: &mut vector<u64>, i: u64, val: u64) {
        *v.borrow_mut(i) = val;
    }

    // Expected writes: {} (empty — only reads)
    public fun read_element(v: &vector<u64>, i: u64): u64 {
        *v.borrow(i)
    }

    // ── Operations that modify fields within vector elements ────────

    // Borrow a vector element and write to its field.
    // Expected writes: Formal(0)[_]/*
    public fun mutate_element_field(v: &mut vector<Point>, i: u64) {
        let elem = v.borrow_mut(i);
        elem.x = 42;
    }

    // Borrow a vector element and write to a nested field.
    // Expected writes: Formal(0)[_]/*
    public fun mutate_nested_field(v: &mut vector<Container>, i: u64) {
        let elem = v.borrow_mut(i);
        elem.data.x = 100;
    }

    // Borrow a vector element and write to multiple fields.
    // Expected writes: Formal(0)[_]/*
    public fun mutate_multiple_fields(v: &mut vector<Container>, i: u64) {
        let elem = v.borrow_mut(i);
        elem.data.x = 1;
        elem.data.y = 2;
        elem.count = 3;
    }

    // Borrow a vector element, then borrow a reference to one of its fields.
    // Expected writes: Formal(0)[_]/*
    public fun mutate_field_via_ref(v: &mut vector<Container>, i: u64) {
        let elem = v.borrow_mut(i);
        let point_ref = &mut elem.data;
        point_ref.x = 10;
        point_ref.y = 20;
    }
}

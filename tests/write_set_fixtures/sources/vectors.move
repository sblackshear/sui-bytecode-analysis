/// Tests for vector operation tracking.
module test_addr::vectors {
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
}

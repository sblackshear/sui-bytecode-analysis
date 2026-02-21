module test_addr::convergence {
    public struct Node has store, drop, copy {
        left: u64,
        right: u64,
    }

    /// Traverse left children — this is the min_node_c_i pattern.
    /// Should converge without hitting the iteration limit.
    public fun traverse_left(nodes: &vector<Node>, start: u64): u64 {
        let mut idx = start;
        while (idx < nodes.length()) {
            idx = nodes[idx].left;
        };
        idx
    }
}

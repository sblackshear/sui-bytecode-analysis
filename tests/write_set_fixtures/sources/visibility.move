/// Tests for visibility-based entrypoint filtering.
///
/// `public(package)` functions should NOT appear as entrypoints in write-set
/// output, even when called by `public` or `entry` functions.
module test_addr::visibility {
    use sui::object::UID;

    public struct Widget has key {
        id: UID,
        score: u64,
    }

    // public(package) helper — should NOT be an entrypoint even though
    // it is called by the public function `increment`.
    public(package) fun bump_score(w: &mut Widget) {
        w.score = w.score + 1;
    }

    // public entrypoint that delegates to the package-visibility helper.
    // Expected writes (intraprocedural): p0  (conservative — &mut passed to call)
    public fun increment(w: &mut Widget) {
        bump_score(w);
    }

    // entry function — always an entrypoint.
    // Expected writes: p0.score
    entry fun reset(w: &mut Widget) {
        w.score = 0;
    }

    // private helper — should NOT be an entrypoint.
    fun internal_set(w: &mut Widget, v: u64) {
        w.score = v;
    }
}

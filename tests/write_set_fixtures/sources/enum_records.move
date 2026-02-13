/// Tests for Record tracking with enum variants.
///
/// When constants are packed into enum variants or unpacked from them, the
/// analysis should track variant field values in Records.
module test_addr::enum_records {
    use sui::dynamic_field;
    use sui::object::UID;

    public struct Container has key {
        id: UID,
    }

    public enum Status has store, drop, copy {
        Active { priority: u64, level: u64 },
        Pending { timeout: u64 },
        Cancelled,
    }

    public enum Result<T> has store, drop {
        Ok { value: T },
        Err { code: u64 },
    }

    // ── Test 1: Pack enum variant with constant ──

    /// Pack variant with constant, match and extract, use as key.
    /// Expected writes: Formal(0)/{10}
    public fun enum_const_to_df(container: &mut Container) {
        let status = Status::Active { priority: 10, level: 1 };
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            _ => {},
        }
    }

    /// Pack Pending variant with constant timeout.
    /// Expected writes: Formal(0)/{30}
    public fun enum_pending_const(container: &mut Container) {
        let status = Status::Pending { timeout: 30 };
        match (status) {
            Status::Pending { timeout } => {
                dynamic_field::add(&mut container.id, timeout, 100u64);
            },
            _ => {},
        }
    }

    // ── Test 2: Pack variant, mutate field, read back ──

    /// Pack variant, mutate field, extract and use.
    /// Expected writes: Formal(0).priority, Formal(0)/{99}
    public fun enum_mutate_field(container: &mut Container) {
        let mut status = Status::Active { priority: 10, level: 1 };
        match (&mut status) {
            Status::Active { priority, level: _ } => {
                *priority = 99;
            },
            _ => {},
        };
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            _ => {},
        }
    }

    // ── Test 3: Branch with same variant but different field values ──

    /// Branch where both paths create same variant, same field values.
    /// After join: priority should be known (5).
    /// Expected writes: Formal(1)/{5}
    public fun enum_branch_same_value(flag: bool, container: &mut Container) {
        let status = if (flag) {
            Status::Active { priority: 5, level: 1 }
        } else {
            Status::Active { priority: 5, level: 2 }
        };
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            _ => {},
        }
    }

    /// Branch where both paths create same variant, different priorities.
    /// After join: priority should be unknown.
    /// Expected writes: Formal(1)/{_}
    public fun enum_branch_diff_value(flag: bool, container: &mut Container) {
        let status = if (flag) {
            Status::Active { priority: 5, level: 1 }
        } else {
            Status::Active { priority: 10, level: 1 }
        };
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            _ => {},
        }
    }

    // ── Test 4: Branch with different variants ──

    /// Branch with different variants → unknown after join.
    /// Expected writes: Formal(1)/{_} (if we can even extract the field)
    public fun enum_branch_diff_variant(flag: bool, container: &mut Container) {
        let status = if (flag) {
            Status::Active { priority: 10, level: 1 }
        } else {
            Status::Pending { timeout: 30 }
        };
        // After join, status is unknown (different variants)
        // If we match on Active, the field will be unknown
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            _ => {},
        }
    }

    // ── Test 5: Generic enum ──

    /// Pack generic enum variant with constant.
    /// Expected writes: Formal(0)/{42}
    public fun generic_enum_const(container: &mut Container) {
        let result: Result<u64> = Result::Ok { value: 42 };
        match (result) {
            Result::Ok { value } => {
                dynamic_field::add(&mut container.id, value, 1u64);
            },
            _ => {},
        }
    }

    /// Pack error variant with code.
    /// Expected writes: Formal(0)/{404}
    public fun generic_enum_err(container: &mut Container) {
        let result: Result<u64> = Result::Err { code: 404 };
        match (result) {
            Result::Err { code } => {
                dynamic_field::add(&mut container.id, code, 1u64);
            },
            _ => {},
        }
    }

    // ── Test 6: Enum with no fields (unit variant) ──

    /// Cancelled variant has no fields.
    /// This tests that we handle empty Records correctly.
    public fun enum_unit_variant() {
        let _status = Status::Cancelled;
        // No dynamic field operations, just testing that empty variant works
    }

    // ── Test 7: Enum with parameters ──

    /// Pack variant with parameter (unknown) in field.
    /// Expected writes: Formal(1)/{_}
    public fun enum_param_field(param: u64, container: &mut Container) {
        let status = Status::Active { priority: param, level: 1 };
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            _ => {},
        }
    }

    /// Pack variant with constant and parameter, use constant.
    /// Expected writes: Formal(1)/{7}
    public fun enum_const_and_param(param: u64, container: &mut Container) {
        let status = Status::Active { priority: 7, level: param };
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            _ => {},
        }
    }

    // ── Test 8: Multiple match arms ──

    /// Match on different variants, use fields from each.
    /// Expected writes: Formal(1)/{10} or Formal(1)/{30} (depending on which branch)
    public fun enum_multi_match(flag: bool, container: &mut Container) {
        let status = if (flag) {
            Status::Active { priority: 10, level: 1 }
        } else {
            Status::Pending { timeout: 30 }
        };
        match (status) {
            Status::Active { priority, level: _ } => {
                dynamic_field::add(&mut container.id, priority, 100u64);
            },
            Status::Pending { timeout } => {
                dynamic_field::add(&mut container.id, timeout, 200u64);
            },
            _ => {},
        }
    }
}

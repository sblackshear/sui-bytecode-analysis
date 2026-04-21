# Permission-check false-positive triage

The intraprocedural permission-check analysis flagged ~57% of permission-taking
entrypoints on `mainnet_most_used` (25,872 of 45,318). This document triages
where those flaggings come from and proposes fixes, based on a close reading
of the Sui framework package (`0x2`), which reproduces every major pattern.

## Setup

`src/bin/perm-check-detail.rs` is an investigation-only binary that runs the
analysis over one or more corpus packages and prints per-entrypoint findings
(which fields of which permission-object parameter were never observed flowing
into an abort-gating condition). Example:

```
cargo run --release --bin perm-check-detail -- \
    --filter 0x0000000000000000000000000000000000000000000000000000000000000002 \
    --flagged-only
```

## Findings

Every category below was triaged against the Sui framework source. Each is a
false positive: the analysis flags it, but the code is correct.

### FP-1. Pure getters (no assert expected by design)

Body is `read field → return` (or `Unpack → return field`). The value
propagates to the return rather than to an abort.

- `coin::total_supply`, `supply_immut`, `supply_mut`, `treasury_into_supply`
- `kiosk::kiosk_owner_cap_for`, `purchase_cap_{item,kiosk,min_price}`,
  `has_access`
- `package::version`, `upgrade_package`, `upgrade_policy`,
  `ticket_{package,policy,digest}`, `receipt_{cap,package}`

### FP-2. Cap-as-authorization, no field ever read

The function holds `&Cap` purely as the authorization token and never reads
any field. The analysis flags every non-excluded field as "missing" even
though the code is perfectly idiomatic.

- `coin::update_name`, `update_symbol`, `update_description`,
  `update_icon_url` (their parameter is even named `_treasury`).

### FP-3. Helper-delegated assert (known limitation)

The assert is present — but inside a helper, and the analysis drops tags at
the call boundary.

- Kiosk write APIs — `lock`, `list`, `delist`, `place`, `place_and_list`,
  `list_with_purchase_cap`, `take`, `borrow_mut`, `borrow_val`, `profits_mut`
  — all call `assert!(self.has_access(cap), ENotOwner)`.
- This is the pattern already documented as
  `assert_in_callee_is_a_known_false_positive`.

### FP-4. Tag-dropping through trivial / identity built-ins

The assert is in the same function, but an intermediate built-in call wipes
the tag before the condition is evaluated.

- `package::commit_upgrade`:
  - `assert!(object::id(cap) == cap_id, EWrongUpgradeCap)` — `object::id(cap)`
    is a `Call` and clears tags.
  - `assert!(cap.package.to_address() == @0x0, ENotAuthorized)` — `to_address`
    is a `Call` and clears tags.
- Affects anywhere the code threads a cap field through `object::id`,
  `ID::to_address`, `address::to_id`, `vector::length`, etc.

### FP-5. Hot-potato data carriers

Hot potatoes (no abilities) often wrap a payload that must be *consumed*, not
asserted on. The existence of the hot potato is the proof.

- `coin_registry::finalize*` — unpack `CurrencyInitializer` and use
  `currency`, `extra_fields`, `is_otw`; that IS the function's purpose.
- `UpgradeTicket`, `UpgradeReceipt` getters (overlaps FP-1).

### FP-6. Storage fields treated as gate fields

`TreasuryCap.total_supply: Supply<T>` is state that `mint`/`burn` mutate; it
is not an authorization gate. Requiring `mint` to assert on `total_supply` is
a category error — `mint` does read it, but to feed `increase_supply`, not
to guard an abort.

### Breakdown (rough, from 81 flaggings in the `0x2` package)

- FP-3 (helper-delegated) ≈ 30–35%
- FP-2 (no read at all) ≈ 25–30%
- FP-1 (getters) ≈ 20–25%
- FP-4 / FP-5 / FP-6 make up most of the rest.

No obvious true positive was found in the framework sample.

## Proposed fixes

Ranked by expected ROI. A + B + E are cheap and should already take the flag
rate well under 10–15% without losing any true positives.

### Fix A — drop the "must be read" half of the rule

Flag only fields that were read on some path but never flowed to an
abort-gating condition on any path. Unread fields are "not used by this
function", which is not evidence of a bug.

- Eliminates FP-2 entirely and parts of FP-1 / FP-5.
- Implementation: in `analyze()`
  (`src/dataflow/analyses/permission_check.rs`), track which
  `(param_idx, field_name)` pairs ever appeared in any `reg_tags` across the
  `state_map`, and restrict `missing` to that set.

### Fix B — whitelist identity / pure calls so they preserve tags

In the `RValue::Call { .. }` arm, special-case a small list of well-known
pure functions and propagate the input register's tags to the output.

Initial list:
- `std::object::id`, `object::uid_to_inner`, `object::uid_as_inner`
- `sui::object::id_address`, `ID::to_address`, `address::to_id`
- `std::ascii::as_bytes`, `std::string::as_bytes`, `std::string::bytes`
- Integer widenings, `std::option::borrow`, `std::option::destroy_some`.

Enough to rescue `package::commit_upgrade` and similar real asserts.

### Fix C — lightweight checker-helper summaries

If a callee's body is effectively `return <formal>.<field> == <other>` (a
pure bool function over one cap field read), treat the call's return value
as carrying that field's tag. `0x2::kiosk::has_access` is the paradigmatic
case.

Cheap alternative: static whitelist for the small number of Sui-framework
helpers that follow this shape.

### Fix D — skip pure accessors

An entrypoint where every read of a cap field flows only into the `Return`
(never into a store, call, or condition) is an accessor by construction.
Largely subsumed by Fix A.

### Fix E — don't enforce the rule on hot potatoes

Hot potatoes already prove that upstream code ran (they had to be produced).
Restrict the rule to `PermissionKind::Capability`, or make hot-potato
checking opt-in.

## Recommended order

1. Fix A — one small change, biggest FP reduction, no new machinery.
2. Fix B — short hardcoded table.
3. Fix E — one-line guard.
4. Fix C — requires design (whitelist or tiny summary pass).
5. Fix D — nice-to-have; Fix A subsumes most of it.

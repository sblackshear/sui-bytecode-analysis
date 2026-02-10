# SuiNS Write-Set Experiment

## Prompt

> Could you show me the results for an arbitrary package? I want to see a pretty-printed representation of everything accessed.

We picked SuiNS (`0x00c2f85e...`), a domain name system with auctions, registries, and dynamic fields, and cross-checked the analysis output against the [source](https://github.com/MystenLabs/suins-contracts/tree/main/packages/suins/sources).

## Reproducing

```bash
# Pretty-print write-set analysis for the SuiNS package:
cargo run --release --bin dump-write-set -- \
  /Users/shb/sui-packages/packages/mainnet_most_used/0x00/c2f85e07181b90c140b15c5ce27d863f93c4d9159d2a4e7bdaeb40e286d6f5

# Run the full corpus (1000 mainnet packages, dataflow only):
cargo run --release --bin validate-corpus -- --analyses dataflow
```

## Performance (value domain vs. previous commit)

Three trials each, wall-clock time on the full 1000-package corpus:

| Variant | Trial 1 | Trial 2 | Trial 3 | Mean | User CPU |
|---|---|---|---|---|---|
| Before (no value domain) | 5.84s | 4.83s | 5.15s | **5.27s** | ~22.9s |
| After (with value domain) | 8.13s | 7.15s | 7.22s | **7.50s** | ~33.7s |

~42% wall-time slowdown, ~47% more CPU. Both versions process 93,095 functions (395,330 basic blocks) with 0 errors.

## Results: what the analysis gets right

**Field-level writes are exact.** Simple setters like `name_record::set_data` report exactly `Formal(0).data`, `suins_registration::set_expiration_timestamp_ms` reports `Formal(0).expiration_timestamp_ms`, etc.

**Dynamic field writes are correctly identified.** Functions like `suins::add_config` and `suins::authorize_app` report `Formal(1)/{_}` — the analysis correctly strips the `.id` offset from the UID borrow and adds the dynamic-field child. Keys are packed structs (not constants), so they appear as `Unknown`.

**Ownership flows are correct.** `auction::init` → `Pack Shared`, `suins::init` → `AdminCap Owned` + `SuiNS Shared`, `admin::reserve_domains` → NFT `Owned`.

**Conservative call handling works as intended.** By-value and `&mut` args trigger writes; `&AdminCap`, `&Clock`, `&SuinsRegistration` (all immutable) never appear in write sets.

**Cross-call field tracking is precise.** `auction::collect_winning_auction_fund` traces writes through call returns to specific fields like `CallReturn{B0,6,0}.current_bid`.

**Vector operations track correctly.** `admin::reserve_domains` shows `Formal(2)[_]` for the `domains` vector modified by `pop_back` in a loop.

## Results: known imprecisions

### 1. ReadRef aliasing (false positive)

`domain::parent` reports `Formal(0).labels[_]` even though it only copies `domain.labels` into a local and modifies the copy:

```move
public fun parent(domain: &Domain): Domain {
    let mut labels = domain.labels;  // deep copy
    labels.pop_back();               // modifies the COPY
    Domain { labels }
}
```

The analysis passes aliases through `ReadRef` instead of producing a fresh value. In Move, `ReadRef` is always a deep copy, so this is a false positive. Same issue in `domain::to_string`.

A regression test is in `tests/write_set_fixtures/sources/read_ref.move` with three minimal repros:
- `copy_field_then_consume(p: &Pair)` — copies `p.x`, passes copy by-value
- `copy_whole_then_consume(p: &Pair)` — copies `*p`, passes copy by-value
- `copy_then_mutate(p: &Pair)` — copies `*p`, mutates the copy's field

All three take `&Pair` (immutable), so the ideal write set is `{}`. The analysis currently reports writes to `Formal(0)` or `Formal(0).x`.

### 2. Conservative writes on Pack values passed to read-only functions

`suins::is_app_authorized`, `suins::get_config`, and `suins::registry` show writes to packed key structs (e.g., `Pack{B0,3}`) because the key is passed by-value to `df::exists_` or `df::borrow`. These are read-only functions, but the analysis treats them as unknown calls. Harmless since the writes are on fresh Pack roots, not formals.

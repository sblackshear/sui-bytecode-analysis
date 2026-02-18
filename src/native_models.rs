// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Hand-crafted summaries for native (no Move body) functions in the
//! Move standard library (`0x1`) and Sui framework (`0x2`).
//!
//! These are used as seed summaries for interprocedural write-set analysis
//! so that calls to native functions produce precise results instead of
//! falling back to conservative `CallReturn` roots.

use std::collections::BTreeMap;

use move_binary_format::normalized;
use move_core_types::account_address::AccountAddress;
use move_symbol_pool::Symbol;

use crate::access_path::{AccessPath, Offset, Root};
use crate::access_path_trie::AccessPathTrie;
use crate::call_graph::FunctionId;
use crate::dataflow::analyses::write_set::{FunctionSummary, Guard};
use crate::object_metadata::sui_addr;
use crate::value::Value;

// =============================================================================
// Helpers

fn sym(s: &str) -> Symbol {
    Symbol::from(s)
}

fn fid(addr: AccountAddress, module: &str, func: &str) -> FunctionId {
    (
        normalized::ModuleId {
            address: addr,
            name: sym(module),
        },
        sym(func),
    )
}

/// Summary with no writes.
fn ret(return_values: Vec<Value>) -> FunctionSummary {
    FunctionSummary {
        writes: AccessPathTrie::new(),
        ownership_flows: BTreeMap::new(),
        return_values,
    }
}

/// Summary with writes to `Formal(i) + offsets` for each entry.
fn write_ret(writes: &[(usize, &[Offset])], return_values: Vec<Value>) -> FunctionSummary {
    let mut trie = AccessPathTrie::new();
    for (formal_idx, offsets) in writes {
        let ap = AccessPath::new(Root::formal(*formal_idx), offsets.to_vec());
        let strong = ap.is_statically_known();
        trie.update_access_path(ap, Guard::unconditional(), strong);
    }
    FunctionSummary {
        writes: trie,
        ownership_flows: BTreeMap::new(),
        return_values,
    }
}

/// `Env(Formal(i))` — identity/alias of the i-th parameter.
fn env(i: usize) -> Value {
    Value::Env(AccessPath::new_root(Root::formal(i)))
}

/// `Env(Formal(i).field)` — ghost field alias.
fn env_field(i: usize, field: &str) -> Value {
    Value::Env(AccessPath::new(
        Root::formal(i),
        vec![Offset::field(sym(field))],
    ))
}

/// `Env(Formal(i)/[_])` — vector element alias.
fn env_vec_elem(i: usize) -> Value {
    Value::Env(AccessPath::new(
        Root::formal(i),
        vec![Offset::vector_index_unknown()],
    ))
}

/// Shorthand for `Value::Unknown`.
const UNK: Value = Value::Unknown;

// =============================================================================
// Build

/// Build the complete map of native function summaries for `0x1` and `0x2`.
pub fn build_native_summaries() -> BTreeMap<FunctionId, FunctionSummary> {
    let std = AccountAddress::from_hex_literal("0x1").unwrap();
    let sui = sui_addr();

    let vec_idx = [Offset::vector_index_unknown()];

    let mut m = BTreeMap::new();

    // ── 0x1::vector ─────────────────────────────────────────────────────
    m.insert(fid(std, "vector", "empty"), ret(vec![UNK]));
    m.insert(
        fid(std, "vector", "length"),
        ret(vec![env_field(0, "length")]),
    );
    m.insert(fid(std, "vector", "borrow"), ret(vec![env_vec_elem(0)]));
    m.insert(
        fid(std, "vector", "push_back"),
        write_ret(&[(0, &vec_idx)], vec![]),
    );
    m.insert(fid(std, "vector", "borrow_mut"), ret(vec![env_vec_elem(0)]));
    m.insert(
        fid(std, "vector", "pop_back"),
        write_ret(&[(0, &vec_idx)], vec![UNK]),
    );
    m.insert(fid(std, "vector", "destroy_empty"), ret(vec![]));
    m.insert(
        fid(std, "vector", "swap"),
        write_ret(&[(0, &vec_idx)], vec![]),
    );

    // ── 0x1::hash ───────────────────────────────────────────────────────
    m.insert(fid(std, "hash", "sha2_256"), ret(vec![UNK]));
    m.insert(fid(std, "hash", "sha3_256"), ret(vec![UNK]));

    // ── 0x1::bcs ────────────────────────────────────────────────────────
    m.insert(fid(std, "bcs", "to_bytes"), ret(vec![env(0)]));

    // ── 0x1::type_name ──────────────────────────────────────────────────
    m.insert(fid(std, "type_name", "with_defining_ids"), ret(vec![UNK]));
    m.insert(fid(std, "type_name", "with_original_ids"), ret(vec![UNK]));
    m.insert(fid(std, "type_name", "defining_id"), ret(vec![UNK]));
    m.insert(fid(std, "type_name", "original_id"), ret(vec![UNK]));

    // ── 0x1::string (internal helpers) ──────────────────────────────────
    m.insert(fid(std, "string", "internal_check_utf8"), ret(vec![UNK]));
    m.insert(
        fid(std, "string", "internal_is_char_boundary"),
        ret(vec![UNK]),
    );
    m.insert(fid(std, "string", "internal_sub_string"), ret(vec![UNK]));
    m.insert(fid(std, "string", "internal_index_of"), ret(vec![UNK]));

    // ── 0x1::debug ──────────────────────────────────────────────────────
    m.insert(fid(std, "debug", "print"), ret(vec![]));
    m.insert(fid(std, "debug", "print_stack_trace"), ret(vec![]));

    // ── 0x1::unit_test ──────────────────────────────────────────────────
    m.insert(fid(std, "unit_test", "poison"), ret(vec![]));
    m.insert(fid(std, "unit_test", "destroy"), ret(vec![]));

    // ── 0x2::address ────────────────────────────────────────────────────
    m.insert(fid(sui, "address", "to_u256"), ret(vec![env(0)]));
    m.insert(fid(sui, "address", "from_u256"), ret(vec![env(0)]));
    m.insert(fid(sui, "address", "from_bytes"), ret(vec![env(0)]));

    // ── 0x2::object (natives NOT handled by handle_object_call) ─────────
    m.insert(
        fid(sui, "object", "borrow_uid"),
        ret(vec![env_field(0, "id")]),
    );
    m.insert(fid(sui, "object", "delete_impl"), ret(vec![]));
    m.insert(fid(sui, "object", "record_new_uid"), ret(vec![]));

    // ── 0x2::dynamic_field (low-level child object natives) ─────────────
    m.insert(fid(sui, "dynamic_field", "add_child_object"), ret(vec![]));
    m.insert(
        fid(sui, "dynamic_field", "borrow_child_object"),
        ret(vec![UNK]),
    );
    m.insert(
        fid(sui, "dynamic_field", "borrow_child_object_mut"),
        ret(vec![UNK]),
    );
    m.insert(
        fid(sui, "dynamic_field", "remove_child_object"),
        ret(vec![UNK]),
    );
    m.insert(
        fid(sui, "dynamic_field", "has_child_object_with_ty"),
        ret(vec![UNK]),
    );
    m.insert(
        fid(sui, "dynamic_field", "has_child_object"),
        ret(vec![UNK]),
    );
    m.insert(
        fid(sui, "dynamic_field", "hash_type_and_key"),
        ret(vec![UNK]),
    );

    // ── 0x2::transfer (internal impls) ──────────────────────────────────
    m.insert(fid(sui, "transfer", "transfer_impl"), ret(vec![]));
    m.insert(fid(sui, "transfer", "party_transfer_impl"), ret(vec![]));
    m.insert(fid(sui, "transfer", "share_object_impl"), ret(vec![]));
    m.insert(fid(sui, "transfer", "freeze_object_impl"), ret(vec![]));
    m.insert(fid(sui, "transfer", "receive_impl"), ret(vec![UNK]));

    // ── 0x2::tx_context ─────────────────────────────────────────────────
    // Public wrappers take &TxContext (Formal(0)), so ghost-field reads
    // survive substitution during interprocedural analysis. The zero-arg
    // native_* intrinsics are demoted to UNK.
    m.insert(
        fid(sui, "tx_context", "sender"),
        ret(vec![env_field(0, "sender")]),
    );
    m.insert(
        fid(sui, "tx_context", "epoch"),
        ret(vec![env_field(0, "epoch")]),
    );
    m.insert(
        fid(sui, "tx_context", "epoch_timestamp_ms"),
        ret(vec![env_field(0, "epoch_timestamp_ms")]),
    );
    m.insert(
        fid(sui, "tx_context", "reference_gas_price"),
        ret(vec![env_field(0, "rgp")]),
    );
    m.insert(
        fid(sui, "tx_context", "gas_price"),
        ret(vec![env_field(0, "gas_price")]),
    );
    m.insert(
        fid(sui, "tx_context", "gas_budget"),
        ret(vec![env_field(0, "gas_budget")]),
    );
    m.insert(
        fid(sui, "tx_context", "sponsor"),
        ret(vec![env_field(0, "sponsor")]),
    );
    // Zero-arg native intrinsics (demoted to UNK)
    m.insert(fid(sui, "tx_context", "native_sender"), ret(vec![UNK]));
    m.insert(fid(sui, "tx_context", "native_epoch"), ret(vec![UNK]));
    m.insert(
        fid(sui, "tx_context", "native_epoch_timestamp_ms"),
        ret(vec![UNK]),
    );
    m.insert(fid(sui, "tx_context", "native_rgp"), ret(vec![UNK]));
    m.insert(fid(sui, "tx_context", "native_gas_price"), ret(vec![UNK]));
    m.insert(fid(sui, "tx_context", "native_gas_budget"), ret(vec![UNK]));
    m.insert(fid(sui, "tx_context", "native_sponsor"), ret(vec![UNK]));
    // Other tx_context natives (unchanged)
    m.insert(fid(sui, "tx_context", "fresh_id"), ret(vec![UNK]));
    m.insert(fid(sui, "tx_context", "native_ids_created"), ret(vec![UNK]));
    m.insert(fid(sui, "tx_context", "last_created_id"), ret(vec![UNK]));
    m.insert(fid(sui, "tx_context", "replace"), ret(vec![]));
    m.insert(fid(sui, "tx_context", "derive_id"), ret(vec![UNK]));

    // ── 0x2::event ──────────────────────────────────────────────────────
    m.insert(fid(sui, "event", "emit"), ret(vec![]));
    m.insert(fid(sui, "event", "emit_authenticated_impl"), ret(vec![]));
    m.insert(fid(sui, "event", "num_events"), ret(vec![UNK]));
    m.insert(fid(sui, "event", "events_by_type"), ret(vec![UNK]));

    // ── 0x2::hash (crypto) ──────────────────────────────────────────────
    m.insert(fid(sui, "hash", "blake2b256"), ret(vec![UNK]));
    m.insert(fid(sui, "hash", "keccak256"), ret(vec![UNK]));

    // ── 0x2::ed25519 ────────────────────────────────────────────────────
    m.insert(fid(sui, "ed25519", "ed25519_verify"), ret(vec![UNK]));

    // ── 0x2::ecdsa_k1 ──────────────────────────────────────────────────
    m.insert(fid(sui, "ecdsa_k1", "secp256k1_ecrecover"), ret(vec![UNK]));
    m.insert(fid(sui, "ecdsa_k1", "secp256k1_verify"), ret(vec![UNK]));
    m.insert(fid(sui, "ecdsa_k1", "decompress_pubkey"), ret(vec![UNK]));
    m.insert(fid(sui, "ecdsa_k1", "secp256k1_sign"), ret(vec![UNK]));
    m.insert(
        fid(sui, "ecdsa_k1", "secp256k1_keypair_from_seed"),
        ret(vec![UNK]),
    );

    // ── 0x2::ecdsa_r1 ──────────────────────────────────────────────────
    m.insert(fid(sui, "ecdsa_r1", "secp256r1_ecrecover"), ret(vec![UNK]));
    m.insert(fid(sui, "ecdsa_r1", "secp256r1_verify"), ret(vec![UNK]));

    // ── 0x2::bls12381 ──────────────────────────────────────────────────
    m.insert(
        fid(sui, "bls12381", "bls12381_min_sig_verify"),
        ret(vec![UNK]),
    );
    m.insert(
        fid(sui, "bls12381", "bls12381_min_pk_verify"),
        ret(vec![UNK]),
    );

    // ── 0x2::hmac ───────────────────────────────────────────────────────
    m.insert(fid(sui, "hmac", "hmac_sha3_256"), ret(vec![UNK]));

    // ── 0x2::ecvrf ──────────────────────────────────────────────────────
    m.insert(fid(sui, "ecvrf", "ecvrf_verify"), ret(vec![UNK]));

    // ── 0x2::group_ops (internal helpers) ───────────────────────────────
    for name in [
        "internal_validate",
        "internal_add",
        "internal_sub",
        "internal_mul",
        "internal_div",
        "internal_hash_to",
        "internal_multi_scalar_mul",
        "internal_pairing",
        "internal_convert",
        "internal_sum",
    ] {
        m.insert(fid(sui, "group_ops", name), ret(vec![UNK]));
    }

    // ── 0x2::poseidon ───────────────────────────────────────────────────
    m.insert(
        fid(sui, "poseidon", "poseidon_bn254_internal"),
        ret(vec![UNK]),
    );

    // ── 0x2::vdf ────────────────────────────────────────────────────────
    m.insert(fid(sui, "vdf", "hash_to_input_internal"), ret(vec![UNK]));
    m.insert(fid(sui, "vdf", "vdf_verify_internal"), ret(vec![UNK]));

    // ── 0x2::groth16 ───────────────────────────────────────────────────
    m.insert(
        fid(sui, "groth16", "prepare_verifying_key_internal"),
        ret(vec![UNK, UNK, UNK, UNK]),
    );
    m.insert(
        fid(sui, "groth16", "verify_groth16_proof_internal"),
        ret(vec![UNK]),
    );

    // ── 0x2::zklogin_verified_id ────────────────────────────────────────
    m.insert(
        fid(sui, "zklogin_verified_id", "check_zklogin_id_internal"),
        ret(vec![UNK]),
    );

    // ── 0x2::zklogin_verified_issuer ────────────────────────────────────
    m.insert(
        fid(
            sui,
            "zklogin_verified_issuer",
            "check_zklogin_issuer_internal",
        ),
        ret(vec![UNK]),
    );

    // ── 0x2::nitro_attestation ──────────────────────────────────────────
    m.insert(
        fid(sui, "nitro_attestation", "load_nitro_attestation_internal"),
        ret(vec![UNK]),
    );

    // ── 0x2::funds_accumulator ──────────────────────────────────────────
    m.insert(
        fid(sui, "funds_accumulator", "add_to_accumulator_address"),
        write_ret(&[(0, &[Offset::field(sym("balance"))])], vec![]),
    );
    m.insert(
        fid(
            sui,
            "funds_accumulator",
            "withdraw_from_accumulator_address",
        ),
        ret(vec![env_field(0, "balance")]),
    );

    // ── 0x2::random ─────────────────────────────────────────────────────
    m.insert(
        fid(sui, "random", "generate_rand_seed_for_testing"),
        ret(vec![UNK]),
    );

    // ── 0x2::config ─────────────────────────────────────────────────────
    m.insert(fid(sui, "config", "read_setting_impl"), ret(vec![UNK]));

    // ── 0x2::accumulator_settlement ─────────────────────────────────────
    m.insert(
        fid(
            sui,
            "accumulator_settlement",
            "record_settlement_sui_conservation",
        ),
        ret(vec![]),
    );

    // ── 0x2::types ──────────────────────────────────────────────────────
    m.insert(fid(sui, "types", "create_one_time_witness"), ret(vec![UNK]));
    m.insert(fid(sui, "types", "is_one_time_witness"), ret(vec![UNK]));

    // ── 0x2::protocol_config ──────────────────────────────────────────────
    m.insert(
        fid(sui, "protocol_config", "is_feature_enabled"),
        ret(vec![UNK]),
    );

    // ── 0x2::test_scenario (test-only) ──────────────────────────────────
    for name in [
        "was_taken_shared",
        "allocate_receiving_ticket_for_object",
        "end_transaction",
        "take_from_address_by_id",
        "take_immutable_by_id",
        "take_shared_by_id",
        "was_taken_from_address",
        "was_taken_immutable",
        "most_recent_id_for_address",
        "most_recent_id_shared",
        "most_recent_immutable_id",
        "ids_for_address",
    ] {
        m.insert(fid(sui, "test_scenario", name), ret(vec![UNK]));
    }
    m.insert(
        fid(
            sui,
            "test_scenario",
            "deallocate_receiving_ticket_for_object",
        ),
        ret(vec![]),
    );

    m
}

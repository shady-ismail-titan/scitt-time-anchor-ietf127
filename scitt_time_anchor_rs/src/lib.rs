#![forbid(unsafe_code)]

pub mod bitcoin;
pub mod cbor;
pub mod engine;
pub mod json_min;
pub mod ots;
pub mod sha256;
pub mod verifier;
pub mod wasm_api;

#[cfg(test)]
mod tests {
    use super::bitcoin::{block_work_from_target, set_compact_exact, U256};
    use super::ots::{
        batch_merkle_root, decode_varuint_js_toint32, decode_varuint_py_unbounded, read_varuint,
    };
    use super::sha256::{decode_hex, hex_lower, sha256};

    #[test]
    fn test_appendix_d1_d2_merkle_root() {
        let specs = [
            (
                "draft-fassbender-scitt-time-anchor-03 vector 1",
                "a183f624efbbda7d6208b9b5a6f9b0c2c95d90382eb209c44a1131954071f30b",
                "14ed82e243f4aff3f1794e6754bfae3b",
                "aafc3638a4795c8553b974d36c66aee2a7268ede5535a015fbcc73d01a3b8d52",
            ),
            (
                "draft-fassbender-scitt-time-anchor-03 vector 2",
                "0df073a986e5e5141c96ec32303b8552ded255e4404d0aff996936a846b48cff",
                "b0de8a5526115745c2801d65397db556",
                "7306ab5d2290e681f11699730c07e11a6b7b0b4babe30349f3c74d37ba100728",
            ),
            (
                "draft-fassbender-scitt-time-anchor-03 vector 3",
                "d82bf84f17057c0e3d7aa6f249dfc2e80a877b910ce4ce14dc40e653fd5be40b",
                "f6518213abf9ba8a92c3cb3bcdb82355",
                "d051a6258f904499056f475bfb69eea50a5018bf58144d25121bf5de22fab9dc",
            ),
            (
                "draft-fassbender-scitt-time-anchor-03 vector 4",
                "94a86d117047f2af9a2f5635d0c530cc85fc23d20f5d4b42926b94abee7a06ec",
                "2fb8ccfdfb881b481695a37deeced8e6",
                "8864a03154f5dae2ca5f77aab02ad7fa4ab56129dd1fbe2e2eb2615a5208413d",
            ),
        ];

        let mut leaves = [[0u8; 32]; 4];
        for (i, (art, exp_hash, nonce_hex, exp_leaf)) in specs.iter().enumerate() {
            let h = sha256(art.as_bytes());
            assert_eq!(hex_lower(&h), *exp_hash);
            let nonce = decode_hex(nonce_hex).unwrap();
            let mut combined = Vec::with_capacity(48);
            combined.extend_from_slice(&h);
            combined.extend_from_slice(&nonce);
            let leaf = sha256(&combined);
            assert_eq!(hex_lower(&leaf), *exp_leaf);
            leaves[i] = leaf;
        }

        let root = batch_merkle_root(&leaves).unwrap();
        assert_eq!(
            hex_lower(&root),
            "b4d19ae256a6c3bceb27d1a31fbb3dd3e4574616ebe99a367d6ad7224b7e0749"
        );
    }

    #[test]
    fn test_leb128_split_brain_80f0b380800a() {
        let exploit = decode_hex("80f0b380800a").unwrap();
        let (h_js, end_js) = decode_varuint_js_toint32(&exploit, 0).unwrap();
        let (h_py, end_py) = decode_varuint_py_unbounded(&exploit, 0).unwrap();
        assert_eq!(end_js, 6);
        assert_eq!(end_py, 6);
        assert_eq!(h_js, 850_000);
        assert_eq!(h_py, 343_598_233_600);
        assert!(read_varuint(&exploit, 0, true).is_none());
        let overlong = decode_hex("e88700").unwrap();
        assert!(read_varuint(&overlong, 0, true).is_none());
        let canonical = decode_hex("d0f033").unwrap();
        assert_eq!(read_varuint(&canonical, 0, true), Some((850_000, 3)));
    }

    #[test]
    fn test_set_compact_sign_bit_and_work() {
        assert!(set_compact_exact(0x1dfb_ffff).is_none());
        let tgt_gen = set_compact_exact(0x1d00_ffff).unwrap();
        let w_gen = block_work_from_target(tgt_gen);
        assert_eq!(w_gen, U256::from_u64(0x1_0001_0001));
        let tgt_reg = set_compact_exact(0x207f_ffff).unwrap();
        let w_reg = block_work_from_target(tgt_reg);
        assert_eq!(w_reg, U256::from_u64(2));
    }

    #[test]
    fn test_iterative_max_depth_no_stack_overflow() {
        use super::ots::{
            ots_deserialize, VerifierMode, BITCOIN_ATTESTATION_TAG, DRAFT08_MAX_OPS_PER_BRANCH,
            OP_SHA256, OTS_MAGIC, TAG_ATTESTATION,
        };
        let mut raw = Vec::with_capacity(4800);
        raw.extend_from_slice(OTS_MAGIC);
        raw.push(0x01); // version 1
        raw.push(OP_SHA256);
        raw.extend_from_slice(&[0xaa; 32]);
        raw.resize(raw.len() + DRAFT08_MAX_OPS_PER_BRANCH, OP_SHA256);
        raw.push(TAG_ATTESTATION);
        raw.extend_from_slice(&BITCOIN_ATTESTATION_TAG);
        raw.extend_from_slice(&[0x03, 0xd0, 0xf0, 0x33]); // varbytes(d0f033 => 850000)

        let parsed =
            ots_deserialize(&raw, VerifierMode::Draft08).expect("4096-op proof must parse");
        assert_eq!(parsed.branches.len(), 1);
        assert_eq!(parsed.branches[0].ops.len(), DRAFT08_MAX_OPS_PER_BRANCH);

        // Exceeding 4608 depth (5000 unary ops) returns None cleanly with O(1) call stack
        let mut deep = Vec::with_capacity(5100);
        deep.extend_from_slice(OTS_MAGIC);
        deep.push(0x01);
        deep.push(OP_SHA256);
        deep.extend_from_slice(&[0xaa; 32]);
        deep.resize(deep.len() + 5000, OP_SHA256);
        deep.push(TAG_ATTESTATION);
        deep.extend_from_slice(&BITCOIN_ATTESTATION_TAG);
        deep.extend_from_slice(&[0x03, 0xd0, 0xf0, 0x33]);
        assert!(ots_deserialize(&deep, VerifierMode::Draft08).is_none());
    }

    #[test]
    fn test_compact_roundtrip_and_json_determinism() {
        use super::bitcoin::{
            calculate_next_work_required, mainnet_pow_limit, target_to_compact_exact,
        };
        use super::json_min::{parse_json_object, MAX_JSON_DEPTH};

        for nb in [0x1d00_ffffu32, 0x1702_1a42u32, 0x1816_86f5u32, 0x207f_ffffu32] {
            let tgt = set_compact_exact(nb).unwrap();
            assert_eq!(target_to_compact_exact(tgt), nb);
        }
        let next_nb = calculate_next_work_required(
            mainnet_pow_limit(),
            1_000_000,
            1_000_000 + 1_209_600,
            mainnet_pow_limit(),
        );
        assert_eq!(next_nb, 0x1d00_ffff);

        // Duplicate JSON keys rejected cleanly
        assert!(parse_json_object("{\"a\":1,\"a\":2}").is_none());
        // Over-i64 integer rejected cleanly
        assert!(parse_json_object("{\"big\":9223372036854775808}").is_none());
        // Multi-byte UTF-8 and valid surrogate pair decoded without mangling
        let m = parse_json_object("{\"id\":\"ok-✓-\\uD83D\\uDE00\"}").unwrap();
        assert_eq!(m.get("id").and_then(|v| v.as_str()), Some("ok-✓-😀"));
        // Lone surrogate rejected
        assert!(parse_json_object("{\"id\":\"\\uD800\"}").is_none());
        // Depth > MAX_JSON_DEPTH rejected cleanly
        let deep_json = format!(
            "{}1{}",
            "{\"a\":".repeat(MAX_JSON_DEPTH + 1),
            "}".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(parse_json_object(&deep_json).is_none());
        // DIV-1: RFC 8259 rejects form-feed (0x0c) as JSON whitespace
        assert!(parse_json_object("{\x0c\"id\":\"x\"}").is_none());
    }

    #[test]
    fn test_v3_security_and_parity_invariants() {
        use super::bitcoin::{
            ChainBuildOptions, ValidatedHeaderChain, BITCOIN_MAINNET_GENESIS_HEX, U256,
        };
        use super::cbor::{
            compute_scitt_ots_tbs_bytes, decode_cbor, encode_cbor_bytes, encode_cbor_text,
            extract_embedded_receipts, parse_cose_sign1_statement, parse_proof_bundle_cbor,
        };
        use super::engine::evaluate_line;
        use super::json_min::parse_json_object;
        use super::ots::{
            ots_deserialize_dag, VerifierMode, BITCOIN_ATTESTATION_TAG, DRAFT08_MAX_TOTAL_OPS,
            HARDENED_MAX_RUNNING_BYTES, OP_SHA256, OTS_MAGIC, STRICT_MAX_TOTAL_OPS,
            TAG_ATTESTATION, TAG_BRANCH,
        };
        use super::sha256::decode_base64;
        use std::collections::BTreeMap;

        // DIV-2: Base64 rejects form-feed, mid-stream padding, and RFC 4648 §3.5 non-zero trailing bits
        assert!(decode_base64("AA==\x0c").is_none());
        assert!(decode_base64("AA==AA==").is_none());
        assert!(decode_base64("AB==").is_none());
        assert!(decode_base64("AAB=").is_none());
        assert_eq!(decode_base64("AA=="), Some(vec![0u8]));

        // DIV-6: Semantic duplicate CBOR map key {0x01: 1, 0x18 0x01: 2} rejected in BOTH modes
        let sem_dup = [0xa2, 0x01, 0x01, 0x18, 0x01, 0x02];
        assert!(decode_cbor(&sem_dup, false).is_none());
        assert!(decode_cbor(&sem_dup, true).is_none());

        // SEC-2: COSE_Sign1 with protected_hdr = b"\xa0" rejected in strict, accepted in draft08
        let mut cose_a0 = vec![0xd2, 0x84];
        cose_a0.extend_from_slice(&encode_cbor_bytes(&[0xa0])); // protected = b"\xa0"
        cose_a0.push(0xa0); // unprotected = {}
        cose_a0.extend_from_slice(&encode_cbor_bytes(b"msg"));
        cose_a0.extend_from_slice(&encode_cbor_bytes(&[0x55; 64]));
        assert!(parse_cose_sign1_statement(&cose_a0, false).is_some());
        assert!(parse_cose_sign1_statement(&cose_a0, true).is_none());

        // DIV-7: Unprotected header with both 394 and "scitt_receipt": 394 wins in draft08, rejected in strict
        let mut cose_both = vec![0xd2, 0x84];
        cose_both.extend_from_slice(&encode_cbor_bytes(&[])); // canonical empty protected
        cose_both.push(0xa2); // map(2): key "scitt_receipt" first, then 394
        cose_both.extend_from_slice(&encode_cbor_text("scitt_receipt"));
        cose_both.extend_from_slice(&encode_cbor_bytes(b"legacy-rcpt"));
        cose_both.extend_from_slice(&[0x19, 0x01, 0x8a]); // uint 394
        cose_both.extend_from_slice(&encode_cbor_bytes(b"rfc9942-rcpt"));
        cose_both.extend_from_slice(&encode_cbor_bytes(b"payload"));
        cose_both.extend_from_slice(&encode_cbor_bytes(&[0x55; 64]));
        let stmt_both = parse_cose_sign1_statement(&cose_both, false).unwrap();
        assert_eq!(
            extract_embedded_receipts(&stmt_both, false),
            Some(vec![b"rfc9942-rcpt".to_vec()])
        );
        assert!(extract_embedded_receipts(&stmt_both, true).is_none());
        assert!(compute_scitt_ots_tbs_bytes(&stmt_both, None, None, false, true).is_none());

        // SEC-3: CBOR ProofBundle integer key 4 validated as Text
        let mut pb_bad_k4 = vec![0xa3, 0x01];
        pb_bad_k4.extend_from_slice(&encode_cbor_bytes(b"ots"));
        pb_bad_k4.push(0x02);
        pb_bad_k4.extend_from_slice(&encode_cbor_bytes(&[0x11; 32]));
        pb_bad_k4.extend_from_slice(&[0x04, 0x18, 0x2a]); // key 4 => uint 42 (invalid!)
        assert!(parse_proof_bundle_cbor(&pb_bad_k4, true).is_none());
        assert!(parse_proof_bundle_cbor(&pb_bad_k4, false).is_none());

        // SEC-4: Forged height-0 header on Bitcoin Mainnet rejected
        let mut hdr_map = BTreeMap::new();
        hdr_map.insert(0u64, vec![0u8; 80]);
        assert!(ValidatedHeaderChain::build_with_options(
            hdr_map,
            ChainBuildOptions {
                ledger_id: BITCOIN_MAINNET_GENESIS_HEX.to_string(),
                verify_pow_and_links: true,
                allow_sparse_checkpoints: false,
                enforce_retarget_4x_bound: false,
                enforce_consensus_targets: false,
                min_chainwork: U256::ZERO,
            }
        )
        .is_none());

        // SEC-5: 50KB non-ASCII UTF-8 string parses linearly
        let big_utf8 = format!("{{\"id\":\"{}\"}}", "é".repeat(25_000));
        let parsed_utf8 = parse_json_object(&big_utf8).unwrap();
        assert_eq!(
            parsed_utf8.get("id").and_then(|v| v.as_str()).map(|s| s.len()),
            Some(50_000)
        );

        // SEC-6: 4,090 shared SHA256 + 256 branches evaluates in O(4,346) ops & total-op caps enforced
        let mut amp = Vec::with_capacity(9000);
        amp.extend_from_slice(OTS_MAGIC);
        amp.extend_from_slice(&[0x01, OP_SHA256]);
        amp.extend_from_slice(&[0xab; 32]);
        amp.resize(amp.len() + 4090, OP_SHA256);
        for i in 0..256 {
            if i < 255 {
                amp.push(TAG_BRANCH);
            }
            amp.push(OP_SHA256);
            amp.push(TAG_ATTESTATION);
            amp.extend_from_slice(&BITCOIN_ATTESTATION_TAG);
            amp.extend_from_slice(&[0x03, 0xd0, 0xf0, 0x33]);
        }
        let dag = ots_deserialize_dag(&amp, VerifierMode::Draft08).unwrap();
        assert_eq!(dag.nodes.len(), 4090 + 256);
        assert_eq!(dag.branches.len(), 256);
        let digests = dag.eval_branch_digests(&[0xab; 32], HARDENED_MAX_RUNNING_BYTES);
        assert_eq!(digests.len(), 256);
        assert!(digests.iter().all(|d| d.is_some()));

        // Exceeding STRICT_MAX_TOTAL_OPS (1024) with 16 branches * 70 ops = 1120 ops rejected in strict
        let mut over_strict = Vec::new();
        over_strict.extend_from_slice(OTS_MAGIC);
        over_strict.extend_from_slice(&[0x01, OP_SHA256]);
        over_strict.extend_from_slice(&[0xcd; 32]);
        for i in 0..16 {
            if i < 15 {
                over_strict.push(TAG_BRANCH);
            }
            over_strict.resize(over_strict.len() + 70, OP_SHA256);
            over_strict.push(TAG_ATTESTATION);
            over_strict.extend_from_slice(&BITCOIN_ATTESTATION_TAG);
            over_strict.extend_from_slice(&[0x03, 0xd0, 0xf0, 0x33]);
        }
        let over_strict_dag = ots_deserialize_dag(&over_strict, VerifierMode::Draft08).unwrap();
        assert_eq!(over_strict_dag.nodes.len(), 16 * 70);
        assert!(over_strict_dag.nodes.len() > STRICT_MAX_TOTAL_OPS);
        assert!(over_strict_dag.nodes.len() <= DRAFT08_MAX_TOTAL_OPS);
        assert!(ots_deserialize_dag(&over_strict, VerifierMode::Strict).is_none());

        // DIV-3 & DIV-4: Non-canonical height keys and non-string min_chainwork_hex rejected
        use super::engine::build_chain_from_json_obj;
        let bad_h_obj = parse_json_object("{\"headers_hex\":{\"+1\":\"00\"}}").unwrap();
        assert!(build_chain_from_json_obj(&bad_h_obj, VerifierMode::Draft08).is_none());
        let bad_lz_obj = parse_json_object("{\"headers_hex\":{\"01\":\"00\"}}").unwrap();
        assert!(build_chain_from_json_obj(&bad_lz_obj, VerifierMode::Draft08).is_none());
        let bad_cw_obj =
            parse_json_object("{\"headers_hex\":{},\"min_chainwork_hex\":999}").unwrap();
        assert!(build_chain_from_json_obj(&bad_cw_obj, VerifierMode::Strict).is_none());
        let bad_h_resp = evaluate_line(
            "{\"id\":\"H\",\"artifact_b64\":\"AA==\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\",\"candidate_store\":{\"source\":\"validated_node\",\"headers_hex\":{\"+1\":\"00\"}}}",
            VerifierMode::Draft08,
        );
        assert!(bad_h_resp.contains("\"outcome\": \"invalid\""));
    }

    #[test]
    fn test_v3_nuclear_audit_regressions() {
        use super::cbor::{
            compute_scitt_ots_tbs_bytes, encode_cbor_bytes, parse_cose_sign1_statement,
        };
        use super::engine::evaluate_line;
        use super::json_min::escape_json_str;
        use super::ots::VerifierMode;
        use super::wasm_api::{
            wasm_evaluate_jsonl, wasm_output_len, wasm_output_ptr, wasm_prepare_input,
        };

        // P0-04: Present-but-malformed RFC 9942 header 394 must fail closed even when require_receipt=false
        let mut bad394_cose = vec![0xd2, 0x84];
        bad394_cose.extend_from_slice(&encode_cbor_bytes(&[0xa1, 0x01, 0x26]));
        // unprotected header: { 394: "corrupted_not_bytes" }
        bad394_cose.extend_from_slice(&[0xa1, 0x19, 0x01, 0x8a, 0x63, b'b', b'a', b'd']);
        bad394_cose.extend_from_slice(&encode_cbor_bytes(b"payload"));
        bad394_cose.extend_from_slice(&encode_cbor_bytes(&[0xaa; 64]));
        let stmt_bad394 = parse_cose_sign1_statement(&bad394_cose, false).unwrap();
        assert!(compute_scitt_ots_tbs_bytes(&stmt_bad394, None, None, false, false).is_none());
        assert!(compute_scitt_ots_tbs_bytes(&stmt_bad394, None, None, false, true).is_none());

        // P0-04b: Empty array header 394: { 394: [] } also fails closed when require_receipt=false
        let mut empty394_cose = vec![0xd2, 0x84];
        empty394_cose.extend_from_slice(&encode_cbor_bytes(&[0xa1, 0x01, 0x26]));
        empty394_cose.extend_from_slice(&[0xa1, 0x19, 0x01, 0x8a, 0x80]);
        empty394_cose.extend_from_slice(&encode_cbor_bytes(b"payload"));
        empty394_cose.extend_from_slice(&encode_cbor_bytes(&[0xaa; 64]));
        let stmt_empty394 = parse_cose_sign1_statement(&empty394_cose, false).unwrap();
        assert!(compute_scitt_ots_tbs_bytes(&stmt_empty394, None, None, false, false).is_none());

        // P0-05: JSON string escaping parity (\b, \f, UTF-8)
        assert_eq!(escape_json_str("café\x08\x0c"), "\"café\\b\\f\"");

        // P1-01: Fail-closed schema validation for mode, input_mode, min_confirmations, source, proof_bundle_cbor_b64
        for bad_line in [
            "{\"id\":\"m1\",\"mode\":123,\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}",
            "{\"id\":\"im1\",\"input_mode\":\"cose_sign2\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}",
            "{\"id\":\"mc1\",\"min_confirmations\":-1,\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}",
            "{\"id\":\"pb1\",\"proof_bundle_cbor_b64\":123,\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}",
            "{\"id\":\"src1\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\",\"candidate_store\":{\"source\":\"bogus\",\"headers_hex\":{}}}",
        ] {
            let out = evaluate_line(bad_line, VerifierMode::Strict);
            assert!(out.contains("\"outcome\": \"invalid\""), "expected invalid: {out}");
            assert!(out.contains("\"step\": 0"), "expected step 0: {out}");
        }

        // P0-02 & P2-01: WASM ABI rejects invalid default_mode_id and clears stale output on wasm_prepare_input
        {
            let _wasm_guard = super::wasm_api::TEST_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            assert_ne!(wasm_prepare_input(2), 0);
            let err_len = wasm_evaluate_jsonl(99);
            assert!(err_len > 0);
            assert_eq!(wasm_output_len(), err_len);
            assert_ne!(wasm_output_ptr(), 0);
            // Oversized wasm_prepare_input clears stale OUTPUT_BUF immediately
            assert_eq!(wasm_prepare_input(5_000_000), 0);
            assert_eq!(wasm_output_len(), 0);
        }

        // Diverse Council (GPT-5.4-Mini): decode_base64 rejects > MAX_BASE64_INPUT_BYTES before allocation
        use super::sha256::{decode_base64, MAX_BASE64_INPUT_BYTES};
        let huge_ws = " ".repeat(MAX_BASE64_INPUT_BYTES + 1);
        assert!(decode_base64(&huge_ws).is_none());

        // Round-3 Frontier Council (Claude Opus 5.5 + GPT-6.1-Sol + GPT-6-Astra):
        // RFC 8259 forbids '+' inside \uXXXX escapes (reject in both JSON values and keys)
        assert_eq!(
            evaluate_line("{\"id\":\"\\u+041\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}", VerifierMode::Strict),
            "{\"error\": \"bad_json\"}"
        );
        assert_eq!(
            evaluate_line("{\"\\u+069d\":\"x\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}", VerifierMode::Strict),
            "{\"error\": \"bad_json\"}"
        );
    }

    #[test]
    fn test_lock_mode_prevents_downgrade() {
        use super::engine::evaluate_line_with_policy;
        use super::ots::VerifierMode;

        // Untrusted JSONL record attempting to downgrade CLI --mode strict to draft08
        let downgrade_line = "{\"id\":\"N42_DOWNGRADE\",\"mode\":\"draft08\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}";
        // Without --lock-mode, per-case mode override takes effect (backward-compatible corpus evaluation)
        let unlocked = evaluate_line_with_policy(downgrade_line, VerifierMode::Strict, false);
        assert!(unlocked.contains("\"mode\": \"draft08\""), "unlocked should use case mode: {unlocked}");

        // With --lock-mode, conflicting per-case mode fails closed at Step 0 under the locked mode
        let locked = evaluate_line_with_policy(downgrade_line, VerifierMode::Strict, true);
        assert!(locked.contains("\"mode\": \"strict\""), "locked must stay strict: {locked}");
        assert!(locked.contains("\"outcome\": \"invalid\""), "locked must reject downgrade: {locked}");
        assert!(locked.contains("\"step\": 0"), "locked must fail at step 0: {locked}");

        // Omitted or matching per-case mode proceeds normally under --lock-mode
        let omitted = evaluate_line_with_policy(
            "{\"id\":\"N42_OMITTED\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}",
            VerifierMode::Strict,
            true,
        );
        assert!(omitted.contains("\"mode\": \"strict\""));
        assert!(omitted.contains("\"step\": 1"), "omitted mode should pass step 0: {omitted}");

        let matching = evaluate_line_with_policy(
            "{\"id\":\"N42_MATCH\",\"mode\":\"strict\",\"ots_b64\":\"AA==\",\"claimed_hash\":\"00\"}",
            VerifierMode::Strict,
            true,
        );
        assert!(matching.contains("\"mode\": \"strict\""));
        assert!(matching.contains("\"step\": 1"), "matching mode should pass step 0: {matching}");
    }

    #[test]
    fn test_mid_epoch_nbits_alias_and_pre_bip113_header_mtp() {
        use super::bitcoin::{
            set_compact_exact, ChainBuildOptions, ValidatedHeaderChain, BITCOIN_MAINNET_GENESIS_HEX,
            U256,
        };
        use super::sha256::sha256;
        use std::collections::BTreeMap;

        // Verify compact nBits aliasing pair: 0x18010000 == 0x19000100 (both 2^184) and 0x1f7f0000 == 0x20007f00
        assert_eq!(set_compact_exact(0x1801_0000), set_compact_exact(0x1900_0100));
        assert_eq!(set_compact_exact(0x1f7f_0000), set_compact_exact(0x2000_7f00));

        let mine_hdr = |prev: [u8; 32], mr: [u8; 32], ntime: u32, nbits: u32| -> (Vec<u8>, [u8; 32]) {
            let target = set_compact_exact(nbits).unwrap();
            let mut nonce: u32 = 0;
            loop {
                let mut raw = Vec::with_capacity(80);
                raw.extend_from_slice(&0x2000_0000u32.to_le_bytes());
                raw.extend_from_slice(&prev);
                raw.extend_from_slice(&mr);
                raw.extend_from_slice(&ntime.to_le_bytes());
                raw.extend_from_slice(&nbits.to_le_bytes());
                raw.extend_from_slice(&nonce.to_le_bytes());
                let bh = sha256(&sha256(&raw));
                if U256::from_le_bytes(&bh) <= target {
                    return (raw, bh);
                }
                nonce = nonce.wrapping_add(1);
            }
        };

        // N43A: Mid-epoch compact nBits alias (0x1f7f0000 -> 0x20007f00, identical target) MUST be rejected
        let (h0_raw, h0_hash) = mine_hdr([0u8; 32], [0x11u8; 32], 1_700_000_000, 0x1f7f_0000);
        let (h1_alias, _) = mine_hdr(h0_hash, [0x22u8; 32], 1_700_000_600, 0x2000_7f00);
        let mut alias_map = BTreeMap::new();
        alias_map.insert(900_000u64, h0_raw.clone());
        alias_map.insert(900_001u64, h1_alias);
        assert!(
            ValidatedHeaderChain::build_with_options(
                alias_map,
                ChainBuildOptions {
                    ledger_id: "synthetic_regtest".to_string(),
                    verify_pow_and_links: true,
                    allow_sparse_checkpoints: false,
                    enforce_retarget_4x_bound: true,
                    enforce_consensus_targets: false,
                    min_chainwork: U256::ZERO,
                }
            )
            .is_none(),
            "N43A mid-epoch compact nBits alias must be rejected"
        );

        // N43B: Pre-BIP-113 Bitcoin Mainnet height (100,011 < 419,328) with nTime <= MTP MUST be rejected
        let mut pre_map = BTreeMap::new();
        let mut prev = [0u8; 32];
        for off in 0..11u64 {
            let (raw, bh) = mine_hdr(prev, [off as u8; 32], 1_300_000_000 + (off as u32) * 600, 0x207f_ffff);
            prev = bh;
            pre_map.insert(100_000 + off, raw);
        }
        // Median of 1_300_000_000 + [0..10]*600 is 1_300_003_000; set nTime == median (violation!)
        let (bad_raw, _) = mine_hdr(prev, [0x99u8; 32], 1_300_003_000, 0x207f_ffff);
        pre_map.insert(100_011, bad_raw);
        assert!(
            ValidatedHeaderChain::build_with_options(
                pre_map,
                ChainBuildOptions {
                    ledger_id: BITCOIN_MAINNET_GENESIS_HEX.to_string(),
                    verify_pow_and_links: true,
                    allow_sparse_checkpoints: false,
                    enforce_retarget_4x_bound: false,
                    enforce_consensus_targets: false,
                    min_chainwork: U256::ZERO,
                }
            )
            .is_none(),
            "N43B pre-BIP-113 Mainnet header MTP violation must be rejected"
        );
    }

    #[test]
    fn test_short_genesis_mtp_and_strict_receipt_override() {
        use super::bitcoin::{set_compact_exact, ChainBuildOptions, ValidatedHeaderChain, U256};
        use super::cbor::{
            compute_scitt_ots_tbs_bytes, encode_cbor_bytes, parse_cose_sign1_statement,
        };
        use super::sha256::sha256;
        use std::collections::BTreeMap;

        let mine_hdr = |prev: [u8; 32], mr: [u8; 32], ntime: u32, nbits: u32| -> (Vec<u8>, [u8; 32]) {
            let target = set_compact_exact(nbits).unwrap();
            let mut nonce: u32 = 0;
            loop {
                let mut raw = Vec::with_capacity(80);
                raw.extend_from_slice(&0x2000_0000u32.to_le_bytes());
                raw.extend_from_slice(&prev);
                raw.extend_from_slice(&mr);
                raw.extend_from_slice(&ntime.to_le_bytes());
                raw.extend_from_slice(&nbits.to_le_bytes());
                raw.extend_from_slice(&nonce.to_le_bytes());
                let bh = sha256(&sha256(&raw));
                if U256::from_le_bytes(&bh) <= target {
                    return (raw, bh);
                }
                nonce = nonce.wrapping_add(1);
            }
        };

        // N44A: Genesis-start short MTP window (h = 1..10): header[1].ntime <= header[0].ntime rejected
        let (g0_raw, g0_hash) = mine_hdr([0u8; 32], [0x01u8; 32], 1_231_006_505, 0x207f_ffff);
        let (h1_bad, _) = mine_hdr(g0_hash, [0x02u8; 32], 1_231_006_505, 0x207f_ffff);
        let (h1_ok, _) = mine_hdr(g0_hash, [0x02u8; 32], 1_231_006_506, 0x207f_ffff);

        let mut bad_genesis_map = BTreeMap::new();
        bad_genesis_map.insert(0u64, g0_raw.clone());
        bad_genesis_map.insert(1u64, h1_bad);
        assert!(
            ValidatedHeaderChain::build_with_options(
                bad_genesis_map,
                ChainBuildOptions {
                    ledger_id: "synthetic_regtest".to_string(),
                    verify_pow_and_links: true,
                    allow_sparse_checkpoints: false,
                    enforce_retarget_4x_bound: false,
                    enforce_consensus_targets: false,
                    min_chainwork: U256::ZERO,
                }
            )
            .is_none(),
            "N44A header[1].ntime <= header[0].ntime must be rejected"
        );

        let mut ok_genesis_map = BTreeMap::new();
        ok_genesis_map.insert(0u64, g0_raw);
        ok_genesis_map.insert(1u64, h1_ok);
        assert!(
            ValidatedHeaderChain::build_with_options(
                ok_genesis_map,
                ChainBuildOptions {
                    ledger_id: "synthetic_regtest".to_string(),
                    verify_pow_and_links: true,
                    allow_sparse_checkpoints: false,
                    enforce_retarget_4x_bound: false,
                    enforce_consensus_targets: false,
                    min_chainwork: U256::ZERO,
                }
            )
            .is_some(),
            "N44A header[1].ntime > header[0].ntime must be accepted"
        );

        // N44B: strict=true MUST reject malformed embedded header 394 even with explicit receipt_bytes
        let mut bad394_cose = vec![0xd2, 0x84];
        bad394_cose.extend_from_slice(&encode_cbor_bytes(&[0xa1, 0x01, 0x26]));
        bad394_cose.extend_from_slice(&[0xa1, 0x19, 0x01, 0x8a, 0x63, b'b', b'a', b'd']);
        bad394_cose.extend_from_slice(&encode_cbor_bytes(b"payload"));
        bad394_cose.extend_from_slice(&encode_cbor_bytes(&[0xaa; 64]));
        let stmt_bad394 = parse_cose_sign1_statement(&bad394_cose, true).unwrap();
        assert!(
            compute_scitt_ots_tbs_bytes(&stmt_bad394, Some(b"explicit-rcpt"), None, true, true)
                .is_none(),
            "N44B malformed embedded header 394 must fail closed in strict even with explicit receipt_bytes"
        );
    }
}

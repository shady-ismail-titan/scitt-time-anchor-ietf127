#!/usr/bin/env python3
"""Blind Salted-Commitment Verification Pack for `scitt-time-anchor` (v3.0.0).

Designed directly around the IETF SCITT Working Group's independent-verification
principles (separating input vectors from expected verdicts and separating
self-validated Bitcoin header chains from untrusted public block explorers):

1. `spec_vectors/blind_vectors_inputs.jsonl` contains ONLY 24 JSONL verification
   inputs with opaque neutral IDs (`BLIND-01` .. `BLIND-24`) and ZERO expected
   outcomes, ZERO step hints, and ZERO lexical verdict leaks.
2. `spec_vectors/blind_vectors_commitments.json` stores a domain-separated
   SHA-256 salted commitment per vector over the canonical structured verdict:
       SHA-256("scitt-time-anchor-blind-v1\n" || id || "\n" || salt_hex || "\n" || canonical_json)
   where `canonical_json` is UTF-8 JSON with sorted keys, compact separators
   (`,`, `:`), and `ensure_ascii=False`, binding `(id, mode, outcome, step,
   block_height_h, confirmations, mismatched_branches, mtp_bip113, fmtp_5)`
   (or `{"error":"..."}`).
3. Epistemic Boundary (Zero Overclaiming):
   - In the bundled repository pack, `salt_hex` is published alongside each
     `commitment_sha256` so any implementer can self-verify offline without
     embedding plaintext expected verdicts inside the runner input file.
   - Because verdict spaces are finite, true cryptographic hiding prior to
     submission requires BOTH unseen inputs AND withheld salts until independent
     runners publish their output digests. Use `--generate-private-challenge <dir>`
     to mint 12 fresh CSPRNG-nonce unseen vectors (or pass `--inputs <file>`) with
     256-bit salts saved to `0o600` `salts_private.json`, then verify submitted
     runner outputs with `--verify-private-challenge <dir> --outputs <file>`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scitt_time_anchor_py"))

DOMAIN_TAG = "scitt-time-anchor-blind-v1"
INPUTS_PATH = ROOT / "spec_vectors" / "blind_vectors_inputs.jsonl"
COMMITMENTS_PATH = ROOT / "spec_vectors" / "blind_vectors_commitments.json"

VERDICT_FIELDS = (
    "id",
    "mode",
    "outcome",
    "step",
    "block_height_h",
    "confirmations",
    "mismatched_branches",
    "mtp_bip113",
    "fmtp_5",
)


CANONICAL_JSON_SPEC = (
    "UTF-8 JSON via sort_keys=True, separators=(',', ':'), ensure_ascii=False; "
    "projects {'error': row['error']} when 'error' is present and 'outcome' is absent, "
    "otherwise projects VERDICT_FIELDS in sorted key order."
)
SUBPROCESS_TIMEOUT_S = 30


def canonical_verdict_json(row: Dict[str, Any]) -> str:
    """Serialize the normative verdict projection deterministically (UTF-8, sorted keys)."""
    if "error" in row and "outcome" not in row:
        proj: Dict[str, Any] = {"error": row["error"]}
    else:
        proj = {k: row.get(k) for k in VERDICT_FIELDS}
    return json.dumps(proj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_commitment(vec_id: str, salt_hex: str, canonical_json: str) -> str:
    """Compute domain-separated SHA-256 salted commitment over a canonical verdict."""
    preimage = f"{DOMAIN_TAG}\n{vec_id}\n{salt_hex}\n{canonical_json}".encode("utf-8")
    return hashlib.sha256(preimage).hexdigest()


def _deterministic_pack_salt(vec_id: str, input_line: str) -> str:
    """Derive a reproducible 128-bit salt for the published open self-check pack."""
    seed = f"scitt-time-anchor-v3.0.0-open-pack-salt\n{vec_id}\n{input_line}".encode("utf-8")
    return hashlib.sha256(seed).hexdigest()[:32]


def _encode_cbor_bstr(data: bytes) -> bytes:
    n = len(data)
    if n < 24:
        return bytes([0x40 | n]) + data
    if n < 256:
        return bytes([0x58, n]) + data
    if n < 65536:
        return bytes([0x59, (n >> 8) & 0xFF, n & 0xFF]) + data
    raise ValueError("bstr too large")


def _encode_varuint(n: int) -> bytes:
    out = bytearray()
    v = n
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_blind_input_lines() -> List[Tuple[str, str]]:
    """Construct 24 diverse blind JSONL cases with opaque neutral IDs `BLIND-01..BLIND-24`."""
    from scitt_time_anchor.ots_parser import (
        BITCOIN_ATTESTATION_TAG,
        OP_APPEND,
        OP_PREPEND,
        OP_SHA1,
        OP_SHA256,
        OTS_MAGIC,
        TAG_ATTESTATION,
        TAG_BRANCH,
    )

    def _make_single_btc_ots(file_digest: bytes, ops: List[Tuple[int, bytes]], height: int) -> bytes:
        out = bytearray(OTS_MAGIC)
        out.extend([0x01, OP_SHA256])
        out.extend(file_digest)
        for op_code, arg in ops:
            out.append(op_code)
            if op_code in (OP_APPEND, OP_PREPEND):
                out.extend(_encode_varuint(len(arg)))
                out.extend(arg)
        out.append(TAG_ATTESTATION)
        out.extend(BITCOIN_ATTESTATION_TAG)
        hp = _encode_varuint(height)
        out.extend(_encode_varuint(len(hp)))
        out.extend(hp)
        return bytes(out)

    spec = json.loads((ROOT / "spec_vectors" / "appendix_d_vectors.json").read_text(encoding="utf-8"))
    wild = json.loads((ROOT / "spec_vectors" / "wild_mainnet_headers.json").read_text(encoding="utf-8"))
    z3_vecs = json.loads((ROOT / "spec_vectors" / "strict_profile_z3_witness_vectors.json").read_text(encoding="utf-8"))

    v0 = spec["vectors"][0]
    art0_b64 = base64.b64encode(v0["artifact"].encode("utf-8")).decode("ascii")
    hash0 = "sha256:" + v0["hash"]
    ots0_b64 = v0["ots_base64"]
    full_hdrs = {k: row["header_hex"] for k, row in wild["windows"]["appendix_d3_957289"]["headers"].items()}
    short_hdrs_5conf = {
        k: row["header_hex"]
        for k, row in wild["windows"]["appendix_d3_957289"]["headers"].items()
        if int(k) <= 957293
    }
    by_z3_id = {c["id"]: c for c in z3_vecs["witness_cases"]}

    def clone_case(src: Dict[str, Any], blind_id: str, mode: str) -> str:
        c = dict(src)
        c["id"] = blind_id
        c["mode"] = mode
        return json.dumps(c, separators=(",", ":"), ensure_ascii=False)

    # Helper synthetic proofs for subtle wire/crypto boundaries
    art_syn = b"blind-scitt-anchor-vector-payload"
    h_syn = hashlib.sha256(art_syn).digest()
    art_syn_b64 = base64.b64encode(art_syn).decode("ascii")

    # 6-byte LEB128 height (0xe9b6ba808008 -> JS 957289 vs Python/Rust 274.8B)
    raw_n9 = bytearray(OTS_MAGIC)
    raw_n9.extend([0x01, OP_SHA256])
    raw_n9.extend(h_syn)
    raw_n9.append(TAG_ATTESTATION)
    raw_n9.extend(BITCOIN_ATTESTATION_TAG)
    p_n9 = bytes.fromhex("e9b6ba808008")
    raw_n9.extend(_encode_varuint(len(p_n9)))
    raw_n9.extend(p_n9)

    # Overlong LEB128 height (0xe9b6ba00 -> H=957289 with trailing zero octet)
    raw_n10 = bytearray(OTS_MAGIC)
    raw_n10.extend([0x01, OP_SHA256])
    raw_n10.extend(h_syn)
    raw_n10.append(TAG_ATTESTATION)
    raw_n10.extend(BITCOIN_ATTESTATION_TAG)
    p_n10 = bytes.fromhex("e9b6ba00")
    raw_n10.extend(_encode_varuint(len(p_n10)))
    raw_n10.extend(p_n10)

    # Mid-path OpSHA1 downgrade
    raw_sha1 = _make_single_btc_ots(h_syn, [(OP_SHA1, b"")], 957289)

    # Trailing attestation garbage octets
    raw_trail = bytearray(OTS_MAGIC)
    raw_trail.extend([0x01, OP_SHA256])
    raw_trail.extend(h_syn)
    raw_trail.append(TAG_ATTESTATION)
    raw_trail.extend(BITCOIN_ATTESTATION_TAG)
    p_tr = _encode_varuint(957289) + b"\xde\xad"
    raw_trail.extend(_encode_varuint(len(p_tr)))
    raw_trail.extend(p_tr)

    # Malformed RFC 9942 header 394 with require_receipt=false (N37)
    bad394_cose = (
        bytes([0xD2, 0x84])
        + _encode_cbor_bstr(bytes([0xA1, 0x01, 0x26]))
        + bytes([0xA1, 0x19, 0x01, 0x8A, 0x63]) + b"bad"
        + _encode_cbor_bstr(b"payload")
        + _encode_cbor_bstr(b"\xaa" * 64)
    )

    # Empty protected header encoded as b"\xa0" instead of b"" (N30)
    noncanon_empty_prot_cose = (
        bytes([0xD2, 0x84])
        + _encode_cbor_bstr(bytes([0xA0]))
        + bytes([0xA0])
        + _encode_cbor_bstr(b"payload")
        + _encode_cbor_bstr(b"\xbb" * 64)
    )

    # Sparse duplicate-header chainwork replay (N41)
    btc_genesis_hdr = (
        "010000000000000000000000000000000000000000000000000000000000000000000000"
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49"
        "ffff001d1dac2b7c"
    )
    n41_ots = _make_single_btc_ots(h_syn, [(OP_APPEND, b"blind-n41"), (OP_SHA256, b"")], 1)

    # Multi-branch OTS (1 valid branch at 957289 + 1 mismatched branch at 957290)
    # Extract branch tail of real v0 proof and pair with a bogus 957290 branch to test argmin + mismatched_branches
    raw_v0 = base64.b64decode(ots0_b64)
    body_offset = len(OTS_MAGIC) + 1 + 1 + 32
    real_tail = raw_v0[body_offset:]
    bogus_branch = bytearray([TAG_BRANCH, OP_PREPEND, 0x01, 0xFF, OP_SHA256, TAG_ATTESTATION])
    bogus_branch.extend(BITCOIN_ATTESTATION_TAG)
    p_957290 = _encode_varuint(957290)
    bogus_branch.extend(_encode_varuint(len(p_957290)))
    bogus_branch.extend(p_957290)
    multi_branch_ots = raw_v0[:body_offset] + bytes(bogus_branch) + real_tail

    rows: List[Tuple[str, str]] = [
        # BLIND-01: Valid Appendix D.5 Mainnet Block 957289 (strict)
        ("BLIND-01", json.dumps({
            "id": "BLIND-01", "mode": "strict",
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
            "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-02: Valid Appendix D.5 Mainnet Block 957289 (draft08)
        ("BLIND-02", json.dumps({
            "id": "BLIND-02", "mode": "draft08",
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
            "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-03: Appendix D.7 Route 4 — public_explorer candidate header only (strict)
        ("BLIND-03", json.dumps({
            "id": "BLIND-03", "mode": "strict",
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
            "candidate_store": {"source": "public_explorer", "headers_hex": {"957289": full_hdrs["957289"]}},
            "validated_chain": {"headers_hex": {}},
        }, separators=(",", ":"))),
        # BLIND-04: Appendix D.7 Route 4 — anchoring_service untrusted header source (draft08)
        ("BLIND-04", json.dumps({
            "id": "BLIND-04", "mode": "draft08",
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
            "candidate_store": {"source": "anchoring_service", "headers_hex": {"957289": full_hdrs["957289"]}},
            "validated_chain": {"headers_hex": {}},
        }, separators=(",", ":"))),
        # BLIND-05: 1-bit mutated artifact against valid Mainnet proof (strict)
        ("BLIND-05", json.dumps({
            "id": "BLIND-05", "mode": "strict",
            "artifact_b64": base64.b64encode((v0["artifact"] + " ").encode("utf-8")).decode("ascii"),
            "ots_b64": ots0_b64, "claimed_hash": hash0,
            "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-06: 5 confirmations (< 6 floor in strict, accepted in draft08 when min_confirmations=1)
        ("BLIND-06", json.dumps({
            "id": "BLIND-06", "mode": "strict", "min_confirmations": 1,
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
            "validated_chain": {"headers_hex": short_hdrs_5conf},
        }, separators=(",", ":"))),
        # BLIND-07: Same 5-confirmation window under draft08 with min_confirmations=1
        ("BLIND-07", json.dumps({
            "id": "BLIND-07", "mode": "draft08", "min_confirmations": 1,
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
            "validated_chain": {"headers_hex": short_hdrs_5conf},
        }, separators=(",", ":"))),
        # BLIND-08: Forged trivial-target Mainnet chain (strict -> rejected)
        ("BLIND-08", clone_case(by_z3_id["N17A_FORGED_EASY_MAINNET_CHAIN_STRICT"], "BLIND-08", "strict")),
        # BLIND-09: Forged trivial-target Mainnet chain (draft08 -> baseline behavior)
        ("BLIND-09", clone_case(by_z3_id["N17A_FORGED_EASY_MAINNET_CHAIN_DRAFT08"], "BLIND-09", "draft08")),
        # BLIND-10: Mid-epoch difficulty retarget drift (strict)
        ("BLIND-10", clone_case(by_z3_id["N18A_MID_EPOCH_DRIFT_REJECTED_STRICT"], "BLIND-10", "strict")),
        # BLIND-11: 6-byte LEB128 split-brain height (strict)
        ("BLIND-11", json.dumps({
            "id": "BLIND-11", "mode": "strict",
            "artifact_b64": art_syn_b64, "ots_b64": base64.b64encode(bytes(raw_n9)).decode("ascii"),
            "claimed_hash": h_syn.hex(), "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-12: Overlong LEB128 trailing zero height (strict)
        ("BLIND-12", json.dumps({
            "id": "BLIND-12", "mode": "strict",
            "artifact_b64": art_syn_b64, "ots_b64": base64.b64encode(bytes(raw_n10)).decode("ascii"),
            "claimed_hash": h_syn.hex(), "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-13: Mid-path OpSHA1 downgrade (strict)
        ("BLIND-13", json.dumps({
            "id": "BLIND-13", "mode": "strict",
            "artifact_b64": art_syn_b64, "ots_b64": base64.b64encode(raw_sha1).decode("ascii"),
            "claimed_hash": h_syn.hex(), "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-14: Trailing attestation octets (strict)
        ("BLIND-14", json.dumps({
            "id": "BLIND-14", "mode": "strict",
            "artifact_b64": art_syn_b64, "ots_b64": base64.b64encode(bytes(raw_trail)).decode("ascii"),
            "claimed_hash": h_syn.hex(), "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-15: Malformed RFC 9942 header 394 with require_receipt=false (strict)
        ("BLIND-15", json.dumps({
            "id": "BLIND-15", "mode": "strict", "input_mode": "cose_sign1", "require_receipt": False,
            "artifact_b64": base64.b64encode(bad394_cose).decode("ascii"),
            "ots_b64": ots0_b64, "claimed_hash": "00" * 32,
        }, separators=(",", ":"))),
        # BLIND-16: RFC 9052 §3 non-canonical empty protected header b"\xa0" (strict)
        ("BLIND-16", json.dumps({
            "id": "BLIND-16", "mode": "strict", "input_mode": "cose_sign1", "require_receipt": False,
            "artifact_b64": base64.b64encode(noncanon_empty_prot_cose).decode("ascii"),
            "ots_b64": ots0_b64, "claimed_hash": "00" * 32,
        }, separators=(",", ":"))),
        # BLIND-17: Sparse duplicate-header chainwork inflation replay (strict)
        ("BLIND-17", json.dumps({
            "id": "BLIND-17", "mode": "strict",
            "artifact_b64": art_syn_b64, "ots_b64": base64.b64encode(n41_ots).decode("ascii"),
            "claimed_hash": h_syn.hex(),
            "validated_chain": {
                "ledger_id": "synthetic_regtest",
                "allow_sparse_checkpoints": True,
                "verify_pow_and_links": True,
                "enforce_retarget_4x_bound": True,
                "min_chainwork_hex": f"{8_590_065_666:064x}",
                "headers_hex": {"1": btc_genesis_hdr, "3": btc_genesis_hdr},
            },
        }, separators=(",", ":"))),
        # BLIND-18: Multi-branch OTS (1 valid branch at 957289 + 1 mismatched branch at 957290)
        ("BLIND-18", json.dumps({
            "id": "BLIND-18", "mode": "strict",
            "artifact_b64": art0_b64, "ots_b64": base64.b64encode(multi_branch_ots).decode("ascii"),
            "claimed_hash": hash0,
            "validated_chain": {"headers_hex": full_hdrs},
        }, separators=(",", ":"))),
        # BLIND-19: Fail-closed Step-0 schema rejection (negative min_confirmations)
        ("BLIND-19", json.dumps({
            "id": "BLIND-19", "mode": "strict", "min_confirmations": -1,
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
        }, separators=(",", ":"))),
        # BLIND-20: Fail-closed Step-0 schema rejection (unknown candidate_store.source)
        ("BLIND-20", json.dumps({
            "id": "BLIND-20", "mode": "strict",
            "artifact_b64": art0_b64, "ots_b64": ots0_b64, "claimed_hash": hash0,
            "candidate_store": {"source": "untrusted_custom_mirror", "headers_hex": {}},
        }, separators=(",", ":"))),
        # BLIND-21: Non-RFC \u+041 JSON hex escape (strict JSON parser rejection)
        ("BLIND-21", '{"id":"BLIND-21","note":"\\u+041","ots_b64":"AA==","claimed_hash":"' + "00" * 32 + '"}'),
        # BLIND-22: Lone UTF-16 surrogate nested inside JSON array
        ("BLIND-22", '{"id":"BLIND-22","extra":[["\\ud800"]],"ots_b64":"AA==","claimed_hash":"' + "00" * 32 + '"}'),
        # BLIND-23: Duplicate JSON keys (I-JSON / RFC 8259 strict rejection)
        ("BLIND-23", '{"id":"BLIND-23","mode":"strict","mode":"draft08","ots_b64":"AA==","claimed_hash":"' + "00" * 32 + '"}'),
        # BLIND-24: Non-ASCII UTF-8 + control escapes \b\f exact JSON serialization parity
        ("BLIND-24", '{"id":"BLIND-24","mode":"strict","note":"café\\b\\f","artifact_b64":"' + art0_b64 + '","ots_b64":"' + ots0_b64 + '","claimed_hash":"' + hash0 + '","validated_chain":{"headers_hex":' + json.dumps(full_hdrs, separators=(",", ":")) + '}}'),
    ]
    return rows


def run_engine_raw(engine: str, payload_bytes: bytes, custom_cmd: Optional[str] = None) -> bytes:
    """Execute a verifier engine on raw UTF-8 JSONL bytes and return raw stdout bytes."""
    if custom_cmd:
        cmd = shlex.split(custom_cmd)
        proc = subprocess.run(
            cmd,
            input=payload_bytes,
            capture_output=True,
            timeout=SUBPROCESS_TIMEOUT_S,
            check=True,
        )
        return proc.stdout
    if engine == "python":
        env = dict(os.environ, PYTHONPATH=str(ROOT / "scitt_time_anchor_py"))
        proc = subprocess.run(
            [sys.executable, "-m", "scitt_time_anchor.cli", "--mode", "strict"],
            input=payload_bytes,
            capture_output=True,
            env=env,
            timeout=SUBPROCESS_TIMEOUT_S,
            check=True,
        )
        return proc.stdout
    if engine == "rust":
        rs_bin = ROOT / "scitt_time_anchor_rs" / "target" / "release" / "scitt_time_anchor_rs"
        proc = subprocess.run(
            [str(rs_bin), "--mode", "strict"],
            input=payload_bytes,
            capture_output=True,
            timeout=SUBPROCESS_TIMEOUT_S,
            check=True,
        )
        return proc.stdout
    if engine == "wasm":
        proc = subprocess.run(
            ["node", str(ROOT / "verification_suite" / "wasm_batch_eval.mjs"), "--mode", "strict"],
            input=payload_bytes,
            capture_output=True,
            timeout=SUBPROCESS_TIMEOUT_S,
            check=True,
        )
        return proc.stdout
    raise ValueError(f"Unsupported engine: {engine}")


def _decode_raw_lines(raw: bytes) -> List[str]:
    return raw.decode("utf-8").splitlines()


def _build_fresh_unseen_challenge_lines() -> List[Tuple[str, str]]:
    """Mint 12 fresh CSPRNG-nonce unseen blind vectors (CHAL-01..CHAL-12) for true pre-reveal hiding."""
    from scitt_time_anchor.ots_parser import (
        BITCOIN_ATTESTATION_TAG,
        OP_APPEND,
        OP_SHA1,
        OP_SHA256,
        OTS_MAGIC,
        TAG_ATTESTATION,
    )

    def _make_ots(file_digest: bytes, ops: List[Tuple[int, bytes]], height: int) -> bytes:
        out = bytearray(OTS_MAGIC)
        out.extend([0x01, OP_SHA256])
        out.extend(file_digest)
        for op_code, arg in ops:
            out.append(op_code)
            if op_code == OP_APPEND:
                out.extend(_encode_varuint(len(arg)))
                out.extend(arg)
        out.append(TAG_ATTESTATION)
        out.extend(BITCOIN_ATTESTATION_TAG)
        hp = _encode_varuint(height)
        out.extend(_encode_varuint(len(hp)))
        out.extend(hp)
        return bytes(out)

    def _mine_regtest_slice(start_h: int, count: int, merkle_by_h: Dict[int, bytes]) -> Dict[str, str]:
        import struct

        out_hdrs: Dict[str, str] = {}
        prev = b"\x00" * 32
        base_time = 1795000000 + secrets.randbelow(100_000)
        for offset in range(count):
            h = start_h + offset
            mr = merkle_by_h.get(h, hashlib.sha256(f"chal-fill-{h}-{secrets.token_hex(8)}".encode()).digest())
            ntime = base_time + offset * 600
            nbits = 0x207FFFFF
            # Target for 0x207fffff is 0x7fffff << (8 * 29) -> ~50% of nonces pass PoW
            target = 0x7FFFFF << (8 * (0x20 - 3))
            nonce = 0
            while True:
                hdr = struct.pack("<I32s32sIII", 0x20000000, prev, mr, ntime, nbits, nonce)
                bh_int = int.from_bytes(hashlib.sha256(hashlib.sha256(hdr).digest()).digest(), "little")
                if bh_int <= target:
                    prev = hashlib.sha256(hashlib.sha256(hdr).digest()).digest()
                    out_hdrs[str(h)] = hdr.hex()
                    break
                nonce += 1
        return out_hdrs

    wild = json.loads((ROOT / "spec_vectors" / "wild_mainnet_headers.json").read_text(encoding="utf-8"))
    real_hdr_957289 = wild["windows"]["appendix_d3_957289"]["headers"]["957289"]["header_hex"]

    specs: List[Tuple[str, str]] = []
    # Mix fresh random valid, invalid, unverifiable, strict/draft08, and bad_json cases in shuffled order
    base_h = 900_000 + secrets.randbelow(50_000)

    def _fresh_art() -> Tuple[bytes, bytes, str]:
        raw = b"scitt-private-challenge-" + secrets.token_bytes(24)
        h = hashlib.sha256(raw).digest()
        return raw, h, base64.b64encode(raw).decode("ascii")

    candidates: List[Dict[str, Any] | str] = []

    # 1. Valid synthetic regtest chain with 7 confirmations (strict)
    art1, h1, b64_1 = _fresh_art()
    n1 = secrets.token_bytes(16)
    mr1 = hashlib.sha256(h1 + n1).digest()
    ots1 = _make_ots(h1, [(OP_APPEND, n1), (OP_SHA256, b"")], base_h)
    ch1 = _mine_regtest_slice(base_h, 7, {base_h: mr1})
    candidates.append({
        "mode": "strict", "artifact_b64": b64_1, "ots_b64": base64.b64encode(ots1).decode("ascii"),
        "claimed_hash": h1.hex(), "validated_chain": {"ledger_id": "synthetic_regtest", "headers_hex": ch1},
    })

    # 2. 1-bit tampered artifact against fresh valid chain (strict -> invalid step 2)
    art2, h2, _ = _fresh_art()
    mut2 = bytearray(art2)
    mut2[-1] ^= 0x01
    n2 = secrets.token_bytes(16)
    mr2 = hashlib.sha256(h2 + n2).digest()
    ots2 = _make_ots(h2, [(OP_APPEND, n2), (OP_SHA256, b"")], base_h + 10)
    ch2 = _mine_regtest_slice(base_h + 10, 7, {base_h + 10: mr2})
    candidates.append({
        "mode": "strict", "artifact_b64": base64.b64encode(bytes(mut2)).decode("ascii"),
        "ots_b64": base64.b64encode(ots2).decode("ascii"),
        "claimed_hash": h2.hex(), "validated_chain": {"ledger_id": "synthetic_regtest", "headers_hex": ch2},
    })

    # 3. 4 confirmations with min_confirmations=1 in strict -> unverifiable step 9 (6-conf floor)
    art3, h3, b64_3 = _fresh_art()
    n3 = secrets.token_bytes(16)
    mr3 = hashlib.sha256(h3 + n3).digest()
    ots3 = _make_ots(h3, [(OP_APPEND, n3), (OP_SHA256, b"")], base_h + 20)
    ch3 = _mine_regtest_slice(base_h + 20, 4, {base_h + 20: mr3})
    candidates.append({
        "mode": "strict", "min_confirmations": 1, "artifact_b64": b64_3,
        "ots_b64": base64.b64encode(ots3).decode("ascii"),
        "claimed_hash": h3.hex(), "validated_chain": {"ledger_id": "synthetic_regtest", "headers_hex": ch3},
    })

    # 4. Same 4 confirmations in draft08 with min_confirmations=1 -> valid step 11
    candidates.append({
        "mode": "draft08", "min_confirmations": 1, "artifact_b64": b64_3,
        "ots_b64": base64.b64encode(ots3).decode("ascii"),
        "claimed_hash": h3.hex(), "validated_chain": {"ledger_id": "synthetic_regtest", "headers_hex": ch3},
    })

    # 5. Explorer-only candidate header (Route 4 -> unverifiable step 8)
    art5, h5, b64_5 = _fresh_art()
    ots5 = _make_ots(h5, [(OP_APPEND, secrets.token_bytes(16)), (OP_SHA256, b"")], 957289)
    candidates.append({
        "mode": "strict", "artifact_b64": b64_5, "ots_b64": base64.b64encode(ots5).decode("ascii"),
        "claimed_hash": h5.hex(),
        "candidate_store": {"source": "public_explorer", "headers_hex": {"957289": real_hdr_957289}},
        "validated_chain": {"headers_hex": {}},
    })

    # 6. Mid-path OpSHA1 downgrade in strict -> invalid step 3
    art6, h6, b64_6 = _fresh_art()
    ots6 = _make_ots(h6, [(OP_SHA1, b"")], base_h + 30)
    candidates.append({
        "mode": "strict", "artifact_b64": b64_6, "ots_b64": base64.b64encode(ots6).decode("ascii"),
        "claimed_hash": h6.hex(), "validated_chain": {"ledger_id": "synthetic_regtest", "headers_hex": ch1},
    })

    # 7. Tampered Merkle root mismatch -> invalid step 8
    art7, h7, b64_7 = _fresh_art()
    n7 = secrets.token_bytes(16)
    ots7 = _make_ots(h7, [(OP_APPEND, n7), (OP_SHA256, b"")], base_h + 40)
    ch7 = _mine_regtest_slice(base_h + 40, 7, {base_h + 40: secrets.token_bytes(32)})
    candidates.append({
        "mode": "strict", "artifact_b64": b64_7, "ots_b64": base64.b64encode(ots7).decode("ascii"),
        "claimed_hash": h7.hex(), "validated_chain": {"ledger_id": "synthetic_regtest", "headers_hex": ch7},
    })

    # 8. Trivial difficulty regtest headers submitted under Bitcoin Mainnet ledger -> unverifiable step 8
    art8, h8, b64_8 = _fresh_art()
    n8 = secrets.token_bytes(16)
    mr8 = hashlib.sha256(h8 + n8).digest()
    ots8 = _make_ots(h8, [(OP_APPEND, n8), (OP_SHA256, b"")], base_h + 50)
    ch8 = _mine_regtest_slice(base_h + 50, 7, {base_h + 50: mr8})
    candidates.append({
        "mode": "strict", "artifact_b64": b64_8, "ots_b64": base64.b64encode(ots8).decode("ascii"),
        "claimed_hash": h8.hex(), "validated_chain": {"headers_hex": ch8},
    })

    # 9. Valid draft08 fresh regtest chain (8 confirmations)
    art9, h9, b64_9 = _fresh_art()
    n9 = secrets.token_bytes(16)
    mr9 = hashlib.sha256(h9 + n9).digest()
    ots9 = _make_ots(h9, [(OP_APPEND, n9), (OP_SHA256, b"")], base_h + 60)
    ch9 = _mine_regtest_slice(base_h + 60, 8, {base_h + 60: mr9})
    candidates.append({
        "mode": "draft08", "artifact_b64": b64_9, "ots_b64": base64.b64encode(ots9).decode("ascii"),
        "claimed_hash": h9.hex(), "validated_chain": {"ledger_id": "synthetic_regtest", "headers_hex": ch9},
    })

    # 10. Step-0 invalid schema (unknown candidate_store.source)
    _, h10, b64_10 = _fresh_art()
    candidates.append({
        "mode": "strict", "artifact_b64": b64_10, "ots_b64": "AA==", "claimed_hash": h10.hex(),
        "candidate_store": {"source": f"mirror_{secrets.token_hex(4)}", "headers_hex": {}},
    })

    # 11. Raw bad_json: RFC 8259 \u+XXXX invalid escape
    candidates.append("__RAW_BAD_UPLUS__")

    # 12. Raw bad_json: duplicate key in JSON object
    candidates.append("__RAW_BAD_DUPKEY__")

    # Cryptographically shuffle presentation order using Fisher-Yates with secrets.randbelow
    for i in range(len(candidates) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        candidates[i], candidates[j] = candidates[j], candidates[i]

    for idx, item in enumerate(candidates, start=1):
        vec_id = f"CHAL-{idx:02d}"
        if item == "__RAW_BAD_UPLUS__":
            line = '{"id":"' + vec_id + '","nonce":"' + secrets.token_hex(8) + '","x":"\\u+041","ots_b64":"AA==","claimed_hash":"' + ("00" * 32) + '"}'
        elif item == "__RAW_BAD_DUPKEY__":
            line = '{"id":"' + vec_id + '","nonce":"' + secrets.token_hex(8) + '","mode":"strict","mode":"draft08","ots_b64":"AA==","claimed_hash":"' + ("00" * 32) + '"}'
        else:
            assert isinstance(item, dict)
            obj = {"id": vec_id, **item}
            line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        specs.append((vec_id, line))
    return specs


def generate_pack() -> None:
    rows = _build_blind_input_lines()
    payload = "\n".join(line for _, line in rows) + "\n"
    payload_bytes = payload.encode("utf-8")

    # Evaluate across Python, Rust, and WASM and require 100% raw byte-identical outputs
    py_raw = run_engine_raw("python", payload_bytes)
    rs_raw = run_engine_raw("rust", payload_bytes)
    wa_raw = run_engine_raw("wasm", payload_bytes)
    py_out = _decode_raw_lines(py_raw)
    if not (len(py_out) == len(rows) and py_raw == rs_raw == wa_raw):
        raise RuntimeError("Triple-engine raw-byte divergence while generating blind pack!")

    INPUTS_PATH.write_bytes(payload_bytes)
    inputs_sha256 = hashlib.sha256(INPUTS_PATH.read_bytes()).hexdigest()

    entries = []
    for (vec_id, in_line), out_line in zip(rows, py_out):
        parsed = json.loads(out_line)
        canon = canonical_verdict_json(parsed)
        salt = _deterministic_pack_salt(vec_id, in_line)
        commit = compute_commitment(vec_id, salt, canon)
        entries.append({
            "id": vec_id,
            "salt_hex": salt,
            "commitment_sha256": commit,
        })

    doc = {
        "schema": "scitt-time-anchor-blind-commitments/v1",
        "version": "3.0.0",
        "domain_tag": DOMAIN_TAG,
        "inputs_file": "spec_vectors/blind_vectors_inputs.jsonl",
        "inputs_sha256": inputs_sha256,
        "vector_count": len(entries),
        "verdict_fields": list(VERDICT_FIELDS),
        "canonical_json_spec": CANONICAL_JSON_SPEC,
        "commitment_formula": "SHA-256(domain_tag || '\\n' || id || '\\n' || salt_hex || '\\n' || canonical_verdict_json)",
        "epistemic_boundary": (
            "Inputs are strictly separated from expected verdicts with opaque neutral IDs (BLIND-01..BLIND-24). "
            "Salts are published here to allow immediate offline self-verification without plaintext expected answers in the input file. "
            "For true pre-reveal cryptographic hiding during third-party interop challenges, run "
            "`python3 verification_suite/verify_blind_pack.py --generate-private-challenge <dir>` (which mints fresh CSPRNG-nonce unseen "
            "vectors or accepts `--inputs <unseen.jsonl>`) and withhold `salts_private.json` until independent runners submit their outputs, "
            "then verify with `--verify-private-challenge <dir> --outputs <submitted.jsonl>`."
        ),
        "commitments": entries,
    }
    COMMITMENTS_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Generated Blind Pack: {len(entries)} vectors | inputs_sha256={inputs_sha256}")


def generate_private_challenge(
    out_dir: Path,
    custom_inputs: Optional[Path] = None,
    allow_demo_inputs: bool = False,
) -> None:
    """Mint a cryptographically hiding CSPRNG-salted blind challenge on fresh unseen vectors."""
    out_dir.mkdir(parents=True, exist_ok=True)
    if custom_inputs is not None:
        payload_bytes = custom_inputs.read_bytes()
        raw_lines = _decode_raw_lines(payload_bytes)
        vec_ids = [f"VEC-{idx:02d}" for idx in range(1, len(raw_lines) + 1)]
        source_kind = f"custom_inputs:{custom_inputs.name}"
    elif allow_demo_inputs:
        payload_bytes = INPUTS_PATH.read_bytes()
        raw_lines = _decode_raw_lines(payload_bytes)
        vec_ids = [f"BLIND-{idx:02d}" for idx in range(1, len(raw_lines) + 1)]
        source_kind = "published_open_pack_demo_only"
    else:
        rows = _build_fresh_unseen_challenge_lines()
        vec_ids = [vid for vid, _ in rows]
        payload_bytes = ("\n".join(line for _, line in rows) + "\n").encode("utf-8")
        raw_lines = [line for _, line in rows]
        source_kind = "fresh_csprng_unseen_vectors"

    py_raw = run_engine_raw("python", payload_bytes)
    rs_raw = run_engine_raw("rust", payload_bytes)
    if py_raw != rs_raw:
        raise RuntimeError("Python/Rust raw-byte divergence while minting private challenge!")
    py_out = _decode_raw_lines(py_raw)
    if len(py_out) != len(raw_lines):
        raise RuntimeError(f"Output line count mismatch: got {len(py_out)}, expected {len(raw_lines)}")

    inputs_out = out_dir / "challenge_inputs.jsonl"
    inputs_out.write_bytes(payload_bytes)
    inputs_sha = hashlib.sha256(inputs_out.read_bytes()).hexdigest()

    public_entries = []
    private_salts = []
    for vec_id, out_line in zip(vec_ids, py_out):
        salt_hex = secrets.token_hex(32)
        canon = canonical_verdict_json(json.loads(out_line))
        commit = compute_commitment(vec_id, salt_hex, canon)
        public_entries.append({"id": vec_id, "commitment_sha256": commit})
        private_salts.append({"id": vec_id, "salt_hex": salt_hex})

    pub_doc = {
        "schema": "scitt-time-anchor-blind-challenge-public/v1",
        "version": "3.0.0",
        "domain_tag": DOMAIN_TAG,
        "source_kind": source_kind,
        "inputs_file": "challenge_inputs.jsonl",
        "inputs_sha256": inputs_sha,
        "vector_count": len(public_entries),
        "verdict_fields": list(VERDICT_FIELDS),
        "canonical_json_spec": CANONICAL_JSON_SPEC,
        "salts_withheld": True,
        "commitments": public_entries,
    }
    priv_doc = {
        "schema": "scitt-time-anchor-blind-challenge-salts-private/v1",
        "version": "3.0.0",
        "domain_tag": DOMAIN_TAG,
        "inputs_sha256": inputs_sha,
        "salts": private_salts,
    }
    (out_dir / "commitments_public.json").write_text(json.dumps(pub_doc, indent=2) + "\n", encoding="utf-8")
    priv_path = out_dir / "salts_private.json"
    priv_path.write_text(json.dumps(priv_doc, indent=2) + "\n", encoding="utf-8")
    os.chmod(priv_path, 0o600)
    print(
        f"Minted CSPRNG blind challenge in {out_dir} ({len(public_entries)} vectors, "
        f"source={source_kind}, 256-bit salts chmod 0600, inputs_sha256={inputs_sha[:16]}...)."
    )


def verify_private_challenge(challenge_dir: Path, outputs_path: Path, emit_attestation: bool) -> None:
    """Verify a third-party runner's submitted JSONL outputs during the reveal phase."""
    inputs_file = challenge_dir / "challenge_inputs.jsonl"
    pub_file = challenge_dir / "commitments_public.json"
    priv_file = challenge_dir / "salts_private.json"

    pub_doc = json.loads(pub_file.read_text(encoding="utf-8"))
    priv_doc = json.loads(priv_file.read_text(encoding="utf-8"))
    inputs_sha = hashlib.sha256(inputs_file.read_bytes()).hexdigest()
    if pub_doc["inputs_sha256"] != inputs_sha or priv_doc["inputs_sha256"] != inputs_sha:
        raise RuntimeError("Challenge inputs_sha256 mismatch across inputs/public/private files!")

    salts_by_id = {row["id"]: row["salt_hex"] for row in priv_doc["salts"]}
    entries = pub_doc["commitments"]
    out_bytes = outputs_path.read_bytes()
    out_lines = _decode_raw_lines(out_bytes)
    if len(out_lines) != len(entries):
        raise RuntimeError(f"Expected {len(entries)} output lines in {outputs_path}, got {len(out_lines)}")

    mismatches: List[str] = []
    for entry, out_line in zip(entries, out_lines):
        vec_id = entry["id"]
        salt_hex = salts_by_id.get(vec_id)
        if not salt_hex:
            raise RuntimeError(f"Missing private salt for {vec_id}")
        canon = canonical_verdict_json(json.loads(out_line))
        got_commit = compute_commitment(vec_id, salt_hex, canon)
        if got_commit != entry["commitment_sha256"]:
            mismatches.append(vec_id)

    outputs_sha = hashlib.sha256(out_bytes).hexdigest()
    if mismatches:
        raise RuntimeError(
            f"Private challenge reveal FAILED on {len(mismatches)}/{len(entries)} vectors: {mismatches}"
        )

    if emit_attestation:
        print(json.dumps({
            "schema": "scitt-time-anchor-blind-reveal-attestation/v1",
            "version": "3.0.0",
            "challenge_dir": str(challenge_dir),
            "vector_count": len(entries),
            "matched": len(entries),
            "inputs_sha256": inputs_sha,
            "outputs_sha256": outputs_sha,
            "verdict": "PASS",
        }, indent=2))
    else:
        print(
            f"Private Challenge Reveal PASS: {len(entries)}/{len(entries)} vectors verified "
            f"(outputs_sha256={outputs_sha[:16]}...)"
        )


def verify_pack(engines: List[str], custom_cmd: Optional[str], emit_attestation: bool) -> None:
    payload_bytes = INPUTS_PATH.read_bytes()
    inputs_sha = hashlib.sha256(payload_bytes).hexdigest()
    meta = json.loads(COMMITMENTS_PATH.read_text(encoding="utf-8"))
    if meta["inputs_sha256"] != inputs_sha:
        raise RuntimeError(f"inputs_sha256 mismatch: file={inputs_sha} manifest={meta['inputs_sha256']}")

    entries = meta["commitments"]
    raw_by_engine: Dict[str, bytes] = {}
    targets = ["custom"] if custom_cmd else engines

    for tgt in targets:
        raw_out = run_engine_raw(tgt, payload_bytes, custom_cmd=custom_cmd if tgt == "custom" else None)
        out_lines = _decode_raw_lines(raw_out)
        if len(out_lines) != len(entries):
            raise RuntimeError(f"[{tgt}] expected {len(entries)} output lines, got {len(out_lines)}")
        for entry, out_line in zip(entries, out_lines):
            parsed = json.loads(out_line)
            canon = canonical_verdict_json(parsed)
            got_commit = compute_commitment(entry["id"], entry["salt_hex"], canon)
            if got_commit != entry["commitment_sha256"]:
                raise RuntimeError(
                    f"[{tgt}] commitment mismatch on {entry['id']}: got={got_commit} expected={entry['commitment_sha256']}"
                )
        raw_by_engine[tgt] = raw_out

    if len(raw_by_engine) > 1:
        ref_name = targets[0]
        ref_raw = raw_by_engine[ref_name]
        for other in targets[1:]:
            if raw_by_engine[other] != ref_raw:
                raise RuntimeError(f"Raw byte-exact output divergence between {ref_name} and {other}!")

    ref_digest = hashlib.sha256(raw_by_engine[targets[0]]).hexdigest()
    if emit_attestation:
        print(json.dumps({
            "schema": "scitt-time-anchor-blind-run-attestation/v1",
            "version": "3.0.0",
            "engines_verified": targets,
            "vector_count": len(entries),
            "matched": len(entries),
            "inputs_sha256": inputs_sha,
            "outputs_sha256": ref_digest,
            "byte_exact_cross_engine_parity": True,
            "verdict": "PASS",
        }, indent=2))
    else:
        print(
            f"Blind Salted-Commitment Pack PASS: {len(entries)}/{len(entries)} verified across "
            f"{','.join(targets)} (0 raw-byte divergences, outputs_sha256={ref_digest[:16]}...)"
        )


def main() -> None:
    ap = argparse.ArgumentParser(description="Blind Salted-Commitment Verification Pack for scitt-time-anchor")
    ap.add_argument("--generate-pack", action="store_true", help="Regenerate spec_vectors/blind_vectors_*")
    ap.add_argument("--generate-private-challenge", type=Path, default=None, help="Mint CSPRNG-salted blind challenge on fresh unseen vectors into dir")
    ap.add_argument("--inputs", type=Path, default=None, help="Optional custom unseen JSONL file for --generate-private-challenge")
    ap.add_argument("--allow-demo-inputs", action="store_true", help="Allow reusing the published open pack for --generate-private-challenge (demo only)")
    ap.add_argument("--verify-private-challenge", type=Path, default=None, help="Verify submitted runner outputs against a private challenge dir (reveal phase)")
    ap.add_argument("--outputs", type=Path, default=None, help="Submitted runner JSONL output file for --verify-private-challenge")
    ap.add_argument("--engine", choices=["python", "rust", "wasm", "all"], default="all")
    ap.add_argument("--cmd", default=None, help="Run an external third-party verifier command instead of built-in engines")
    ap.add_argument("--emit-attestation", action="store_true", help="Print JSON attestation digest for independent reporting")
    args = ap.parse_args()

    if args.generate_pack:
        generate_pack()
        return
    if args.generate_private_challenge is not None:
        generate_private_challenge(
            args.generate_private_challenge,
            custom_inputs=args.inputs,
            allow_demo_inputs=args.allow_demo_inputs,
        )
        return
    if args.verify_private_challenge is not None:
        if args.outputs is None:
            ap.error("--verify-private-challenge requires --outputs <submitted.jsonl>")
        verify_private_challenge(args.verify_private_challenge, args.outputs, emit_attestation=args.emit_attestation)
        return

    engines = ["python", "rust", "wasm"] if args.engine == "all" else [args.engine]
    verify_pack(engines, custom_cmd=args.cmd, emit_attestation=args.emit_attestation)


if __name__ == "__main__":
    main()

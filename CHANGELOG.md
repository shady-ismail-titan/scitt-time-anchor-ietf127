# Changelog

All notable changes to this project are documented in this file.

## [3.0.0] - 2026-11-29

### Security & Protocol Hardening (Zero-Trust & Clean-Room Red-Team Audit)
- **Fail-Closed RFC 9942 Header `394` Receipt Validation (`P0-04`)**: Both `cbor_scitt.py` and `cbor.rs` now fail closed (`None`) in `compute_scitt_ots_tbs_bytes` whenever unprotected header `394` or `"scitt_receipt"` is present yet malformed (e.g., wrong type, empty array, or empty receipt bytes), even when `require_receipt=false`, preventing silent downgrade to a 3-element no-receipt commitment (`N37`).
- **Fail-Closed CLI Flags & WASM ABI Mode Guard (`P0-02`, `P2-01`)**:
  - `scitt_time_anchor_rs` (`main.rs`) now rejects unrecognized CLI flags (e.g., `--strict`, `--unknown`) and missing `--mode` operands with exit code `2`, matching Python `argparse` and preventing silent fallback to `--mode draft08` (`N39`).
  - `wasm_evaluate_jsonl(default_mode_id)` rejects any mode ID other than `0` (`draft08`) or `1` (`strict`) with `{"error": "invalid_mode"}`, and `wasm_prepare_input` clears `OUTPUT_BUF` on every invocation to prevent stale cross-call output reads.
- **Bit-Identical Triple-Engine JSON Parser & Serializer Parity (`P0-01`, `P0-05`)**:
  - Extended Python `_strict_object_pairs` (`cli.py`) to recursively reject lone UTF-16 surrogates inside arbitrarily nested JSON arrays, matching Rust/WASM (`{"error": "bad_json"}`, `N35`).
  - Aligned Python (`ensure_ascii=False`) and Rust `escape_json_str` (`\b`, `\f`, raw UTF-8) for byte-for-byte identical JSON output lines across all three engines (`N36`).
- **Fail-Closed JSONL Schema Validation & Python Library Invariants (`P1-01`, `P1-02`)**:
  - Synchronized strict Step-0 rejection across Python, Rust, and WASM for non-string `mode`, unknown/non-string `input_mode`, non-string `proof_bundle_cbor_b64`, negative/non-integer `min_confirmations`, non-boolean `require_receipt`/`require_rfc6962_batch`, non-string `expected_ledger_id`, and unknown/non-string `candidate_store.source` (`N38`).
  - Enforced non-negative `u64` height bounds in `ValidatedHeaderChain.__init__` and `CandidateHeaderStore.__init__`, and strict 160-hex-character zero-whitespace decoding in `ValidatedHeaderChain.select_best_fork` (`N39`).
- **Allowlist-Only OWASP ASVS 5.0 Local HTTP Server & Staged GitHub Pages (`P0-03`, `P2-03`)**:
  - Replaced wide-open `SimpleHTTPRequestHandler` in `web/server.py` with an explicit static `ALLOWED_FILES` allowlist (eliminating `GET /server.py` source disclosure), strict URI/symlink containment, `15s` socket timeout, non-leaky `Server` header, RFC 9110 empty `HEAD` error bodies, and all 7 OWASP ASVS 5.0 headers (`CSP` with `font-src 'self'; base-uri 'none'; form-action 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `COOP`, `CORP`).
  - Hardened `.github/workflows/pages.yml` to run `sha256sum -c SHA256SUMS.txt` and stage only allowlisted offline assets into `_site/` (never publishing `web/server.py` or `__pycache__/`).
- **2026 EU CRA, CycloneDX 1.6 & Offline Typography Craft (`P1-03`, `P1-04`, `P2-02`)**:
  - Updated `SECURITY.md` to EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14 **24-hour** early-warning acknowledgement SLA and 7-day triage target.
  - Upgraded `sbom.cdx.json` to **CycloneDX 1.6** with verified SHA-256 hashes, added PEP 561 `py.typed` marker, expanded `pyproject.toml` classifiers (`Python 3.13`–`3.15`) and URLs (`Issues`, `Changelog`), and replaced `LICENSES/OFL-1.1.txt` with the exact canonical unmodified SPDX `OFL-1.1` text.
  - Bundled self-hosted `OFL-1.1` `.woff2` fonts (`Geist` + `IBM Plex Mono`) in `web/fonts/` with `REUSE.toml` override attributions (zero external requests), fixed `390px` mobile 4-tab wrapping into a `2x2` grid (`>= 44px` tap targets), added `@media (prefers-reduced-motion: reduce)`, fixed `.diff-line` wrapping, updated `web/assets/scitt-time-anchor-v3-og.png`, and added `FileReader` `onerror`/`try-catch` guards in `web/app.js`.
- **Deep Multi-Wave Red-Team Hardening & Sparse-Slice Chainwork Defense (`R3-01`–`R3-05`, `R4-01`–`R4-11`, `W3-01`, `CB-01`–`CB-06`)**:
  - **Sparse-Slice Chainwork Replay, Mid-Epoch Compact `nBits`, Block-1 `min(h, 11)` MTP & Strict Receipt-Override Guard (`R4-01`, `N41`, `N43A`, `N43B`, `N44A`, `N44B`):** Both `bitcoin.rs` and `bitcoin_chain.py` reject duplicate `block_hash_internal` entries across distinct heights when `verify_pow_and_links` is enabled (`N41`), enforce exact compact `parsed.nbits == prev_hdr.nbits` equality mid-epoch (`N43A`, closing compact target aliasing such as `0x18010000` vs `0x19000100`), and enforce Bitcoin Core's exact `GetMedianTimePast` header rule over the preceding `min(h, 11)` ancestors from Block 1 onward (`N43B`, `N44A`). Both `cbor_scitt.py` and `cbor.rs` validate any present embedded header `394`/`"scitt_receipt"` in `strict=True` even when explicit `receipt_bytes` override is passed (`N44B`), alongside explicit `argmin(H)` selection in `verifier.py` and `verifier.rs` (`14/14` Rust unit tests, `148/148` conformance).
  - **Strict RFC 8259 `\uXXXX` Hex Parity (`R3-01`, `N40`):** `json_min.rs` validates all 4 escape bytes with `is_ascii_hexdigit()` prior to `u32::from_str_radix`, rejecting `\u+041` identically to Python.
  - **WASM Batch DoS, Dissector Bounds, `--lock-mode` & Test Concurrency (`R3-02`, `R3-03`, `R4-05`–`R4-07`, `CB-01`, `N42`):** Enforced `MAX_WASM_JSONL_LINES = 4_096`, `MAX_WASM_OUTPUT_BYTES = 16 MiB`, `MAX_BASE64_INPUT_BYTES = 8 MiB`, per-line UTF-8 `bad_json` parity, pre-check `INPUT_BUF` clearing on oversize requests, bounded Bitcoin height parsing inside attestation payloads, non-canonical version `parse_error`, opt-in `--lock-mode` policy lock preventing untrusted JSONL `"mode"` downgrade (`N42`), and crate-wide `TEST_LOCK` synchronization across `lib.rs` and `wasm_api.rs` (`12/12` Rust unit tests passing across parallel runs).
  - **Production `-OO` Safety & Browser UI / HTTP Server Hardening (`R3-04`, `R4-02`, `R4-08`–`R4-11`, `CB-03`):** Removed final production `assert` statements from `verifier.py` and `ots_parser.py` (verified across Python `3.11`–`3.15` under `-OO`), completed exhaustive `deriveStepTrace` (`steps 0..=11`), guarded raw-JSONL fast path with `!explorerOnly`, added `sessionTheme` fallback for restricted `localStorage` and `inputGeneration` stale-`FileReader` guard, and hardened `web/server.py` with strict `--prefix` 404 isolation, origin-form/`//` path rejection (`400`), RFC 9110 bodyless `204`/`HEAD`, explicit `405 Method Not Allowed` + `Allow: GET, HEAD`, and `9/9` OWASP headers (including `COEP: require-corp`) on every response including error paths.
  - **CI/CD, SLSA L3 Split & OIDC Trusted Publishing Supply-Chain Hardening (`R3-05`, `R4-03`, `R4-04`, `W3-01`, `CB-02`):** Split both `release.yml` and `publish-pypi.yml` into read-only `build-and-verify` and isolated attestation/publishing jobs with cross-job SHA-256 verification and `concurrency:` guards; added `--locked` to Cargo CI/release commands; set `draft: true` on `release.yml` so human release publication triggers PyPI OIDC cleanly; unified full `W3-01` sdist+wheel forensics (all PEM private-key markers, all GitHub token prefixes, zero duplicate/symlink/device/traversal archive members) and double-build WASM checks across `ci.yml`, `release.yml`, and `publish-pypi.yml`; added multi-line-safe `SCITT_WASM_META` + bit-exact `SCITT_WASM_HEX` checks in `pages.yml`.
- **IETF 127 Blind Salted-Commitment Verification Pack (`spec_vectors/blind_vectors_*`, `verification_suite/verify_blind_pack.py`)**:
  - Added 24 opaque-ID (`BLIND-01`–`BLIND-24`) input-only vectors strictly separated from domain-separated SHA-256 salted verdict commitments with raw-byte cross-engine parity verification, a zero-dependency runner supporting built-in engines and external third-party `--cmd` verifiers with JSON run attestations, and a complete private commit-and-reveal challenge workflow (`--generate-private-challenge` minting fresh CSPRNG-nonce unseen vectors with `0o600` private salts + `--verify-private-challenge`).

## [2.0.0] - 2026-11-27

### Added
- **Bitcoin Mainnet Consensus Target, Retarget & Checkpoint Enforcement (`--mode strict`)**:
  - Added Mainnet `powLimit` (`0x1d00ffff`), an empirical post-height-419,328 difficulty policy floor (`0x181fffff`, tighter than every Mainnet block since BIP-113 activation in 2016), mid-epoch target immutability, `4x` / `0.25x` `2016`-block retarget clamping, and exact `CalculateNextWorkRequired` (`target_to_compact_exact` / `GetCompact`) verification (`N17A`–`N18B`, Z3 Finding #8).
  - Verified Bitcoin Mainnet Genesis (height `0`) and canonical consensus milestone checkpoints (`210,000`, `419,328`, `481,824`, `630,000`, `709,632`, `840,000`) whenever present in Mainnet `ValidatedHeaderChain` (`N32`).
- **64-Variant CBOR Framing-Space Study (`verification_suite/experiment_cbor_framing_space_64.py`)**:
  - Empirical `2^6 = 64` variant study modeled on `draft-templeman-scitt-framing-space-01`, verifying `64/64` unique outer SHA-256 hashes, `1/64` acceptance under `v2.0.0 --mode strict` (`63/64` rejected), `100%` `scitt_ots_ctt` relay invariance, and `0` triple-engine divergences (`cbor_framing_space_64_report.json`, `CBOR_FRAMING_SPACE_64_STUDY.md`).
- **17-Gate Supply-Chain, Security & Scientific Reproducibility Hardening**:
  - Full canonical Apache-2.0 `LICENSE` & `LICENSES/Apache-2.0.txt`, FSFE REUSE 3.3 (`REUSE.toml`, `reuse.yml`), `SECURITY.md` (RFC 9116 Safe Harbor VDP), `THREAT_MODEL.md`, `CONTRIBUTING.md` (IETF RFC 8179), `CODE_OF_CONDUCT.md` (IETF RFC 7154 & Contributor Covenant 2.1), `CITATION.cff`, CodeMeta v3.0 `codemeta.json`, ACM/JOSS `REPRODUCIBILITY.md`, OWASP CycloneDX 1.5 `sbom.cdx.json`, OpenVEX v0.2.0 `openvex.json`, OpenSSF OSPS Baseline `v2026.08.28` `osps-baseline.json`, `.github/dependabot.yml`, OpenSSF Scorecard (`scorecard.yml`), 100% commit-SHA-pinned workflows, OpenSSF Gold reproducible WASM double-build + artifact forensics + anti-obfuscation + cross-manifest version parity CI gates, and SLSA v1 tag-release provenance (`release.yml`).
- **Strict RFC 8259 + I-JSON Parser Parity (`N19`) & Deterministic CBOR `COSE_Sign1` Protected Header Check (`N20`)**:
  - Synchronized strict JSONL parsing across Python, native Rust, and WebAssembly (`{"error": "bad_json"}`) and RFC 8949 Section 4.2 deterministic encoding on non-empty `protected_hdr` bytes.
- **Expanded Conformance, Fuzz & Leak Suites**:
  - Expanded conformance suite from `96` to `131` cases (`N17A`–`N34`) verified identically across Python, Native Rust, and Offline WebAssembly; `11/11` Z3 SMT theorems; `120,000` single-instance WASM calls (`0` B steady-state heap delta).
- **Reproducible Packaging & Upgraded Offline Browser WASM Lab (`web/`)**:
  - Added PEP 621 `pyproject.toml`, `--version` CLI flags, interactive `Mode: draft08` vs `Mode: strict (v2.0)` selector, step-by-step verdict trace banner, consensus telemetry panel, strict zero-egress CSP (`connect-src 'none'`), and 9 live verification presets.

### Fixed (All 8 Confirmed Python / Rust / WASM Divergences Eliminated -> 0/8)
- **DIV-1 (RFC 8259 Section 2 JSON Whitespace Parity)**: Restricted `skip_ws()` in `scitt_time_anchor_rs/src/json_min.rs` and line trimming in `main.rs`, `wasm_api.rs`, and `cli.py` to the four RFC 8259 whitespace bytes (`0x20`, `0x09`, `0x0a`, `0x0d`), rejecting form-feed (`0x0c`) identically across all three engines (`N21`).
- **DIV-2A & DIV-2B (RFC 4648 Section 3.5 Base64 Parity)**: Updated `decode_base64` (`sha256.rs`) and `_decode_b64_exact` (`cli.py`) to strip only RFC whitespace (` \t\r\n`), reject mid-stream `=` padding (`"AA==AA=="`), and reject non-zero trailing padding bits (`"AB=="`, `"AAB="`) (`N22`, `N23`).
- **DIV-3 (Canonical Block Height Keys)**: Restricted `headers_hex` keys in both `engine.rs` and `cli.py` / `bitcoin_chain.py` to canonical unsigned decimal ASCII (`"0"` or `[1-9][0-9]*` `<= u64::MAX`), rejecting leading `"+"`, leading zeros (`"01"`), negatives, and overflow (`N24`).
- **DIV-4 (Fail-Closed `min_chainwork_hex` in `strict`)**: Rejected non-null, non-string `min_chainwork_hex` values (integers, booleans, arrays, objects) in `engine.rs` and `bitcoin_chain.py`, matching `cli.py` (`N25`).
- **DIV-5 (`verify_rfc6962_batch_prefix` Sync)**: Synchronized `scitt_time_anchor_py/scitt_time_anchor/ots_parser.py` 100% with `scitt_time_anchor_rs/src/ots.rs` (`N26`).
- **DIV-6 (CBOR Semantic Duplicate Map Key Rejection)**: Updated `cbor.rs` to detect and reject duplicate semantic CBOR map keys (`{0x01: v1, 0x18 0x01: v2}`) in both `draft08` and `strict` profiles (`N27`).
- **DIV-7 (`extract_embedded_receipts` Precedence & Ambiguity Guard)**: Aligned Rust `cbor.rs` with Python's `394`-over-`"scitt_receipt"` priority in `draft08`, and rejected simultaneous `394` + `"scitt_receipt"` headers as ambiguous in `strict` across both Python and Rust (`N28`).

### Security & DoS Hardening (All 6 Hardening Targets Closed)
- **SEC-1 (6-Confirmation Floor in `--mode strict`)**: Enforced `effective_min_conf = max(min_confirmations, 6)` in `verifier.py` and `verifier.rs` (`N29`).
- **SEC-2 (RFC 9052 Section 3 Empty Protected Header)**: Rejected `COSE_Sign1` envelopes encoding an empty protected header as `b"\xa0"` instead of canonical zero-length `b""` in `--mode strict` (`N30`).
- **SEC-3 (CBOR ProofBundle Integer Key 4 Validation)**: Enforced `Text` (`origin_id`) typing on integer key `4` in `parse_proof_bundle_cbor` across Python and Rust (`N31`).
- **SEC-5 (`O(N)` UTF-8 JSON String Parsing)**: Replaced `O(N^2)` tail UTF-8 rescanning in `json_min.rs` with `O(1)`-per-scalar lead-byte width slicing, cutting 50 KB non-ASCII JSON parse latency from ~190–288 ms to `< 1 ms` (`N33A`).
- **SEC-CLI-LINE (Bounded 4 MiB JSONL Line Cap)**: Enforced `MAX_JSON_LINE_BYTES = 4_194_304` with bounded streaming line readers in both `cli.py` and `main.rs` (`N33B`).
- **SEC-6 (Linear-Time Shared-Prefix OTS DAG Evaluator & Total-Ops Cap)**: Replaced per-branch op-stack cloning and redundant replay with a topological shared-prefix DAG evaluator (`ots_deserialize_dag` / `eval_branch_digests`) plus hard total-operation caps (`DRAFT08_MAX_TOTAL_OPS = 16_384`, `STRICT_MAX_TOTAL_OPS = 1_024`), eliminating the 4,090×256 `0xFF` prefix-amplification bomb (`N34`).
- **SEC-WASM-DISSECT (WASM Dissector Explosion Cap)**: Enforced `MAX_DISSECT_SPANS = 2048` and `MAX_DISSECT_BRANCHES = 256` inside `wasm_api.rs::Dissector`.

### Changed
- Maintained `--mode draft08` as the backward-compatible default CLI profile.
- Rebuilt `web/scitt_time_anchor.wasm` with bit-for-bit reproducible `SOURCE_DATE_EPOCH` + `--remap-path-prefix` flags and regenerated `web/wasm_bundle.js` and `web/presets.js`.

## [1.0.0] - 2026-11-15

### Added
- Initial IETF 127 Hackathon clean-room release (`c647959`) targeting `draft-fassbender-scitt-time-anchor-08`:
  - Pure Python 3 standard-library verifier (`scitt_time_anchor_py`), safe `#![forbid(unsafe_code)]` Rust verifier (`scitt_time_anchor_rs`), and zero-import `wasm32-unknown-unknown` build.
  - `96`-case Appendix D.1–D.7 conformance + Z3 witness suite, `10` Z3 SMT theorems (`7` protocol findings + `3` soundness proofs), `50,000`-vector triple-engine differential suite, and `100,000`-mutation fuzz suite.
  - `16 × 8` cross-organization interoperability matrix across 7 external implementations (`MULTI_VENDOR_INTEROP_REPORT.md`).
  - Illustrative non-normative `-09` feedback diff (`draft09_patch/draft-fassbender-scitt-time-anchor-09-proposed.diff`) and wire-hex negative vectors `N9`–`N16`.

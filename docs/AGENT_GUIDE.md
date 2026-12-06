# AGENT_GUIDE.md

Technical reference for contributors and coding agents working in the **Veylith** repository.

## 1. Repository State & Honest Boundaries

Veylith is an **experimental, unaudited Layer-1 blockchain prototype** (`v0.2.0-alpha`) in pure safe Rust (`rustc 1.96.0` verified):

- **Unaudited Cryptography:** Neither `veylith-crypto` nor `veylith-prover` has received third-party security audits. Do not describe prototype test results as audit sign-off.
- **Prover Scope:** `VeyBatchAir` (`128`-bit conjectured PQ FRI) is wired into `NodeEngine::execute_committed_anchors` wave certification (`GET /api/state`), while `fcmp::VeyFcmpAir` (depth-32 Poseidon2 FCMP STARK) runs in unit tests and `veylith-sim` only. Individual transactions in `veylith-ledger` verify Ristretto255 Pedersen sums, `RangeProof64`, DLEQ spend auth, and Triptych ring proofs.
- **Staking & Node Bootstrap Boundary:** `veylith-ledger` (`ValidatorBondRecord`) and `veylith-consensus` (`select_epoch_committee_stake_weighted`) implement dynamic staking and ECVRF sortition, while local `veylith-node` testnet harnesses still initialize bootstrap validator committees at startup.
- **Local Verification vs. Open External Gates:** Gate 0, Milestone 1 (`VYLTP`/`VYLTZ` addresses, `VYLT:` POS URIs, hidden-index `RingSpend` on `Unshield`), and Milestone 2 core deliverables (`PQ-0` `128`-bit FRI, `X25519 + ML-KEM-768`, `DagHeader`/`VeyTx` suite tags, dynamic `VeilStake`, `PoolFreezeState`, `VeyBatchAir` wave certs, `Slash` P2P relay, `/api/checkpoint`, `peers.json`/`--dns-seed`, and Wave 1-3 security fixes) pass `206` workspace tests, `22` adversarial checks, and `5,900` fuzz mutations. Distributed multi-host testnet soaking, third-party audits, offline BSC archive challenges, and CEX staging remain open in [ROADMAP.md](../ROADMAP.md).

---

## 2. Acyclic Crate Hierarchy & Module Map

Keep dependencies strictly acyclic across layers:

```text
Layer 0 (leaves):  veylith-crypto              veylith-prover
                         │                           │
Layer 1:           veylith-ledger (veylith-crypto)   │
                     ├───┼───────────────┐           │
Layer 2:   veylith-consensus  veylith-storage  tools/bsc-forensics
                     │                               │
Layer 3:           veylith-net (crypto, ledger, consensus)
                     │                               │
Layer 4:           veylith-node (crypto, prover, ledger, consensus, storage, net)
                     ├────────────────────┐
Layer 5:      veylith-wallet          veylith-sim (+ prover, consensus, storage, wallet)
                     ├────────────┐
Layer 6:     veylith-desktop  veylith-explorer
```

### Key Submodules by Crate

- `crates/veylith-crypto/src/`:
  - `lib.rs`, `pq_kem.rs` (opt-in `X25519 + ML-KEM-768` hybrid KEM and stealth derivation via `fips203`), `address.rs` (Crockford Base32 `VYLTP`/`VYLTZ` codecs, `VYLT:` URIs, `vylt_t` compatibility), `stealth.rs`, `transparent.rs`, `commitment.rs` (`verify_payment_disclosure_details`), `bulletproof.rs`, `triptych.rs`, `vrf.rs`, `onion.rs`, `merkle.rs`, `poseidon2.rs`, `trapdoor.rs`, `tests.rs`.
- `crates/veylith-prover/src/`:
  - `lib.rs` (`VeyBatchAir` wave accounting at `128`-bit conjectured FRI soundness), `fcmp.rs` (`VeyFcmpAir` depth-32 Poseidon2-12 FCMP).
- `crates/veylith-ledger/src/`:
  - `lib.rs` (`LedgerState`, dynamic `ValidatorBondRecord` registry, zero-inflation `ecosystem_infra_motes` bonds, `PoolFreezeState` PQ recovery, MASP turnstiles, snapshot validation), `tx.rs` (`VeyTx`, `TX_CRYPTO_SUITE_V1`, hidden-index `Unshield`, `TransparentOutput`), `verify.rs` (`VerifiedCryptoTx`, `verify_slash_stateless`), `error.rs`, `codec.rs` (canonical LEB128 + binary v2 codecs), `monetary.rs`, `tests.rs`.
- `crates/veylith-consensus/src/`:
  - `lib.rs` (`VeyDag` causal ordering, `DagHeader` suite-bound v1/v2 codec, equivocation convergence, `select_epoch_committee_stake_weighted`).
- `crates/veylith-storage/src/`:
  - `lib.rs`, `file.rs` (`FileLedgerStore` atomic checkpoints, authenticated WAL, mutex-guarded `signed_rounds.json`), `redb.rs` (`RedbLedgerStore` MAC-authenticated headers, accounts, validator bonds, and freeze state), `tests.rs`.
- `crates/veylith-net/src/`:
  - `lib.rs` (`P2pNode`, configured-vs-PEX peer isolation, private-IP blocking, TCP idle limits, cursor telemetry), `discovery.rs` (`peers.json` atomic store, `resolve_dns_seeds`), `wire.rs`, `dandelion.rs`, `peer.rs` (`PeerTable`, suite-checked `PreVerifyGate`), `bridge.rs`, `obfs.rs`, `quic.rs` (Ed25519 mTLS + `TofuCache`), `tests.rs`.
- `crates/veylith-node/src/`:
  - `lib.rs`, `engine.rs` (`NodeEngine`, CSPRNG `faucet_key.secret.hex`, crash-safe epoch rollover, equivocation restore, `128`-bit `VeyBatchAir` wave certs, `Slash` relay, `import_verified_checkpoint`), `rpc.rs` (`/api/checkpoint`, `/api/verify_disclosure`), `http.rs` (strict CRLF, 64 KiB streaming reads, `allowed_hosts`, WS limits), `types.rs`, `main.rs`, `ui.html`, `tests.rs`.
- `crates/veylith-wallet/src/`:
  - `lib.rs`, `keystore.rs` (`WalletStore` with `ZeroizeOnDrop`, 8 MiB Balloon-BLAKE3), `scanner.rs`, `transport.rs` (`RpcClient`, `fetch_checkpoint`, TLS/WSS/SOCKS5/fronting), `tx.rs` (ring `Unshield`, turnstile warnings), `main.rs` (`payment-uri` + CLI), `tests.rs`.
- `crates/veylith-desktop/src/`, `crates/veylith-explorer/src/`, `crates/veylith-sim/src/`, `tools/bsc-forensics/src/`, `specs/`, `scripts/`, `.github/workflows/`.

---

## 3. Non-Negotiable Code & Protocol Invariants

1. **Compiler-Enforced Safety & Lint Discipline:**
   - Root `Cargo.toml` sets `[workspace.lints.rust] unsafe_code = "forbid"` and `[workspace.lints.clippy] all = "warn"`, and every member declares `[lints] workspace = true`.
   - Zero `unsafe` anywhere. Zero `.unwrap()`, `.expect()`, or `panic!()` in library crates or user-facing binaries (`veylith-sim` / tests only).
2. **Exact Integer Arithmetic:**
   - `1 VYLT = 1,000,000,000 motes` (`MOTES_PER_VYLT`, `u64` / `u128` checked math). Zero floating-point math in consensus, ledger, sortition, fee market, or BSC apportionment.
3. **Supply & Pool Turnstile Invariants (`veylith-ledger`):**
   - `LedgerState` tracks `transparent_pool_motes`, `transparent_accounts`, `shielded_pool_motes`, `burned_fees_motes`, `validator_tips_motes`, `validator_rewards_pool_motes`, `ecosystem_infra_remaining_motes`, and `pool_freeze`.
   - Never bypass `LedgerError::ShieldedPoolUnderflow`, `ShieldedPoolFrozen`, or `MixedPassthroughForbidden`. Keep snapshot supply conservation and turnstile-bounded PQ preimage recovery intact.
   - Keep unified `U` nullifier derivation (`derive_key_image_nullifier` / `derive_key_image`) identical across `Shielded`, `RingShielded`, and `Unshield`.
4. **Exchange Compliance Surface (Do Not Break):**
   - Preserve `TransparentKeypair` (`VYLTP...` / transitional `vylt_t...` + `derive_child`), `TransparentAccount { balance_motes, nonce }`, `TransparentOutput { to_pubkey, amount_motes, memo_tag }`, `VeyTx::{Transparent, Unshield, Shield}`, `GET /api/account`, `GET /api/tx?digest=...`, and `POST /api/verify_disclosure` (returning `recipient_view_pk`, `recipient_spend_pk`, `recipient_address`).
5. **Testnet Mode Lockdown (`veylith-node`):**
   - Never expose `/api/demo/*` (except read-only `/api/demo/verify_disclosure`) or unauthorized `OpsGasFloat` spends when `NodeMode::Testnet` is active, and never derive live CLI Testnet faucet keys from hardcoded seeds.
   - Keep `ObfsReplayFilter`, `is_known_relay_peer` allowlisting (configured/pinned peers only, never unauthenticated PEX), pre-ECDH IP rate limiting, and `zeroize` on secret structs intact.
6. **Writing, UI & Comment Discipline:**
   - Use direct, plain ASCII technical prose across docs, code comments, UI labels, and commit messages. Zero em-dashes, en-dashes, emojis, or promotional AI-isms (`cleanly`, `seamlessly`, `robust`, `comprehensive`, `delivers`, `crucially`, `purpose-built`, `unmistakable`, `heritage`, etc.).
   - Keep `veylith-desktop`, `veylith-explorer`, `ui.html`, and CLI free of taglines, redundant subtitles, hero banners, decorative pills/badges (`"Quantum Ready"`, `"Powered by..."`), and chatty empty-state copy.
   - Comment only non-obvious invariants, protocol bounds, or failure modes; avoid README badge walls and comments that restate code.

---

## 4. Verification Commands & Common Gotchas

Run all three CI gates before finishing any non-trivial change:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Targeted simulation and forensics checks:

```bash
cargo run -p veylith-sim --release -- --scenario all
cargo run -p veylith-sim --release -- --scenario stark
cargo run -p veylith-sim --release -- --scenario fcmp
cargo run -p veylith-sim --release -- --scenario fuzz
cargo run -p bsc-forensics --release -- --demo
```

### Cross-Platform & Codec Pitfalls

- **Linux-Only `#[cfg(unix)]` Code:** Permission hardening (`std::os::unix::fs::OpenOptionsExt` with `0o600`) lives behind `#[cfg(unix)]` in `veylith-net`, `veylith-node`, `veylith-storage`, and `veylith-wallet`. Keep imports strictly inside `#[cfg(unix)]` blocks when editing on Windows so both Linux and Windows CI pass.
- **`redb` Header Versioning & MACs:** When changing persisted fields in `RedbLedgerStore`, update both serialization and the authenticated header MAC in `crates/veylith-storage/src/redb.rs`, and keep v2->v3 migration tests passing.
- **Canonical Codec Decoding:** In `crates/veylith-ledger/src/codec.rs`, decode LEB128 varints canonically with checked addition and bounded vector lengths so malformed frames reject without large allocations or panics.
- **Line Endings & GitHub Actions:** `.gitattributes` enforces `eol=lf` broadly, `eol=lf` on `*.sh`, and `eol=crlf` on `*.bat`. Keep GitHub Actions workflows pinned to Node 24-native versions (`actions/checkout@v6`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`).

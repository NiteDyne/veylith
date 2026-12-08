# Veylith Security Audit Scope

**Target Version:** `v0.13.5-alpha` (Audit Freeze Candidate)
**Language & Safety Invariant:** Pure safe Rust (`#![forbid(unsafe_code)]` enforced via `[workspace.lints]` across all 12 workspace crates; zero non-test `.unwrap()`/`.expect()`/`panic!()` in libraries and binaries; checked integer `motes` arithmetic with zero floating-point math in consensus, fee, or ledger logic).

---

## 1. In-Scope Crates

### Tier A: Cryptography & Zero-Knowledge Prover
- `crates/veylith-crypto`:
  - `FIPS 204 ML-DSA-65` (`pq_sig.rs`): key generation, deterministic hardened HD child derivation (`derive_child`), domain-separated signing/verification, bit-255 PQ account/validator ID separation (`is_pq_id`).
  - `FIPS 203 ML-KEM-768 + X25519` (`pq_kem.rs`): hybrid KEM encapsulation/decapsulation, non-canonical X25519 u-coordinate rejection, note memo encryption (`encrypt_pq_note_memo` / `decrypt_pq_note_memo`).
  - `Poseidon2-12` over Goldilocks (`poseidon2.rs`): parity with `p3_goldilocks::default_goldilocks_poseidon2_12()`, canonical limb checks (`< GOLDILOCKS_MODULUS`).
  - Addresses & URIs (`address.rs`): Crockford Base32 `VYLTP...` (66-char suite-v2 public), `VYLTZ...` (66-char suite-v2 PQ shielded address ID commitment), `VYLTPQ:` offline receive bundles, 40-bit BLAKE3 checksums, `VYLT:` POS URIs.
  - Sphinx Onion Routing (`onion.rs`): `ONION_VERSION_PQ = 2`, independent non-ECDLP master seed, per-hop MACs, payload zeroization.
- `crates/veylith-prover`:
  - `VeyNoteV2Air` (`note_v2.rs`): zero-knowledge `HidingFriPcs` + `MerkleTreeHidingMmcs` over degree-3 192-bit `CubicTrinomialExtensionField`, `log_blowup = 3`, `num_queries = 60`, `MIN_NOTE_V2_TRACE_ROWS = 256`, depth-32 FCMP membership proofs, 59-bit boolean range checks, 256-bit Poseidon2-12 rolling nullifier and output sponges, turnstile conservation, explicit algebraic `C_TX_BIND` constraints on `tx_binding_digest`, per-circuit challenger domain separation, canonical `proof_json` cap (`1.5 MiB`).
  - `VeyBatchAir` (`lib.rs`) and `VeyFcmpAir` (`fcmp.rs`): `>= 128`-bit composite conjectured security and `>= 100`-bit proven Johnson-bound security verified via `p3_uni_stark::security`.
  - `FcmpTree` (`fcmp.rs`): depth-32 append-only Poseidon2-12 Merkle accumulator.

### Tier B: Ledger, Consensus & Persistence
- `crates/veylith-ledger`:
  - Dual-lane state machine (`LedgerState::apply_tx`, `LedgerState::from_snapshot`): `VeyTx::{PqTransparent, PqShield, PqShielded, PqUnshield, PqSlash, RegisterPqAddress}` under `pq_only_mode`.
  - Turnstile isolation (`pq_shielded_pool_motes` conservation, duplicate commitment and nullifier rejection, `MAX_VALID_ROOTS = 512` sliding window).
  - Monetary & staking (`monetary.rs`): exact integer emission, `VeilStake` validator bonds, `10x` delegation cap, `14`-epoch unbonding, `>= 80%` liveness reward settlement, equivocation slashing (`90%` burn / `10%` bounty).
  - `compute_pq_outputs_digest`: canonical 256-bit BLAKE3 commitment over all `IndexedPqOutput` records (`leaf_index`, `note_commitment`, `kem_ct`, `memo`).
- `crates/veylith-consensus`:
  - `VeyDag` (`lib.rs`): 3-round causal DAG-BFT (`WAVE_ROUNDS = 3`), `DAG_HEADER_SUITE_V2_MLDSA` (`ML-DSA-65`) headers, indirect anchor commits, wave-indexed leader rotation, `known_equivocators` anti-cascade retention, `needed_parents_by_ref` decoy-flood bounds, `epoch_seal_min_round` rollover sealing, `select_epoch_committee_pq_hash`, digest-deduplicated `headers`.
  - Bounded Quint formal models: `specs/veydag.qnt`, `specs/veil_stake.qnt` (model-checked for `n = 4, f = 1, 8` rounds).
- `crates/veylith-storage`:
  - `RedbLedgerStore` (`redb.rs`): ACID incremental persistence, `REDB_PAGE_CACHE_BYTES = 64 MiB`, canonical raw-byte header MAC verification, `REDB_ANTI_EQUIVOCATION` pre-sign WAL MACs, `REDB_PQ_OUTPUTS`, `REDB_PQ_NULLIFIERS`, `REDB_PQ_ADDR_DIR`.
  - `FileLedgerStore` (`file.rs`): cross-process OS `File::lock()`, single-syscall atomic `rename` with parent-dir `fsync`.

### Tier C: Network, Node Engine & Wallet
- `crates/veylith-net`:
  - `EncryptedPeerStream` v4 (`wire.rs`): mutual `ML-DSA-65` peer auth + `X25519 + ML-KEM-768` handshake + post-KDF key confirmation MACs + v4 BLAKE3 pins + TOFU LRU cache.
  - `ObfsBridgeStream` v3 (`obfs.rs`): timestamped replay window and hashed handshake padding.
  - Pure-Rust PQ TLS 1.3 (`pq_tls.rs`): `X25519MLKEM768` (`0x11EC`), TLS 1.2 disabled.
  - `WireMessage::{SyncRequest, CheckpointBundle, PqNotesRequest, PqNotesPage}`: binary codec bounds, unsolicited gossip rejection, per-IP rate limits, `PreVerifyGate`, NAT64/6to4/Teredo SSRF filtering.
- `crates/veylith-node`:
  - `NodeEngine` (`engine.rs`): consensus-ordered execution behind `VeyDag::ordered_causal_history`, irreversible monotonic `pq_only_mode` enforcement (byte 0/1 and JSON pre-parse rejection of classical v1 frames), atomic epoch rollover with `checkpoint_prior_participation` preservation across mid-epoch frontier sync, `MAX_RECENT_APPLIED_TX_BYTES = 32 MiB` cache cap.
  - Constant-size detached checkpoints (`CHECKPOINT_INLINE_PQ_OUTPUTS_CAP = 32`): `2f+1` `ML-DSA-65` quorum pre-verification (`verify_checkpoint_quorum_for_detached_fetch`) prior to paginated P2P note fetch, `pq_outputs_digest` and `pq_fcmp_root` verification, anti-downgrade checks.
  - HTTP/WSS RPC (`http.rs`, `rpc.rs`): per-route body limits, CSRF/Origin checks, `POST /api/verify_pq_disclosure`, read-lock drop before JSON serialization.
- `crates/veylith-wallet`:
  - Balloon-BLAKE3 v2 encrypted keystore (`keystore.rs`), passphrase/seed zeroization, local BLAKE3 verification of `/api/pq_keys` directory entries, offline `build_pq_transparent_tx_offline`, `create_pq_disclosure`.

---

## 2. Out of Scope / Known Pre-Mainnet Deferred Items

1. **On-Chain Restitution Claim Transactions (`VeyTx::ClaimRestitution`, `ClaimRestitutionVesting`, `FinalizeRestitutionBurn`):** Not yet implemented on-chain; `RestitutionVault` and `tools/bsc-forensics` currently provide isolated offline proof generation and accounting only (tracked in `ROADMAP.md` Milestone 4 Item 1).
2. **Classical v1 ECC Code Paths:** Classical Ristretto255/Bulletproofs/Triptych transactions, v1 headers, v1 onions, and tag-6 Schnorr attestations are disabled under default `pq_only_mode` and retained only for legacy compatibility tests. The security boundary in scope is that `pq_only_mode` rejects all v1 inputs fail-closed at pre-parse/byte-0.
3. **UI / Presentation Layers:** `crates/veylith-desktop` layout/rendering and `crates/veylith-explorer/src/explorer.html` styling (note: `veylith-explorer/src/lib.rs` HTTP proxy limits and rate limiting remain in scope).
4. **Live Infrastructure Operations:** Cloud host configuration, DNS, and TLS certificate automation are outside repository scope.

---

## 3. Threat Model & Core Security Invariants

1. **Supply Conservation (Zero Silent Inflation):**
   - `transparent_pool_motes + sum(transparent_accounts) + shielded_pool_motes + pq_shielded_pool_motes + burned_fees_motes + validator_rewards_pool_motes - total_minted_rewards_motes` equals exact genesis supply across every state transition and epoch rollover.
   - `pq_shielded_pool_motes` turnstile prevents any shielded spend or unshield from withdrawing more than has entered the PQ shielded pool.
2. **Post-Quantum Only Enforcement:**
   - Once `pq_only_mode` is active, classical v1 txs, DAG headers, onions, and checkpoint attestations are rejected before classical decoders run; checkpoint imports cannot downgrade `pq_only_mode`.
3. **Consensus Safety & Liveness (`f < n / 3`):**
   - No two honest validators commit conflicting anchor histories or diverge on epoch reward settlement (including replicas syncing mid-epoch via bounded frontier checkpoints).
   - Double-signing yields cryptographic `VeyTx::PqSlash` evidence slashing the equivocator's bond and excluding it from quorum attestations.
4. **Detached Checkpoint Authenticity:**
   - A syncing validator or observer verifies `2f+1` trusted local committee `ML-DSA-65` attestations before requesting paginated PQ notes, and rejects any note batch whose `compute_pq_outputs_digest` or rebuilt `pq_note_tree.root()` deviates from the attested summary.
5. **DoS & Memory Safety:**
   - Unauthenticated network peers cannot panic a node, exhaust RAM past bounded caps (`REDB_PAGE_CACHE_BYTES`, `MAX_RECENT_APPLIED_TX_BYTES`, `MAX_CHECKPOINT_BUNDLE_BYTES`, `MAX_ENCODED_TX_BYTES`), or force expensive proof verification past per-IP rate limits.

---

## 4. Build, Test & Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --release -p veylith-sim -- --scenario all
cargo run --release -p veylith-sim -- --scenario stark
cargo run --release -p veylith-sim -- --scenario fcmp
cargo run --release -p veylith-sim -- --scenario fuzz
cargo run --release -p bsc-forensics -- --demo
```

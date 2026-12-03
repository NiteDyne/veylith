# Veylith Roadmap

> **Current Release:** `v0.7.0-alpha` (Experimental / Unaudited Prototype)
> **Scope Boundary:** No third-party cryptography or security audits have been performed yet, and hosted testnet tokens have zero monetary value. See [README.md](README.md) for build and test instructions.

---

## Current Status

- **Workspace & CI:** 12-crate pure safe Rust workspace (`unsafe_code = "forbid"`, `clippy::all = "warn"`, `rustfmt`), `245` passing unit/integration tests, a `22`-vector adversarial suite (`veylith-sim --scenario all`), and a `5,900`-mutation zero-panic fuzz harness (`--scenario fuzz`), plus Linux/Windows GitHub Actions (`ci.yml`, `release.yml`).
- **Dual-Lane Ledger & `PQ-0` Cryptographic Suite:** Default Ristretto255 MASP privacy (`DKSAP-v2`, constant-time 672B Bulletproofs, 1-of-64 `triptych` `RingShielded` and hidden-index `Unshield`, unified `U` nullifiers, hedged Schnorr/ECVRF nonces, empty-sentinel BLAKE3/Poseidon2 accumulators) paired with exchange-compatible `VYLTP` transparent accounts and `VYLTZ` stealth addresses (`VYLT:` POS QR URIs, transitional `vylt_t` compatibility). `veylith-crypto` adds opt-in `X25519 + ML-KEM-768` hybrid stealth KEM (`pq_kem.rs`, canonical X25519 u-coordinate validation, direct `keygen_from_seed`), streaming bounded `Poseidon2Accumulator` deserialization, value/asset-bound disclosure DLEQs, and version-authenticated Sphinx MACs; `veylith-prover` runs zero-knowledge `HidingFriPcs` + `MerkleTreeHidingMmcs` at `128`-bit conjectured PQ FRI soundness (`VeyBatchAir` 256-bit in-circuit Poseidon2-12 wave sponge, `VeyFcmpAir` in-circuit 256-bit Poseidon2-12 rolling nullifier sponge, `MIN_*_TRACE_ROWS = 128`, minimal `trace_rows` enforcement, and OOD/commit/batch/query PoW); and `veylith-ledger` includes Pedersen-verified bridged MASP mints, checked bond/delegation ceilings, `ValidatorBondRecord.vrf_pubkey`, and proof-authenticated `PoolFreezeState` emergency PQ preimage recovery (`PqRecoveryRegistrationProof`).
- **Consensus, Staking & Networking:** `VeyDag` 3-round wave causal DAG-BFT (`WAVE_ROUNDS = 3`) executes behind `ordered_causal_history` with deterministic indirect anchor commits, wave-indexed leader rotation, referenced-parent equivocation retention preventing `f = 1` decoy halts, suite-versioned headers, and live `128`-bit `VeyBatchAir` wave proofs. `VeilStake` includes live dynamic `ValidatorBondRecord` epoch rollover rotation (`select_epoch_committee_stake_weighted`), deterministic registered-key ECVRF sortition, zero-inflation ecosystem bond grants vesting at `>= 80%` liveness, and automated `VeyTx::Slash` P2P relay, alongside ACID `RedbLedgerStore` (with chronological V2 root recovery), OS-locked `FileLedgerStore`, mutually authenticated static+ephemeral TCP P2P (`pin_tcp_peer` + `TofuCache`), non-blocking pool-isolated mTLS QUIC (with server idle teardown) / TCP / `ObfsBridge`, committee-gated P2P consensus ingress, normalized `BridgeDirectory`, Sphinx onions, trusted-committee `2f+1` quorum-signed `/api/checkpoint` state sync pinned to quorum-certified DAG frontiers, proof-weighted `/api/tx` and `/api/onion` CPU budgets + O(1) stateful pre-filtering, persistent `peers.json`, and `--dns-seed`.
- **Open External Gates:** Long-lived multi-host public testnet soak, independent third-party security audits, offline `tools/bsc-forensics` BSC archive verification plus 7-day challenge window, and CEX custody staging remain open before Mainnet Genesis.

---

## Exchange Compliance Invariant (Fixed Design Contract)

Every privacy, consensus, and post-quantum upgrade on this roadmap preserves the exchange integration surface:

1. **Public Account Addresses & Sub-Addresses:** Canonical public keys and `derive_child` HD sub-addresses for per-user CEX deposit attribution use checksummed **`VYLTP...`** addresses (Crockford Base32 + BLAKE3-40), with temporary `vylt_t` parser compatibility during testnet transitions.
2. **Transparent Accounting & Replay Protection:** Plaintext `TransparentAccount { balance_motes, nonce }` and `TransparentOutput { to_pubkey, amount_motes, memo_tag }`.
3. **Cross-Lane & Exchange RPC Endpoints:** `VeyTx::Transparent`, `VeyTx::Unshield`, and `VeyTx::Shield`, plus `GET /api/account?address=...`, `GET /api/tx?digest=...`, and `POST /api/verify_disclosure` (`PaymentDisclosureProof` returning full `recipient_view_pk`, `recipient_spend_pk`, and `recipient_address`).
4. **Supply Turnstile Circuit-Breaker:** Strict conservation across `transparent_pool_motes`, `transparent_accounts`, and `shielded_pool_motes` (`ShieldedPoolUnderflow` enforcement).

Upgrading shielded inputs (hidden-index `RingSpend` on `Unshield` and post-mainnet `VeyNote v2` STARKs) leaves public exit addresses, `memo_tag` attribution, and turnstile caps intact.

---

## Gate 0: Pre-Testnet Stability & Security Hardening (Completed & Verified)

1. **Consensus-Ordered Execution (`veylith-node`, `veylith-consensus`):**
   - Removed eager `LedgerState` mutation on HTTP or P2P arrival so every replica applies state deterministically behind `VeyDag::ordered_causal_history`, returning HTTP `202 Accepted` for pending multi-operator transactions and protecting active manifests from eviction spam.
2. **Crash-Safe Validator Restarts & Exchange History (`veylith-node`, `veylith-storage`):**
   - Replaced restart-time `rollover_epoch()` with persisted `PersistedConsensusState` (`<= 64 MiB`), pre-sign anti-equivocation WALs, and persisted `tx_by_digest` / `transparent_history` lookup tables.
3. **Bounded State, Paginated Sync & Epoch Settlement (`veylith-ledger`, `veylith-node`, `veylith-wallet`, `veylith-explorer`):**
   - Added cursor-paginated `/api/notes` (`512` default / `1_024` max) with incremental `NoteSyncState` client sync, bounded `valid_roots` to a `512`-entry sliding window, added `--epoch-rounds`, and wired `settle_epoch_rewards` into epoch rollovers.
4. **QUIC mTLS & RPC DoS Limits (`veylith-net`, `veylith-node`):**
   - Enforced mTLS client certificates and `--quic-peer` pins on QUIC, cursor-gap detection in P2P buffers, `MAX_CONNS_PER_IP = 8`, `4 MiB` / per-route HTTP body limits, WebSocket frame/ping/lifetime limits, and `RwLock` read/write separation.
5. **Testnet `VeyTx::Mixed` Retirement:**
   - Blocked `VeyTx::Mixed` across all `NodeMode::Testnet` ingress routes and switched testnet faucet mints to signed `VeyTx::Shield` transactions.

---

## Milestone 1: Shielded Privacy Closeout & Native Address Cutover (Completed & Verified)

1. **Hidden-Index `VeyTx::Unshield` & `v1` ECC Freeze:**
   - Upgraded `VeyTx::Unshield` (`veylith-ledger`, `veylith-wallet`, `veylith-storage`, `veylith-node`) from leaf-revealing `ShieldedSpend` to hidden-index `1`-of-`64` Triptych `RingSpend` proofs with unified `U` nullifiers checked at both admission and block execution.
   - Defaulted private transfers in wallet and desktop clients to `VeyTx::RingShielded` once `outputs.len() >= MIN_RING_SIZE`, and froze further Ristretto feature work.
2. **Wallet Metadata, Decoys & Turnstile Warnings (`veylith-wallet`, `veylith-desktop`):**
   - Randomized 2-output slot placement, added integer `80%` cubic / `20%` uniform decoy sampling, padded unshield change output counts, and added turnstile timing/amount privacy warnings in CLI stderr and the desktop Send tab.
3. **Native Crockford Base32 Addresses & POS QR URIs (`veylith-crypto`):**
   - Implemented uppercase Crockford Base32 addresses (`VYLTP`/`VYTTP` 66 chars, `VYLTZ`/`VYTZ` 117/116 chars; `O->0`/`I,L->1` normalization, zero hyphens, canonical zero-padding check, 40-bit `BLAKE3` checksum, ISO 18004 QR Alphanumeric compatible) with transitional `vylt_t` compatibility.
   - Added compact POS payment URIs (`VYLT:<ADDR>/<AMOUNT>/M<TAG>` plus `veylith-wallet payment-uri`) and fixed non-ASCII UTF-8 slicing and signed hex parsing across `decode_hex` and address codecs.
4. **Adversarial & Fuzz Expansion (`veylith-sim`):**
   - Expanded `veylith-sim` to `17` deterministic attack/convergence vectors and `5,900` zero-panic fuzz mutations.

---

## Milestone 2: Dynamic `VeilStake`, `PQ-0` & Testnet Soak (Core Complete Locally / External Soak Open)

1. **Dynamic `VeilStake`, `VeyBatchAir` Wave Certs & State Sync:** *(Completed Locally)*
   - Added dynamic `ValidatorBondRecord` staking (`10,000 VYLT` minimum self-bond, `10x` delegation cap, `14`-epoch unbonding blocking early/slashed exits) and deterministic 256-bit integer ECVRF committee sortition (`select_epoch_committee_stake_weighted`).
   - Wired automated `VeyTx::Slash` P2P relay, monotonic anchor commits and persistence across equivocated headers, split-epoch rollover crash recovery, BLAKE3-authenticated `GET /api/checkpoint` state import, `<data-dir>/peers.json` persistence, `--dns-seed` resolution, and live `128`-bit `VeyBatchAir` wave certification in `GET /api/state`.
2. **Zero-PoW-Mint Validator Onboarding:** *(Completed Locally)*
   - Enforced zero PoW coin issuance (`0 VYLT` minted via hashing); added `grant_ecosystem_validator_bond` allocating non-transferable, slashable validator self-bonds strictly from `ecosystem_infra_remaining_motes` (`4,000,000 VYLT` genesis vault), vesting at `>= 80%` epoch liveness and slashing `90%` burn / `10%` bounty.
3. **`PQ-0` Cryptographic Agility & Quantum Guardrails:** *(Completed Locally)*
   - Enforced explicit crypto suite tags on `DagHeader` (v1/v2 codec and digest binding) and `VeyTx` (`TX_CRYPTO_SUITE_V1`), upgraded `veylith-prover` to `128`-bit conjectured PQ FRI (`FRI_LOG_BLOWUP = 2`, `FRI_NUM_QUERIES = 56`, `FRI_QUERY_POW_BITS = 16`), added opt-in `X25519 + ML-KEM-768` (`pq_kem.rs`, `fips203`), and added `PoolFreezeState` (`ShieldedPoolFrozen` spend lock + turnstile-bounded PQ seed-preimage recovery).
4. **Milestone 2 Security Hardening (`v0.4.0-alpha` - `v0.7.0-alpha`):** *(Completed Locally)*
   - Replaced deterministic default-seed Testnet CLI faucet keys with CSPRNG `faucet_key.secret.hex` (`--faucet-secret`/`--faucet-pubkey`), bound full `(view_pk, spend_pk)` identity into payment disclosures, isolated configured/pinned relay peers from unauthenticated PEX with private/link-local/metadata IP blocking, added bounded LRU TOFU eviction and TCP idle caps, enforced strict `\r\n` + streaming 64 KiB HTTP/WS reads, serialized file signed-round WAL writes, and expanded `veylith-sim` to `22/22` blocked vectors.
   - Completed five-pass adversarial and architectural hardening (`v0.5.0-alpha`): replaced `VeyBatchAir` linear RLC with a 2-phase full-256-bit in-circuit Goldilocks Poseidon2-12 sponge (`poseidon2_air.rs`), hardened `Goldilocks` / `Poseidon2Accumulator` / bounded `OnionPacket` & `pq_kem` deserialization, redacted secret `Debug` impls and zeroized stealth recovery intermediates, hedged all Schnorr and ECVRF nonces against RNG reuse, removed prover secret branches in Bulletproofs/Triptych MSM, replaced odd-node Merkle/Poseidon2 duplication (CVE-2012-2459) with domain-separated empty sentinels, retired unbonded `burn_commitment`s against post-unbond slashing and reuse, enforced mandatory `redb` anti-equivocation MACs and empty-wave `fee_market` crash persistence with mutex-serialized `FileLedgerStore` I/O, upgraded plain TCP P2P (`EncryptedPeerStream`) to mutual static+ephemeral Ristretto255 Schnorr authentication with `--tcp-peer` / `pin_tcp_peer` and bounded LRU `TofuCache`, made epoch rollover atomic, tightened WebSocket wall-clock deadlines and fragmented route-limit caps, charged pre-parse and proof-weighted `/api/tx` budgets, added single-flight explorer caching and pre-parse disclosure limits, fixed wallet CLI `.bak` recovery and `.onion` encryption reporting, and gated desktop lock/password zeroization.
   - Completed Pass 6 adversarial remediation (`v0.6.0-alpha`): replaced `VeyFcmpAir` linear dual nullifier accumulators with an in-circuit 256-bit Poseidon2-12 rolling nullifier sponge (`FCMP_ROWS_PER_SPEND = 36`, blocking Wagner k-sum forgeries) and added `FRI_BATCH_POW_BITS = 10` + `STARK_OOD_POW_BITS = 16`, hardened `Poseidon2Accumulator::deserialize` parent-hash verification, bound `expected_epoch` in `verify_round_sig`, zeroized `peel_onion_packet` intermediate payloads and switched `pq_kem` to direct `keygen_from_seed`, authenticated `register_pq_recovery_commitment` with `PqRecoveryRegistrationProof` (Merkle + spend-auth DLEQ + native VYLT Pedersen value opening) and closed five `from_snapshot` state checks (`VestingClaim` formula/day, nullifier point/duplicate, post-emission PQ ceiling, zero-grant ecosystem epochs, `stake.retired` sync), prevented `f = 1` `VeyDag` decoy-flood halts via committee-signed `needed_parents_by_ref` admission/eviction, fixed wave-indexed `round_leader` rotation, deterministic ECVRF tie-breaking, and partial-view/indirect commits in `specs/veydag.qnt`, reconstructed legacy V2 `RedbLedgerStore` `valid_roots` chronologically via Merkle replay, added cross-process OS `File::lock()` and `.bak` consensus promotion in `FileLedgerStore`, hardened `bsc-forensics` chunked/TE/JSON-RPC/IPv6/topic validation, disabled QUIC server keep-alive PINGs with handshake timeout and app-level idle teardown, split reserved vs PEX outbound worker pools with negative PEX cooldown and committee-key P2P ingress gates, fixed `PeerTable::adjust_with_floor` unbanning and IPv6 `/64` score bucketing, enforced per-transport normalized `BridgeTicket` validation, fixed single-validator checkpoint quorum bypass (requiring trusted local committee quorum + exact same-epoch committee match) and pinned checkpoints to quorum-certified DAG frontiers, charged `tx_verify_weight` on `/api/onion` exits, reconciled testnet faucet nonces, rejected non-binary RPC WebSocket frames and duplicate `Sec-Fetch-Site`/`Content-Type` / non-HTTPS `Origin` under TLS, and made desktop `create_account` atomic on save failure (`242/242` passing workspace tests).
   - Completed Pass 7 adversarial remediation (`v0.7.0-alpha`): switched `veylith-prover` (`VeyFcmpAir` and `VeyBatchAir`) from non-ZK `TwoAdicFriPcs` to CSPRNG-seeded zero-knowledge `HidingFriPcs` + `MerkleTreeHidingMmcs` (`256`-bit leaf salts, `4` random masking codewords, `MIN_BATCH_TRACE_ROWS = 128`, `MIN_FCMP_TRACE_ROWS = 128`, `FRI_COMMIT_POW_BITS = 10`, and exact minimal `trace_rows` enforcement, closing OOD trace witness extraction), rejected non-canonical X25519 u-coordinates in `HybridKemPublicKey`/`HybridKemCiphertext`, replaced `Poseidon2Accumulator::deserialize` pre-allocation with a streaming bounded visitor, bound `(value_commit, asset_id, amount_motes)` into `PaymentDisclosureProof` DLEQs and `ONION_VERSION` into Sphinx MACs, guarded `register_validator_bond` / `grant_ecosystem_validator_bond` / `delegate_to_validator` against live `u64` bond/delegation overflows, blocked Byzantine multi-parent pinning and future-round memory exhaustion in `VeyDag::needed_parents_by_ref` (plus `skipped_indirect` guard and agreement strengthening in `specs/veydag.qnt`), switched `FileLedgerStore::write_atomic_private` on Unix to single-syscall atomic `rename` with parent-directory `fsync`, isolated `veylith-net` onion relay outbound pools/permits and consensus slot reserves with pre-peel onion rate limiting, NAT/prefix-safe handshake penalties, epoch/author consensus ingress bounds, useful-activity idle/no-op teardown, QUIC per-peer dial coalescing, and non-dotted IPv4 / NAT64 / 6to4 bridge SSRF filters, gated multi-operator epoch rollover on final-round quorum + full anchor execution with automatic rollover/replay and post-rollover wave-0 mempool arming, signed `summary.next_round` in checkpoints with equal-round replay and equivocation-header rejection, excluded slashed validators from P2P committee keys, made `execute_committed_anchors` atomic across proving/persistence, capped `pending_next_epoch_headers` per author (`32`), moved `POST /api/faucet` Bulletproofs proving outside `RwLock<NodeEngine>` with consecutive nonce reconciliation, added TTL-cached `/api/notes` slicing, 1s negative error caching, global `/api/verify_disclosure` throttling, upstream `429` propagation, and per-route body limits in `veylith-explorer`, required loopback `socks5_proxy` in `RpcClient::is_loopback()`, and queried dynamic `base_fee_motes` in `veylith-wallet` and `veylith-desktop` (`245/245` passing workspace tests).
5. **Multi-Host Public Testnet Soak:** *(Open External Gate)*
   - Sustained wall-clock runs across geographically distributed Linux and Windows validator, bridge, and explorer nodes (measuring restart determinism, `redb` growth, DAG finality under packet loss, QUIC stem privacy, and CEX automation) remain open prior to Mainnet.

---

## Milestone 3: Mandatory External Pre-Mainnet Gates (Open)

Mainnet Genesis and live restitution claims remain blocked until all three external gates complete:

1. **Independent Third-Party Security Audits:** External cryptography, consensus, P2P, and wallet audits across `veylith-crypto`, `veylith-prover`, `veylith-ledger`, `veylith-consensus`, `veylith-net`, `veylith-node`, and `veylith-wallet` with zero open Critical or High findings.
2. **Quarantined `tools/bsc-forensics` Archive Audit & 7-Day Challenge:** Keep `tools/bsc-forensics` isolated from runtime consensus; reproduce identical Genesis Merkle roots and CSV digests across at least two independent archive operators and complete a 7-day public challenge window.
3. **Exchange Custody Staging Sign-Off:** End-to-end CEX verification of `VYLTP...` HD `derive_child` sweeps, `memo_tag` routing, `GET /api/{account,tx}`, and `POST /api/verify_disclosure`.

---

## Milestone 4: Post-Mainnet `VeyNote v2` & Verifiable Aliases

1. **`PQ-1` / `VeyNote v2` Unified STARK Pool:** Replace `v1` Ristretto commitments, Bulletproofs, and Triptych rings with a unified Goldilocks Poseidon2-12 FRI-STARK pool (`fcmp::VeyFcmpAir` + `VeyBatchAir` at `128`-bit soundness), adding post-finality witness pruning, wave/block STARK aggregation, and chunked onion or Dandelion++ stem transport.
2. **Post-Quantum Consensus & Public-Lane Sunset:** Replace Ristretto 2-of-2 blind trapdoors (`trapdoor.rs`) with post-quantum (`ML-DSA` / hash-based) header signatures using direct double-sign fraud proofs against bonded stake, plus `ML-DSA` public-account key support via suite versioning.
3. **On-Chain Aliases & Compact PQ POS Invoices:** Add `VeyTx::RegisterAlias` (anti-squat burn/rent fee) and short QR-Alphanumeric POS invoice tokens (`VYLTI...`, ~55 chars committing to full `VYLTZ` + `ML-KEM-768` bundles verified locally after P2P/onion fetch).
4. **Removed / Deferred Scope:** `VeyVM` (client zkVM actors and public WASM) is dropped from the active roadmap to keep L1 security and audit scope focused; cross-chain MASP bridges remain deferred until post-`v2` production stability.

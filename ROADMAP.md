# Veylith Roadmap

> **Current Release:** `v0.1.0-alpha` (Experimental / Unaudited Prototype)  
> **Scope Boundary:** No third-party cryptography or security audits have been performed yet, and hosted testnet tokens have zero monetary value. See [README.md](README.md) for local build/test instructions.

---

## Baseline Completed in `v0.1.0-alpha` + Gate 0 + Milestone 1

- **12-Crate Rust Workspace & CI:** `unsafe_code = "forbid"` and `clippy::all = "warn"` enforced workspace-wide in `Cargo.toml`, uniform `rustfmt`, `159` unit and integration tests passing across 12 crates (`veylith-sim` `17`-vector adversarial suite + `5,900`-mutation zero-panic fuzz harness), plus Linux (`ubuntu-latest`) & Windows (`windows-latest`) GitHub Actions CI (`ci.yml`) and cross-platform tagged release packaging (`release.yml`).
- **Dual-Lane Confidential & Exchange-Ready Ledger (`veylith-crypto`, `veylith-ledger`):**
  - Ristretto255 DKSAP-v2 stealth addresses, Pedersen `ValueCommitment`s, 64-bit `RangeProof64` Bulletproofs, 1-of-64 `triptych` ring proofs (`VeyTx::RingShielded` and hidden-index `RingSpend` `VeyTx::Unshield`), unified `U` nullifier key images preventing cross-mode double-spending, ECVRF beacons, and 2..4-hop Sphinx onions.
  - Exchange-compatible transparent account lane (`TransparentKeypair`, native Crockford Base32 + 40-bit BLAKE3 checksummed `VYLTP...` / `VYTTP...` public addresses with transitional `vylt_t` parser compatibility, `derive_child` HD sub-addresses, `VeyTx::{Transparent, Unshield, Shield}`, `memo_tag: Option<u64>`, `GET /api/account`, `GET /api/tx?digest=...`).
  - Explicit `shielded_pool_motes` turnstile (`LedgerError::ShieldedPoolUnderflow`) capping net unshielded withdrawals to the shielded pool's tracked balance, plus `MixedPassthroughForbidden`.
  - Finalized monetary rules: `100,000,000 VYLT` genesis (`55%` Fair-Launch + POL, `30%` 365-day `RestitutionVault` with `10%` liquid / `90%` `720`-day linear stakeable vesting and Day-365 burn, `8%` cliff-locked core dev, `4%` ecosystem/infra, `2.5%` audit vault, `0.5%` transparent `OpsGasFloat`), decaying validator emission (`4M -> 3M -> 2.25M -> 1.5M -> 1M VYLT/yr` tail gated at `>= 80%` round participation), EIP-1559 dynamic base-fee floor (`10,000` motes) + validator tips, and `90%` burn / `10%` whistleblower slash split.
- **Consensus, Storage & Censorship-Resistant Networking (`veylith-consensus`, `veylith-storage`, `veylith-net`, `veylith-node`):**
  - `VeyDag` 3-round causal DAG-BFT with `VeilStake` 2-of-2 blind equivocation trapdoor extraction (`RoundTrapdoorSig` + `epoch_slope_root`) and Quint specifications (`specs/veydag.qnt`, `specs/veil_stake.qnt`).
  - Embedded ACID `RedbLedgerStore` (`redb 5.0.0`, MAC-authenticated headers/accounts) and atomic checkpoint/WAL `FileLedgerStore`.
  - Dandelion++ stem/fluff relay, TCP/QUIC/`ObfsBridge` transports, Schnorr-signed `BridgeDirectory`, `rustls` HTTPS/WSS RPC with CDN fronting, RFC 1928 SOCKS5/Tor client dialing, and per-IP rate limiting.
- **Standalone Prover, Clients & Forensics (`veylith-prover`, `veylith-wallet`, `veylith-desktop`, `veylith-explorer`, `veylith-sim`, `tools/bsc-forensics`):**
  - `Plonky3 0.9.0-rc.2` Goldilocks FRI-STARK circuits (`116`-bit baseline in `v0.1.0-alpha`): `VeyBatchAir` (59-bit batch conservation) and `fcmp::VeyFcmpAir` (in-circuit depth-32 Poseidon2-12 full-chain membership over $2^{32}$ note slots).
  - Encrypted 8 MiB Balloon-BLAKE3 keystores, local Merkle verification, dual-lane CLI + native `egui` desktop app, read-only archival explorer, adversarial simulator (`veylith-sim`), and deterministic BSC log indexer (`bsc-forensics`).

---

## Exchange Compliance Invariant (Fixed Design Contract)

Every privacy, consensus, and post-quantum upgrade on this roadmap **must preserve** the exchange integration surface established in `v0.1.0-alpha`:

1. **Public Account Addresses & Sub-Addresses:** Canonical public keys derived deterministically or via `derive_child` HD paths for per-user CEX deposit attribution. Upgraded in **Milestone 1** (completed strictly *before* Milestone 3 exchange staging sign-off) from unchecksummed alpha hex (`vylt_t<64hex>`) to checksummed **`VYLTP...`** (Crockford Base32 + BLAKE3-40), with temporary `vylt_t` parse compatibility during Milestone 1-2 development transitions.
2. **Transparent Accounting & Replay Protection:** Plaintext `TransparentAccount { balance_motes, nonce }` and `TransparentOutput { to_pubkey, amount_motes, memo_tag }`.
3. **Cross-Lane & Exchange RPC Endpoints:** `VeyTx::Transparent`, `VeyTx::Unshield`, and `VeyTx::Shield`, plus `GET /api/account?address=...`, `GET /api/tx?digest=...`, and `POST /api/verify_disclosure` (`PaymentDisclosureProof`).
4. **Supply Turnstile Circuit-Breaker:** Strict conservation across `transparent_pool_motes`, `transparent_accounts`, and `shielded_pool_motes` (`ShieldedPoolUnderflow` enforcement).

Upgrading shielded *inputs* (hiding spent note leaf indices on `Unshield` and moving post-mainnet to unified Poseidon2 STARKs) leaves public exit addresses, amounts, `memo_tag` routing, and turnstile caps untouched, improving user privacy without disrupting exchange deposits, withdrawals, or auditability at public endpoints.

---

## Gate 0: Pre-Testnet Architectural & Stability Repair (Completed & Verified)

All Gate 0 correctness, restart-safety, scaling, and post-Gate-0 security hardening controls are implemented and verified across the workspace:

1. **Decouple Consensus Ordering from Execution (`veylith-node`, `veylith-consensus`):**
   - Removed eager `LedgerState::apply_verified_tx` execution upon HTTP or P2P arrival.
   - Enforced one deterministic replication pipeline across all replicas: `Mempool -> DagHeader (available BatchManifest payload) -> try_commit_anchors -> VeyDag::ordered_causal_history -> Deterministic LedgerState Transition`, returning HTTP `202 Accepted` for multi-operator transactions awaiting quorum finalization and protecting unexecuted manifests and pending transactions from eviction under P2P spam (`insert_bounded_entry_protected`).
2. **Crash-Safe Validator Restart & Persistent Exchange History (`veylith-node`, `veylith-storage`, `veylith-consensus`):**
   - Removed the unilateral `rollover_epoch()` call on restart (`assemble_and_warmup`), persisting full `PersistedConsensusState` (`MAX_CONSENSUS_STATE_BYTES = 64 MiB` cap + MAC verification) to resume exact `(epoch, next_round)` and `faucet_next_nonce`, including immediate checkpoints on single-tx commits.
   - Added `RedbLedgerStore` and `FileLedgerStore` `(epoch, round, author, header_digest)` anti-equivocation WALs checked and persisted strictly before trapdoor signing (`DagHeader::compute_digest`), alongside persistent `tx_by_digest` and `transparent_history` indexes for `GET /api/tx` and `GET /api/account`.
3. **Bounded State, Paginated Sync & Epoch Settlement (`veylith-ledger`, `veylith-node`, `veylith-wallet`, `veylith-explorer`, `veylith-desktop`):**
   - Replaced unbounded `/api/notes` dumps with paginated cursor sync (`DEFAULT_NOTES_PAGE_LIMIT = 512`, `MAX_NOTES_PAGE_LIMIT = 1_024`, direct slice reads, demo-only scan gating, clamped `ExplorerProxy::fetch_notes_page`) plus incremental `NoteSyncState` client `MerkleAccumulator` updates and reset recovery.
   - Bounded `LedgerState.valid_roots` to a `512`-root sliding finality window with authenticated `redb` ordering, replaced `GET /api/state`'s root array with `valid_root_count`, made epoch lengths configurable (`DEFAULT_TESTNET_EPOCH_ROUNDS = 1_024`, `DEFAULT_DEMO_EPOCH_ROUNDS = 64`, `--epoch-rounds`), and wired `LedgerState::settle_epoch_rewards` into epoch rollover.
4. **P2P Cursor Safety, QUIC Peer Authentication & RPC DoS Isolation (`veylith-net`, `veylith-node`):**
   - Added `(items, next_cursor, dropped_gap)` ring-buffer cursor APIs (`received_txs_since_with_cursor`, `received_manifests_since_with_cursor`, `received_headers_since_with_cursor`), `HealthResponse` gap telemetry (`p2p_sync_gaps`, `needs_state_sync`), and immediate rebroadcast recovery in `spawn_p2p_sync_loop`.
   - Enforced mandatory TLS 1.3 mTLS client certificates (`P2pClientCertVerifier`) on `P2pTransport::Quic`, Ed25519 identity certificates (`--quic-peer` fingerprint pins), inbound non-loopback IP-pin enforcement across ephemeral ports with peer penalties, and a fail-closed `MAX_TOFU_PEERS = 512` cap.
   - Lowered `MAX_CONNS_PER_IP` from `32` to `8`, lowered `MAX_HTTP_BODY_BYTES` to `4 MiB`, enforced per-route HTTP/WebSocket limits (`node_route_max_body_bytes`), rejected duplicate `Host`/`Origin` headers, bounded WebSocket connections (`MAX_WS_FRAGMENTS = 64`, `WS_MAX_CONN_LIFETIME = 300s`, `64` max consecutive pings), and moved HTTP/RPC/P2P reads onto `Arc<RwLock<NodeEngine>>`.
5. **Retire `VeyTx::Mixed` from Testnet Ingress & Faucet:**
   - Rejected `VeyTx::Mixed` unconditionally in `NodeMode::Testnet` across `/api/tx`, `/api/tx/batch`, `/api/onion`, `allow_external_gossip_tx`, and `submit_verified_tx_deferred`, executing testnet faucet claims as signed `VeyTx::Shield` transactions from a deterministic `OpsGasFloat`-funded `TransparentKeypair`.

---

## Milestone 1: Shielded Privacy Closeout & Native Address Cutover (`VYLTP` / `VYLTZ`) (Completed & Verified)

1. **Hidden-Index `VeyTx::Unshield` & Finite `v1` ECC Freeze:**
   - Upgraded `VeyTx::Unshield` inputs (`veylith-ledger`, `veylith-storage`, `veylith-wallet`, `veylith-node`) from leaf-revealing `ShieldedSpend` to hidden-index `RingSpend` using the `1`-of-`64` Triptych implementation (`triptych.rs`, `veylith.tx.unshield.v2`, binary codec v2) and unified `U` nullifiers verified across both admission and execution, while keeping `TransparentOutput`, `memo_tag`, and `shielded_pool_motes` turnstile conservation unchanged.
   - `build_preferred_private_send_tx` defaults private transfers in `veylith-wallet` and `veylith-desktop` to `VeyTx::RingShielded` once `outputs.len() >= MIN_RING_SIZE`; further Ristretto/ECC feature engineering is frozen (no Ristretto FCMP).
2. **Wallet Metadata, Decoy Sampling & Turnstile Hygiene (`veylith-wallet`, `veylith-desktop`):**
   - Implemented random slot permutation in `build_canonical_two_outputs`, pure-integer recency-weighted decoy sampling in `sample_recency_weighted_index` / `pick_ring_members` (`80%` cubic recency / `20%` uniform tail), canonical dummy/change padding in `build_unshield_tx`, and deterministic turnstile timing/amount privacy warnings (`turnstile_privacy_warnings`) surfaced in wallet CLI stderr and desktop Send UI on `Unshield` / `ShieldFromPublic`.
3. **Non-Bech32m Native Address & Retail POS QR Standard (`veylith-crypto`):**
   - Implemented **UPPERCASE Crockford Base32** (`address.rs`, case-insensitive parser normalizing `O->0` and `I/L->1`, excluding `U`, zero mid-address hyphens so double-click copy-paste stays unbroken, 100% ISO/IEC 18004 **QR Alphanumeric mode**) with a constant-time **40-bit domain-separated `BLAKE3` checksum (`5` bytes, `1 in 2^40` undetected random typo rate)** and strict canonical zero-padding validation:
     - **Public / Exchange Address:** `1B` suite byte (`0x01`) + `32B` pubkey + `5B` BLAKE3-40 (`38B` -> `61` chars) prefixed **`VYLTP...`** on mainnet (`66` chars total) and **`VYTTP...`** on testnet.
     - **Shielded `v1` Address:** `1B` suite byte (`0x01`) + `64B` DKSAP-v2 + `5B` BLAKE3-40 (`70B` -> `112` chars) prefixed **`VYLTZ...`** on mainnet (`117` chars total) and **`VYTZ...`** on testnet (`116` chars), with transitional `vylt_t` parser compatibility preserved for Milestone 1-2 migration.
   - Added compact **QR-Alphanumeric POS payment URIs (`PaymentUri` + `veylith-wallet payment-uri`)**: `VYLT:<ADDR>/<AMOUNT>/M<TAG>` restricted to `0-9 A-Z $ % * + - . / :`, alongside UTF-8 / signed-hex parser hardening across `decode_hex` and address codecs.
4. **Expanded Adversarial Simulation & Fuzz Audit (`veylith-sim`):**
   - Expanded `veylith-sim` to `17` deterministic attack/convergence vectors (`--scenario all`: `17/17 [BLOCKED]`) and `5,900` zero-panic fuzz mutations (`--scenario fuzz`), adding Ring `Unshield` tamper/cross-mode/MASP isolation, turnstile exhaustion bounds, two-replica out-of-order DAG batch convergence, validator restart anti-equivocation verification, decoy age distribution bounds (`newest 30% >= 2000/4000`, `oldest 50% >= 500/4000`), shuffled output slot parity, and forged `VYLTP`/`VYLTZ`/`VYLT:` rejection.

---

## Milestone 2: Permissionless `VeilStake`, `PQ-0` & Incentivized Public Testnet Soak

1. **Dynamic `VeilStake` Consensus & Authenticated State Sync (`veylith-consensus`, `veylith-node`):**
   - Replace static startup committees (`VALIDATOR_STAKE_VYLT = 50_000`) with permissionless on-chain validator registration/unbonding, ECVRF stake-weighted sortition, lower minimum operator self-bond + capped slashable delegation pools, automated `VeyTx::Slash` relay, checkpoint/snapshot state sync for late joiners, and persistent peer/DNS discovery.
   - Wire `VeyBatchAir` wave certification directly into live DAG commit certification.
2. **Performance-Bonded Validator Onboarding (Zero PoW Minting):**
   - Reject PoW coin issuance (`0 VYLT` minted via hashing; cheap stateless Hashcash/Argon2 used strictly for anti-DDoS/faucet spam throttling if needed).
   - Fund verified Milestone 2 testnet operators exclusively from the existing **`4%` (`4,000,000 VYLT`) `ecosystem_infra_motes`** genesis tranche as **non-transferable, slashable validator self-bonds** vesting strictly across sustained live validation (`>= 80%` epoch liveness); only earned PoS block rewards (`4M -> 1M/yr`) become liquid.
3. **`PQ-0` Cryptographic Agility & Pre-Mainnet Quantum Guardrails (`veylith-crypto`, `veylith-prover`, `veylith-ledger`):**
   - Enforce explicit cryptographic suite/version bytes across addresses, `VeyTx`, and `DagHeader` so consensus supports live algorithm transitions.
   - Upgrade `veylith-prover` FRI parameterization from `116`-bit baseline to **`128`-bit post-quantum soundness** (`FRI_NUM_QUERIES` / `FRI_QUERY_POW_BITS`).
   - Add opt-in hybrid **`X25519 + ML-KEM-768`** stealth key encapsulation to defeat harvest-now/decrypt-later passive surveillance prior to full `v2` STARK migration.
   - Implement a protocol **Pool Freeze & PQ Seed-Preimage Recovery Switch** guarded by `shielded_pool_motes` in case ECDLP weakens faster than expected.
4. **Long-Lived Multi-Operator Public Testnet Soak:**
   - Operate geographically distributed Linux and Windows validator/bridge/explorer operators measuring restart determinism, `redb` growth, DAG finality latency under packet loss, QUIC stem privacy, and CEX custody/withdrawal automation.

---

## Milestone 3: Mandatory External Pre-Mainnet Gates

Mainnet Genesis and live claim activation remain strictly blocked until all three external gates complete:

1. **Independent Third-Party Security Audits:**
   - External cryptographic, consensus, P2P transport, and wallet audits covering `veylith-crypto`, `veylith-prover`, `veylith-ledger`, `veylith-consensus`, `veylith-net`, `veylith-node`, and `veylith-wallet`, with zero unresolved Critical or High findings.
2. **Offline `tools/bsc-forensics` Archive Audit & 7-Day Challenge Window:**
   - Keep `tools/bsc-forensics` strictly quarantined as a pre-genesis artifact generator with zero runtime consensus coupling. Lock community-ratified legacy contracts, abandonment cutoff block, and exclusions across at least two independent archive node operators producing identical Genesis Merkle roots and CSV digests, followed by a 7-day public challenge window.
3. **Exchange Custody Staging Sign-Off:**
   - End-to-end CEX staging verification of **`VYLTP...`** HD `derive_child` sweeping, `memo_tag` attribution, `GET /api/account`, `GET /api/tx?digest=...`, and optional `POST /api/verify_disclosure` proofs.

---

## Milestone 4: Post-Mainnet `VeyNote v2` (Unified PQ STARK Pool) & Verifiable Retail Aliases

1. **`PQ-1` / `VeyNote v2`: Unified Poseidon2 STARK Shielded Pool:**
   - Supersede `v1` Ristretto Pedersen commitments, `RangeProof64` Bulletproofs, and Triptych `RingSpend` with a unified **Goldilocks Poseidon2-12 FRI-STARK note pool** (evolving `fcmp::VeyFcmpAir` + `VeyBatchAir` at `128`-bit PQ soundness).
   - Introduce **post-finality witness pruning** and **wave/block-level STARK folding/aggregation** so archival validators retain note commitments, nullifiers, and encrypted memos without storing `~400 KB` proofs per transaction, paired with uniformly padded multi-chunk onion streams (removing the `32,764`-byte `MAX_ONION_PAYLOAD_LEN` ceiling) or compacted Dandelion++ stem dissemination.
2. **Post-Quantum Consensus & Public-Lane Sunset:**
   - Deprecate Ristretto-based 2-of-2 blind trapdoors (`trapdoor.rs`) in favor of post-quantum header signatures (`ML-DSA` / epoch hash-based signatures) using direct BFT double-sign fraud proofs `(digest_a, sig_a, digest_b, sig_b)` against bonded stake, plus `ML-DSA` public-account address migration (`VYLTP...` suite bump).
3. **On-Chain Verifiable Aliases & Compact PQ POS Invoices:**
   - Add protocol-native short alias registration (`VeyTx::RegisterAlias` gated by anti-squatting burn/rent fees) mapping handles to verified public-key/KEM hash commitments.
   - Add compact QR-Alphanumeric POS invoice tokens (**`VYLTI...`**, ~`55` chars embedding invoice ID/amount/relay hint + BLAKE3 commitment to full `VYLTZ` + `ML-KEM-768` bundle), allowing wallets to fetch full PQ payment bundles over P2P/onion and verify them locally against the QR commitment without trusting relays or DNS.
4. **Explicit Scope Cuts (Removed / Deferred):**
   - **`VeyVM` (client zkVM actors & public WASM) is dropped from the active roadmap** to keep L1 security, consensus correctness, and STARK audit scope tight and shippable.
   - **Cross-chain MASP bridges remain deferred indefinitely** until `VeyNote v2` and post-mainnet L1 stability are proven in production.

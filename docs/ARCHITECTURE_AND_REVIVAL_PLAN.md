# Veylith: Clean-Room Architecture & Revival Plan (v4)

> **Mandate:** Build a 100% open-source (`MIT OR Apache-2.0`) Layer-1 protocol in pure Rust covering default confidentiality, native exchange compatibility, sub-second BFT finality, accountable validator selection, and a direct upgrade path to post-quantum STARK soundness, while stripping tainted trademarks and bloated VM scope and providing phishing-resistant restitution to verified `BDIS` victims.

---

## 1. Clean-Room IP Firewall & Trademark Purge Policy

Every legacy Discreet name and colliding placeholder (`NiteDyne` / `$NITE`) is excluded unconditionally across crates, binaries, and wire formats.

### 1.1 Mandatory Naming & Artifact Purge Table
| Legacy / Colliding Identifier | Clean-Room Veylith Identifier | Scope & Rationale |
| :--- | :--- | :--- |
| `Discreet` / `Discreet Network` / `$DIST` / `BDIS` | **`Veylith`** / **`VYLT`** | `Discreet®` is an active EUIPO trademark (`#018562628`, Juche SIA); `$NITE` collides with an active ticker. `Veylith` (`VYLT`) has no L1 or ticker collision. |
| `Aurem` / `AuremCore` | **`VeyDAG`** (consensus) + **`VeilStake`** (CPoS) | Separates uncertified DAG ordering (`VeyDAG`) from confidential validator staking and slashing (`VeilStake`). |
| `Discript` | **`(Dropped: VeyVM removed from active scope)`** | Arbitrary zkVM/WASM programmability (`VeyVM`) is cut from the active roadmap to concentrate audit budget and engineering effort on L1 finality, privacy, exchange UX, and PQ soundness. |
| `Transaction` (legacy disjoint models) | **`VeyTx`** | Canonical transaction envelope (`Shielded`, `RingShielded`, `Transparent`, `Unshield`, `Shield`, `Slash`; `Mixed` deprecated in Gate 0). |
| `droplets` | **`motes`** (`1 VYLT = 10^9 motes`) | Replaces base unit naming across ledger structs and RPC schemas. |
| Ad-hoc hex / Bech32-style formats | **`VYLTP...` / `VYLTZ...`** (`VYTTP` / `VYTZ` testnet) | Native uppercase Crockford Base32 + 40-bit `BLAKE3` checksummed addresses (non-Bech32m, ISO 18004 QR Alphanumeric), replacing unchecksummed `vylt_t...` hex (with transitional `vylt_t` compatibility). |

### 1.2 Two-Rule Clean-Room Firewall
1. **Zero Derived Code or Wire Artifacts:** No source code, struct layouts, binary opcodes, curve generators, or test vectors are copied or translated from `DiscreetNetwork/*` (which contains `SPDX-License-Identifier: Unlicensed` contracts and C#/C++ FFI).
2. **Public Academic Roots Only:** Every cryptographic and consensus module derives strictly from peer-reviewed public literature and original specifications under `MIT OR Apache-2.0`. Nominative references to `BDIS` / `Discreet` remain isolated in `tools/bsc-forensics` and victim notices.

### 1.3 Legacy Post-Mortem (What Dies vs. What Survives in Principle)
* **Preserved in Principle:** Default-private UTXOs, native transparent/shielded bridging without external custodians, confidential stake-weighted validator selection, fast BFT finality, and origin-IP privacy *(with private smart-contract VMs cut from L1 scope to keep consensus and crypto minimal and auditable)*.
* **Discarded Permanently:**
  * *Triptych rings + Ed25519 + Bulletproofs+:* Bounded decoy anonymity sets, unsolved `Π_DSA` decoy-selection traceability, Ed25519 cofactor hazards, and weak `mask = 1` mixed-tx rules.
  * *C# (.NET 6/7) + Boost/`libff`/`bn256core` FFI:* GC pauses, unsafe memory boundaries, and obsolete ~100-bit `bn256` pairing security.
  * *AlephBFT + 9-round keybox DKG + unspecified `StakeVote`:* High setup latency and no slashing for confidential equivocators.
  * *Raw Bulletproofs `Discript` circuits:* Stateless lookup-table expressiveness unsuited to composable stateful apps.

---

## 2. Cryptographic Primitives & Unified Ledger Data Model

### 2.1 Cryptographic Suite & Post-Quantum Migration Path (`v1 -> PQ-0 -> PQ-1`)
| Role | Primitive (`v0.2.0-alpha` / `PQ-0` / `PQ-1`) | Why |
| :--- | :--- | :--- |
| **ZK Proving & PQ Pool (`veylith-prover`)** | **Plonky3 `0.9.0-rc.2`** over Goldilocks ($2^{64}-2^{32}+1$) + Grain-LFSR width-12 **Poseidon2** (`116`-bit initial baseline -> **`128`-bit PQ FRI** in `PQ-0` / Milestone 2: `FRI_LOG_BLOWUP = 2`, `FRI_NUM_QUERIES = 56`, `FRI_QUERY_POW_BITS = 16`) | Transparent STARKs without trusted setups, SIMD throughput, and hash-based PQ soundness. Powers live `VeyBatchAir` wave certification in `veylith-node` and evolves `VeyFcmpAir` into the unified **`VeyNote v2`** pool (`PQ-1` / Milestone 4) with witness pruning and wave aggregation. |
| **Stealth Keys, Amounts & `v1` Privacy (`veylith-crypto`)** | **Ristretto255** (`DKSAP-v2`, Pedersen `ValueCommitment`, 672B `RangeProof64` Bulletproofs, 1,025B 1-of-64 `triptych` `RingSpend` across `RingShielded` and `Unshield`) + opt-in hybrid **`X25519 + ML-KEM-768`** (`pq_kem.rs`, `fips203`) | Cofactor-free prime-order `v1` primitives; ECC feature work frozen after Milestone 1. Hybrid `ML-KEM-768` (constant-time all-zero/low-order X25519 rejection, `ZeroizeOnDrop`) protects against harvest-now/decrypt-later stealth tracking until `VeyNote v2` retires Pedersen/Ristretto bindings. |
| **Epoch Beacon & Validator Sortition (`veylith-crypto::vrf`)** | **Ristretto255 ECVRF + order-independent `EpochBeacon`** | Verifiable per-epoch randomness without `BLS12-381` DKG ceremonies or external VDF assumptions. |
| **Accumulators (`v1` & `v2`)** | **`v1`:** Incremental **BLAKE3 `MerkleAccumulator`** (`vylt` `v1` pool)<br/>**`PQ-1 / v2`:** Depth-32 **Goldilocks Poseidon2-12** tree (`2^32` slots) | `v1` verifies `veylith.note.commit.v3` notes; `PQ-1` moves onto one in-circuit Poseidon2-12 tree inside `VeyNote v2`. |
| **Native Address & POS Encoding (Milestone 1 Complete)** | **UPPERCASE Crockford Base32 + 40-bit `BLAKE3` checksum** (`VYLTP`/`VYLTZ` mainnet, `VYTTP`/`VYTZ` testnet) | Non-Bech32m native encoding, `O->0`/`I,L->1` typo tolerance, unbroken double-click selection (no hyphens), `1 in 2^40` checksum rate, and ISO/IEC 18004 **QR Alphanumeric** compatibility for `VYLT:<ADDR>/<AMOUNT>/M<TAG>` URIs. |

### 2.2 Shielded Note Schema, Unified `U` Nullifiers & `v1 -> v2` Convergence
`veylith-ledger` (`v1`) and `veylith-prover::fcmp` (`v2` seed) separate elliptic-curve `v1` notes from Goldilocks Poseidon2 notes:

* **`v1` MASP Note (`ShieldedOutput`, Implemented):** Binds `asset_id: AssetId`, `stealth: OneTimeOutput`, `value_commit: ValueCommitment`, 672B `RangeProof64`, and `EncryptedMemo` (`MEMO_PLAINTEXT_LEN = 137 B`) into a BLAKE3 leaf commitment (`veylith.note.commit.v3`). Spends enforce shared linkable key images `I = spend_sk * U` stored in `RedbLedgerStore` so the same note cannot be double-spent across `Shielded`, `RingShielded`, or `Unshield`.
* **`PQ-1 / VeyNote v2` STARK Note (Milestone 4):** Evolves `veylith-prover::fcmp` into the sole shielded pool, removing discrete-log `ValueCommitment` / Bulletproof / Triptych assumptions and enabling post-finality witness pruning.

### 2.3 Unified Transaction Envelope (`VeyTx`)
All transactions carry `TX_CRYPTO_SUITE_V1` version validation and support dual-lane private and exchange workflows:
1. **`Shielded` & `RingShielded`:** Consumes MASP notes (`SpendAuth` DLEQ or `1`-of-`64` `triptych` `RingSpend` hiding leaf indices and input assets) and creates padded canonical `ShieldedOutput`s.
2. **`Transparent`:** Account/nonce/signature transfers (`TransparentAccount { balance_motes, nonce }`, `TransparentOutput { to_pubkey, amount_motes, memo_tag }`, `derive_child` HD sub-addresses) for CEX deposit attribution using checksummed **`VYLTP...`** addresses (transitional `vylt_t` accepted; `ML-DSA` support deferred to `PQ-1`).
3. **`Unshield` & `Shield`:** Bridges funds between MASP notes and public accounts under `shielded_pool_motes` turnstile conservation (`ShieldedPoolUnderflow`). `VeyTx::Unshield` uses hidden-index `RingSpend` proofs plus padded change arity without altering public exit schemas.
4. **`Slash` (and Gate 0 `Mixed` Retirement):** Validator equivocation penalty (`90%` burn / `10%` whistleblower bounty), checked both statelessly (`verify_slash_stateless` / `PreVerifyGate`) and statefully, and rebroadcast over P2P in `spawn_p2p_sync_loop`. Legacy `VeyTx::Mixed` is blocked on all Testnet ingress routes; faucet claims run as signed `VeyTx::Shield` txs from an OS-CSPRNG keypair (`faucet_key.secret.hex`).

**Exchange & Compliance Contract:**
* Public `VYLTP...` addresses + HD sub-addresses + `memo_tag: Option<u64>`.
* `GET /api/account?address=...`, `GET /api/tx?digest=...`, and **Scoped Payment Disclosures** (`POST /api/verify_disclosure` returning full `(recipient_view_pk, recipient_spend_pk, recipient_address)` bound into the proof transcript).
* Global `shielded_pool_motes` turnstile cap plus **`PoolFreezeState`** (`freeze_shielded_pool`, `register_pq_recovery_commitment`, `recover_frozen_shielded_note`) rejecting frozen spends (`ShieldedPoolFrozen`) and allowing single-claim PQ seed-preimage recovery strictly within `shielded_pool_motes`.

---

## 3. `VeyDAG` + `VeilStake` Consensus Specification

```mermaid
flowchart TD
    L1["Layer 1: Client, Stealth & Public Wallet - DKSAP-v2 / VYLTP+VYLTZ / PQ-0 ML-KEM / Disclosures"]
    L2["Layer 2: Anti-Censorship P2P Transport - Authenticated QUIC / ObfsBridge / HTTPS+WSS / SOCKS5+Tor / peers.json + DNS Seeds"]
    L3["Layer 3: VeyDAG & VeilStake Consensus - Uncertified DAG-BFT (Suite v2) / ECVRF Sortition / Bonded Slashing"]
    L4["Layer 4: Deterministic Execution Engine - ordered_causal_history -> LedgerState / 128-bit VeyBatchAir + /api/checkpoint"]
    L5["Layer 5: Persistence & Paginated Sync - ACID RedbLedgerStore v3 + Anti-Equivocation WAL / Delta Notes / v2 Witness Pruning"]

    L1 -->|"VeyTx - Shielded / RingShielded / Transparent / Unshield / Shield"| L2
    L2 -->|"Verified Batches & DAG Headers"| L3
    L3 -->|"Ordered Commit Wave - 3-Round Anchor"| L4
    L4 -->|"State Roots, Commitments, Nullifiers & History"| L5
```

### 3.1 Side-by-Side Comparison: Legacy Discreet vs. Clean-Room Veylith
| Dimension | Legacy Discreet | Veylith |
| :--- | :--- | :--- |
| **Language & Runtime** | C# (.NET 6/7) + C/Boost/`libff` FFI | **100% Safe Rust** (`unsafe_code = "forbid"`, no GC pauses, zero non-test panics) |
| **Privacy Proof** | Triptych rings + Bulletproofs+ | **`v1`:** 672B Bulletproofs + 1-of-64 Triptych `RingSpend` across `RingShielded` and `Unshield`<br/>**`PQ-1 / v2`:** Unified Goldilocks Poseidon2-12 `VeyNote v2` STARKs with witness pruning (`128`-bit FRI) |
| **Anonymity Set** | Small finite ring ($N$ decoys) | **`v1`:** 1-of-64 recency-weighted decoys -> **`v2`:** Full-chain Poseidon2 accumulator ($2^{32}$ slots) |
| **Consensus Engine** | AlephBFT certified broadcast (~1s-15s) | **`VeyDAG`:** Uncertified 3-round causal DAG-BFT with decoupled `ordered_causal_history -> LedgerState` execution and live `128`-bit `VeyBatchAir` wave certification |
| **Confidential PoS** | Unspecified `StakeVote`, no slashing | **`VeilStake`:** Pure-integer 256-bit ECVRF stake-weighted sortition + dynamic `ValidatorBondRecord` pools (`10x` delegation, `14`-epoch unbond, `v1` 2-of-2 blind trapdoor -> **`PQ-1`** PQ header sigs) |
| **Epoch Beacon** | 9-round keybox DKG over `bn256` | **Order-independent Ristretto255 `ECVRF + EpochBeacon`** |
| **Programmability** | Stateless `Discript` circuits | **Dropped (`VeyVM` removed from roadmap)** |
| **Multi-Assets & Exchange UX** | Deferred / unchecksummed | **Unified MASP + Transparent Lane** (`VYLTP`/`VYLTZ` Crockford Base32 + BLAKE3-40, `memo_tag`, `GET /api/{account,tx}`, `/api/verify_disclosure`) |

### 3.2 `VeyDAG`: Uncertified DAG-BFT
* **Eliminated Overhead:** Removes AlephBFT's explicit reliable-broadcast certification round-trips and 9-round keybox DKG.
* **Header Structure & Suite Agility:** `DagHeader { crypto_suite, epoch, round, author_burn_commitment, parents[>= 2f+1], tx_batch_root, round_sig }` binds `crypto_suite` (`DAG_HEADER_SUITE_V1_TRAPDOOR = 0x01`) into `DagHeader::compute_digest`, decodes v1/v2 binary headers, and rejects unsupported suites across `PreVerifyGate` and `VeyDag`.
* **Ordered Execution & Equivocation Convergence:** Validators stream uncertified headers referencing $\ge 2f+1$ distinct-author round $r-1$ parents. Conflicting equivocated headers remain indexed in `headers_by_digest` so honest round $r+1$ children converge, `try_commit_anchors` evaluates sorted leader candidates with per-author voter/certifier deduplication, and `NodeEngine::execute_committed_anchors` tracks `executed_anchor_rounds`, persists equivocated headers across restarts, recovers from split-epoch rollover crashes, and produces live `128`-bit `VeyBatchAir` wave certifications.

### 3.3 `VeilStake`: Dynamic PoS, Slashing & Zero-PoW Validator Onboarding
1. **Equivocation Slashing (`v1 -> PQ-1`):** `VeilStake` binds each epoch validator via `epoch_slope_root` so double-signing at `(epoch, round)` exposes the trapdoor key to construct `VeyTx::Slash` (`90%` burned / `10%` bounty). In `PQ-1`, custom trapdoors retire in favor of PQ header signatures with direct double-sign fraud proofs.
2. **Dynamic ECVRF Sortition & Bond Registry (`veylith-ledger`, `veylith-consensus`):** Permissionless `ValidatorBondRecord` staking enforces a `10,000 VYLT` minimum self-bond, `10x` delegation cap, and `14`-epoch unbonding delay (blocking early or slashed withdrawals), while `select_epoch_committee_stake_weighted` selects validators in 256-bit integer arithmetic without floats.
3. **Zero-PoW-Mint Onboarding:** Proof-of-work coin issuance is permanently disabled (`0 VYLT` minted via hashing). `grant_ecosystem_validator_bond` allocates non-transferable, slashable self-bonds strictly out of the `4%` (`4,000,000 VYLT`) `ecosystem_infra_motes` tranche, vesting linearly over sustained `>= 80%` epoch participation in `settle_epoch_rewards`.

---

## 4. Dual-Lane Execution, Hardening & Anti-DoS Controls

* **Intentional Removal of `VeyVM`:** Client zkVM/WASM execution is excluded so engineering and external audit effort focuses on L1 BFT finality, note privacy, exchange interoperability, and PQ STARK verification.
* **Consensus Ordering & Equivocation Persistence:** Only batches anchored in `VeyDag::ordered_causal_history` mutate `LedgerState`; active manifests and pending txs are shielded from eviction; pre-sign WALs and equivocated `headers_by_digest` persist across restarts.
* **Paginated Note Sync & Bounded Roots:** Cursor-based `GET /api/notes` (`512` default / `1_024` max) pairs with incremental client `NoteSyncState`, a bounded `512`-root sliding window, and `GET /api/state` reporting `valid_root_count` + `last_wave_cert`.
* **P2P & RPC Hardening:**
  * QUIC enforces mTLS client certs, `--quic-peer` pins, IPv4/IPv6-normalized IP pins, disabled bidi streams, and LRU `TofuCache` eviction preserving pinned peers.
  * `P2pNode` isolates configured/pinned relay peers from unauthenticated PEX (blocking PEX SSRF and RFC1918/CGNAT/link-local/metadata/ULA IP injection) and caps TCP idle timeouts.
  * HTTP/WS servers enforce strict `\r\n` framing, `64` KiB streaming body reads (`MAX_CONNS_PER_IP = 8`, `4 MiB` max body + per-route caps), `allowed_hosts`, duplicate `Host`/`Origin` `400` rejection, WebSocket frame/ping/lifetime limits, gossip admissibility checks, and `RwLock` read/write separation.
* **Wallet Key Protection:** Live CLI testnet faucets load or create OS-CSPRNG `faucet_key.secret.hex` (`0o600` under `#[cfg(unix)]`), `WalletStore` implements `ZeroizeOnDrop`, and validator key I/O uses `Zeroizing`.
* **Dynamic EIP-1559 Fees & `VeyBatchAir`:** `PreVerifyGate` checks crypto suites, bounds, `VeyTx::Slash` trapdoor extraction, nullifiers, and base fees (`10,000`-mote floor, `128`-tx wave target, `±12.5%` step). `VeyBatchAir` (`OUT_VALUE_BITS = 59`, `128`-bit PQ FRI) certifies non-empty waves directly inside `veylith-node`.

---

## 5. Network Privacy, Storage & Workspace Layout

### 5.1 Anti-Censorship Transport & Discovery
* **Encrypted P2P, `ObfsBridge`, mTLS QUIC & Sphinx Onions:** Supports ephemeral-ECDH TCP, mTLS QUIC, and `ObfsBridge` (pre-decompression header MACs + `ObfsReplayFilter` 0-byte drop on replays/probers). Constant-size `33,345 B` 2..4-hop Sphinx packets guard against SSRF via `is_known_relay_peer`; post-mainnet `VeyNote v2` expands payload limits via chunked onion streams or Dandelion++ stem relay.
* **HTTP/WSS RPC & SOCKS5/Domain Fronting:** `veylith-node` and `veylith-explorer` serve native `rustls` HTTPS and binary WebSockets; `RpcClient` supports `--tls-ca`, CDN `--front-domain`, and `--socks5` remote `.onion`/domain resolution.
* **Persistent Discovery:** `crates/veylith-net/src/discovery.rs` saves bounded `<data-dir>/peers.json` atomically (`0o600` under `#[cfg(unix)]`, `<= 512` peers) and resolves `--dns-seed` hostnames safely.

### 5.2 Dual-Store Persistence & Sync
* **ACID Embedded Store & WAL Fallback:** `RedbLedgerStore` (`redb 5.0.0`, `--storage redb`) MAC-authenticates nullifier sets, valid-root ordering, v2->v3 headers, transparent accounts, validator bonds, ecosystem grant balances, and `pool_freeze` alongside `64 MiB` bounded `consensus_meta`. `FileLedgerStore` (`--storage file`) maintains authenticated binary WALs, crash-safe JSON snapshots, and mutex-guarded `signed_rounds.json`.
* **Checkpoint Sync & Future Pruning:** `GET /api/checkpoint` serves BLAKE3-authenticated `CheckpointSyncBundle` state imported via `NodeEngine::import_verified_checkpoint` and `RpcClient::fetch_checkpoint`; post-mainnet `VeyNote v2` adds STARK witness pruning and wave aggregation.

### 5.3 Workspace Directory Map
```text
Veylith/ (workspace root)
├── Cargo.toml                        # Workspace manifest (MIT OR Apache-2.0, 12 members)
├── ROADMAP.md                        # Canonical roadmap (Gate 0 -> Milestones 1-4)
├── specs/
│   ├── veydag.qnt                    # Quint spec for VeyDAG causal BFT
│   └── veil_stake.qnt                # Quint spec for ECVRF + blind-slashing trapdoors
├── crates/
│   ├── veylith-crypto/               # Stealth, pq_kem (X25519+ML-KEM-768), VYLTP/VYLTZ/VYLT:, disclosures, Bulletproofs, Triptych, ECVRF, Sphinx, accumulators
│   ├── veylith-ledger/               # Genesis split, RestitutionVault, MASP turnstiles, dynamic VeilStake bonds, PoolFreezeState, binary codecs, VeyTx
│   ├── veylith-consensus/            # VeyDAG causal ordering (DagHeader suite v2, equivocation convergence) & ECVRF stake-weighted sortition
│   ├── veylith-storage/              # ACID RedbLedgerStore + FileLedgerStore checkpoints and WALs
│   ├── veylith-net/                  # Dandelion++ TCP, mTLS QUIC (TofuCache), ObfsBridge, peers.json & DNS discovery, SSRF-safe PEX, PreVerifyGate
│   ├── veylith-node/                 # Validator RPC/P2P node, live 128-bit VeyBatchAir wave cert, Slash relay, /api/checkpoint, HTTPS/WSS
│   ├── veylith-prover/               # Plonky3 0.9.0-rc.2 FRI-STARK provers at 128-bit conjectured PQ soundness (VeyBatchAir + VeyFcmpAir)
│   ├── veylith-wallet/               # Encrypted dual-lane CLI wallet, ring Unshield, turnstile warnings, payment-uri, HTTPS/WSS/SOCKS5 RPC client
│   ├── veylith-desktop/              # Native GUI wallet (eframe/egui) with Private/Public balances, 4-mode Send, turnstile warnings, disclosure receipts
│   ├── veylith-explorer/             # Read-only TTL-cached block explorer with VYLTP/vylt_t lookup and disclosure verification
│   └── veylith-sim/                  # Seeded protocol checks, 22-vector adversarial suite, bench, 5,900-mutation fuzz, stark, fcmp
└── tools/
    └── bsc-forensics/                # Pre-genesis BSC archive indexer, chunk-halving RPC fetcher, and RestitutionVault proof builder
```

---

## 6. Forensic Victim Restitution & Execution Summary

### 6.1 Fair-Launch Positioning & Genesis Split (`75% / 10% / 8% / 4% / 2.5% / 0.5%`)
A naive 1:1 `BDIS` snapshot rewards insider wallets (`DEVLOCK` 5M, `TEAM` + `project` 15M) and post-rug speculative liquidity. Genesis fixes the `100,000,000 VYLT` allocation as follows:
1. **Post-Mainnet Fair-Launch Auction & POL (`75%` = `75,000,000 VYLT`):** Locked until Mainnet audits and victim claims go live (`50M` capped uniform batch auction + `25M` paired POL; `75%` of auction proceeds lock into POL, `25%` fund audits, compliance, and infrastructure).
2. **Offline BSC Forensics & 7-Day Challenge (`tools/bsc-forensics`):** Indexes legacy contracts up to the abandonment cutoff block, excludes insiders/LPs/Sybils, and publishes source, CSVs, and the Genesis Restitution Merkle Root for a 7-day public challenge before Genesis.
3. **365-Day `RestitutionVault` (`10%` = `10,000,000 VYLT`):** Verified victims sign one offline EIP-712 claim binding `bsc_address -> VYLTZ` without holding `BDIS` or paying BSC gas (`10%` immediate liquid + `90%` linear over `540` days, `100%` stakeable in `VeilStake`). Unclaimed funds after Day 365 burn permanently at the protocol level.
4. **Core Dev, Ecosystem, Audit & Gas Float (`15%` Total):** `8.0%` core dev (transparent lane, 12m cliff + 36m linear), `4.0%` ecosystem/infra (zero-PoW-mint validator bonds + relay/MASP grants), `2.5%` external security audit vault, and `0.5%` transparent `OpsGasFloat`, paired with decaying staking emission (`4M -> 3M -> 2.25M -> 1.5M -> 1M VYLT/yr`, `>= 80%` liveness gated) and `90%` burn / `10%` bounty slashing.

### 6.2 Milestone Progress & Verification Gate Matrix

Stage 1A established core cryptography and local wallet UX at `~25.8-33.9 TPS` over plaintext JSON/TCP/HTTP. Stages 1B through 2B-2D then added batching, binary wire framing, Bulletproofs, Triptych `RingShielded`, ECVRF sortition beacons, `RedbLedgerStore`, `ObfsBridge`, Sphinx onions, dual-lane transparent accounts, and `Plonky3` FRI-STARK batch/FCMP proofs (`tools/bsc-forensics` gained a live chunk-halving RPC fetcher, and `VeyVM` was cut from scope).

Gate 0, Milestone 1, and the Milestone 2 protocol, crypto, and node engineering work are verified locally: `206/206` passing workspace tests across `12` crates, `clippy -D warnings = 0`, `0` Rust `unsafe`, `0` non-test panics, `22/22 [BLOCKED]` adversarial checks (`--scenario all`), `5,900` zero-panic fuzz mutations in `605.52 ms` (`--scenario fuzz`), `128`-bit `VeyBatchAir` proving `4,096` rows in `61.61 ms` / verifying in `5.40 ms` (`--scenario stark`), and `VeyFcmpAir` proving `64` depth-32 spends in `107.87 ms` / verifying in `7.11 ms` (`--scenario fcmp`).

What remains before Mainnet Genesis cannot be self-certified locally: sustained multi-host public testnet soaking, offline `bsc-forensics` runs + 7-day public challenge, independent third-party audits, and CEX staging sign-off (`VeyNote v2` and `VYLTI...` invoices follow in Milestone 4).

| Stage | Status / Priority | Core Deliverables | Verification Gate |
| :--- | :--- | :--- | :--- |
| **Stage 0: Clean-Room Core & Formal Specs** | **Completed** | Core Rust crates (`veylith-crypto`, `veylith-ledger`, `veylith-consensus`, `veylith-storage`, `veylith-net`, `veylith-sim`, `bsc-forensics`); DKSAP-v2 + Pedersen + key zeroization; MASP turnstile & replay checks; `VeyDAG` + `VeilStake` blind slashing; Dandelion++ mesh; Quint specs. | `63/63` workspace tests, `clippy -D warnings` = 0, `9`-vector sim, `quint verify` 0 errors. |
| **Stage 1A: Local Alpha Bundle** | **Completed Locally** *(~25.8-33.9 TPS baseline)* | `veylith-node --mode testnet` hardening, Balloon-BLAKE3 v2 encrypted keystores, decimal VYLT, read-only explorer, local testnet bundle scripts. | Multi-node convergence, CSRF/DNS-rebinding/smuggling/pool-drain tests pass. |
| **Stage 1B-Core: Batching, Binary Wire, Encrypted P2P & SOCKS5** | **Completed & Verified** | Multi-operator DAG quorum, binary codecs, parallel MSM verify, `POST /api/tx/batch` (256-tx waves), binary WAL checkpoints, ECDH TCP P2P, PEX, RFC 1928 SOCKS5. | `--scenario bench` `693.6 TPS` (`Stage 1B`) / `725.9 TPS` (`Stage 2A`); 3-node PEX & mock `.onion` tests pass. |
| **Stage 1B-Hosting: HTTPS, WSS RPC, CDN Fronting & QUIC** | **Completed & Verified** | `rustls` HTTPS & `wss://` RPC (`--allowed-host`), `webpki-roots` + `--tls-ca` + `--front-domain` + SOCKS5 client transport, mTLS `quinn` QUIC P2P. | `clippy -D warnings` = 0; HTTPS/WSS fronting, SOCKS5, explorer TLS, and QUIC tests pass. |
| **Stage 2A: `Redb` Store, `ObfsBridge` & Sphinx Onion** | **Completed & Verified** | Embedded `RedbLedgerStore` (`redb 5.0.0`) with $O(\text{batch})$ commits, `33,345 B` 2..4-hop Sphinx onion ingress (`/api/onion`), `ObfsBridge` 0-byte drop on active probes. | `1,183.1 TPS` combined on `RedbLedgerStore` (prior to Bulletproofs speedup). |
| **Stage 2B-1: 672B Bulletproofs, ECVRF & Security Fixes** | **Completed & Verified** | 672B Bulletproofs (`2,601 B` tx) + batch MSM verification, Ristretto255 ECVRF + `EpochBeacon`, `ObfsReplayFilter` / onion KDF / SSRF allowlist / redb MAC fixes. | `93/93` tests; 64-tx bench `8,007.0 TPS` verify / `4,107.4 TPS` commit. |
| **Stage 2B-2A: Triptych `RingShielded`, Bridge Rendezvous & Fuzz** | **Completed & Verified** | 1-of-64 Triptych `VeyTx::RingShielded` + hidden input assets + unified `U` nullifiers, `BridgeDirectory` rendezvous + `/api/onion` rate limits, incremental accumulators, `5,300`-mutation fuzz. | `107/107` tests; `11/11 [BLOCKED]`; `5,300` fuzz mutations 0 panics; loaded bench `2,811.2-2,860.2 TPS` verify / `501.8-502.5 TPS` commit. |
| **Stage 2B-2B: `Plonky3` Batch STARK Crate (`veylith-prover`)** | **Completed & Verified** | `VeyBatchAir` batch accounting STARK over Goldilocks + Poseidon2-12 (`116`-bit initial FRI, dual Schwartz-Zippel accumulators, exact integer conservation). | `113/113` tests; `4,096` rows `76.26 ms` prove / `5.33 ms` verify (`306,475 B`). |
| **Stage 2B-2C: Depth-32 FCMP STARK, BSC RPC & Monetary Policy** | **Engineering Complete / External Gates Open** | `VeyFcmpAir` in-circuit depth-32 Poseidon2-12 FCMP ($2^{32}$ slots), `OUT_VALUE_BITS = 59`, `EpochEmissionSchedule`, `FeeMarketState`, `GenesisAllocation`, `RestitutionVault`, chunk-halving BSC JSON-RPC fetcher. | `135/135` tests; `59`-bit `4,096`-row batch `59.67 ms`/`7.72 ms`; `64` FCMP spends `94.19 ms`/`6.61 ms`. |
| **Stage 2B-2D: Exchange Compliance & Dual-Lane Wallets** | **Completed & Verified** | Schnorr `TransparentKeypair` + `derive_child` HD sub-addresses, `VeyTx::{Transparent, Unshield, Shield}`, `memo_tag`, `GET /api/{account,tx}`, Explorer/CLI/Desktop dual-lane support. | `135/135` tests across all `12` crates; end-to-end dual-lane & disclosure tests pass. |
| **Gate 0: Pre-Testnet Stability & Security Repair** | **Completed & Verified** | Decoupled `VeyDag -> LedgerState` execution (`202 Accepted`), manifest eviction protection, pre-sign anti-equivocation WAL + crash-safe consensus state, paginated `/api/notes` + `NoteSyncState`, `512`-root window, `settle_epoch_rewards`, mTLS QUIC pins, HTTP/WS limits, `VeyTx::Mixed` testnet retirement. | `155/155` tests; `clippy -D warnings` = 0; `11/11 [BLOCKED]`. |
| **Milestone 1: Privacy Closeout & Native `VYLTP`/`VYLTZ` Cutover** | **Completed & Verified** | Hidden-index `RingSpend` `VeyTx::Unshield` (v2 codec + dual-check admission/execution), ECC freeze, 2-output shuffle, recency-weighted decoys, padded unshield change, turnstile warnings, `VYLTP`/`VYLTZ` Crockford Base32 addresses + `VYLT:` POS URIs, UTF-8 hex guard. | `159/159` tests; `17/17 [BLOCKED]`; `5,900` fuzz mutations 0 panics; CEX `memo_tag` & turnstile parity intact. |
| **Milestone 2: Dynamic `VeilStake`, `PQ-0` & Public Testnet Soak** | **Completed Locally / External Soak Open** | Dynamic `ValidatorBondRecord` staking (`10,000 VYLT`, `10x` delegation, `14`-epoch unbond), 256-bit integer ECVRF sortition, zero-inflation ecosystem bond grants (`>= 80%` liveness), equivocation header convergence & restart persistence, crash-safe split-epoch rollover, live `128`-bit `VeyBatchAir` wave certification, automated `Slash` relay, `/api/checkpoint`, `peers.json` + `--dns-seed`, `DagHeader`/`VeyTx` suite tags, `128`-bit FRI upgrade, opt-in `X25519 + ML-KEM-768`, `PoolFreezeState` PQ recovery, CSPRNG `faucet_key.secret.hex`, full `(view_pk, spend_pk)` disclosures, PEX SSRF isolation, `TofuCache`, strict CRLF/streaming HTTP/WS.<br/>**Open External Gate:** Long-lived multi-host distributed testnet soak. | **Passed Locally:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings), **206/206** tests, `22/22 [BLOCKED]`, `--scenario stark` (`4,096` rows `61.61 ms`/`5.40 ms`), `--scenario fcmp` (`64` spends `107.87 ms`/`7.11 ms`), `--scenario fuzz` (`5,900` mutations, `0` panics in `605.52 ms`). |
| **Milestone 3: External Pre-Mainnet Gates** | **Open External Gates** | Third-party cryptography, consensus, P2P, and wallet audits ([EXTERNAL_AUDIT_PACKAGE.md](EXTERNAL_AUDIT_PACKAGE.md)); quarantined BSC archive runs across `>= 2` operators + 7-day challenge; CEX staging sign-off (`VYLTP...` sweeps, `memo_tag`, disclosures). | `0` unresolved Critical/High audit findings; reproducible archive root + 7-day challenge + CEX sign-off. |
| **Milestone 4: Post-Mainnet `VeyNote v2` & Verifiable Aliases (`VeyVM` Dropped)** | **Post-Mainnet Scope** | `PQ-1 / VeyNote v2` Goldilocks Poseidon2-12 STARK note pool with post-finality witness pruning and wave aggregation; `ML-DSA` consensus/public-lane migration; `VeyTx::RegisterAlias` + `VYLTI...` (~55-char QR-Alphanumeric) PQ invoices (`VeyVM` dropped; bridges deferred). | Audited L1 `v2` activation preserving `shielded_pool_motes` turnstile and full exchange RPC compatibility. |

> [!IMPORTANT]
> **Alpha Testnet vs. Mainnet Boundary**
> - Hosted `testnet` nodes disable `/api/demo/*` key-holding routes and unauthenticated slash triggers; test faucet keys (`faucet_key.secret.hex`) come from OS CSPRNG or explicit flags, and test VYLT has zero monetary value.
> - **206/206** workspace tests, **22/22** adversarial vectors, and **5,900** fuzz mutations pass locally with zero Rust `unsafe` or non-test panics, but **Mainnet Genesis remains blocked** until multi-host distributed testnet soaking, independent third-party audits ([EXTERNAL_AUDIT_PACKAGE.md](EXTERNAL_AUDIT_PACKAGE.md)), community-ratified BSC archive verification + 7-day challenge, and CEX staging sign-off complete.

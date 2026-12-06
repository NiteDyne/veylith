# Veylith External Security Audit & Pre-Mainnet Readiness Package

> **Purpose:** Attack-surface map, invariant checklist, reproducible test commands, and open external sign-off gates for independent cryptography, consensus, P2P, and BSC archive reviewers.

---

## 1. Workspace Architecture & Audited Surface

All workspace crates enforce `[workspace.lints.rust] unsafe_code = "forbid"` with zero `unsafe` blocks and zero non-test `.unwrap()`/`.expect()`/`panic!()` calls across libraries and user-facing binaries.

| Crate / Tool | Primary Attack Surface | Invariants Under Review |
| :--- | :--- | :--- |
| `crates/veylith-crypto` | DKSAP-v2 stealth, opt-in hybrid `X25519 + ML-KEM-768` (`pq_kem.rs`), Crockford Base32 `address.rs` (`VYLTP`/`VYLTZ`/`VYLT:`), `VerifiedPaymentDisclosure`, 672B Bulletproofs, 1-of-64 Triptych rings, ECVRF, Sphinx `33,345 B` onions, BLAKE3/Poseidon2 accumulators | Ristretto255 prime-order checks, shared `U` nullifiers, `RangeProof64` no-wrap bounds, constant-time `BLAKE3-40` checksums and zero-padding, non-ASCII UTF-8 panic immunity, constant-time all-zero/low-order X25519 + `ML-KEM-768` rejection with `ZeroizeOnDrop`, full `(view_pk, spend_pk)` disclosure binding |
| `crates/veylith-prover` | `VeyBatchAir` wave accounting (`Plonky3 0.9.0-rc.2`) and `VeyFcmpAir` depth-32 Poseidon2-12 FCMP over $2^{32}$ note slots at `128`-bit conjectured PQ FRI (`FRI_LOG_BLOWUP = 2`, `FRI_NUM_QUERIES = 56`, `FRI_QUERY_POW_BITS = 16`) | Exact bit-decomposed integer conservation (`out < 2^{59}`, `fee < 2^{40}`, zero mod-$p$ wrap), strict in-circuit `PK -> CM -> NF -> Merkle(0..31)` constraints, dual Schwartz-Zippel accumulators, `>= 128`-bit FRI parameters |
| `crates/veylith-ledger` | `VeyTx::{Shielded, RingShielded, Transparent, Unshield (RingSpend), Shield, Slash}`, `TX_CRYPTO_SUITE_V1`, `ValidatorBondRecord` staking, `PoolFreezeState` PQ recovery, `RestitutionVault`, `FeeMarketState`, `EpochEmissionSchedule`, binary `codec` | Supply/MASP conservation across pools/accounts/bonds/ecosystem grants, `ShieldedPoolFrozen` and turnstile-bounded single-claim preimage recovery, `10x` delegation and `14`-epoch unbond limits (blocked on slash), `>= 80%` liveness grant vesting, stateless `Slash` verification, canonical LEB128 decoding without overflow/panics |
| `crates/veylith-consensus` | `VeyDag` 3-round causal DAG-BFT (`DagHeader` suite-bound v1/v2 codec), pure-integer 256-bit ECVRF sortition (`select_epoch_committee_stake_weighted`), `VeilStake` blind equivocation slashing | Monotonic `committed_rounds`, arrival-order convergence under leader/voter/certifier equivocation (`headers_by_digest` + unique-author quorums), decoupled execution order, suite rejection |
| `crates/veylith-storage` | `RedbLedgerStore` (`redb 5.0.0`, v2->v3 authenticated headers/accounts/bonds/grants/freeze state, anti-equivocation WAL, `<= 64 MiB` `consensus_meta`) and `FileLedgerStore` | Domain-separated BLAKE3 MAC checks over roots/nullifiers/state, mutex-serialized `signed_rounds.json` writes, crash-safe restart parity |
| `crates/veylith-net` | Dandelion++ router, `discovery.rs` (`peers.json` `<= 512` peers / `64 KiB`, `resolve_dns_seeds`), TCP / mTLS QUIC (`TofuCache` LRU + sticky `--quic-peer`) / `ObfsBridge`, `BridgeDirectory`, `PreVerifyGate` | `ObfsReplayFilter` 0-byte drop + pre-decompression MAC checks, strict configured/pinned relay allowlisting (blocking PEX SSRF and private/CGNAT/link-local/metadata/ULA IPs), TCP idle caps, QUIC bidi disable + IPv6 pin normalization, full `VeyTx::Slash` and suite pre-verification |
| `crates/veylith-node` | `rustls` HTTPS/WSS RPC (`--allowed-host`, `RwLock`), live `128`-bit `VeyBatchAir` wave certs, `GET /api/checkpoint` + `import_verified_checkpoint`, `Slash` relay, paginated `/api/notes`, `/api/{account,tx,onion,bridges,verify_disclosure}`, CSPRNG `faucet_key.secret.hex` | `executed_anchor_rounds` execution tracking, split-epoch `rollover_epoch` crash recovery, persisted equivocated-parent header restore, strict `\r\n` HTTP framing + 64 KiB streaming reads (`4 MiB` / per-route caps, duplicate header rejection, WS bounds), gossip admissibility gating, full-recipient disclosure responses |
| `crates/veylith-wallet` & `crates/veylith-desktop` | 8 MiB Balloon-BLAKE3 keystores (`ZeroizeOnDrop`), `VYLTP`/`VYLTZ` + `VYLT:` URIs, `RingSpend` `Unshield`, turnstile warnings, `https`/`wss`/SOCKS5/fronting RPC client, incremental `NoteSyncState` | Secret key zeroization (`Zeroizing` / `ZeroizeOnDrop`), UTF-8/overflow guards, fake memo rejection, randomized 2-output slots, recency-weighted decoys, uniform unshield change padding, full-recipient disclosure display |
| `crates/veylith-explorer` | Read-only TTL-cached proxy for `/api/{state,notes,account,tx,verify_disclosure}` | Zero-mutation surface, clamped pagination (`<= 1_024`), CSP/DOM escaping, host/origin checks, `spend_pk` attribution display |
| `tools/bsc-forensics` | Offline archive dataset, chunk-halving HTTP/HTTPS JSON-RPC `eth_getLogs` fetcher (`32 MiB` cap), 256-bit Hamilton apportionment, `RestitutionVault` proofs | Order-independent determinism, exact mote conservation, insider/LP/post-cutoff exclusions |
| `specs/` | Quint formal specifications (`veydag.qnt`, `veil_stake.qnt`) | Inductive safety across causal DAG commits and blind trapdoor accountability |

---

## 2. Reproducible Verification Suite

Run from workspace root (`rustc 1.96.0` verified):

```powershell
# 1. Formatting and strict lint checks (must emit 0 warnings)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline -- -D warnings

# 2. Complete workspace test suite (206 passing tests across 12 crates)
cargo test --workspace --offline

# 3. Protocol checks, 22-vector adversarial suite, benchmarks, 128-bit STARK/FCMP, and fuzzing
cargo run -p veylith-sim --release -- --scenario all
cargo run -p veylith-sim --release -- --scenario bench
cargo run -p veylith-sim --release -- --scenario stark
cargo run -p veylith-sim --release -- --scenario fcmp
cargo run -p veylith-sim --release -- --scenario fuzz

# 4. Deterministic BSC archive apportionment + proof redemption self-check
cargo run -p bsc-forensics --release -- --demo

# 5. Formal Quint model checks
quint verify specs/veydag.qnt --max-steps=5
quint verify specs/veil_stake.qnt --max-steps=6
```

---

## 3. Observed Post-Edit Reference Metrics & Monetary Parameters

* **Tests (`cargo test --workspace`):** `206 / 206` passing, `0` failed, `0` ignored (`bsc-forensics`: 9, `veylith-consensus`: 14, `veylith-crypto`: 37, `veylith-desktop`: 1, `veylith-explorer`: 2, `veylith-ledger`: 33, `veylith-net`: 27, `veylith-node`: 35, `veylith-prover`: 14, `veylith-sim`: 0, `veylith-storage`: 14, `veylith-wallet`: 20).
* **Batch STARK (`--scenario stark`, `59`-bit `OUT_VALUE_BITS`, `128`-bit FRI):** `256` rows -> `15.89 ms` prove / `3.08 ms` verify (`185,747 B`); `1,024` rows -> `36.22 ms` prove / `4.13 ms` verify (`248,332 B`); `4,096` rows -> `61.61 ms` prove (`66,484.8 tx/s`) / `5.40 ms` verify (`758,898.0 tx/s`, `329,086 B`); tampered `final_acc1` rejected.
* **Depth-32 In-Circuit Poseidon2-12 FCMP (`--scenario fcmp`, `128`-bit FRI, $2^{32}$ note slots):** `1` spend -> `21.13 ms` prove / `3.59 ms` verify (`415,804 B`); `16` batched spends -> `54.32 ms` prove / `6.08 ms` verify (`528,637 B`); `64` batched spends -> `107.87 ms` prove / `7.11 ms` verify (`8,999.4 verified spends/s`, `604,786 B`); tampered root and nullifiers rejected.
* **Adversarial & Fuzz Suites:** `22 / 22` attack vectors blocked (`--scenario all`); `5,900` deterministic mutations across ZKP, ECVRF, Sphinx, `DagHeader`, wire frames, bridge tickets, and native addresses -> `0 panics`, `100%` rejected in `605.52 ms` (`--scenario fuzz`).
* **Monetary Parameters & Prior Throughput Baseline:** `100,000,000 VYLT` Genesis (`75%` Fair-Launch + POL = `50M` auction + `25M` POL, `75% POL / 25% Audit+Infra` proceeds split; `10%` `RestitutionVault` `10%` liquid + `90%` `540`-day linear stakeable; `8%` Dev 12m+36m; `4%` Ecosystem/Infra zero-inflation bond vault; `2.5%` Audit Vault; `0.5%` `OpsGasFloat`); `4M -> 3M -> 2.25M -> 1.5M -> 1M VYLT/yr` tail emission gated at `>= 80%` liveness; EIP-1559 `10,000`-mote floor + tips; `90%` burn / `10%` bounty slashing. Reference `--scenario bench` throughput measured under the `116`-bit Milestone 1 baseline was `2,811.2-2,860.2 TPS` 256-tx parallel MSM verification and `501.8-502.5 TPS` 256-tx `Redb` commit; live `VeyBatchAir` wave certification executes at `128`-bit FRI per non-empty wave in `veylith-node`.

### Confirmed Architectural Boundaries (Prototype Scope)

1. **`VeyBatchAir` Challenge & Wave Certification:** `VeyBatchAir` uses a single-phase pre-trace linear challenge (`derive_batch_mix` from `public_inputs`) rather than randomized post-commit challenges over an auxiliary accumulator trace, and `NodeEngine::execute_committed_anchors` emits `WaveCertSummary` (`GET /api/state`) locally without embedding STARK proofs into `DagHeader` consensus state.
2. **Accumulators (`VeyFcmpAir` vs. `LedgerState`):** `veylith-prover::fcmp` (`VeyFcmpAir`) is a standalone prototype prover exercised in unit tests and `veylith-sim`; `LedgerState` tracks `poseidon2_accumulator` separately and verifies `v1` spends against the Ristretto255/BLAKE3 `MerkleAccumulator`.
3. **Checkpoint Sync Trust Model:** `CheckpointSyncBundle` (`GET /api/checkpoint`) authenticates internal payload integrity via `bundle_digest` (`BLAKE3`) without a validator quorum certificate or threshold signature; `import_verified_checkpoint` requires a trusted/pinned peer or out-of-band `bundle_digest` verification.
4. **`VeyDag` `v1` Data Availability:** `VeyDag` uses uncertified headers; `is_header_locally_available` validates local parent/manifest availability, assuming a `2f+1` honest quorum only references data available to honest peers.
5. **Mainnet-Pending Governance & Claim Wiring:** `PoolFreezeState` (`freeze_shielded_pool`, `register_pq_recovery_commitment`, `recover_frozen_shielded_note`) and `RestitutionVault::record_claim` are implemented in `veylith-ledger` (`bsc-forensics` emits redeemable Merkle proofs), but public transaction/RPC ingress wiring for emergency freeze activation and live mainnet restitution claims remains deferred until Mainnet Genesis governance.

---

## 4. Mandatory External Pre-Mainnet Sign-Off Checklist (Cannot Be Self-Certified)

The following external gates remain **Open** until executed outside this repository:

1. **Multi-Operator Public Testnet Soak:** Operate geographically distributed Linux and Windows validator, bridge, and explorer nodes over sustained wall-clock sessions measuring restart determinism, `redb` growth, DAG finality under packet loss, QUIC stem privacy, and CEX automation.
2. **Live BSC Mainnet Archive Audit & 7-Day Challenge Window:** Freeze community-ratified legacy `BDIS` / presale contracts, abandonment cutoff block, and exclusion list (`DEVLOCK`, `TEAM`, LP, deployer Sybils). Run `bsc-forensics --rpc <MAINNET_ARCHIVE_RPC> ...` across at least **two independent archive operators** confirming identical `Genesis Merkle Root` and `Audit CSV BLAKE3`, then publish CSV, scripts, and root for **7 calendar days** of public challenge before Mainnet Genesis.
3. **Independent Third-Party Security Audits & CEX Staging Sign-Off:** Complete external cryptography, consensus, P2P, and wallet audits (funded by the `2.5%` Security Audit Vault + `25%` auction cash reserve) with **0 open Critical/High findings**, plus end-to-end CEX staging verification (`VYLTP...` HD sweeps, `memo_tag`, and disclosure proofs). Post-mainnet **`VeyNote v2`** witness-pruned Poseidon2 STARKs, `ML-DSA` sunset, `RegisterAlias`, and `VYLTI...` invoices ship in Milestone 4 (`VeyVM` dropped from active scope).

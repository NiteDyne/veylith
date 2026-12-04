# Veylith

Experimental Layer-1 blockchain prototype in Rust pairing stealth-address private transfers (`VYLTZ...`) with account-based public addresses (`VYLTP...`, with transitional `vylt_t` compatibility), DAG-BFT consensus (`VeyDAG`), and zero-knowledge accounting.

> **Status: Experimental / Unaudited Prototype**
> This codebase has not received independent third-party cryptography or security audits. Do not use it with real funds, real passphrases, or production keys. Inspect the source and build locally before running anything.

---

## Build, Test & Run From Source

Requires Rust (`rustc 1.96.0` verified in workspace):

```powershell
# Workspace tests (278 passing) and strict clippy checks (0 warnings)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Protocol checks, 28-vector adversarial suite, benchmarks, 128-bit STARK/FCMP, and 5,900-mutation fuzzing
cargo run -p veylith-sim --release -- --scenario all
cargo run -p veylith-sim --release -- --scenario bench
cargo run -p veylith-sim --release -- --scenario stark
cargo run -p veylith-sim --release -- --scenario fcmp
cargo run -p veylith-sim --release -- --scenario fuzz

# Offline BSC snapshot apportionment and proof check
cargo run -p bsc-forensics --release -- --demo
```

### Multi-Process Local Testnet

Open four terminals in the repository root:

```powershell
# Terminal 1: Validator node 1 (faucet enabled; writes faucet_key.secret.hex under --data-dir; supports --faucet-pubkey and --dns-seed)
cargo run -p veylith-node -- --mode testnet --bind 127.0.0.1:8787 --p2p-bind 127.0.0.1:9001 --peer 127.0.0.1:9002 --enable-faucet --data-dir ./testnet-n1

# Terminal 2: Validator node 2 (pass --faucet-pubkey <NODE1_FAUCET_VYLTP> from Node 1's "Faucet Float" output; persists peers.json under --data-dir)
cargo run -p veylith-node -- --mode testnet --bind 127.0.0.1:8788 --p2p-bind 127.0.0.1:9002 --peer 127.0.0.1:9001 --faucet-pubkey <NODE1_FAUCET_VYLTP> --data-dir ./testnet-n2

# Terminal 3: Read-only local block explorer (http://127.0.0.1:8080)
cargo run -p veylith-explorer -- --node 127.0.0.1:8787 --bind 127.0.0.1:8080

# Terminal 4: Desktop wallet GUI
cargo run -p veylith-desktop -- --node 127.0.0.1:8787 --wallet ./my-wallet.enc.json
```

### Wallet CLI Quickstart

Pass wallet passphrases through `--password-stdin` or `VEYLITH_WALLET_PASSWORD`:

```powershell
$env:VEYLITH_WALLET_PASSWORD = "local-dev-passphrase"
cargo run -p veylith-wallet -- keygen --name alice
cargo run -p veylith-wallet -- faucet --to alice --amount 100
cargo run -p veylith-wallet -- balance --name alice
cargo run -p veylith-wallet -- send --from alice --to bob --amount 12.5 --memo "invoice-1"

# Dual-lane public / exchange addresses (VYLTP...; transitional vylt_t accepted):
cargo run -p veylith-wallet -- public-address --name alice
cargo run -p veylith-wallet -- unshield --from alice --to <VYLTP_ADDRESS> --amount 20 --memo-tag 424242
cargo run -p veylith-wallet -- public-balance --name alice
cargo run -p veylith-wallet -- send-public --from alice --to <VYLTP_ADDRESS> --amount 5 --memo-tag 77
cargo run -p veylith-wallet -- shield-public --from alice --amount 10 --memo "back-to-stealth"
cargo run -p veylith-wallet -- payment-uri --name alice --public --amount 5 --memo-tag 77
```

### Formal Specifications (Optional)

```powershell
quint verify specs/veydag.qnt --max-steps=5
quint verify specs/veil_stake.qnt --max-steps=6
```

---

## Workspace Structure

| Crate / Directory | Role |
| :--- | :--- |
| `crates/veylith-crypto` | Ristretto255 DKSAP-v2 stealth keys, FIPS 204 `ML-DSA-65` signatures (`pq_sig.rs`, bit-255 disjoint account/validator IDs), independent-seed hybrid `X25519 + FIPS 203 ML-KEM-768` KEM (`pq_kem.rs`, `X25519MLKEM768` TLS 1.3 `0x11EC`, `PqNoteMemoPlaintext`), Crockford Base32 `VYLTP`/`VYLTZ` suite v1/v2 addresses and `VYLT:` POS URIs, Pedersen commitments, 672B Bulletproofs, 1-of-64 Triptych rings, hedged-nonce ECVRF/Schnorr, v1/v2 PQ Sphinx onions (`37,825` B), empty-sentinel incremental BLAKE3/Poseidon2 accumulators, and blind round trapdoors |
| `crates/veylith-ledger` | Dual-lane `VeyTx` verification and state transitions including `TX_CRYPTO_SUITE_V2_PQ` variants (`PqTransparent`, `PqShield`, `PqShielded`, `PqUnshield`, `PqSlash`), isolated `pq_shielded_pool_motes` turnstile and `pq_note_tree` FCMP accumulator, irreversible `pq_only_mode` sunset enforcement, hybrid PQ `ShieldedOutput` (`pq_kem_ct` + `effective_memo_digest()`), hidden-index `RingSpend` unshielding, MASP turnstile accounting with Pedersen-verified bridge mints, dynamic `VeilStake` bond registry (`10,000 VYLT` self-bond, `10x` delegation cap, `14`-epoch unbonding, `vrf_pubkey` binding), proof-authenticated `PoolFreezeState` emergency PQ recovery (`PqRecoveryRegistrationProof`), monetary policy, and canonical binary codecs |
| `crates/veylith-prover` | `Plonky3` (`0.9.0-rc.2`) Goldilocks zero-knowledge `HidingFriPcs` + `MerkleTreeHidingMmcs` FRI-STARK provers at `128`-bit conjectured PQ soundness (`VeyNoteV2Air` full private shielded transfer STARK with depth-32 FCMP spends, 59-bit boolean range proofs, 256-bit Poseidon2-12 nullifier/output sponges, and exact turnstile conservation; `VeyBatchAir` 2-phase 256-bit wave sponge; `VeyFcmpAir` depth-32 Poseidon2 membership; `MIN_*_TRACE_ROWS = 128`, minimal `trace_rows` enforcement, and OOD/commit/batch/query PoW grinding) |
| `crates/veylith-consensus` | Uncertified 3-round wave causal DAG-BFT (`VeyDag` with `DAG_HEADER_SUITE_V2_MLDSA` `ML-DSA-65` headers and automated `VeyTx::PqSlash` equivocation evidence, `pq_only_mode` v1 header rejection, deterministic indirect anchor commits, wave-indexed leader rotation, and `known_equivocators` anti-cascade retention) plus pure-integer ECVRF and pure-PQ hash-based (`select_epoch_committee_pq_hash`) stake-weighted committee sortition (`VeilStake`) |
| `crates/veylith-storage` | ACID embedded storage (`RedbLedgerStore` with canonical raw-byte header MAC verification, incremental `REDB_PQ_OUTPUTS` / `REDB_PQ_NULLIFIERS` tables and `pq_only_mode` persistence, pre-PQ V3/V2 binary compatibility, accounts, bonds, and freeze state) plus OS-locked atomic checkpoint and WAL persistence (`FileLedgerStore`) |
| `crates/veylith-net` | Dandelion++ relay, atomic `peers.json` persistence, bounded DNS seed resolution, SSRF-separated PEX (blocking NAT64/6to4/Teredo/private IPs) with negative cooldown and isolated outbound worker pools, per-IP pre-verify + post-verify author consensus rate limits, pure-Rust hybrid PQ TLS 1.3 (`X25519MLKEM768` `0x11EC` on QUIC/HTTPS/WSS), hybrid PQ TCP P2P (`--tcp-peer` / `pin_tcp_peer` + LRU `TofuCache`) and `ObfsBridge` v2, bounded non-blocking outbound relay, mTLS QUIC with `watch` dial coalescing, dedicated consensus permit pool, and server idle teardown, normalized public-endpoint `BridgeDirectory`, `ML-DSA-65` `CheckpointAttest` gossip, strictly one-way `P2pNode::enable_pq_only_mode()` rejecting classical v1 frames at byte 0/1 before body decoding, and suite-checked `PreVerifyGate` |
| `crates/veylith-node` | Validator RPC/P2P engine running in PQ-only mode by default (`--legacy-v1` deprecated opt-in fallback), byte-0 binary and JSON pre-parse rejection of classical v1 txs/batches/onions, CSPRNG `pq_validator_keys.secret.json` and `pq_faucet_key.secret.hex` persistence, native `ML-DSA-65` PQ faucet, PQ epoch rollover and equivocation slashing, live `128`-bit `VeyBatchAir` wave certification, live dynamic `ValidatorBondRecord` epoch committee sortition, automated `VeyTx::Slash` / `PqSlash` relay, epoch-sealing anchor rollover (`epoch_seal_min_round`), trusted-committee `2f+1` quorum-signed `/api/checkpoint` state sync (classical and `ML-DSA-65` with anti-downgrade guard), proof-weighted `/api/tx` (`2 MiB` cap for `VeyNote v2` STARKs) and binary-only `/api/onion` CPU budgets + O(1) stateful pre-filtering, `/api/notes`, `/api/pq_notes`, `/api/account`, `/api/tx`, `/api/verify_disclosure`, and hybrid PQ TLS HTTPS/WSS transport |
| `crates/veylith-wallet` | Encrypted Balloon-BLAKE3 wallet stores with independent CSPRNG `pq_kem_seed_hex`, `pq_mldsa_seed_hex`, and `pq_note_sk_hex`, PQ-first CLI (`--legacy-v1` fallback, `--max-fee` ceiling), 66-char suite-v2 `VYLTZ...` compact PQ private addresses (`short-address`, `register-pq-address`, bulk `/api/pq_keys` local BLAKE3-255 verification) plus BLAKE3-40 checksummed offline `VYLTPQ:` receive bundles, FCMP root-verified and deduplicated `/api/pq_notes` syncing, `VeyNote v2` STARK and `ML-DSA-65` dual-lane tx builders (`PqTransparent`, `PqShield`, `PqShielded`, `PqUnshield`, `RegisterPqAddress`) with output slot shuffling and turnstile warnings, `payment-uri` CLI, and hybrid PQ HTTPS/WSS/SOCKS5/PQ-onion RPC client |
| `crates/veylith-desktop` | Native `eframe`/`egui` GUI wallet with PQ-first auto-detection (legacy v1 fallback), Private and Public balances, live node base-fee display, compact single-line address display with one-click confirmed `Shorten (66-Char)` PQ private address registration, simplified `From`/`To` lane routing with background destination resolution, mandatory transfer confirmation modal pinning destination, PQ mode, and maximum fee with constant-time passphrase re-authentication (`SpendAuth`, 5-attempt auto-lockout), turnstile warnings, and payment disclosure verification |
| `crates/veylith-explorer` | Read-only TTL-cached block explorer proxying chain state, paginated notes, `/api/account`, `/api/tx`, and full-recipient disclosure verification |
| `crates/veylith-sim` | Deterministic protocol suite, `28`-vector adversarial suite (including `ML-DSA-65` consensus, `VeyNote v2` STARK inflation/forgery, cross-suite replay, and classical sunset checks), throughput benchmarks, `128`-bit STARK/FCMP runners, and `5,900`-mutation fuzz harness |
| `tools/bsc-forensics` | Offline BSC archive indexer, `eth_getLogs` RPC fetcher, deterministic Hamilton apportionment, and `RestitutionVault` Merkle proof builder |
| `scripts/` | Local testnet launcher scripts (`start-alpha-testnet.sh`, `stop-alpha-testnet.sh`, `start-alpha-testnet.bat`, `stop-alpha-testnet.bat`) |
| `specs/` | Quint formal specifications (`veydag.qnt`, `veil_stake.qnt`) |
| `.github/workflows/` | GitHub Actions Linux and Windows CI (`ci.yml`) and release packaging (`release.yml`) |
| [`ROADMAP.md`](ROADMAP.md) | Baseline status, exchange contract, completed Gate 0 and Milestone 1-2 local work, and open external gates |

### Prototype Monetary Parameters

- **Unit:** `1 VYLT = 1,000,000,000 motes` (checked integer arithmetic throughout).
- **Genesis Split (`100,000,000 VYLT`):** `75%` fair-launch auction + protocol-owned liquidity (`50M` auction, `25M` POL), `10%` 365-day `RestitutionVault` (`10%` liquid + `90%` linear over `540` days, `100%` stakeable, unclaimed burned after Day 365), `8%` core dev (`12m` cliff + `36m` linear), `4%` ecosystem/relay grants, `2.5%` external security audits, `0.5%` transparent `OpsGasFloat`.
- **Emission & Fees:** Decaying staking emission (`4M -> 3M -> 2.25M -> 1.5M -> 1M VYLT/yr` tail) gated at `>= 80%` round participation; EIP-1559 dynamic base-fee burn (`10,000`-mote floor) + validator tips; `90%` burn / `10%` whistleblower bounty on equivocation.

### Security Boundaries & Known Limitations

- **P2P Transport Authentication:** All three P2P transports enforce mutual or static peer authentication: `P2pTransport::Tcp` uses mutual static+ephemeral Ristretto255 Schnorr handshakes with explicit peer pinning (`--tcp-peer` / `pin_tcp_peer`) and bounded LRU TOFU, `P2pTransport::Quic` uses TLS 1.3 mTLS with `--quic-peer` pins and LRU TOFU, and `P2pTransport::ObfsBridge` binds `shared_static` server authentication to static `bridge_pk` keys. First-contact TOFU without pre-shared pins remains vulnerable to first-connection MITM; operators on untrusted networks should configure explicit peer pins.
- **Poseidon2 Parameter Separation:** `veylith-crypto::poseidon2` (BLAKE3-derived round constants) and `veylith-prover` (`Plonky3` Grain-LFSR constants in `VeyBatchAir` / `VeyFcmpAir`) use distinct, domain-separated parameter sets and are not cross-interchangeable.
- **Demo-Only Mixed Pool:** `VeyTx::Mixed` is restricted to `NodeMode::Demo` and rejected on all `NodeMode::Testnet` RPC and P2P paths.
- **Equivocation Retention Bound:** `VeyDag` retains up to `MAX_HEADERS_PER_AUTHOR_ROUND = 4` unreferenced conflicting headers per `(round, author)` and admits additional equivocations only when referenced as parents by verified committee-signed round `r+1` headers (evicting unreferenced decoys first, capped at `4 + committee.len()`), preventing `f = 1` decoy-flood halts while keeping memory bounded.
- **Emergency PQ Recovery API:** `LedgerState::register_pq_recovery_commitment` requires a `PqRecoveryRegistrationProof` (Merkle membership, spend-authorization DLEQ, and native VYLT Pedersen value opening) and is a governance-gated library API not exposed on public RPC endpoints.

---

## Optional Prebuilt Alpha Bundles

Building from source above is recommended. Prebuilt Linux (`veylith-<tag>-linux-x86_64.tar.gz`) and Windows (`veylith-<tag>-win64.zip`) archives are also published under **GitHub Releases** with `.sha256` checksums:

1. Verify the checksum before extracting:
   ```bash
   # Linux
   sha256sum -c veylith-<tag>-linux-x86_64.tar.gz.sha256
   ```
   ```powershell
   # Windows
   certutil -hashfile veylith-<tag>-win64.zip SHA256
   ```
2. Extract all files into an isolated folder and run `./start-alpha-testnet.sh` (Linux) or `start-alpha-testnet.bat` (Windows) to launch two local validators on `127.0.0.1:8787`/`8788`, the local explorer at `http://127.0.0.1:8080`, and `veylith-desktop`. Run `./stop-alpha-testnet.sh` or `stop-alpha-testnet.bat` to stop them.
3. Testnet VYLT has zero monetary value; never reuse real passwords or keys.

---

## License

Dual-licensed under `MIT OR Apache-2.0`.

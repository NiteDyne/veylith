# Veylith

Experimental Layer-1 blockchain prototype in Rust running in post-quantum suite-v2 mode by default: `ML-DSA-65` signatures, hybrid `X25519 + ML-KEM-768` encryption, `128`-bit `VeyNote v2` FRI-STARK private transfers (`VYLTZ...` / `VYLTPQ:`), account-based public addresses (`VYLTP...`), and `VeyDAG` causal DAG-BFT consensus. Legacy classical v1 paths (`Ristretto255`, `Triptych`, `Bulletproofs`, `vylt_t`) remain available only via an explicit deprecated `--legacy-v1` fallback flag.

> **Status: Experimental / Unaudited Prototype**
> This codebase has not received independent third-party cryptography or security audits. Do not use it with real funds, real passphrases, or production keys. Inspect the source and build locally before running anything.

---

## Live Public Alpha Testnet (PQ-Only)

A live 4-host, 4-validator (`1` slot per host, `f = 1` BFT fault tolerance) PQ-only (`pq_only_mode = true`) alpha testnet is online for wallet and explorer testing:

| Service | Endpoint | Notes |
| :--- | :--- | :--- |
| Block Explorer | `https://explorer.veylith.dev/` (or `https://veylith.dev/`) | Read-only live chain state, notes, and disclosure verifier (TLS 1.3 `X25519MLKEM768`, ECDSA P-384) |
| Primary RPC + Faucet | `https://rpc.veylith.dev:8787` (`wss://rpc.veylith.dev:8787`) | Validator slot 0 (`node1.veylith.dev`), faucet enabled, default wallet target |
| Node 2 RPC | `https://node2.veylith.dev:8787` | Validator slot 1 |
| Node 3 RPC | `https://node3.veylith.dev:8787` | Validator slot 2 |
| Node 4 RPC | `https://node4.veylith.dev:8787` | Validator slot 3 |
| P2P Seeds (`--tcp-peer`) | `168.110.26.247:9001:d9ee338eda49fb8f9f899e6d3353973c5b71aaf8db5cdab9092de413c50ab168`<br>`168.110.39.188:9001:31a405c29b2ce97641e740f562885b3d5354772be466781ec83a16ae65d12d01`<br>`129.203.148.246:9001:b4385098bd4d12046c121d81d7b06216b55ee873cab9a92c23ff7a2d6c620623`<br>`193.123.165.151:9001:634a639bc8683aac10395aba3dcb2d081b5300560d13f640897a506ac0c55c1d` | Hybrid PQ TCP v4 (`ML-DSA-65` + `X25519 + ML-KEM-768`) P2P seeds |
| Faucet Pubkey (`--faucet-pubkey`) | `VYLTP0B5FBTGFF644K3GR8J7G54AQM19JRN9QGK0VFPKWS3KHWE0A9BJWFHYMN6XTC` | Suite-v2 `ML-DSA-65` testnet faucet account |

> **Alpha Transport Notice:** Public explorer and RPC/WSS endpoints terminate pure-Rust TLS 1.3 (`X25519MLKEM768` hybrid key exchange, ECDSA P-384 WebPKI certificates, TLS 1.2 disabled). Testnet VYLT has zero monetary value; never reuse real passphrases or keys.

### Connect Desktop or CLI Wallet to the Public Testnet

```powershell
# Desktop GUI wallet (or run connect-public-testnet.bat / ./connect-public-testnet.sh from a release bundle):
cargo run -p veylith-desktop -- --node https://rpc.veylith.dev:8787 --wallet ./public-testnet-wallet.enc.json

# CLI wallet (HTTPS or WSS):
$env:VEYLITH_WALLET_PASSWORD = "throwaway-testnet-passphrase"
cargo run -p veylith-wallet -- --node https://rpc.veylith.dev:8787 keygen --name alice
cargo run -p veylith-wallet -- --node https://rpc.veylith.dev:8787 faucet --to alice --amount 10
cargo run -p veylith-wallet -- --node https://rpc.veylith.dev:8787 balance --name alice
```

### Run a Permissionless Sync / Observer Node (Zero Approval Needed)

External operators can sync the live public PQ-only testnet as a read-only observer node (zero validator secret keys, pinned `--tcp-peer` identities, automatic ephemeral P2P port):

```powershell
cargo run -p veylith-node --release -- --mode testnet --observer `
  --genesis-committee ./specs/public-alpha-testnet-genesis.json `
  --tcp-peer 168.110.26.247:9001:d9ee338eda49fb8f9f899e6d3353973c5b71aaf8db5cdab9092de413c50ab168 `
  --tcp-peer 168.110.39.188:9001:31a405c29b2ce97641e740f562885b3d5354772be466781ec83a16ae65d12d01 `
  --tcp-peer 129.203.148.246:9001:b4385098bd4d12046c121d81d7b06216b55ee873cab9a92c23ff7a2d6c620623 `
  --tcp-peer 193.123.165.151:9001:634a639bc8683aac10395aba3dcb2d081b5300560d13f640897a506ac0c55c1d `
  --data-dir ./veylith-observer-data
```

In prebuilt release bundles, pass `--genesis-committee ./public-alpha-testnet-genesis.json` with `veylith-node`.

---

## Build, Test & Run From Source

Requires Rust (`rustc 1.96.0` verified in workspace):

```powershell
# Workspace tests (281 passing) and strict clippy checks (0 warnings)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Protocol checks, 28-vector adversarial suite, benchmarks, 128-bit STARK/FCMP, 5,900-mutation fuzzing, and 3D visualizer
cargo run -p veylith-sim --release -- --scenario all
cargo run -p veylith-sim --release -- --scenario bench
cargo run -p veylith-sim --release -- --scenario stark
cargo run -p veylith-sim --release -- --scenario fcmp
cargo run -p veylith-sim --release -- --scenario fuzz
cargo run -p veylith-sim --release -- --serve 127.0.0.1:8790

# Offline BSC snapshot apportionment and proof check
cargo run -p bsc-forensics --release -- --demo
```

### Multi-Process Local Testnet

`veylith-node` defaults to post-quantum suite-v2 mode (`--pq-only`; pass `--legacy-v1` only when testing deprecated classical v1 compatibility). Open four terminals in the repository root:

```powershell
# Terminal 1: Validator node 1 (faucet enabled; writes pq_faucet_key.secret.hex and pq_validator_keys.secret.json under --data-dir)
cargo run -p veylith-node -- --mode testnet --bind 127.0.0.1:8787 --p2p-bind 127.0.0.1:9001 --peer 127.0.0.1:9002 --enable-faucet --data-dir ./testnet-n1

# Terminal 2: Validator node 2 (pass --faucet-pubkey <NODE1_FAUCET_VYLTP> from Node 1's "Faucet Float" output; persists peers.json under --data-dir)
cargo run -p veylith-node -- --mode testnet --bind 127.0.0.1:8788 --p2p-bind 127.0.0.1:9002 --peer 127.0.0.1:9001 --faucet-pubkey <NODE1_FAUCET_VYLTP> --data-dir ./testnet-n2

# Terminal 3: Read-only local block explorer (http://127.0.0.1:8080)
cargo run -p veylith-explorer -- --node 127.0.0.1:8787 --bind 127.0.0.1:8080

# Terminal 4: Desktop wallet GUI
cargo run -p veylith-desktop -- --node 127.0.0.1:8787 --wallet ./my-wallet.enc.json
```

### Wallet CLI Quickstart

`veylith-wallet` defaults to suite-v2 PQ addresses and transactions with a `1 VYLT` default `--max-fee` cap (pass `--legacy-v1` only for deprecated classical v1 nodes). Pass wallet passphrases through `--password-stdin` or `VEYLITH_WALLET_PASSWORD`:

```powershell
$env:VEYLITH_WALLET_PASSWORD = "local-dev-passphrase"
cargo run -p veylith-wallet -- keygen --name alice
cargo run -p veylith-wallet -- faucet --to alice --amount 100
cargo run -p veylith-wallet -- balance --name alice

# Optional 66-character suite-v2 private address (VYLTZ...) registration (0.1 VYLT minimum fee):
cargo run -p veylith-wallet -- short-address --name alice
cargo run -p veylith-wallet -- register-pq-address --name alice
cargo run -p veylith-wallet -- send --from alice --to <VYLTZ_OR_VYLTPQ_OR_LABEL> --amount 12.5 --memo "invoice-1"

# Public addresses (VYLTP...) and public/private lane transfers:
cargo run -p veylith-wallet -- public-address --name alice
cargo run -p veylith-wallet -- unshield --from alice --to <VYLTP_ADDRESS> --amount 20 --memo-tag 424242
cargo run -p veylith-wallet -- public-balance --name alice
cargo run -p veylith-wallet -- send-public --from alice --to <VYLTP_ADDRESS> --amount 5 --memo-tag 77
cargo run -p veylith-wallet -- shield-public --from alice --amount 10 --memo "back-to-private"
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
| `crates/veylith-crypto` | Default suite-v2 PQ primitives: FIPS 204 `ML-DSA-65` signatures (`pq_sig.rs`, bit-255 disjoint account/validator IDs, `(epoch, next_round, bundle_digest)` checkpoint signing payload), independent-seed hybrid `X25519 + FIPS 203 ML-KEM-768` KEM (`pq_kem.rs`, `X25519MLKEM768` TLS 1.3 `0x11EC`, compact hex JSON serde, `PqNoteMemoPlaintext`), Crockford Base32 66-char suite-v2 `VYLTP`/`VYLTZ` addresses (`BLAKE3-40` checksummed), `VYLTPQ:` offline PQ key bundles, `VYLT:` POS URIs, PQ Sphinx v2 onions (`37,825` B) with paired `ML-DSA-65` v4 P2P peer pins, `subtle::ConstantTimeEq` constant-time comparisons, and incremental BLAKE3 / unified Plonky3 `Poseidon2-12` accumulators. Deprecated legacy v1 fallback: Ristretto255 DKSAP-v2 stealth keys, Pedersen commitments with domain-separated v2 asset opening proofs, 672 B Bulletproofs, 1-of-64 Triptych rings, hedged-nonce ECVRF/Schnorr, and blind round trapdoors |
| `crates/veylith-ledger` | Suite-v2 `VeyTx` verification and state transitions (`PqTransparent`, `PqShield`, `PqShielded`, `PqUnshield`, `PqSlash`, `RegisterPqAddress`), `MAX_ENCODED_TX_BYTES = 1,900 KiB` canonical binary wire bound, isolated `pq_shielded_pool_motes` turnstile, `pq_note_tree` FCMP accumulator, bounded `pq_address_directory` (`MAX_PQ_ADDRESS_DIRECTORY_ENTRIES = 65,536`, `0.1 VYLT` minimum fee enforced statelessly and statefully), irreversible `pq_only_mode` sunset enforcement, dynamic `VeilStake` bond registry (`10,000 VYLT` self-bond, `10x` delegation cap, `14`-epoch unbonding), monetary policy, canonical binary codecs, and deprecated legacy v1 MASP/`RingSpend`/`PoolFreezeState` fallback paths |
| `crates/veylith-prover` | `Plonky3` (`0.9.0-rc.2`) Goldilocks + degree-3 `192`-bit `CubicTrinomialExtensionField` zero-knowledge `HidingFriPcs` + `MerkleTreeHidingMmcs` FRI-STARK provers (`log_blowup = 3`, `num_queries = 60`, `query_pow = 16`, `batch_pow = 12`, `commit_pow = 12`, `ood_pow = 16`, verified via `p3_uni_stark::security` at `>= 128`-bit composite conjectured security and `>= 100`-bit proven Johnson-bound security across all three AIRs): `VeyNoteV2Air` private transfer STARK (depth-32 FCMP spends, 59-bit boolean range proofs, 256-bit Poseidon2-12 nullifier/output sponges, exact turnstile conservation, explicit algebraic `C_TX_BIND` AIR constraints on `tx_binding_digest`, zeroized PAD Poseidon inputs, and duplicate-output rejection), `VeyBatchAir` 2-phase 256-bit wave sponge, `VeyFcmpAir` depth-32 Poseidon2 membership, per-circuit challenger domain tags, canonical compact `proof_json` enforcement (`1.5 MiB` cap), and `MIN_*_TRACE_ROWS = 256` minimal height enforcement |
| `crates/veylith-consensus` | Uncertified 3-round wave causal DAG-BFT (`VeyDag` with `DAG_HEADER_SUITE_V2_MLDSA` `ML-DSA-65` headers, pre-parent equivocation detection emitting `VeyTx::PqSlash` evidence without admitting orphan headers, `pq_only_mode` v1 header rejection, deterministic indirect anchor commits, wave-indexed leader rotation, and `known_equivocators` anti-cascade retention) plus pure-PQ hash-based (`select_epoch_committee_pq_hash`) and deprecated legacy ECVRF stake-weighted committee sortition (`VeilStake`) |
| `crates/veylith-storage` | ACID embedded storage (`RedbLedgerStore` with canonical raw-byte header MAC verification, incremental `REDB_PQ_OUTPUTS`, `REDB_PQ_NULLIFIERS`, and `REDB_PQ_ADDR_DIR` tables, `pq_only_mode` persistence, pre-PQ V2/V3 binary compatibility, accounts, bonds, and freeze state) plus OS-locked atomic checkpoint and WAL persistence (`FileLedgerStore` with pre-write `MAX_LEDGER_FILE_BYTES` enforcement) |
| `crates/veylith-net` | Dandelion++ relay, atomic `peers.json` persistence, bounded DNS seed resolution, SSRF-separated PEX (blocking NAT64/6to4/Teredo/private IPs) with negative cooldown and isolated outbound worker pools, per-IP pre-verify + post-verify author consensus rate limits, pure-Rust PQ-only TLS 1.3 (`X25519MLKEM768` `0x11EC` sole KX on QUIC P2P; prioritized on HTTPS/WSS with TLS 1.2 disabled), hybrid PQ v4 TCP P2P (`EncryptedPeerStream` with `ML-DSA-65` mutual peer auth, post-KDF key confirmation MACs, `TCP_NODELAY` coalesced framing, and `--tcp-peer` v4 BLAKE3 pins + LRU `TofuCache`), `ObfsBridge` v3 with authenticated timestamped replay window and hashed handshake padding, mTLS QUIC with `watch` dial coalescing and dedicated consensus permits, `BridgeDirectory`, authenticated `(epoch, next_round, bundle_digest)` `ML-DSA-65` `CheckpointAttest` gossip, and strictly one-way `P2pNode::enable_pq_only_mode()` rejecting classical v1 frames at byte 0/1 before body decoding |
| `crates/veylith-node` | Validator RPC/P2P engine running in PQ-only mode by default (`--legacy-v1` deprecated opt-in fallback), byte-0 binary and JSON pre-parse rejection of classical v1 payloads, CSPRNG `pq_validator_keys.secret.json` and `pq_faucet_key.secret.hex` persistence, native `ML-DSA-65` PQ faucet, PQ epoch rollover and equivocation slashing, live `128`-bit `VeyBatchAir` wave certification, live dynamic `ValidatorBondRecord` sortition, lagging-peer causal header catch-up, stale-round checkpoint attestation eviction, trusted-committee `2f+1` quorum-signed `/api/checkpoint` state sync, proof-weighted `/api/tx` (`2 MiB` cap) and binary-only `/api/onion` budgets, per-IP rate-limited and lock-free-serialized `/api/notes`, `/api/pq_notes`, and `/api/pq_keys`, `/api/account`, `/api/verify_disclosure`, RFC 9112 section 9.6 HTTP 413 half-close teardown, and hybrid PQ TLS HTTPS/WSS transport |
| `crates/veylith-wallet` | Encrypted Balloon-BLAKE3 wallet stores with independent CSPRNG `pq_kem_seed_hex`, `pq_mldsa_seed_hex`, and `pq_note_sk_hex`, PQ-first CLI (`--legacy-v1` fallback, `--max-fee` ceiling), 66-char suite-v2 `VYLTZ...` private addresses (`short-address`, `register-pq-address`, bulk `/api/pq_keys` local BLAKE3-255 verification) plus BLAKE3-40 checksummed offline `VYLTPQ:` receive bundles, FCMP root-verified and deduplicated `/api/pq_notes` syncing, `VeyNote v2` STARK and `ML-DSA-65` dual-lane tx builders (`PqTransparent`, `PqShield`, `PqShielded`, `PqUnshield`, `RegisterPqAddress`) with output slot shuffling and turnstile warnings, `payment-uri` CLI, and hybrid PQ HTTPS/WSS/SOCKS5/PQ-onion RPC client |
| `crates/veylith-desktop` | Native `eframe`/`egui` GUI wallet with PQ-first auto-detection (legacy v1 fallback), Private and Public balances, live node base-fee display, `Public Address` above `Private Address` with single-line compact display and one-click confirmed `Shorten (66-Char)` PQ private address registration, simplified `From`/`To` lane routing with background destination resolution, mandatory transfer confirmation modal pinning destination, PQ mode, and maximum fee with constant-time passphrase re-authentication (`SpendAuth`, 5-attempt auto-lockout), turnstile warnings, and payment disclosure verification |
| `crates/veylith-explorer` | Read-only TTL-cached block explorer proxying chain state, paginated notes, `/api/account`, `/api/tx`, and full-recipient disclosure verification |
| `crates/veylith-sim` | Deterministic protocol suite, `28`-vector adversarial suite (`ML-DSA-65` consensus, `VeyNote v2` STARK inflation/forgery, cross-suite replay, classical sunset), throughput benchmarks, `128`-bit STARK/FCMP runners, `5,900`-mutation fuzz harness, and interactive 3D network / `VeyDAG` visualizer (`--serve`) |
| `tools/bsc-forensics` | Offline BSC archive indexer, `eth_getLogs` RPC fetcher, deterministic Hamilton apportionment, and `RestitutionVault` Merkle proof builder |
| `scripts/` | Public testnet wallet launchers (`connect-public-testnet.sh`, `connect-public-testnet.bat`), local 2-node testnet launchers (`start-alpha-testnet.sh`, `stop-alpha-testnet.sh`, `start-alpha-testnet.bat`, `stop-alpha-testnet.bat`), simulator visualizer launcher (`start-sim-visualizer.bat`), and local Windows release packager (`package-win64.ps1`) |
| `specs/` | Quint formal specifications (`veydag.qnt`, `veil_stake.qnt`) and public alpha testnet genesis committee config (`public-alpha-testnet-genesis.json`) |
| `.github/workflows/` | GitHub Actions Linux and Windows CI (`ci.yml`) and release packaging (`release.yml`) |
| [`ROADMAP.md`](ROADMAP.md) | Baseline status, exchange contract, completed Gate 0 and Milestone 1-2 local work, and open external gates |

### Prototype Monetary Parameters

- **Unit:** `1 VYLT = 1,000,000,000 motes` (checked integer arithmetic throughout).
- **Genesis Split (`100,000,000 VYLT`):** `75%` fair-launch auction + protocol-owned liquidity (`50M` auction, `25M` POL), `10%` 365-day `RestitutionVault` (`10%` liquid + `90%` linear over `540` days, `100%` stakeable, unclaimed burned after Day 365), `8%` core dev (`12m` cliff + `36m` linear), `4%` ecosystem/relay grants, `2.5%` external security audits, `0.5%` transparent `OpsGasFloat`.
- **Emission & Fees:** Decaying staking emission (`4M -> 3M -> 2.25M -> 1.5M -> 1M VYLT/yr` tail) gated at `>= 80%` round participation; EIP-1559 dynamic base-fee burn (`10,000`-mote floor) + validator tips; `0.1 VYLT` minimum fee for on-chain `RegisterPqAddress`; `90%` burn / `10%` whistleblower bounty on equivocation.

### Security Boundaries & Known Limitations

- **P2P Transport Authentication:** All three P2P transports enforce hybrid post-quantum key agreement with mutual or static peer authentication: `P2pTransport::Tcp` uses mutual static+ephemeral `Ristretto255 + X25519 + ML-KEM-768` v4 handshakes with dual Schnorr + FIPS 204 `ML-DSA-65` static peer signatures, post-KDF key confirmation MACs, explicit PQ v4 BLAKE3 peer pinning (`--tcp-peer` / `pin_tcp_peer`), and bounded LRU TOFU; `P2pTransport::Quic` enforces PQ-only TLS 1.3 (`X25519MLKEM768` `0x11EC` sole key-exchange group) mTLS with `--quic-peer` pins and LRU TOFU; `P2pTransport::ObfsBridge` v3 binds `shared_static` server authentication, `X25519 + ML-KEM-768` key exchange, authenticated `+/- 600s` timestamps, and hashed handshake padding to static `bridge_pk` keys. First-contact TOFU without pre-shared pins remains vulnerable to first-connection MITM; operators on untrusted networks should configure explicit peer pins.
- **PQ Short-Address Directory Bound:** Compact 66-char suite-v2 `VYLTZ...` private addresses resolve through the on-chain `pq_address_directory` (`MAX_PQ_ADDRESS_DIRECTORY_ENTRIES = 65,536`, `0.1 VYLT` minimum fee). Wallets fetch entries via bulk paginated `GET /api/pq_keys` and verify `compute_pq_shielded_address_id` locally so RPC nodes cannot link single-address lookups or forge KEM bundles; unregistered recipients still use offline `VYLTPQ:` key bundles.
- **Unified Plonky3 Poseidon2-12:** Both `veylith-crypto::poseidon2` and `veylith-prover` (`VeyNoteV2Air` / `VeyBatchAir` / `VeyFcmpAir`) execute the identical `p3_goldilocks::default_goldilocks_poseidon2_12()` width-12 permutation (Grain-LFSR round constants, external circulant MDS, and Plonky3 internal diagonal matrix).
- **Demo-Only Mixed Pool:** `VeyTx::Mixed` is restricted to `NodeMode::Demo` and rejected on all `NodeMode::Testnet` RPC and P2P paths.
- **Equivocation Retention Bound:** `VeyDag` retains up to `MAX_HEADERS_PER_AUTHOR_ROUND = 4` unreferenced conflicting headers per `(round, author)` and admits additional equivocations only when referenced as parents by verified committee-signed round `r+1` headers (evicting unreferenced decoys first, capped at `4 + committee.len()`), preventing `f = 1` decoy-flood halts while keeping memory bounded.
- **Legacy v1 Emergency PQ Recovery API:** `LedgerState::register_pq_recovery_commitment` (applicable only to the deprecated legacy v1 shielded pool under `PoolFreezeState`) requires a `PqRecoveryRegistrationProof` (Merkle membership, spend-authorization DLEQ, and native VYLT Pedersen value opening) and is a governance-gated library API not exposed on public RPC endpoints.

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
2. Extract all files into an isolated folder:
   - To connect the GUI wallet directly to the **Live Public Alpha Testnet** (`https://rpc.veylith.dev:8787`), run `./connect-public-testnet.sh` (Linux) or `connect-public-testnet.bat` (Windows).
   - To run an isolated **Local 2-Node Testnet** on `127.0.0.1:8787`/`8788`, explorer at `http://127.0.0.1:8080`, and `veylith-desktop`, run `./start-alpha-testnet.sh` (Linux) or `start-alpha-testnet.bat` (Windows), and stop it with `./stop-alpha-testnet.sh` or `stop-alpha-testnet.bat`.
3. Testnet VYLT has zero monetary value; never reuse real passwords or keys.

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository, as defined in the Apache-2.0 license, is dual-licensed as above, without any additional terms or conditions.

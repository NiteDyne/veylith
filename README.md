# Veylith

Experimental Layer-1 blockchain prototype written in Rust, combining stealth-address private transfers (`VYLTZ...`) with account-based public addresses (`VYLTP...`, with transitional `vylt_t` compatibility), BFT consensus (`VeyDAG`), and zero-knowledge accounting experiments.

> **Status: Experimental / Unaudited Prototype**
> This repository is an experimental alpha prototype under active development and has not undergone independent third-party security or cryptography audits. Do not use it with real funds, real passphrases, or production keys; inspect source files and compile locally before running anything.

---

## Build, Test & Run From Source

Requires Rust (`rustc 1.96.0` verified in workspace):

```powershell
# Run workspace tests and strict clippy lints
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Deterministic protocol tests, adversarial vectors, benchmarks, and fuzz harness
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
# Terminal 1: Validator node 1 (faucet enabled for local test VYLT)
cargo run -p veylith-node -- --mode testnet --bind 127.0.0.1:8787 --p2p-bind 127.0.0.1:9001 --peer 127.0.0.1:9002 --enable-faucet --data-dir ./testnet-n1

# Terminal 2: Validator node 2
cargo run -p veylith-node -- --mode testnet --bind 127.0.0.1:8788 --p2p-bind 127.0.0.1:9002 --peer 127.0.0.1:9001 --data-dir ./testnet-n2

# Terminal 3: Read-only local block explorer (http://127.0.0.1:8080)
cargo run -p veylith-explorer -- --node 127.0.0.1:8787 --bind 127.0.0.1:8080

# Terminal 4: Desktop wallet GUI
cargo run -p veylith-desktop -- --node 127.0.0.1:8787 --wallet ./my-wallet.enc.json
```

### Wallet CLI Quickstart

Pass wallet encryption passphrases via `--password-stdin` or `VEYLITH_WALLET_PASSWORD`:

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
cargo run -p veylith-wallet -- payment-uri --to alice --public --amount 5 --memo-tag 77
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
| `crates/veylith-crypto` | Ristretto255 `stealth` keys (DKSAP-v2), native Crockford Base32 + `BLAKE3-40` `address` & `VYLT:` POS URI codecs (`VYLTP`/`VYTTP`/`VYLTZ`/`VYTZ` + transitional `vylt_t` compat), Pedersen `commitment`s & `bulletproof` range proofs, 1-of-64 `triptych` ring proofs, ECVRF (`vrf`), Sphinx `onion`s, `transparent` Schnorr keys, `merkle` & `poseidon2` accumulators, and VeilStake `trapdoor`s |
| `crates/veylith-ledger` | Dual-lane `tx` model & `verify`/apply state transitions (`Shielded`, `RingShielded`, `Transparent`, hidden-index `RingSpend` `Unshield`, `Shield`, `Slash`; `Mixed` retired from Testnet), `MAX_VALID_ROOTS = 512`, `settle_epoch_rewards`, `monetary` policy, and bounded binary `codec` |
| `crates/veylith-prover` | `Plonky3` (`0.9.0-rc.2`) Goldilocks FRI-STARK circuits: `VeyBatchAir` batch conservation proof and `fcmp::VeyFcmpAir` depth-32 Poseidon2 membership proof |
| `crates/veylith-consensus` | Causal 3-round DAG ordering (`VeyDAG::ordered_causal_history`, `DagHeader::compute_digest`) and 2-of-2 blind equivocation slashing (`VeilStake`) |
| `crates/veylith-storage` | Embedded ACID persistence via `redb` (`RedbLedgerStore`, MAC-authenticated headers/accounts, `anti_equivocation` WAL, `consensus_meta`, `valid_roots_order`) and atomic checkpoint/WAL store (`file::FileLedgerStore`) |
| `crates/veylith-net` | Dandelion++ stem/fluff `dandelion` router, cursor-gap tracking, encrypted `wire` framing, TCP / mTLS QUIC (`quic`, `--quic-peer`) / obfuscated bridge (`obfs`) transports, Schnorr-signed `bridge` directory, and `peer` scoring |
| `crates/veylith-node` | Validator node `engine` (`RwLock` read/write separation, decoupled DAG execution, `--epoch-rounds`, `http`/`rpc` TLS/HTTP/WS server), paginated `/api/notes`, `/api/tx`, `/api/tx/batch`, `/api/onion`, `/api/account`, and `/api/tx?digest=...` |
| `crates/veylith-wallet` | Encrypted `keystore` (`WalletStore`, Balloon-BLAKE3, `VYLTZ` stealth addresses), incremental `NoteSyncState` & local Merkle verification, dual-lane `tx` builders (`RingSpend` `Unshield`, shuffled outputs, recency decoys, turnstile warnings), `payment-uri` & CLI, and `transport::RpcClient` (`http`, `https`, `ws`, `wss`, `--tls-ca`, `--front-domain`, `--socks5`) |
| `crates/veylith-desktop` | Native `eframe`/`egui` desktop wallet (`theme`, `views`, `WalletController`) supporting incremental sync, Private (`VYLTZ`) & Public/Exchange (`VYLTP`) balances, 4-mode Send (`Private`, `To Public / Exchange` with turnstile warnings, `Public Transfer`, `Move to Private`), and payment receipts |
| `crates/veylith-explorer` | Read-only TTL-cached block explorer proxying `/api/state`, paginated `/api/notes`, `/api/account` (`VYLTP` + legacy `vylt_t`), `/api/tx`, and `/api/verify_disclosure` |
| `crates/veylith-sim` | Deterministic protocol tests, 17-vector adversarial suite, benchmarks, and 5,900-mutation zero-panic fuzz runner |
| `tools/bsc-forensics` | Read-only BSC archive indexer, `eth_getLogs` RPC fetcher, deterministic apportionment, and claim proof builder |
| `scripts/` | Local testnet launcher scripts (`start-alpha-testnet.sh`, `stop-alpha-testnet.sh`, `start-alpha-testnet.bat`, `stop-alpha-testnet.bat`) |
| `specs/` | Quint formal specifications (`veydag.qnt`, `veil_stake.qnt`) |
| `.github/workflows/` | GitHub Actions Linux & Windows CI checks (`ci.yml`) and tagged release builds (`release.yml`) |
| [`ROADMAP.md`](ROADMAP.md) | `v0.1.0-alpha` baseline, completed Gate 0 stability/security hardening and Milestone 1 privacy/`VYLTP`/`VYLTZ` cutover, prover/PoS integration, and pre-Mainnet gates |

### Prototype Monetary Parameters

- **Unit:** `1 VYLT = 1,000,000,000 motes` (integer arithmetic throughout).
- **Genesis Split (`100,000,000 VYLT`):** `55%` fair-launch auction + protocol-owned liquidity (`35M` auction, `20M` POL), `30%` 365-day `RestitutionVault` (`10%` liquid + `90%` linear over `720` days, `100%` stakeable, unclaimed burned after Day 365), `8%` core dev (`12m` cliff + `36m` linear), `4%` ecosystem/relay grants, `2.5%` external security audits, `0.5%` transparent `OpsGasFloat`.
- **Emission & Fees:** Decaying staking emission (`4M -> 3M -> 2.25M -> 1.5M -> 1M VYLT/yr` tail) gated at `>= 80%` round participation; EIP-1559 dynamic base-fee burn (`10,000`-mote floor) + validator tips; `90%` burn / `10%` whistleblower bounty on equivocation.

---

## Optional Prebuilt Alpha Bundles

Compiling from source above is strongly recommended. For testers who want prebuilt alpha binaries, Linux (`veylith-<tag>-linux-x86_64.tar.gz`) and Windows (`veylith-<tag>-win64.zip`) archives are built by GitHub Actions and published under **GitHub Releases** with `.sha256` checksums:

1. Verify the checksum before extracting:
   ```bash
   # Linux
   sha256sum -c veylith-<tag>-linux-x86_64.tar.gz.sha256
   ```
   ```powershell
   # Windows
   certutil -hashfile veylith-<tag>-win64.zip SHA256
   ```
2. Extract all files to an isolated test folder and run `./start-alpha-testnet.sh` (Linux) or `start-alpha-testnet.bat` (Windows) to start two local testnet validators on `127.0.0.1:8787`/`8788`, the local explorer at `http://127.0.0.1:8080`, and `veylith-desktop`. Run `./stop-alpha-testnet.sh` or `stop-alpha-testnet.bat` to stop all local processes.
3. Testnet VYLT has zero monetary value; never reuse real passwords or keys.

---

## License

Dual-licensed under `MIT OR Apache-2.0`.

# Veylith Exchange Custody & Integration Guide

**Protocol Suite:** Suite v2 Post-Quantum (`FIPS 204 ML-DSA-65`, `TX_CRYPTO_SUITE_V2_PQ`, `pq_only_mode = true`)
**Base Unit:** `1 VYLT = 1,000,000,000 motes` (all RPC amounts and balances are exact unsigned 64-bit integer `motes`)

---

## 1. Address Format & Deposit Attribution

Veylith separates public exchange custody from shielded privacy via a dual-lane ledger:

- **Public / Exchange Addresses (`VYLTP...` mainnet, `VYTTP...` testnet):**
  - 66-character uppercase Crockford Base32 encoding with 40-bit BLAKE3 checksum (`O -> 0`, `I/L -> 1` normalization, zero hyphens, ISO 18004 QR Alphanumeric compatible).
  - Binds a 32-byte `ML-DSA-65` account ID (`bit 255` set, computed via `BLAKE3("veylith.mldsa65.account_id.v1", pk_bytes)`).
- **Two Supported Deposit Attribution Models:**
  1. **Per-User Deterministic HD Sub-Addresses (`MlDsa65Keypair::derive_child`):**
     - Derive hardened child `ML-DSA-65` keypairs from a single 32-byte custody master seed and 32-bit deposit index (`BLAKE3("veylith.mldsa65.hd_child.v1", master_seed || index_le)`).
     - CLI: `veylith-wallet derive-child --name <master_label> --index <u32> [--testnet]` (zero network calls).
  2. **Omnibus Address + `memo_tag`:**
     - Every `TransparentOutput` supports an optional `memo_tag: Option<u64>` recorded on-chain and returned in account history (`GET /api/account?address=<VYLTP...>`).
- **Shielded Addresses (`VYLTZ...` / `VYTZ...`):**
  - Exchanges should reject deposits directly from/to `VYLTZ...` on public deposit parsers (`parse_transparent_address` rejects shielded addresses). Users move funds between shielded and exchange accounts via `VeyTx::PqUnshield` (exiting to a `VYLTP...` address with `memo_tag`) and `VeyTx::PqShield`.

---

## 2. Finality & Reorg Policy

- `VeyDag` commits causal wave anchors every `3` rounds (`WAVE_ROUNDS = 3`) under `f < n / 3` Byzantine fault tolerance.
- Once a transaction appears in `GET /api/tx?digest=<hex>` or `GET /api/account?address=<VYLTP...>`, finality is **deterministic with 0 reorgs**. No probabilistic confirmation wait beyond anchor commit is required.
- Exchanges should run their own permissionless `--observer` node syncing over encrypted `ML-DSA-65` + `ML-KEM-768` P2P (`--tcp-peer <ip:port:pin>`) rather than trusting third-party RPC endpoints.

```bash
./veylith-node --mode testnet --observer \
  --genesis-committee ./specs/public-alpha-testnet-genesis.json \
  --tcp-peer <host:9001:v4_pin_hex> \
  --data-dir ./veylith-observer-data
```

Observer nodes verify `2f+1` `ML-DSA-65` committee attestations on constant-size detached checkpoints and hydrate historical PQ notes incrementally via authenticated P2P `PqNotesRequest`/`PqNotesPage` frames (verified against `pq_outputs_digest` and `pq_fcmp_root`). Steady-state RAM footprint is `~70-200 MiB` (set `MALLOC_ARENA_MAX=2` on Linux).

---

## 3. Core Custody RPC Endpoints

All JSON-RPC endpoints are served over native TLS 1.3 (`X25519MLKEM768`, TLS 1.2 disabled):

| Method & Path | Purpose |
| :--- | :--- |
| `GET /api/health` | Liveness probe (`status`, `mode`). |
| `GET /api/state` | Current `epoch`, `next_round`, `pq_only_mode`, `base_fee_motes`, `pq_shielded_pool_motes`, supply conservation pools. |
| `GET /api/account?address=<VYLTP...>` | Plaintext `balance_motes`, sequential `nonce`, and recent `TransparentTxRecord` history (including `memo_tag`). |
| `GET /api/tx?digest=<64-hex>` | Finalized transaction record (`kind`, `epoch`, `committed_round`, `digest`, `summary`). |
| `POST /api/tx` | Submit a signed `VeyTx` JSON payload (returns `200 OK` on immediate commit or `202 Accepted` while pending DAG wave finality). |
| `POST /api/tx/batch` | Submit up to `256` signed transactions in a single HTTP request. |
| `POST /api/verify_pq_disclosure` | Verify a scoped `VeyNote v2` PQ payment disclosure opening without requiring the user's `spend_sk`. |

---

## 4. Air-Gapped / Offline Signing & Sweeps

Hot-wallet or HSM custody pipelines never need private keys on an internet-connected host:

1. **Online host:** Query `GET /api/account?address=<VYLTP...>` for exact `nonce` and `GET /api/state` for `base_fee_motes`.
2. **Air-gapped signer:** Construct and sign `VeyTx::PqTransparent` (`ML-DSA-65`, domain `veylith.mldsa65.transparent_tx.v1`) via `veylith_wallet::build_pq_transparent_tx_offline` or CLI:
   ```bash
   veylith-wallet --file custody.json --password-stdin sign-public-offline \
     --from treasury --child-index 42 \
     --to <COLD_VAULT_VYLTP> \
     --amount 4.99999 --nonce 0 --fee 0.00001 \
     --memo-tag 1 --out signed_sweep.json
   ```
3. **Online broadcaster:** Submit the signed JSON file to your local observer or validator RPC:
   ```bash
   veylith-wallet --node https://rpc.veylith.dev:8787 broadcast-raw --tx signed_sweep.json
   ```

Nonce rules: each `VYLTP...` account enforces strictly sequential nonces starting at `0`. Concurrent withdrawals from the same hot wallet must assign consecutive nonces `n, n+1, ...` or batch via `POST /api/tx/batch`.

---

## 5. Compliance & Selective Disclosure (`POST /api/verify_pq_disclosure`)

If a user needs to prove the origin or value of a `VeyNote v2` PQ shielded output for compliance review without exposing `spend_sk`:

1. User exports a scoped opening via `veylith-wallet disclose --name <label> --leaf <index> --out opening.json`:
   ```json
   {
     "leaf_index": 0,
     "owner_pk": [11, 22, 33, 44],
     "value_motes": 2000000000,
     "rho": 777,
     "rcm": 888
   }
   ```
2. Exchange posts the opening to `POST /api/verify_pq_disclosure` on its local observer node.
3. The node validates canonical Goldilocks field elements (`< 2^64 - 2^32 + 1`), 59-bit note value bounds, and recomputes `Poseidon2_12(owner_pk, value_motes, 0, rho, rcm)` against `pq_committed_outputs[leaf_index].note_commitment`, returning `{ "verified": true, "leaf_index": 0, "note_commitment": [...], "owner_pk": [...], "value_motes": 2000000000 }`.

---

## 6. Turnstile Circuit-Breaker Guarantee

Public exchange balances are isolated from the PQ shielded pool by `pq_shielded_pool_motes` turnstile accounting in `veylith-ledger`. Every `PqUnshield` verifies `unshield_total <= pq_shielded_pool_motes`; even a hypothetical shielded proof soundness break cannot mint unbacked supply into `VYLTP...` accounts beyond coins explicitly deposited into the shielded pool.

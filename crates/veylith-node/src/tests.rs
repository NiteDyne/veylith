use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rand_core::OsRng;
use veylith_crypto::onion::OnionKeypair;
use veylith_crypto::{
    decrypt_note_memo, derive_key_image_nullifier, derive_stealth_output, encode_hex,
    encrypt_note_memo, prove_blinding_excess, prove_spend_auth, random_nonzero_scalar,
    random_scalar, AssetId, DeterministicRng, RangeProof64, StealthKeypair,
};
use veylith_ledger::{
    compute_tx_binding, LedgerState, ShieldedOutput, ShieldedSpend, VerifiedCryptoTx, VeyTx,
    MOTES_PER_VYLT,
};
use veylith_net::{BridgeTicket, P2pNode};
use veylith_storage::FileLedgerStore;

use crate::*;

#[test]
fn node_engine_full_multi_hop_disclosure_and_slashing() {
    let mut node = NodeEngine::new(20261125).expect("boot node");
    assert_eq!(node.dag.quorum(), 3);
    assert_eq!(node.dag.committed_rounds, vec![0]);

    node.demo_shield("alice", 500, "ops-float-seed")
        .expect("shield to alice");
    node.demo_send("alice", "bob", 180, "invoice-bob")
        .expect("alice -> bob");
    node.demo_send("bob", "charlie", 60, "subgrant-charlie")
        .expect("bob -> charlie");

    let state = node.state_snapshot();
    let alice = state.wallets.iter().find(|w| w.name == "alice").unwrap();
    let bob = state.wallets.iter().find(|w| w.name == "bob").unwrap();
    let charlie = state.wallets.iter().find(|w| w.name == "charlie").unwrap();

    assert_eq!(
        alice.balance_motes,
        320 * MOTES_PER_VYLT - DEFAULT_FEE_MOTES
    );
    assert_eq!(bob.balance_motes, 120 * MOTES_PER_VYLT - DEFAULT_FEE_MOTES);
    assert_eq!(charlie.balance_motes, 60 * MOTES_PER_VYLT);

    // Generate & verify scoped payment disclosure for Bob's receipt (leaf 1).
    let disc = node
        .demo_disclose("bob", 1, "audit-desk-7")
        .expect("bob disclosure");
    assert!(disc.verified);
    assert_eq!(disc.proof.amount_motes, 180 * MOTES_PER_VYLT);

    let public_check = node
        .verify_disclosure(&VerifyDisclosureRequest {
            leaf_index: 1,
            auditor: String::from("audit-desk-7"),
            proof: disc.raw_proof,
        })
        .expect("public verification");
    assert!(public_check.verified);

    // Trigger live Byzantine equivocation -> 90% burned (45,000 VYLT) + 10% bounty (5,000 VYLT).
    let slash = node.trigger_equivocation().expect("equivocation slash");
    assert_eq!(slash.burned_motes, 45_000 * MOTES_PER_VYLT);
    assert_eq!(slash.bounty_motes, 5_000 * MOTES_PER_VYLT);
    assert_eq!(slash.total_slashed_motes, 50_000 * MOTES_PER_VYLT);

    // Remaining 3 active validators still maintain quorum = 3 and finalize new txs!
    node.demo_send("charlie", "alice", 25, "post-slash-tx")
        .expect("remaining 3 validators keep consensus live");

    let final_state = node.state_snapshot();
    assert_eq!(
        final_state.transparent_pool_motes
            + final_state.shielded_pool_motes
            + final_state.burned_fees_motes,
        node.ledger.genesis.ops_gas_float_motes
    );
}

#[test]
fn node_engine_persists_and_reloads_cleanly_across_restart() {
    let dir = std::env::temp_dir().join(format!("veylith_node_restart_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let (root_before, alice_before, nullifiers_before) = {
        let store = FileLedgerStore::new(&dir);
        let mut node = NodeEngine::new_with_storage(20261125, Some(store)).expect("boot node");
        node.demo_shield("alice", 400, "persist-shield").unwrap();
        node.demo_send("alice", "bob", 125, "persist-send").unwrap();
        let snap = node.state_snapshot();
        let alice = snap.wallets.iter().find(|w| w.name == "alice").unwrap();
        (
            snap.accumulator_root,
            alice.balance_motes,
            snap.spent_nullifiers,
        )
    };

    let store2 = FileLedgerStore::new(&dir);
    let reloaded = NodeEngine::new_with_storage(20261125, Some(store2)).expect("reload node");
    let snap2 = reloaded.state_snapshot();
    let alice2 = snap2.wallets.iter().find(|w| w.name == "alice").unwrap();
    assert_eq!(snap2.accumulator_root, root_before);
    assert_eq!(alice2.balance_motes, alice_before);
    assert_eq!(snap2.spent_nullifiers, nullifiers_before);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_engine_persists_and_reloads_cleanly_with_redb_store() {
    use veylith_storage::RedbLedgerStore;
    let dir =
        std::env::temp_dir().join(format!("veylith_node_redb_restart_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let (root_before, alice_before, nullifiers_before) = {
        let store = Arc::new(RedbLedgerStore::open(&dir).expect("open redb"));
        let mut node = NodeEngine::new_with_store_default(NodeConfig::default(), Some(store))
            .expect("boot redb node");
        node.demo_shield("alice", 400, "redb-shield").unwrap();
        node.demo_send("alice", "bob", 125, "redb-send").unwrap();
        let snap = node.state_snapshot();
        let alice = snap.wallets.iter().find(|w| w.name == "alice").unwrap();
        (
            snap.accumulator_root,
            alice.balance_motes,
            snap.spent_nullifiers,
        )
    };

    let store2 = Arc::new(RedbLedgerStore::open(&dir).expect("reopen redb"));
    let reloaded = NodeEngine::new_with_store_default(NodeConfig::default(), Some(store2))
        .expect("reload redb node");
    let snap2 = reloaded.state_snapshot();
    let alice2 = snap2.wallets.iter().find(|w| w.name == "alice").unwrap();
    assert_eq!(snap2.accumulator_root, root_before);
    assert_eq!(alice2.balance_motes, alice_before);
    assert_eq!(snap2.spent_nullifiers, nullifiers_before);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn http_onion_endpoint_blocks_ssrf_to_unknown_target_and_rejects_replay() {
    use std::sync::atomic::AtomicUsize;
    use veylith_crypto::onion::{build_onion_packet, OnionHop};
    use veylith_net::{DandelionConfig, P2pTransport};

    // 1. CSPRNG onion_key persists and reloads across restart.
    let key_dir = std::env::temp_dir().join(format!("veylith_onion_key_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&key_dir);
    let k1 = load_or_generate_onion_key(Some(&key_dir)).expect("generate onion key");
    let k2 = load_or_generate_onion_key(Some(&key_dir)).expect("reload onion key");
    assert_eq!(k1.public(), k2.public());
    let _ = std::fs::remove_dir_all(&key_dir);

    // 2. Testnet NodeEngine uses fresh non-hardcoded CSPRNG onion key across independent boots.
    let testnet_cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: false,
        faucet_cooldown_secs: 60,
        max_faucet_vylt: 100,
        validator_slots: None,
        ..NodeConfig::default()
    };
    let mut entry = NodeEngine::new_with_config(testnet_cfg.clone(), None).unwrap();
    let other = NodeEngine::new_with_config(testnet_cfg, None).unwrap();
    assert_ne!(entry.onion_pubkey(), other.onion_pubkey());

    let p2p = P2pNode::spawn_with_onion_key(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        901,
        1,
        DandelionConfig::default(),
        Vec::new(),
        k1,
    )
    .unwrap();
    entry.attach_p2p(Arc::new(p2p));
    let entry_arc = Arc::new(RwLock::new(entry));
    let (http_addr, _h) = spawn_http_server("127.0.0.1:0", Arc::clone(&entry_arc)).unwrap();
    let entry_pk = entry_arc.read().unwrap().onion_pubkey();

    // 3. Unregistered trap listener must NEVER be dialed by POST /api/onion (403 Forbidden).
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let trap_addr = trap.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let stop_trap = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&trap_hits);
    let stop_clone = Arc::clone(&stop_trap);
    let trap_thread = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Acquire) {
            match trap.accept() {
                Ok(_) => {
                    hits_clone.fetch_add(1, Ordering::AcqRel);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let fake_exit = OnionKeypair::generate(&mut OsRng);
    let mut rng = DeterministicRng::from_seed(902);
    let pkt = build_onion_packet(
        &mut rng,
        &[
            OnionHop {
                node_pubkey: entry_pk,
                next_addr: Some(trap_addr.to_string()),
            },
            OnionHop {
                node_pubkey: fake_exit.public(),
                next_addr: None,
            },
        ],
        b"ssrf-test",
    )
    .unwrap();
    let wire = pkt.encode_bytes().unwrap();

    let (st1, body1) = http_post_bytes(http_addr, "/api/onion", "application/octet-stream", &wire);
    assert_eq!(
        st1, 403,
        "unregistered onion next_addr must return 403, got {body1}"
    );
    assert_eq!(trap_hits.load(Ordering::Acquire), 0);

    // 4. Replaying the same onion packet returns 409 Conflict before reaching forward stage.
    let (st2, body2) = http_post_bytes(http_addr, "/api/onion", "application/octet-stream", &wire);
    assert_eq!(
        st2, 409,
        "replayed onion packet must return 409 Conflict, got {body2}"
    );

    stop_trap.store(true, Ordering::Release);
    let _ = trap_thread.join();
}

#[test]
fn wallet_scan_rejects_fake_memo_spoofing_and_non_native_masp_mixing() {
    use veylith_crypto::encrypt_asset_note_memo;

    let mut node = NodeEngine::new(20261125).expect("boot node");
    let alice_kp = node.find_demo_wallet("alice").unwrap().clone();
    let mut rng = DeterministicRng::from_seed(515);

    // 1. Insert a valid 500-unit bridged BTC MASP note to Alice.
    let btc = AssetId::derive(b"bridged:btc");
    let (stealth_btc, shared_btc) =
        derive_stealth_output(&alice_kp.address(), random_scalar(&mut rng), 0).unwrap();
    let blind_btc = random_scalar(&mut rng);
    let (commit_btc, range_btc) = RangeProof64::prove_asset(&mut rng, btc, 500, blind_btc);
    let memo_btc = encrypt_asset_note_memo(shared_btc, &stealth_btc, btc, 500, blind_btc, "btc");
    let btc_note = ShieldedOutput::new_asset(btc, stealth_btc, commit_btc, range_btc, memo_btc);
    let btc_open = veylith_crypto::prove_asset_pedersen_opening(
        &mut rng,
        btc,
        &btc_note.value_commit,
        500,
        blind_btc,
        &LedgerState::compute_bridge_mint_binding(&btc_note, 500),
    );
    node.ledger
        .mint_bridged_asset_note(btc_note, 500, &btc_open)
        .unwrap();

    // 2. Insert a 0-mote VYLT commitment whose encrypted memo falsely claims 999 VYLT.
    let (stealth_fake, shared_fake) =
        derive_stealth_output(&alice_kp.address(), random_scalar(&mut rng), 1).unwrap();
    let blind_fake = random_scalar(&mut rng);
    let (commit_zero, range_zero) = RangeProof64::prove(&mut rng, 0, blind_fake);
    let spoofed_memo = encrypt_note_memo(
        shared_fake,
        &stealth_fake,
        999 * MOTES_PER_VYLT,
        blind_fake,
        "spoof",
    );
    node.ledger
        .insert_shielded_note(ShieldedOutput::new(
            stealth_fake,
            commit_zero,
            range_zero,
            spoofed_memo,
        ))
        .unwrap();

    let snap = node.state_snapshot();
    let alice = snap.wallets.iter().find(|w| w.name == "alice").unwrap();
    assert_eq!(
        alice.balance_motes, 0,
        "non-native MASP notes and commitment-mismatched memos must never inflate VYLT balance"
    );
}

#[test]
fn http_server_rejects_oversized_header_flood_with_431() {
    let engine = Arc::new(RwLock::new(NodeEngine::new(20261125).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind");
    let mut stream = TcpStream::connect(addr).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));

    let flood_header = "X-Spam: ".to_owned() + &"A".repeat(20_000) + "\r\n";
    let req = format!("GET /api/state HTTP/1.1\r\nHost: {addr}\r\n{flood_header}\r\n");
    let _ = stream.write_all(req.as_bytes());
    let _ = stream.flush();

    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    assert!(
        resp.starts_with("HTTP/1.1 431"),
        "expected HTTP 431 on oversized headers, got: {resp}"
    );
}

fn http_post_raw(addr: SocketAddr, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
fn testnet_mode_blocks_demo_routes_and_rate_limits_faucet() {
    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(
            NodeConfig {
                seed: 20261125,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                faucet_cooldown_secs: 60,
                max_faucet_vylt: 100,
                validator_slots: None,
                ..NodeConfig::default()
            },
            None,
        )
        .expect("boot testnet engine"),
    ));
    assert!(engine.read().unwrap().state_snapshot().wallets.is_empty());

    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind");
    let (eq_status, _) = http_post_raw(addr, "/api/demo/equivocate", "{}");
    assert_eq!(eq_status, 403);
    let (sh_status, _) = http_post_raw(
        addr,
        "/api/demo/shield",
        r#"{"wallet":"alice","amount_vylt":10}"#,
    );
    assert_eq!(sh_status, 403);

    let mut health_stream = TcpStream::connect(addr).unwrap();
    let _ = health_stream.set_read_timeout(Some(Duration::from_secs(30)));
    health_stream
        .write_all(
            format!("GET /api/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    let mut health_resp = String::new();
    let _ = health_stream.read_to_string(&mut health_resp);
    assert!(health_resp.starts_with("HTTP/1.1 200"));
    assert!(health_resp.contains("\"mode\":\"testnet\""));

    let mut rng = DeterministicRng::from_seed(808);
    let user = StealthKeypair::generate(&mut rng);
    let user_addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    let faucet_body = format!(r#"{{"address":"{user_addr}","amount_vylt":50}}"#);
    let (s1, _) = http_post_raw(addr, "/api/faucet", &faucet_body);
    assert_eq!(s1, 200, "first testnet faucet claim must succeed");

    let (s2, _) = http_post_raw(addr, "/api/faucet", &faucet_body);
    assert_eq!(s2, 429, "immediate repeat faucet claim must rate-limit");
}

#[test]
fn multi_node_p2p_testnet_propagates_tx_and_converges_roots() {
    use veylith_net::DandelionConfig;

    let cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        ..NodeConfig::default()
    };
    let node1 = Arc::new(RwLock::new(
        NodeEngine::new_with_config(cfg.clone(), None).expect("boot node 1"),
    ));
    let node2 = Arc::new(RwLock::new(
        NodeEngine::new_with_config(cfg, None).expect("boot node 2"),
    ));

    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 10_000,
        embargo_ms: 150,
    };
    let mut p2p1 = Arc::new(P2pNode::spawn("127.0.0.1:0", 1, 1, dcfg, Vec::new()).unwrap());
    let mut p2p2 = Arc::new(P2pNode::spawn("127.0.0.1:0", 2, 1, dcfg, Vec::new()).unwrap());
    p2p1.set_peers(vec![p2p2.local_addr()]);
    p2p2.set_peers(vec![p2p1.local_addr()]);

    node1.write().unwrap().attach_p2p(Arc::clone(&p2p1));
    node2.write().unwrap().attach_p2p(Arc::clone(&p2p2));

    let shutdown = Arc::new(AtomicBool::new(false));
    let h1 = spawn_p2p_sync_loop(Arc::clone(&node1), Arc::clone(&shutdown));
    let h2 = spawn_p2p_sync_loop(Arc::clone(&node2), Arc::clone(&shutdown));

    let mut rng = DeterministicRng::from_seed(809);
    let user = StealthKeypair::generate(&mut rng);
    let user_addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    node1
        .write()
        .unwrap()
        .faucet_shield("test-client", &user_addr, 75)
        .expect("node1 faucet shield");

    let root1 = node1.read().unwrap().state_snapshot().accumulator_root;
    let poseidon1 = node1.read().unwrap().state_snapshot().poseidon2_root;
    let deadline = Instant::now() + Duration::from_secs(35);
    while Instant::now() < deadline {
        if node2.read().unwrap().state_snapshot().accumulator_root == root1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let snap2 = node2.read().unwrap().state_snapshot();
    assert_eq!(snap2.accumulator_root, root1);
    assert_eq!(snap2.poseidon2_root, poseidon1);
    assert_eq!(snap2.shielded_pool_motes, 75 * MOTES_PER_VYLT);

    shutdown.store(true, Ordering::Release);
    let _ = h1.join();
    let _ = h2.join();
    if let Some(p) = Arc::get_mut(&mut p2p1) {
        p.shutdown();
    }
    if let Some(p) = Arc::get_mut(&mut p2p2) {
        p.shutdown();
    }
}

#[test]
fn testnet_blocks_unauth_ops_float_drain_csrf_and_dns_rebinding() {
    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(
            NodeConfig {
                seed: 20261125,
                mode: NodeMode::Testnet,
                enable_faucet: false,
                faucet_cooldown_secs: 60,
                max_faucet_vylt: 100,
                validator_slots: None,
                ..NodeConfig::default()
            },
            None,
        )
        .expect("boot testnet node"),
    ));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind node");

    // 1. Forged VeyTx::Mixed pulling OpsGasFloat directly via /api/tx is blocked in testnet mode.
    let mut rng = DeterministicRng::from_seed(909);
    let attacker = StealthKeypair::generate(&mut rng);
    let (stealth, shared) =
        derive_stealth_output(&attacker.address(), random_nonzero_scalar(&mut rng), 0).unwrap();
    let blind = random_scalar(&mut rng);
    let drain_amt = 1_000 * MOTES_PER_VYLT;
    let (commit, range) = RangeProof64::prove(&mut rng, drain_amt, blind);
    let memo = encrypt_note_memo(shared, &stealth, drain_amt, blind, "drain");
    let out = ShieldedOutput::new(stealth, commit, range, memo);
    let anchor = LedgerState::bootstrap(100_000_000, [0u8; 32])
        .unwrap()
        .accumulator
        .root();
    let bind = compute_tx_binding(
        1,
        anchor,
        drain_amt + DEFAULT_FEE_MOTES,
        0,
        DEFAULT_FEE_MOTES,
        &[],
        &[out.commitment_hash],
    );
    let drain_tx = VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: drain_amt + DEFAULT_FEE_MOTES,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out],
        fee_motes: DEFAULT_FEE_MOTES,
        excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
    };
    let drain_json = serde_json::to_string(&drain_tx).unwrap();
    let (drain_status, _) = http_post_raw(addr, "/api/tx", &drain_json);
    assert_eq!(
        drain_status, 403,
        "unauth OpsGasFloat spend must fail in testnet"
    );

    // 2. Cross-origin / text/plain simple POST (CSRF) must fail with 415 or 403.
    let send_custom = |raw_req: String| -> u16 {
        let mut s = TcpStream::connect(addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        s.write_all(raw_req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0)
    };

    assert_eq!(
        send_custom(format!(
            "POST /api/faucet HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )),
        415
    );
    assert_eq!(
        send_custom(format!(
            "POST /api/faucet HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )),
        403
    );
    assert_eq!(
        send_custom(String::from(
            "GET /api/health HTTP/1.1\r\nHost: rebind.evil.example:8787\r\nConnection: close\r\n\r\n"
        )),
        403
    );

    // 3. Validator secret keystore persists & reloads CSPRNG keys.
    let vdir = std::env::temp_dir().join(format!("veylith_val_keys_{}", std::process::id()));
    let _ = fs::remove_dir_all(&vdir);
    let v1 = load_or_generate_validator_keys(Some(&vdir)).expect("generate validator keys");
    let v2 = load_or_generate_validator_keys(Some(&vdir)).expect("reload validator keys");
    assert_eq!(v1.len(), 4);
    assert_eq!(v1[0].burn_commitment, v2[0].burn_commitment);
    let _ = fs::remove_dir_all(&vdir);

    // 4. HTTP request smuggling (conflicting Content-Length, Transfer-Encoding) is rejected.
    assert_eq!(
        send_custom(format!(
            "POST /api/faucet HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{{}}"
        )),
        400
    );
    assert_eq!(
        send_custom(format!(
            "POST /api/faucet HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
        )),
        501
    );

    // 5. P2P external gossip cannot exceed max_faucet_vylt on OpsGasFloat in testnet mode.
    let mut p2p_target = NodeEngine::new_with_config(
        NodeConfig {
            seed: 20261125,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 60,
            max_faucet_vylt: 100,
            validator_slots: None,
            ..NodeConfig::default()
        },
        None,
    )
    .expect("boot gossip target");
    let pool_before = p2p_target.state_snapshot().transparent_pool_motes;
    assert_eq!(p2p_target.apply_external_gossip_batch(vec![drain_tx]), 0);
    assert_eq!(
        p2p_target.state_snapshot().transparent_pool_motes,
        pool_before
    );
}

fn http_post_bytes(addr: SocketAddr, path: &str, content_type: &str, body: &[u8]) -> (u16, String) {
    let mut stream = {
        let mut last_err = None;
        let mut connected = None;
        for _ in 0..4 {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        connected.unwrap_or_else(|| panic!("connect: {:?}", last_err.unwrap()))
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.set_nonblocking(true).expect("set nonblocking");

    // Interleave bounded writes with reads on one socket so early 413 responses
    // are read immediately before the server drops the connection.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut offset = 0usize;
    let mut write_done = body.is_empty();
    let mut read_eof = false;
    while !read_eof && std::time::Instant::now() < deadline {
        let mut progressed = false;
        loop {
            match stream.read(&mut buf) {
                Ok(0) => {
                    read_eof = true;
                    break;
                }
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    progressed = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    read_eof = true;
                    break;
                }
            }
        }
        if read_eof {
            break;
        }
        if !write_done && offset < body.len() {
            let end = (offset + 16 * 1024).min(body.len());
            match stream.write(&body[offset..end]) {
                Ok(0) => write_done = true,
                Ok(n) => {
                    offset += n;
                    progressed = true;
                    if offset >= body.len() {
                        write_done = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    assert!(
                        matches!(
                            e.kind(),
                            std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ),
                        "unexpected HTTP POST write error: {e}"
                    );
                    write_done = true;
                }
            }
        }
        if !progressed {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let resp = String::from_utf8_lossy(&raw).into_owned();
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let json_body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or(resp);
    (status, json_body)
}

fn http_get_raw(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let head = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let json_body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or(resp);
    (status, json_body)
}

#[test]
fn batch_rpc_accepts_json_and_binary_and_blocks_testnet_ops_drain() {
    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(
            NodeConfig {
                seed: 20261125,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                faucet_cooldown_secs: 0,
                max_faucet_vylt: 100,
                validator_slots: None,
                ..NodeConfig::default()
            },
            None,
        )
        .expect("boot node"),
    ));

    let mut rng = DeterministicRng::from_seed(4040);
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );

    // Mint 5 independent notes to Alice via faucet so we can submit distinct shielded spends.
    {
        let mut g = engine.write().unwrap();
        for _ in 0..5 {
            g.faucet_shield("init", &alice_addr, 20).unwrap();
        }
    }

    // Build 5 independent 2-output canonical shielded sends spending notes 0..5 against current anchor.
    let mut txs = Vec::with_capacity(5);
    {
        let g = engine.read().unwrap();
        let anchor = g.ledger.accumulator.root();
        for leaf_idx in 0..5usize {
            let item = &g.ledger.committed_outputs[leaf_idx];
            let (sk, shared_in) = alice.recover_output(&item.output.stealth).unwrap();
            let plain_in =
                decrypt_note_memo(shared_in, &item.output.stealth, &item.output.memo).unwrap();
            let nf = derive_key_image_nullifier(sk, &item.output.commitment_hash);
            let mem_proof = g.ledger.accumulator.prove(leaf_idx).unwrap();
            let send_motes = 5 * MOTES_PER_VYLT;
            let chg_motes = plain_in.value_motes - DEFAULT_FEE_MOTES - send_motes;

            let (out1, sh1) =
                derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
            let b1 = random_scalar(&mut rng);
            let (c1, r1) = RangeProof64::prove(&mut rng, send_motes, b1);
            let n1 = ShieldedOutput::new(
                out1,
                c1,
                r1,
                encrypt_note_memo(sh1, &out1, send_motes, b1, "batch-pay"),
            );

            let (out2, sh2) =
                derive_stealth_output(&alice.address(), random_scalar(&mut rng), 1).unwrap();
            let b2 = random_scalar(&mut rng);
            let (c2, r2) = RangeProof64::prove(&mut rng, chg_motes, b2);
            let n2 = ShieldedOutput::new(
                out2,
                c2,
                r2,
                encrypt_note_memo(sh2, &out2, chg_motes, b2, "batch-chg"),
            );

            let bind = compute_tx_binding(
                0,
                anchor,
                0,
                0,
                DEFAULT_FEE_MOTES,
                &[(item.output.commitment_hash, nf)],
                &[n1.commitment_hash, n2.commitment_hash],
            );
            let (_, auth) = prove_spend_auth(&mut rng, sk, &item.output.commitment_hash, &bind);
            txs.push(VeyTx::Shielded {
                anchor_root: anchor,
                inputs: vec![ShieldedSpend {
                    asset_id: item.output.asset_id,
                    stealth: item.output.stealth,
                    value_commit: item.output.value_commit,
                    memo_digest: item.output.memo.digest(),
                    nullifier: nf,
                    membership_proof: mem_proof,
                    spend_auth: auth,
                }],
                outputs: vec![n1, n2],
                fee_motes: DEFAULT_FEE_MOTES,
                excess_proof: prove_blinding_excess(&mut rng, (b1 + b2) - plain_in.blinding, &bind),
            });
        }
    }

    let (addr, _h) = spawn_http_server("127.0.0.1:0", Arc::clone(&engine)).unwrap();

    // 1. JSON batch of 2 txs advances exactly 1 DAG wave (3 rounds, not 6).
    let round_before = engine.read().unwrap().next_round;
    let json_batch = serde_json::to_vec(&txs[0..2]).unwrap();
    let (st1, body1) = http_post_bytes(addr, "/api/tx/batch", "application/json", &json_batch);
    assert_eq!(st1, 200, "JSON batch must pass: {body1}");
    let resp1: BatchSubmitResponse = serde_json::from_str(&body1).unwrap();
    assert_eq!(resp1.accepted, 2);
    assert_eq!(resp1.rejected, 0);
    assert_eq!(engine.read().unwrap().next_round - round_before, 3);

    // 2. Binary batch of 2 txs via application/octet-stream advances 1 wave.
    let bin_batch = VeyTx::encode_batch_binary(&txs[2..4]).unwrap();
    let (st2, body2) = http_post_bytes(
        addr,
        "/api/tx/batch",
        "application/octet-stream",
        &bin_batch,
    );
    assert_eq!(st2, 200, "Binary batch must pass: {body2}");
    let resp2: BatchSubmitResponse = serde_json::from_str(&body2).unwrap();
    assert_eq!(resp2.accepted, 2);
    assert_eq!(resp2.rejected, 0);

    // 3. Single binary tx on POST /api/tx via application/octet-stream.
    let bin_single = txs[4].encode_binary();
    let (st3, _) = http_post_bytes(addr, "/api/tx", "application/octet-stream", &bin_single);
    assert_eq!(st3, 200);

    // 4. Unauthorized Mixed OpsGasFloat drain inside binary batch rejected with 403 in testnet mode.
    let (stealth, shared) =
        derive_stealth_output(&alice.address(), random_nonzero_scalar(&mut rng), 0).unwrap();
    let b_evil = random_scalar(&mut rng);
    let amt = 500 * MOTES_PER_VYLT;
    let (c_e, r_e) = RangeProof64::prove(&mut rng, amt, b_evil);
    let out_e = ShieldedOutput::new(
        stealth,
        c_e,
        r_e,
        encrypt_note_memo(shared, &stealth, amt, b_evil, "drain"),
    );
    let anchor_now = engine.read().unwrap().ledger.accumulator.root();
    let bind_e = compute_tx_binding(
        1,
        anchor_now,
        amt + DEFAULT_FEE_MOTES,
        0,
        DEFAULT_FEE_MOTES,
        &[],
        &[out_e.commitment_hash],
    );
    let drain_tx = VeyTx::Mixed {
        anchor_root: anchor_now,
        transparent_in_motes: amt + DEFAULT_FEE_MOTES,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out_e],
        fee_motes: DEFAULT_FEE_MOTES,
        excess_proof: prove_blinding_excess(&mut rng, b_evil, &bind_e),
    };
    let bad_batch = VeyTx::encode_batch_binary(&[drain_tx]).unwrap();
    let (st4, _) = http_post_bytes(
        addr,
        "/api/tx/batch",
        "application/octet-stream",
        &bad_batch,
    );
    assert_eq!(
        st4, 403,
        "testnet must reject OpsGasFloat spend on /api/tx/batch"
    );
}

#[test]
fn multi_operator_four_validator_nodes_reach_quorum_via_p2p_headers() {
    use veylith_net::DandelionConfig;

    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 10_000,
        embargo_ms: 150,
    };
    let mut nodes = Vec::with_capacity(4);
    let mut p2ps = Vec::with_capacity(4);

    for slot in 0..4usize {
        let cfg = NodeConfig {
            seed: 20261125,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![slot]),
            ..NodeConfig::default()
        };
        let engine = Arc::new(RwLock::new(
            NodeEngine::new_with_config(cfg, None).expect("boot operator node"),
        ));
        let p2p =
            Arc::new(P2pNode::spawn("127.0.0.1:0", 10 + slot as u64, 1, dcfg, Vec::new()).unwrap());
        nodes.push(engine);
        p2ps.push(p2p);
    }

    let addrs: Vec<SocketAddr> = p2ps.iter().map(|p| p.local_addr()).collect();
    for i in 0..4 {
        let peers: Vec<SocketAddr> = addrs
            .iter()
            .enumerate()
            .filter_map(|(j, a)| (j != i).then_some(*a))
            .collect();
        p2ps[i].set_peers(peers);
        nodes[i].write().unwrap().attach_p2p(Arc::clone(&p2ps[i]));
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let handles: Vec<_> = nodes
        .iter()
        .map(|n| spawn_p2p_sync_loop(Arc::clone(n), Arc::clone(&shutdown)))
        .collect();

    // Wait for all 4 operators to observe Round 0 quorum (4 Round 0 headers) via DagHeaderBroadcast.
    let r0_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < r0_deadline {
        if nodes.iter().all(|n| {
            n.read()
                .unwrap()
                .dag
                .headers
                .keys()
                .filter(|(r, _)| *r == 0)
                .count()
                >= 3
        }) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, node) in nodes.iter().enumerate() {
        assert!(
            node.read()
                .unwrap()
                .dag
                .headers
                .keys()
                .filter(|(r, _)| *r == 0)
                .count()
                >= 3,
            "operator {i} did not receive Round 0 quorum headers"
        );
    }

    // Submit a faucet tx on operator 0 -> gossips tx + triggers multi-operator Rounds 1..3 -> commits Round 1 across all 4 nodes!
    let mut rng = DeterministicRng::from_seed(5150);
    let user = StealthKeypair::generate(&mut rng);
    let user_addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    nodes[0]
        .write()
        .unwrap()
        .faucet_shield("op0-client", &user_addr, 50)
        .expect("operator 0 faucet shield");

    let commit_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < commit_deadline {
        let all_committed = nodes.iter().all(|n| {
            let g = n.read().unwrap();
            !g.dag.committed_rounds.is_empty()
                && g.ledger.shielded_pool_motes == 50 * MOTES_PER_VYLT
        });
        if all_committed {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let root0 = nodes[0].read().unwrap().state_snapshot().accumulator_root;
    for (i, node) in nodes.iter().enumerate() {
        let g = node.read().unwrap();
        assert!(
            !g.dag.committed_rounds.is_empty(),
            "operator {i} failed to commit causal anchor across remote P2P headers (next_round={}, headers={})",
            g.next_round,
            g.dag.headers.len()
        );
        assert_eq!(g.state_snapshot().accumulator_root, root0);
    }

    shutdown.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    for mut p in p2ps {
        if let Some(inner) = Arc::get_mut(&mut p) {
            inner.shutdown();
        }
    }
}

#[test]
fn multi_operator_quorum_converges_over_quic_p2p() {
    use veylith_net::{DandelionConfig, P2pTransport};

    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 10_000,
        embargo_ms: 150,
    };
    let mut nodes = Vec::with_capacity(3);
    let mut p2ps = Vec::with_capacity(3);
    let slot_sets = [vec![0], vec![1], vec![2, 3]];

    for (idx, slots) in slot_sets.into_iter().enumerate() {
        let cfg = NodeConfig {
            seed: 20261125,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(slots),
            ..NodeConfig::default()
        };
        let engine = Arc::new(RwLock::new(
            NodeEngine::new_with_config(cfg, None).expect("boot QUIC operator node"),
        ));
        let p2p = Arc::new(
            P2pNode::spawn_with_transport(
                "127.0.0.1:0",
                P2pTransport::Quic,
                50 + idx as u64,
                1,
                dcfg,
                Vec::new(),
            )
            .unwrap(),
        );
        nodes.push(engine);
        p2ps.push(p2p);
    }

    let addrs: Vec<SocketAddr> = p2ps.iter().map(|p| p.local_addr()).collect();
    for i in 0..3 {
        let peers: Vec<SocketAddr> = addrs
            .iter()
            .enumerate()
            .filter_map(|(j, a)| (j != i).then_some(*a))
            .collect();
        p2ps[i].set_peers(peers);
        nodes[i].write().unwrap().attach_p2p(Arc::clone(&p2ps[i]));
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let handles: Vec<_> = nodes
        .iter()
        .map(|n| spawn_p2p_sync_loop(Arc::clone(n), Arc::clone(&shutdown)))
        .collect();

    let mut rng = DeterministicRng::from_seed(6060);
    let user = StealthKeypair::generate(&mut rng);
    let user_addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    nodes[0]
        .write()
        .unwrap()
        .faucet_shield("quic-client", &user_addr, 45)
        .expect("QUIC operator 0 faucet shield");

    let deadline = Instant::now() + Duration::from_secs(35);
    while Instant::now() < deadline {
        let synced = nodes.iter().all(|n| {
            let g = n.read().unwrap();
            !g.dag.committed_rounds.is_empty()
                && g.ledger.shielded_pool_motes == 45 * MOTES_PER_VYLT
        });
        if synced {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let root0 = nodes[0].read().unwrap().state_snapshot().accumulator_root;
    for (i, node) in nodes.iter().enumerate() {
        let g = node.read().unwrap();
        assert!(
            !g.dag.committed_rounds.is_empty(),
            "QUIC operator {i} failed to commit DAG rounds"
        );
        assert_eq!(g.state_snapshot().accumulator_root, root0);
    }

    shutdown.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    for mut p in p2ps {
        if let Some(inner) = Arc::get_mut(&mut p) {
            inner.shutdown();
        }
    }
}

#[test]
fn https_and_wss_rpc_with_domain_fronting_and_host_enforcement() {
    use rustls::pki_types::ServerName;
    use std::io::Cursor;

    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(
            NodeConfig {
                seed: 20261125,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                faucet_cooldown_secs: 0,
                max_faucet_vylt: 100,
                validator_slots: None,
                ..NodeConfig::default()
            },
            None,
        )
        .expect("boot node"),
    ));

    let allowed = vec![String::from("origin.veylith.test")];
    let (tls, cert_pem) = http::TlsServerConfig::generate_self_signed(&allowed).unwrap();
    let (addr, _handle) = spawn_http_server_with_options(
        "127.0.0.1:0",
        http::HttpServerOptions {
            tls: Some(tls),
            allowed_hosts: allowed,
            ..http::HttpServerOptions::default()
        },
        engine,
    )
    .unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());

    // 1. Unpinned TLS client (empty root store) rejects self-signed server cert.
    let empty_roots = rustls::RootCertStore::empty();
    let unpinned_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(empty_roots)
            .with_no_client_auth(),
    );
    let mut raw_tcp = TcpStream::connect(addr).unwrap();
    let mut bad_conn = rustls::ClientConnection::new(
        unpinned_cfg,
        ServerName::try_from("origin.veylith.test").unwrap(),
    )
    .unwrap();
    let mut tls_err = false;
    while bad_conn.is_handshaking() {
        if bad_conn.complete_io(&mut raw_tcp).is_err() {
            tls_err = true;
            break;
        }
    }
    assert!(
        tls_err,
        "unpinned client must reject unknown self-signed cert"
    );

    // 2. Pinned client connects via SNI localhost/127.0.0.1 while sending fronted Host: origin.veylith.test.
    let mut pinned_roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut Cursor::new(&cert_pem)) {
        pinned_roots.add(cert.unwrap()).unwrap();
    }
    let pinned_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(pinned_roots)
            .with_no_client_auth(),
    );

    let connect_tls = |sni: &str| {
        let mut tcp = TcpStream::connect(addr).unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
        let mut conn = rustls::ClientConnection::new(
            Arc::clone(&pinned_cfg),
            ServerName::try_from(sni.to_owned()).unwrap(),
        )
        .unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }
        rustls::StreamOwned::new(conn, tcp)
    };

    // HTTPS GET /api/health with allowed fronted Host -> 200 OK
    let mut tls_stream = connect_tls("localhost");
    tls_stream
        .write_all(
            b"GET /api/health HTTP/1.1\r\nHost: origin.veylith.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    tls_stream.flush().unwrap();
    let mut ok_resp = String::new();
    tls_stream.read_to_string(&mut ok_resp).unwrap();
    assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");
    assert!(ok_resp.contains("\"mode\":\"testnet\""));

    // HTTPS GET /api/health with disallowed Host -> 403 Forbidden
    let mut bad_host_stream = connect_tls("localhost");
    bad_host_stream
        .write_all(b"GET /api/health HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
        .unwrap();
    bad_host_stream.flush().unwrap();
    let mut bad_resp = String::new();
    bad_host_stream.read_to_string(&mut bad_resp).unwrap();
    assert!(
        bad_resp.starts_with("HTTP/1.1 403"),
        "expected 403, got: {bad_resp}"
    );

    // HTTPS WebSocket upgrade (/api/ws) + binary RPC GET /api/state with fronted Host.
    let mut wss_stream = connect_tls("localhost");
    let sec_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let expected_accept = http::ws::compute_websocket_accept(sec_key);
    assert_eq!(expected_accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    let upg = format!(
        "GET /api/ws HTTP/1.1\r\nHost: origin.veylith.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    wss_stream.write_all(upg.as_bytes()).unwrap();
    wss_stream.flush().unwrap();
    let mut upg_head = Vec::new();
    let mut byte_buf = [0u8; 1];
    while !upg_head.windows(4).any(|w| w == b"\r\n\r\n") {
        wss_stream.read_exact(&mut byte_buf).unwrap();
        upg_head.push(byte_buf[0]);
    }
    let upg_str = std::str::from_utf8(&upg_head).unwrap();
    assert!(upg_str.starts_with("HTTP/1.1 101"));
    assert!(upg_str.contains(&expected_accept));

    let env =
        http::ws::encode_rpc_ws_request("GET", "/api/state", "application/json", &[]).unwrap();
    http::ws::write_ws_frame(
        &mut wss_stream,
        http::ws::OP_BINARY,
        &env,
        Some([1, 2, 3, 4]),
    )
    .unwrap();
    let frame = http::ws::read_ws_frame(&mut wss_stream, 1024 * 1024, false).unwrap();
    assert_eq!(frame.opcode, http::ws::OP_BINARY);
    let (st, state_bytes) = http::ws::decode_rpc_ws_response(&frame.payload, 1024 * 1024).unwrap();
    assert_eq!(st, 200);
    assert!(std::str::from_utf8(&state_bytes)
        .unwrap()
        .contains("shielded_pool_motes"));
    let _ = http::ws::write_ws_frame(&mut wss_stream, http::ws::OP_CLOSE, &[], Some([5, 6, 7, 8]));
}

#[test]
fn bridge_directory_announce_fetch_and_rate_limiting_over_rpc() {
    use veylith_net::{current_unix_secs, BridgeKeypair};

    let mut engine = NodeEngine::new_with_config(
        NodeConfig {
            seed: 7070,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 1,
            validator_slots: None,
            ..NodeConfig::default()
        },
        None,
    )
    .expect("boot node");

    let mut rng = DeterministicRng::from_seed(9191);
    let bridge_kp = BridgeKeypair::generate(&mut rng);
    let onion_kp = OnionKeypair::generate(&mut rng);
    let now = current_unix_secs();

    let ticket = BridgeTicket::sign(
        &mut rng,
        &bridge_kp,
        onion_kp.public(),
        String::from("front.example.net:443"),
        String::from("wss"),
        now,
        600,
    )
    .unwrap();

    let mut bad_ticket = ticket.clone();
    bad_ticket.sig_r[0] ^= 0xFF;
    assert_eq!(
        engine
            .announce_bridge_with_limit("198.51.100.1", bad_ticket)
            .unwrap_err()
            .0,
        "400 Bad Request"
    );

    let shared_engine = Arc::new(RwLock::new(engine));
    let (addr, _handle) =
        spawn_http_server("127.0.0.1:0", Arc::clone(&shared_engine)).expect("bind http");

    let post_json = |path: &str, payload: &[u8]| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(payload).unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    };

    let resp_ok = post_json(
        "/api/bridges/announce",
        &serde_json::to_vec(&ticket).unwrap(),
    );
    assert!(resp_ok.starts_with("HTTP/1.1 200"), "got: {resp_ok}");
    assert!(resp_ok.contains("\"accepted\":true"));

    let mut get_s = TcpStream::connect(addr).unwrap();
    get_s
        .write_all(b"GET /api/bridges HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    get_s.flush().unwrap();
    let mut get_resp = String::new();
    get_s.read_to_string(&mut get_resp).unwrap();
    assert!(get_resp.starts_with("HTTP/1.1 200"));
    assert!(get_resp.contains("front.example.net:443"));

    // Onion rate limiter enforces 429 Too Many Requests after ONION_RATE_MAX_REQS calls from one IP.
    {
        let mut g = shared_engine.write().unwrap();
        for _ in 0..ONION_RATE_MAX_REQS {
            assert!(g.check_onion_rate_limit("203.0.113.5").is_ok());
        }
        assert_eq!(
            g.check_onion_rate_limit("203.0.113.5").unwrap_err().0,
            "429 Too Many Requests"
        );
        // Independent IP remains unthrottled.
        assert!(g.check_onion_rate_limit("203.0.113.6").is_ok());

        // Per-IP active bridge cap (MAX_BRIDGES_PER_IP = 4) blocks single-IP directory flooding.
        for i in 0..MAX_BRIDGES_PER_IP {
            let bkp = BridgeKeypair::generate(&mut rng);
            let okp = OnionKeypair::generate(&mut rng);
            let t = BridgeTicket::sign(
                &mut rng,
                &bkp,
                okp.public(),
                format!("cap-{i}.example.net:443"),
                String::from("wss"),
                now,
                600,
            )
            .unwrap();
            assert!(g.announce_bridge_with_limit("198.51.100.9", t).is_ok());
        }
        let extra_bkp = BridgeKeypair::generate(&mut rng);
        let extra_okp = OnionKeypair::generate(&mut rng);
        let extra_t = BridgeTicket::sign(
            &mut rng,
            &extra_bkp,
            extra_okp.public(),
            String::from("cap-overflow.example.net:443"),
            String::from("wss"),
            now,
            600,
        )
        .unwrap();
        assert_eq!(
            g.announce_bridge_with_limit("198.51.100.9", extra_t)
                .unwrap_err()
                .0,
            "429 Too Many Requests"
        );
    }
}

#[test]
fn node_engine_enforces_dynamic_base_fee_tips_and_slash_split() {
    let mut node = NodeEngine::new(9090).expect("boot node");
    let initial = node.state_snapshot();
    assert_eq!(initial.base_fee_motes, DEFAULT_FEE_MOTES);
    assert_eq!(initial.validator_tips_motes, 0);

    // Submit a batch > 128 txs (e.g. 192 txs = 150% of target) to trigger dynamic base-fee increase.
    let mut rng = DeterministicRng::from_seed(9191);
    let recipient = StealthKeypair::generate(&mut rng).address();
    let mut batch = Vec::with_capacity(192);
    let anchor = node.ledger.accumulator.root();
    let amt = MOTES_PER_VYLT;
    let tip = 5_000u64;
    let paid_fee = DEFAULT_FEE_MOTES + tip;
    for i in 0..192u32 {
        let (st, sh) = derive_stealth_output(&recipient, random_scalar(&mut rng), i).unwrap();
        let blind = random_scalar(&mut rng);
        let (cm, rp) = RangeProof64::prove(&mut rng, amt, blind);
        let memo = encrypt_note_memo(sh, &st, amt, blind, "congestion-batch");
        let out = ShieldedOutput::new(st, cm, rp, memo);
        let bind = compute_tx_binding(
            1,
            anchor,
            amt + paid_fee,
            0,
            paid_fee,
            &[],
            &[out.commitment_hash],
        );
        let raw = VeyTx::Mixed {
            anchor_root: anchor,
            transparent_in_motes: amt + paid_fee,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![out],
            fee_motes: paid_fee,
            excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
        };
        batch.push(VerifiedCryptoTx::verify(raw).unwrap());
    }

    node.submit_verified_batch_deferred(batch, false, false)
        .expect("192-tx batch succeeds");

    let mid = node.state_snapshot();
    assert_eq!(mid.burned_fees_motes, 192 * DEFAULT_FEE_MOTES);
    assert_eq!(mid.validator_tips_motes, 192 * tip);
    // Utilization = 192 / 128 -> +6.25% above 10_000 = 10_625 motes.
    assert_eq!(mid.base_fee_motes, 10_625);

    // A tx paying the old 10_000 floor must now be rejected under active base_fee_motes = 10_625.
    let (st_low, sh_low) = derive_stealth_output(&recipient, random_scalar(&mut rng), 999).unwrap();
    let b_low = random_scalar(&mut rng);
    let (cm_low, rp_low) = RangeProof64::prove(&mut rng, amt, b_low);
    let out_low = ShieldedOutput::new(
        st_low,
        cm_low,
        rp_low,
        encrypt_note_memo(sh_low, &st_low, amt, b_low, "underpaid"),
    );
    let anchor2 = node.ledger.accumulator.root();
    let bind_low = compute_tx_binding(
        1,
        anchor2,
        amt + DEFAULT_FEE_MOTES,
        0,
        DEFAULT_FEE_MOTES,
        &[],
        &[out_low.commitment_hash],
    );
    let underpaid = VerifiedCryptoTx::verify(VeyTx::Mixed {
        anchor_root: anchor2,
        transparent_in_motes: amt + DEFAULT_FEE_MOTES,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out_low],
        fee_motes: DEFAULT_FEE_MOTES,
        excess_proof: prove_blinding_excess(&mut rng, b_low, &bind_low),
    })
    .unwrap();
    let Err(err) = node.submit_verified_tx_deferred(underpaid, false) else {
        panic!("expected underpaid fee rejection");
    };
    assert!(
        err.contains("below active base fee"),
        "unexpected error: {err}"
    );

    let slash = node.trigger_equivocation().expect("slash succeeds");
    assert_eq!(slash.burned_motes, 45_000 * MOTES_PER_VYLT);
    assert_eq!(slash.bounty_motes, 5_000 * MOTES_PER_VYLT);
    let final_state = node.state_snapshot();
    assert_eq!(final_state.slash_burned_motes, 45_000 * MOTES_PER_VYLT);
    assert_eq!(final_state.slash_bounty_motes, 5_000 * MOTES_PER_VYLT);
}

#[test]
fn node_engine_supports_exchange_unshield_transparent_sweep_and_reshield() {
    use veylith_crypto::{
        derive_key_image, format_transparent_address, RingMember, RingSpendProof,
        TransparentKeypair, ValueCommitment,
    };
    use veylith_ledger::{
        compute_shield_tx_binding, compute_transparent_tx_binding, compute_unshield_inputs_binding,
        RingSpend, TransparentOutput, SHIELD_TX_SIG_DOMAIN, TRANSPARENT_TX_SIG_DOMAIN,
    };

    let engine = Arc::new(RwLock::new(NodeEngine::new(9898).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine.clone()).expect("bind");

    let mut rng = DeterministicRng::from_seed(9899);
    let alice = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );
    let alice_pub = TransparentKeypair::derive_from_spend_key(&alice.spend_sk);
    let alice_pub_addr = alice_pub.address();
    let exch_deposit = TransparentKeypair::generate(&mut rng);
    let exch_hot = TransparentKeypair::generate(&mut rng);
    let exch_dep_addr = format_transparent_address(&exch_deposit.public_key());

    // 1) Fund Alice shielded note with 100 VYLT + 1 decoy note so ring size >= 2.
    let fund_vylt = 100u64;
    let fund_motes = fund_vylt * MOTES_PER_VYLT;
    let faucet_body = format!(r#"{{"address":"{alice_addr}","amount_vylt":{fund_vylt}}}"#);
    let (f_st, _) = http_post_raw(addr, "/api/faucet", &faucet_body);
    assert_eq!(f_st, 200);

    let decoy = StealthKeypair::generate(&mut rng);
    let decoy_addr = veylith_crypto::format_stealth_address(&decoy.address());
    engine
        .write()
        .unwrap()
        .faucet_shield("127.0.0.2", &decoy_addr, 1)
        .expect("decoy faucet succeeds");

    // Locate Alice's newly shielded note & decoy ring partner.
    let (note0, decoy_note, leaf0, anchor0, note_val0, note_blind0, spend_sk0) = {
        let g = engine.read().unwrap();
        let item = &g.ledger.committed_outputs[0];
        let decoy_item = &g.ledger.committed_outputs[1];
        let (spend_sk, shared) = alice.recover_output(&item.output.stealth).unwrap();
        let dec = decrypt_note_memo(shared, &item.output.stealth, &item.output.memo).unwrap();
        let root = g.ledger.accumulator.root();
        (
            item.output.clone(),
            decoy_item.output.clone(),
            item.leaf_index,
            root,
            dec.value_motes,
            dec.blinding,
            spend_sk,
        )
    };
    assert_eq!(leaf0, 0);
    assert_eq!(note_val0, fund_motes);

    // 2) Unshield 60 VYLT to exchange deposit address with memo_tag 424242 + shielded change.
    let fee = DEFAULT_FEE_MOTES;
    let unshield_amt = 60 * MOTES_PER_VYLT;
    let chg_amt = note_val0 - unshield_amt - fee;
    let (st1, sh1) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b1 = random_scalar(&mut rng);
    let (cm1, rp1) = RangeProof64::prove(&mut rng, chg_amt, b1);
    let chg_out = ShieldedOutput::new(
        st1,
        cm1,
        rp1,
        encrypt_note_memo(sh1, &st1, chg_amt, b1, "chg"),
    );
    let t_out = TransparentOutput {
        to_pubkey: exch_deposit.public_key(),
        amount_motes: unshield_amt,
        memo_tag: Some(424_242),
    };
    let ring_indices = vec![0u64, 1u64];
    let ring = vec![
        RingMember {
            output_pubkey: note0.stealth.output_pubkey,
            value_commit: note0.value_commit,
        },
        RingMember {
            output_pubkey: decoy_note.stealth.output_pubkey,
            value_commit: decoy_note.value_commit,
        },
    ];
    let pb = random_scalar(&mut rng);
    let prov_nf = derive_key_image(spend_sk0);
    let pc = ValueCommitment::commit(note_val0, pb);
    let bind_un = compute_unshield_inputs_binding(
        anchor0,
        &[(ring_indices.as_slice(), prov_nf, pc)],
        &[chg_out.commitment_hash],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (nf0, pc0, r_proof) =
        RingSpendProof::prove(&mut rng, &ring, 0, spend_sk0, note_blind0, pb, &bind_un).unwrap();
    let tx_unshield = VeyTx::Unshield {
        anchor_root: anchor0,
        inputs: vec![RingSpend {
            ring_indices,
            nullifier: nf0,
            pseudo_commit: pc0,
            proof: r_proof,
        }],
        shielded_change: vec![chg_out],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b1 - pb, &bind_un),
    };
    let (st_u, body_u) = http_post_bytes(
        addr,
        "/api/tx",
        "application/octet-stream",
        &tx_unshield.encode_binary(),
    );
    assert_eq!(st_u, 200, "unshield body: {body_u}");
    let u_resp: SubmitTxResponse = serde_json::from_str(&body_u).unwrap();

    // Query GET /api/tx?digest=... and GET /api/account?address=...
    let (st_tx, body_tx) = http_get_raw(addr, &format!("/api/tx?digest={}", u_resp.tx_digest));
    assert_eq!(st_tx, 200);
    let tx_rec: FinalizedTxRecord = serde_json::from_str(&body_tx).unwrap();
    assert_eq!(tx_rec.kind, "Unshield");

    let (st_acc, body_acc) = http_get_raw(addr, &format!("/api/account?address={exch_dep_addr}"));
    assert_eq!(st_acc, 200);
    let acc_dep: TransparentAccountResponse = serde_json::from_str(&body_acc).unwrap();
    assert_eq!(acc_dep.balance_motes, unshield_amt);
    assert_eq!(acc_dep.nonce, 0);
    assert_eq!(acc_dep.recent_txs.len(), 1);
    assert_eq!(acc_dep.recent_txs[0].memo_tag, Some(424_242));

    // 3) Exchange sweeps 30 VYLT to hot wallet and 20 VYLT to user Alice's transparent address.
    let sweep_outs = vec![
        TransparentOutput {
            to_pubkey: exch_hot.public_key(),
            amount_motes: 30 * MOTES_PER_VYLT,
            memo_tag: Some(1),
        },
        TransparentOutput {
            to_pubkey: alice_pub.public_key(),
            amount_motes: 20 * MOTES_PER_VYLT,
            memo_tag: Some(99),
        },
    ];
    let bind_sweep =
        compute_transparent_tx_binding(&exch_deposit.public_key(), 0, &sweep_outs, fee);
    let (sr1, ss1) = exch_deposit.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &bind_sweep);
    let tx_sweep = VeyTx::Transparent {
        from_pubkey: exch_deposit.public_key(),
        nonce: 0,
        outputs: sweep_outs,
        fee_motes: fee,
        sig_r: sr1,
        sig_s: ss1,
    };
    let (st_s, body_s) = http_post_bytes(
        addr,
        "/api/tx",
        "application/octet-stream",
        &tx_sweep.encode_binary(),
    );
    assert_eq!(st_s, 200, "sweep failed: {body_s}");

    // 4) Alice shields 10 VYLT from her transparent address back into her shielded pool!
    let reshield_amt = 10 * MOTES_PER_VYLT;
    let anchor2 = engine.read().unwrap().ledger.accumulator.root();
    let (st2, sh2) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b2 = random_scalar(&mut rng);
    let (cm2, rp2) = RangeProof64::prove(&mut rng, reshield_amt, b2);
    let out2 = ShieldedOutput::new(
        st2,
        cm2,
        rp2,
        encrypt_note_memo(sh2, &st2, reshield_amt, b2, "back-to-z"),
    );
    let bind_sh = compute_shield_tx_binding(
        anchor2,
        &alice_pub.public_key(),
        0,
        reshield_amt + fee,
        &[out2.commitment_hash],
        fee,
    );
    let (sr2, ss2) = alice_pub.sign(&mut rng, SHIELD_TX_SIG_DOMAIN, &bind_sh);
    let tx_reshield = VeyTx::Shield {
        anchor_root: anchor2,
        from_pubkey: alice_pub.public_key(),
        nonce: 0,
        transparent_in_motes: reshield_amt + fee,
        outputs: vec![out2],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b2, &bind_sh),
        sig_r: sr2,
        sig_s: ss2,
    };
    let (st_r, body_r) = http_post_bytes(
        addr,
        "/api/tx",
        "application/octet-stream",
        &tx_reshield.encode_binary(),
    );
    assert_eq!(st_r, 200, "reshield failed: {body_r}");

    let (st_a, body_a) = http_get_raw(addr, &format!("/api/account?address={alice_pub_addr}"));
    assert_eq!(st_a, 200);
    let alice_acct: TransparentAccountResponse = serde_json::from_str(&body_a).unwrap();
    assert_eq!(alice_acct.nonce, 1);
    assert_eq!(
        alice_acct.balance_motes,
        20 * MOTES_PER_VYLT - reshield_amt - fee
    );

    let snap = engine.read().unwrap().state_snapshot();
    assert_eq!(snap.transparent_account_count, 3);
    assert_eq!(
        snap.transparent_accounts_total_motes,
        (unshield_amt - fee - 50 * MOTES_PER_VYLT)
            + (30 * MOTES_PER_VYLT)
            + (20 * MOTES_PER_VYLT - reshield_amt - fee)
    );
}

#[test]
fn notes_snapshot_pagination_and_http_query_params() {
    let mut node = NodeEngine::new(20261125).expect("boot node");
    node.demo_shield("alice", 100, "leaf-0").expect("shield 0");
    node.demo_send("alice", "bob", 25, "leaf-1")
        .expect("send 1");

    let full = node.notes_snapshot();
    assert_eq!(full.outputs.len(), 3);
    assert_eq!(full.from_leaf, 0);
    assert_eq!(full.total_outputs, 3);
    assert!(!full.has_more);

    let mid = node.notes_snapshot_range(1, Some(1));
    assert_eq!(mid.outputs.len(), 1);
    assert_eq!(mid.outputs[0].leaf_index, 1);
    assert_eq!(mid.from_leaf, 1);
    assert_eq!(mid.total_outputs, 3);
    assert!(mid.has_more);

    let empty = node.notes_snapshot_range(99, Some(10));
    assert!(empty.outputs.is_empty());
    assert_eq!(empty.from_leaf, 3);
    assert_eq!(empty.total_outputs, 3);
    assert!(!empty.has_more);

    let engine = Arc::new(RwLock::new(node));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");

    let (st_ok, body_ok) = http_get_raw(addr, "/api/notes?from_leaf=1&limit=2");
    assert_eq!(st_ok, 200);
    let page: NotesResponse = serde_json::from_str(&body_ok).unwrap();
    assert_eq!(page.outputs.len(), 2);
    assert_eq!(page.outputs[0].leaf_index, 1);
    assert_eq!(page.outputs[1].leaf_index, 2);
    assert_eq!(page.from_leaf, 1);
    assert_eq!(page.total_outputs, 3);
    assert!(!page.has_more);

    let (st_default, body_default) = http_get_raw(addr, "/api/notes");
    assert_eq!(st_default, 200);
    let default_page: NotesResponse = serde_json::from_str(&body_default).unwrap();
    assert_eq!(default_page.outputs.len(), 3);
    assert_eq!(default_page.total_outputs, 3);
    assert!(!default_page.has_more);

    let (st_zero, _) = http_get_raw(addr, "/api/notes?limit=0");
    assert_eq!(st_zero, 400);

    let (st_bad, _) = http_get_raw(addr, "/api/notes?from_leaf=abc");
    assert_eq!(st_bad, 400);
}

#[test]
fn multi_operator_conflicting_double_spend_converges_identically_via_dag_order() {
    use veylith_crypto::hash32;
    use veylith_ledger::EpochEmissionSchedule;
    use veylith_net::{DandelionConfig, P2pTransport};

    let _ = EpochEmissionSchedule::epoch_emission_motes(1);
    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 10_000,
        embargo_ms: 150,
    };
    let mut nodes = Vec::with_capacity(4);
    let mut p2ps = Vec::with_capacity(4);
    for idx in 0..4 {
        let cfg = NodeConfig {
            seed: 20261125,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![idx]),
            ..NodeConfig::default()
        };
        let engine = Arc::new(RwLock::new(
            NodeEngine::new_with_config(cfg, None).expect("boot operator node"),
        ));
        let p2p = Arc::new(
            P2pNode::spawn_with_transport(
                "127.0.0.1:0",
                P2pTransport::Quic,
                200 + idx as u64,
                1,
                dcfg,
                Vec::new(),
            )
            .unwrap(),
        );
        nodes.push(engine);
        p2ps.push(p2p);
    }

    let addrs: Vec<SocketAddr> = p2ps.iter().map(|p| p.local_addr()).collect();
    for i in 0..4 {
        let peers: Vec<SocketAddr> = addrs
            .iter()
            .enumerate()
            .filter_map(|(j, a)| (j != i).then_some(*a))
            .collect();
        p2ps[i].set_peers(peers);
        nodes[i].write().unwrap().attach_p2p(Arc::clone(&p2ps[i]));
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let handles: Vec<_> = nodes
        .iter()
        .map(|n| spawn_p2p_sync_loop(Arc::clone(n), Arc::clone(&shutdown)))
        .collect();

    let (rpc0, _rpc_h0) = spawn_http_server("127.0.0.1:0", Arc::clone(&nodes[0])).unwrap();
    let (rpc2, _rpc_h2) = spawn_http_server("127.0.0.1:0", Arc::clone(&nodes[2])).unwrap();

    // Wait for initial Round 0 quorum.
    let r0_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < r0_deadline {
        if nodes.iter().all(|n| {
            n.read()
                .unwrap()
                .dag
                .headers
                .keys()
                .filter(|(r, _)| *r == 0)
                .count()
                >= 3
        }) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut rng = DeterministicRng::from_seed(777_888);
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let charlie = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );

    let (st_f, _) = http_post_raw(
        rpc0,
        "/api/faucet",
        &serde_json::json!({ "address": alice_addr, "amount_vylt": 40 }).to_string(),
    );
    assert_eq!(st_f, 202, "multi-operator faucet must return 202 Accepted");

    let fund_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < fund_deadline {
        let funded = nodes.iter().all(|n| {
            let g = n.read().unwrap();
            g.ledger.shielded_pool_motes == 40 * MOTES_PER_VYLT
                && g.ledger.committed_outputs.len() == 1
        });
        if funded {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    for (i, n) in nodes.iter().enumerate() {
        assert_eq!(
            n.read().unwrap().ledger.committed_outputs.len(),
            1,
            "operator {i} missed initial faucet output"
        );
    }

    // Build two conflicting shielded spends of Alice's note #0 anchored to the converged root.
    let (item, anchor, mem) = {
        let g0 = nodes[0].read().unwrap();
        (
            g0.ledger.committed_outputs[0].clone(),
            g0.ledger.accumulator.root(),
            g0.ledger.accumulator.prove(0).unwrap(),
        )
    };
    let (alice_sk, shared_a) = alice.recover_output(&item.output.stealth).unwrap();
    let plain_a = decrypt_note_memo(shared_a, &item.output.stealth, &item.output.memo).unwrap();
    let nf = derive_key_image_nullifier(alice_sk, &item.output.commitment_hash);
    let fee = DEFAULT_FEE_MOTES;
    let send_amt = plain_a.value_motes - fee;

    let build_spend = |rng: &mut DeterministicRng, rcpt: &StealthKeypair, label: &str| {
        let (st, sh) = derive_stealth_output(&rcpt.address(), random_scalar(rng), 0).unwrap();
        let blind = random_scalar(rng);
        let (cm, rp) = RangeProof64::prove(rng, send_amt, blind);
        let out = ShieldedOutput::new(
            st,
            cm,
            rp,
            encrypt_note_memo(sh, &st, send_amt, blind, label),
        );
        let bind = compute_tx_binding(
            0,
            anchor,
            0,
            0,
            fee,
            &[(item.output.commitment_hash, nf)],
            &[out.commitment_hash],
        );
        let (_, auth) = prove_spend_auth(rng, alice_sk, &item.output.commitment_hash, &bind);
        VeyTx::Shielded {
            anchor_root: anchor,
            inputs: vec![ShieldedSpend {
                asset_id: item.output.asset_id,
                stealth: item.output.stealth,
                value_commit: item.output.value_commit,
                memo_digest: item.output.memo.digest(),
                nullifier: nf,
                membership_proof: mem.clone(),
                spend_auth: auth,
            }],
            outputs: vec![out],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(rng, blind - plain_a.blinding, &bind),
        }
    };

    let tx_a = build_spend(&mut rng, &bob, "conflict-bob");
    let tx_b = build_spend(&mut rng, &charlie, "conflict-charlie");
    let digest_a = hash32(b"veylith.tx.id.v1", &[&tx_a.encode_binary()]);
    let digest_b = hash32(b"veylith.tx.id.v1", &[&tx_b.encode_binary()]);
    assert_ne!(digest_a, digest_b);

    // Temporarily isolate P2P peers so tx_a cannot reach operator 2 before sequential HTTP POST tx_b.
    let r0_before = nodes[0].read().unwrap().state_snapshot().next_round;
    let r2_before = nodes[2].read().unwrap().state_snapshot().next_round;
    for p in &p2ps {
        p.set_peers(Vec::new());
    }

    let (st_a, body_a) = http_post_bytes(
        rpc0,
        "/api/tx",
        "application/octet-stream",
        &tx_a.encode_binary(),
    );
    assert_eq!(st_a, 202, "operator 0 conflicting tx_a: {body_a}");
    let (st_b, body_b) = http_post_bytes(
        rpc2,
        "/api/tx",
        "application/octet-stream",
        &tx_b.encode_binary(),
    );
    assert_eq!(st_b, 202, "operator 2 conflicting tx_b: {body_b}");

    let mut replay_batches = Vec::with_capacity(2);
    for (idx, r_before) in [(0usize, r0_before), (2usize, r2_before)] {
        let g = nodes[idx].read().unwrap();
        let hdrs: Vec<_> = g
            .dag
            .canonical_headers()
            .filter_map(|((r, _), h)| (r >= r_before).then_some(h.clone()))
            .collect();
        let (mans, txs) = g.uncommitted_manifests_and_txs();
        replay_batches.push((idx, hdrs, mans, txs));
    }

    for (i, p) in p2ps.iter().enumerate() {
        let peers: Vec<SocketAddr> = addrs
            .iter()
            .enumerate()
            .filter_map(|(j, a)| (j != i).then_some(*a))
            .collect();
        p.set_peers(peers);
    }
    for (idx, hdrs, mans, txs) in replay_batches {
        if !hdrs.is_empty() {
            p2ps[idx].rebroadcast_headers(&hdrs);
        }
        if !mans.is_empty() {
            p2ps[idx].rebroadcast_manifests(&mans);
        }
        if !txs.is_empty() {
            p2ps[idx].rebroadcast_txs(&txs);
        }
    }

    let conv_deadline = Instant::now() + Duration::from_secs(20);
    let mut converged = false;
    while Instant::now() < conv_deadline {
        let all_done = nodes.iter().all(|n| {
            let g = n.read().unwrap();
            g.ledger.spent_nullifiers.contains(&nf) && g.ledger.committed_outputs.len() == 2
        });
        if all_done {
            converged = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !converged {
        let diag: Vec<_> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let g = n.read().unwrap();
                (
                    i,
                    g.state_snapshot().next_round,
                    g.dag.headers.len(),
                    g.dag.committed_rounds.clone(),
                    g.ledger.spent_nullifiers.len(),
                    g.ledger.committed_outputs.len(),
                    g.pending_verified_txs.len(),
                    p2ps[i].known_peers().len(),
                )
            })
            .collect();
        panic!("double-spend failed to converge within 20s: {diag:?}");
    }

    let snap0 = nodes[0].read().unwrap().state_snapshot();
    let has_a0 = nodes[0].read().unwrap().tx_by_digest(&digest_a).is_some();
    let has_b0 = nodes[0].read().unwrap().tx_by_digest(&digest_b).is_some();
    assert!(
        has_a0 ^ has_b0,
        "exactly one conflicting spend must win on operator 0"
    );

    for (i, n) in nodes.iter().enumerate() {
        let g = n.read().unwrap();
        let sn = g.state_snapshot();
        assert_eq!(g.ledger.spent_nullifiers.len(), 1, "op {i} nullifier len");
        assert_eq!(g.ledger.committed_outputs.len(), 2, "op {i} outputs len");
        assert_eq!(sn.accumulator_root, snap0.accumulator_root, "op {i} root");
        assert_eq!(sn.poseidon2_root, snap0.poseidon2_root, "op {i} poseidon");
        assert_eq!(
            g.tx_by_digest(&digest_a).is_some(),
            has_a0,
            "op {i} digest_a winner mismatch"
        );
        assert_eq!(
            g.tx_by_digest(&digest_b).is_some(),
            has_b0,
            "op {i} digest_b winner mismatch"
        );
    }

    shutdown.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    for mut p in p2ps {
        if let Some(inner) = Arc::get_mut(&mut p) {
            inner.shutdown();
        }
    }
}

#[test]
fn rollover_epoch_settles_live_validator_rewards() {
    use veylith_crypto::TrapdoorValidatorKey;
    use veylith_ledger::EpochEmissionSchedule;
    use veylith_storage::RedbLedgerStore;

    let dir = std::env::temp_dir().join(format!(
        "veylith_node_reward_rollover_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let store = Arc::new(RedbLedgerStore::open(&dir).expect("open redb"));

    let mut krng = DeterministicRng::from_seed(9191);
    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut krng))
        .collect();
    let cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: false,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 1,
        validator_slots: None,
        epoch_rounds: Some(64),
    };

    let mut engine = NodeEngine::new_with_store(cfg.clone(), Some(store), validators.clone())
        .expect("boot node with redb");
    assert_eq!(engine.epoch, 1);
    assert!(engine.ledger.settled_reward_epochs.is_empty());

    // Advance through the remainder of epoch 1 and one step into epoch 2 to trigger rollover.
    while engine.next_round < engine.epoch_rounds {
        engine.advance_round(&[]).unwrap();
    }
    assert_eq!(engine.epoch, 1);
    engine.advance_round(&[]).unwrap();
    assert_eq!(engine.epoch, 2);
    let round_after_rollover = engine.next_round;

    let expected_emission = EpochEmissionSchedule::epoch_emission_motes(1);
    let expected_paid = (expected_emission / 4) * 4;
    assert!(engine.ledger.settled_reward_epochs.contains(&1));
    assert_eq!(engine.ledger.validator_rewards_motes.len(), 4);
    let total_paid: u64 = engine.ledger.validator_rewards_motes.values().sum();
    assert_eq!(total_paid, expected_paid);
    assert_eq!(engine.ledger.total_minted_rewards_motes, expected_paid);
    drop(engine);

    // Crash-safe restart preserves the active epoch and round counter without skipping ahead.
    let store2 = Arc::new(RedbLedgerStore::open(&dir).expect("reopen redb"));
    let mismatch_cfg = NodeConfig {
        epoch_rounds: Some(128),
        ..cfg.clone()
    };
    assert!(
        NodeEngine::new_with_store(mismatch_cfg, Some(store2.clone()), validators.clone()).is_err(),
        "reloading with mismatched epoch_rounds must fail"
    );
    let reopened =
        NodeEngine::new_with_store(cfg, Some(store2), validators).expect("reload node from redb");
    assert_eq!(reopened.epoch, 2);
    assert_eq!(reopened.next_round, round_after_rollover);
    assert!(reopened.ledger.settled_reward_epochs.contains(&1));
    assert!(!reopened.ledger.settled_reward_epochs.contains(&2));
    assert_eq!(reopened.ledger.total_minted_rewards_motes, expected_paid);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_restart_preserves_epoch_exchange_history_and_blocks_equivocation() {
    use veylith_crypto::{
        derive_key_image, format_transparent_address, RingMember, RingSpendProof,
        TransparentKeypair, TrapdoorValidatorKey, ValueCommitment,
    };
    use veylith_ledger::{
        compute_transparent_tx_binding, compute_unshield_inputs_binding, RingSpend,
        TransparentOutput, TRANSPARENT_TX_SIG_DOMAIN,
    };
    use veylith_storage::{LedgerStore, RedbLedgerStore, StorageError};

    let dir = std::env::temp_dir().join(format!("veylith_node_wal_restart_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let store = Arc::new(RedbLedgerStore::open(&dir).expect("open redb"));

    let mut krng = DeterministicRng::from_seed(5511);
    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut krng))
        .collect();
    let cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(64),
    };

    let mut engine = NodeEngine::new_with_store(cfg.clone(), Some(store), validators.clone())
        .expect("boot testnet node with redb");

    let mut rng = DeterministicRng::from_seed(7722);
    let user = StealthKeypair::generate(&mut rng);
    let user_addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    let faucet_res = engine
        .faucet_shield("wal-user", &user_addr, 25)
        .expect("testnet Shield faucet succeeds");
    assert!(!faucet_res.tx_digest.is_empty());

    let decoy = StealthKeypair::generate(&mut rng);
    let decoy_addr = veylith_crypto::format_stealth_address(&decoy.address());
    engine
        .faucet_shield("wal-decoy", &decoy_addr, 1)
        .expect("decoy faucet succeeds");

    // Submit Unshield + Transparent exchange txs before advancing round and restarting.
    let exch_deposit = TransparentKeypair::generate(&mut rng);
    let exch_hot = TransparentKeypair::generate(&mut rng);
    let item0 = engine.ledger.committed_outputs[0].clone();
    let item1 = engine.ledger.committed_outputs[1].clone();
    let (spend_sk0, shared0) = user.recover_output(&item0.output.stealth).unwrap();
    let dec0 = decrypt_note_memo(shared0, &item0.output.stealth, &item0.output.memo).unwrap();
    let anchor0 = engine.ledger.accumulator.root();
    let fee = DEFAULT_FEE_MOTES;
    let unshield_amt = 10 * MOTES_PER_VYLT;
    let chg_amt = dec0.value_motes - unshield_amt - fee;
    let (st_c, sh_c) = derive_stealth_output(&user.address(), random_scalar(&mut rng), 0).unwrap();
    let b_c = random_scalar(&mut rng);
    let (cm_c, rp_c) = RangeProof64::prove(&mut rng, chg_amt, b_c);
    let chg_out = ShieldedOutput::new(
        st_c,
        cm_c,
        rp_c,
        encrypt_note_memo(sh_c, &st_c, chg_amt, b_c, "wal-chg"),
    );
    let t_out = TransparentOutput {
        to_pubkey: exch_deposit.public_key(),
        amount_motes: unshield_amt,
        memo_tag: Some(111_222),
    };
    let ring_indices = vec![0u64, 1u64];
    let ring = vec![
        RingMember {
            output_pubkey: item0.output.stealth.output_pubkey,
            value_commit: item0.output.value_commit,
        },
        RingMember {
            output_pubkey: item1.output.stealth.output_pubkey,
            value_commit: item1.output.value_commit,
        },
    ];
    let pb0 = random_scalar(&mut rng);
    let prov_nf = derive_key_image(spend_sk0);
    let pc0 = ValueCommitment::commit(dec0.value_motes, pb0);
    let bind_un = compute_unshield_inputs_binding(
        anchor0,
        &[(ring_indices.as_slice(), prov_nf, pc0)],
        &[chg_out.commitment_hash],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (nf0, pc_out0, rp_u0) =
        RingSpendProof::prove(&mut rng, &ring, 0, spend_sk0, dec0.blinding, pb0, &bind_un).unwrap();
    let unshield_vtx = VerifiedCryptoTx::verify(VeyTx::Unshield {
        anchor_root: anchor0,
        inputs: vec![RingSpend {
            ring_indices,
            nullifier: nf0,
            pseudo_commit: pc_out0,
            proof: rp_u0,
        }],
        shielded_change: vec![chg_out],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b_c - pb0, &bind_un),
    })
    .unwrap();
    let (unshield_res, _) = engine
        .submit_public_tx_verified_deferred(unshield_vtx)
        .expect("testnet unshield succeeds");

    let trans_out = TransparentOutput {
        to_pubkey: exch_hot.public_key(),
        amount_motes: 4 * MOTES_PER_VYLT,
        memo_tag: Some(333_444),
    };
    let bind_tr = compute_transparent_tx_binding(
        &exch_deposit.public_key(),
        0,
        std::slice::from_ref(&trans_out),
        fee,
    );
    let (tr_r, tr_s) = exch_deposit.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &bind_tr);
    let trans_vtx = VerifiedCryptoTx::verify(VeyTx::Transparent {
        from_pubkey: exch_deposit.public_key(),
        nonce: 0,
        outputs: vec![trans_out],
        fee_motes: fee,
        sig_r: tr_r,
        sig_s: tr_s,
    })
    .unwrap();
    let (trans_res, _) = engine
        .submit_public_tx_verified_deferred(trans_vtx)
        .expect("testnet transparent sweep succeeds");

    engine.advance_round(&[]).expect("advance round");

    let (st, sh) = derive_stealth_output(&user.address(), random_scalar(&mut rng), 0).unwrap();
    let amt = MOTES_PER_VYLT;
    let blind = random_scalar(&mut rng);
    let (cm, rp) = RangeProof64::prove(&mut rng, amt, blind);
    let memo = encrypt_note_memo(sh, &st, amt, blind, "retired-mixed");
    let out = ShieldedOutput::new(st, cm, rp, memo);
    let anchor = engine.ledger.accumulator.root();
    let bind = compute_tx_binding(
        1,
        anchor,
        amt + DEFAULT_FEE_MOTES,
        0,
        DEFAULT_FEE_MOTES,
        &[],
        &[out.commitment_hash],
    );
    let mixed_tx = VerifiedCryptoTx::verify(VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: amt + DEFAULT_FEE_MOTES,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out],
        fee_motes: DEFAULT_FEE_MOTES,
        excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
    })
    .unwrap();
    let Err(mixed_err) = engine.submit_verified_tx_deferred(mixed_tx, false) else {
        panic!("VeyTx::Mixed must be rejected in testnet mode");
    };
    assert!(
        mixed_err.to_ascii_lowercase().contains("mixed"),
        "unexpected Mixed rejection error: {mixed_err}"
    );

    let before = engine.state_snapshot();
    let dep_before = engine.transparent_account_snapshot(&exch_deposit.public_key());
    let hot_before = engine.transparent_account_snapshot(&exch_hot.public_key());
    drop(engine);

    let store2 = Arc::new(RedbLedgerStore::open(&dir).expect("reopen redb"));
    let author = [7u8; 32];
    let digest_a = [1u8; 32];
    let digest_b = [2u8; 32];
    store2
        .record_signed_round(99, 4, author, digest_a)
        .expect("record initial signed round");
    store2
        .record_signed_round(99, 4, author, digest_a)
        .expect("idempotent re-sign with same digest succeeds");
    let eq_err = store2
        .record_signed_round(99, 4, author, digest_b)
        .expect_err("conflicting digest at same epoch and round must be blocked");
    assert_eq!(
        eq_err,
        StorageError::EquivocationBlocked {
            epoch: 99,
            round: 4,
        }
    );

    let reopened =
        NodeEngine::new_with_store(cfg, Some(store2), validators).expect("reload node from redb");
    let after = reopened.state_snapshot();
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(after.next_round, before.next_round);
    assert_eq!(after.committed_rounds, before.committed_rounds);
    assert_eq!(after.shielded_pool_motes, before.shielded_pool_motes);
    assert_eq!(
        after.transparent_accounts_total_motes,
        before.transparent_accounts_total_motes
    );
    assert_eq!(after.accumulator_root, before.accumulator_root);
    assert_eq!(after.tx_log.len(), before.tx_log.len());
    assert_eq!(
        serde_json::to_vec(&after.tx_log).unwrap(),
        serde_json::to_vec(&before.tx_log).unwrap()
    );

    let srv = Arc::new(RwLock::new(reopened));
    let (addr, _srv_handle) = spawn_http_server("127.0.0.1:0", srv).expect("bind reopened server");

    for (label, digest_hex) in [
        ("Shield", &faucet_res.tx_digest),
        ("Unshield", &unshield_res.tx_digest),
        ("Public Transfer", &trans_res.tx_digest),
    ] {
        let (st, body) = http_get_raw(addr, &format!("/api/tx?digest={digest_hex}"));
        assert_eq!(st, 200, "GET /api/tx missing {label} after restart: {body}");
        let rec: FinalizedTxRecord = serde_json::from_str(&body).unwrap();
        assert_eq!(rec.kind, label);
    }

    let dep_addr = format_transparent_address(&exch_deposit.public_key());
    let (st_dep, body_dep) = http_get_raw(addr, &format!("/api/account?address={dep_addr}"));
    assert_eq!(st_dep, 200);
    let dep_after: TransparentAccountResponse = serde_json::from_str(&body_dep).unwrap();
    assert_eq!(dep_after.balance_motes, dep_before.balance_motes);
    assert_eq!(dep_after.nonce, 1);
    assert_eq!(dep_after.recent_txs.len(), dep_before.recent_txs.len());

    let hot_addr = format_transparent_address(&exch_hot.public_key());
    let (st_hot, body_hot) = http_get_raw(addr, &format!("/api/account?address={hot_addr}"));
    assert_eq!(st_hot, 200);
    let hot_after: TransparentAccountResponse = serde_json::from_str(&body_hot).unwrap();
    assert_eq!(hot_after.balance_motes, hot_before.balance_motes);
    assert_eq!(hot_after.nonce, 0);
    assert_eq!(hot_after.recent_txs[0].memo_tag, Some(333_444));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_enforces_per_route_body_limits_and_concurrent_rwlock_reads() {
    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(
            NodeConfig {
                seed: 20261125,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                faucet_cooldown_secs: 0,
                max_faucet_vylt: 100,
                validator_slots: None,
                ..NodeConfig::default()
            },
            None,
        )
        .expect("boot node"),
    ));

    let (addr, _handle) = spawn_http_server_with_options(
        "127.0.0.1:0",
        http::HttpServerOptions {
            route_body_limit: Some(node_route_max_body_bytes),
            ..http::HttpServerOptions::default()
        },
        engine.clone(),
    )
    .expect("spawn http server");

    // /api/faucet enforces the 16 KiB route limit well below the global 4 MiB limit.
    let huge = "a".repeat(20 * 1024);
    let oversized_body = format!(r#"{{"address":"{huge}","amount_vylt":1}}"#);
    let (status_413, _) = http_post_raw(addr, "/api/faucet", &oversized_body);
    assert_eq!(
        status_413, 413,
        "expected HTTP 413 for oversized faucet payload"
    );

    // /api/tx enforces its 2 MiB limit (sized for VeyNote v2 STARK proofs) and /api/onion enforces 64 KiB.
    let over_tx = vec![b'x'; 2 * 1024 * 1024 + 1024];
    let (tx_413, _) = http_post_bytes(addr, "/api/tx", "application/octet-stream", &over_tx);
    assert_eq!(tx_413, 413, "expected HTTP 413 for >2 MiB /api/tx payload");

    let over_onion = vec![b'y'; 80 * 1024];
    let (onion_413, _) =
        http_post_bytes(addr, "/api/onion", "application/octet-stream", &over_onion);
    assert_eq!(
        onion_413, 413,
        "expected HTTP 413 for >64 KiB /api/onion payload"
    );

    // Hold a shared RwLock read guard across a concurrent GET /api/state request.
    let _read_guard = engine.read().expect("acquire shared read guard");
    let (status_200, state_body) = http_get_raw(addr, "/api/state");
    assert_eq!(
        status_200, 200,
        "GET /api/state failed under shared read lock"
    );
    assert!(
        state_body.contains("transparent_pool_motes"),
        "expected state payload, got: {state_body}"
    );
}

#[test]
fn epoch_rounds_defaults_and_p2p_cursor_gap_telemetry() {
    use veylith_net::{DandelionConfig, P2pNode};

    let demo = NodeEngine::new(20261125).expect("boot demo node");
    assert_eq!(demo.epoch_rounds, DEFAULT_DEMO_EPOCH_ROUNDS);
    assert_eq!(
        demo.health_snapshot().epoch_rounds,
        DEFAULT_DEMO_EPOCH_ROUNDS
    );

    let testnet_cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: false,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 1,
        validator_slots: None,
        epoch_rounds: None,
    };
    let testnet = NodeEngine::new_with_config(testnet_cfg.clone(), None).expect("boot testnet");
    assert_eq!(testnet.epoch_rounds, DEFAULT_TESTNET_EPOCH_ROUNDS);
    assert_eq!(
        testnet.health_snapshot().epoch_rounds,
        DEFAULT_TESTNET_EPOCH_ROUNDS
    );

    assert!(NodeEngine::new_with_config(
        NodeConfig {
            epoch_rounds: Some(2),
            ..testnet_cfg.clone()
        },
        None,
    )
    .is_err());
    assert!(NodeEngine::new_with_config(
        NodeConfig {
            epoch_rounds: Some(100_000),
            ..testnet_cfg.clone()
        },
        None,
    )
    .is_err());

    let engine = Arc::new(RwLock::new(testnet));
    let p2p = Arc::new(
        P2pNode::spawn(
            "127.0.0.1:0",
            777,
            1,
            DandelionConfig::default(),
            Vec::new(),
        )
        .unwrap(),
    );
    engine.write().unwrap().attach_p2p(Arc::clone(&p2p));

    let shutdown = Arc::new(AtomicBool::new(false));
    let sync_handle = spawn_p2p_sync_loop(Arc::clone(&engine), Arc::clone(&shutdown));
    engine
        .write()
        .unwrap()
        .record_p2p_sync_gap(true, false, true);

    let (addr, _http) = spawn_http_server("127.0.0.1:0", Arc::clone(&engine)).expect("bind http");
    let (st, health_body) = http_get_raw(addr, "/api/health");
    assert_eq!(st, 200);
    let health: HealthResponse = serde_json::from_str(&health_body).unwrap();
    assert_eq!(health.epoch_rounds, DEFAULT_TESTNET_EPOCH_ROUNDS);
    assert_eq!(health.p2p_sync_gaps, 1);
    assert!(health.needs_state_sync);

    shutdown.store(true, Ordering::Release);
    let _ = sync_handle.join();
    drop(_http);
    drop(engine);
    if let Some(mut inner) = Arc::into_inner(p2p) {
        inner.shutdown();
    }
}

#[test]
fn http_rejects_duplicate_host_origin_and_ws_fragment_flood() {
    use std::io::Cursor;

    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(
            NodeConfig {
                seed: 20261125,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                faucet_cooldown_secs: 0,
                max_faucet_vylt: 100,
                validator_slots: None,
                ..NodeConfig::default()
            },
            None,
        )
        .expect("boot node"),
    ));
    let (addr, _http) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");

    let send_raw = |raw_req: String| -> String {
        let mut s = TcpStream::connect(addr).expect("connect");
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        s.write_all(raw_req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };

    let dup_host_resp = send_raw(format!(
        "GET /api/health HTTP/1.1\r\nHost: {addr}\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        dup_host_resp.starts_with("HTTP/1.1 400"),
        "expected HTTP 400 on duplicate Host header, got: {dup_host_resp}"
    );

    let dup_origin_resp = send_raw(format!(
        "POST /api/faucet HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nOrigin: http://{addr}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    ));
    assert!(
        dup_origin_resp.starts_with("HTTP/1.1 400"),
        "expected HTTP 400 on duplicate Origin header, got: {dup_origin_resp}"
    );

    let mut ws_bytes = Vec::with_capacity(2 * 66);
    ws_bytes.extend_from_slice(&[http::ws::OP_BINARY, 0x00]);
    for _ in 0..64 {
        ws_bytes.extend_from_slice(&[http::ws::OP_CONT, 0x00]);
    }
    ws_bytes.extend_from_slice(&[0x80 | http::ws::OP_CONT, 0x00]);
    let mut cursor = Cursor::new(ws_bytes);
    let err = http::ws::read_ws_frame(&mut cursor, 4096, false)
        .expect_err("65-fragment WebSocket message must be rejected");
    assert!(err.contains("fragment"), "unexpected ws error: {err}");
}

#[test]
fn unreferenced_manifest_spam_cannot_evict_active_dag_manifest() {
    use veylith_consensus::compute_batch_root;

    let cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: Some(vec![0, 1, 2]),
        epoch_rounds: Some(64),
    };
    let mut engine = NodeEngine::new_with_config(cfg, None).expect("boot quorum-slot node");

    let mut rng = DeterministicRng::from_seed(7878);
    let user = StealthKeypair::generate(&mut rng);
    let user_addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    let _ = engine
        .faucet_shield("spam-guard", &user_addr, 20)
        .expect("submit tx while commit depth pending");

    let (before, before_txs) = engine.uncommitted_manifests_and_txs();
    assert_eq!(before.len(), 1);
    assert_eq!(before_txs.len(), 1);
    let protected_root = before[0].0;

    let mut spam = Vec::with_capacity(MAX_BATCH_MANIFESTS + 32);
    for i in 0..(MAX_BATCH_MANIFESTS + 32) {
        let mut d = [0u8; 32];
        d[..8].copy_from_slice(&(i as u64).to_le_bytes());
        d[8] = 0xA5;
        let root = compute_batch_root(&[d]);
        spam.push((root, vec![d]));
    }
    for chunk in spam.chunks(256) {
        engine.apply_remote_manifests(chunk.to_vec());
    }

    let (after, after_txs) = engine.uncommitted_manifests_and_txs();
    assert!(
        after.iter().any(|(r, _)| *r == protected_root),
        "active DAG header manifest was evicted by unreferenced manifest spam"
    );
    assert_eq!(after_txs.len(), 1);
}

#[test]
fn testnet_faucet_key_uses_csprng_and_respects_pubkey_override() {
    use veylith_crypto::{DeterministicRng, TransparentKeypair, TrapdoorValidatorKey};

    let pid = std::process::id();
    let dir_a = std::env::temp_dir().join(format!("veylith_faucet_csprng_a_{pid}"));
    let dir_b = std::env::temp_dir().join(format!("veylith_faucet_csprng_b_{pid}"));
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);

    let key_a1 = load_or_generate_faucet_key(Some(&dir_a)).expect("generate faucet key a");
    let key_a2 = load_or_generate_faucet_key(Some(&dir_a)).expect("reload faucet key a");
    assert_eq!(
        key_a1.public_key(),
        key_a2.public_key(),
        "persisted faucet_key.secret.hex must reload identically"
    );

    let key_b = load_or_generate_faucet_key(Some(&dir_b)).expect("generate faucet key b");
    assert_ne!(
        key_a1.public_key(),
        key_b.public_key(),
        "independent CSPRNG faucet keys must not be deterministic"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir_a.join("faucet_key.secret.hex"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let mut rng = DeterministicRng::from_seed(9101);
    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let override_pk = TransparentKeypair::generate(&mut rng).public_key();

    let bad_cfg = NodeConfig {
        seed: 9101,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(16),
    };
    assert!(
        NodeEngine::new_with_store_and_faucet(
            bad_cfg,
            None,
            validators.clone(),
            None,
            Some(override_pk),
        )
        .is_err(),
        "enable_faucet=true with pubkey-only override must fail"
    );

    let verify_only_cfg = NodeConfig {
        seed: 9101,
        mode: NodeMode::Testnet,
        enable_faucet: false,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(16),
    };
    let mut node = NodeEngine::new_with_store_and_faucet(
        verify_only_cfg,
        None,
        validators,
        None,
        Some(override_pk),
    )
    .expect("boot pubkey-override testnet node");
    let snap = node.transparent_account_snapshot(&override_pk);
    assert!(snap.balance_motes > 0);
    let user = StealthKeypair::generate(&mut rng);
    let user_addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    assert!(node.faucet_shield("test", &user_addr, 5).is_err());

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn verify_disclosure_exposes_full_recipient_identity_and_rejects_spoofed_spend_pk() {
    use rand_core::OsRng;
    use veylith_crypto::{
        decrypt_note_memo, encode_hex, format_stealth_address,
        prove_asset_payment_disclosure_as_recipient, DeterministicRng, StealthKeypair,
        ValueCommitment,
    };
    use veylith_ledger::MOTES_PER_VYLT;

    let mut engine = NodeEngine::new(9201).expect("boot node");
    let mut rng = DeterministicRng::from_seed(9202);
    let alice = StealthKeypair::generate(&mut rng);
    let rogue = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );
    engine
        .faucet_shield("alice-disc", &alice_addr, 10)
        .expect("shield note");

    let indexed = &engine.ledger.committed_outputs[0];
    let (_, shared) = alice
        .recover_output(&indexed.output.stealth)
        .expect("alice owns leaf 0");
    let plain = decrypt_note_memo(shared, &indexed.output.stealth, &indexed.output.memo)
        .expect("decrypt memo");
    assert_eq!(
        ValueCommitment::commit_asset(plain.asset_id, plain.value_motes, plain.blinding),
        indexed.output.value_commit
    );

    let auditor = "exchange-audit-2026";
    let proof = prove_asset_payment_disclosure_as_recipient(
        &mut OsRng,
        &alice,
        indexed.output.asset_id,
        &indexed.output.stealth,
        &indexed.output.value_commit,
        plain.value_motes,
        plain.blinding,
        auditor.as_bytes(),
    )
    .expect("create disclosure proof");

    let ok_resp = engine
        .verify_disclosure(&VerifyDisclosureRequest {
            leaf_index: 0,
            auditor: String::from(auditor),
            proof: proof.clone(),
        })
        .expect("verify response");
    assert!(ok_resp.verified);
    assert_eq!(ok_resp.amount_motes, 10 * MOTES_PER_VYLT);
    assert_eq!(
        ok_resp.recipient_view_pk,
        encode_hex(&alice.address().view_pk)
    );
    assert_eq!(
        ok_resp.recipient_spend_pk,
        encode_hex(&alice.address().spend_pk)
    );
    assert_eq!(
        ok_resp.recipient_address,
        format_stealth_address(&alice.address())
    );

    let mut spoofed = proof;
    spoofed.recipient.spend_pk = rogue.address().spend_pk;
    let bad_resp = engine
        .verify_disclosure(&VerifyDisclosureRequest {
            leaf_index: 0,
            auditor: String::from(auditor),
            proof: spoofed,
        })
        .expect("verify spoofed response");
    assert!(!bad_resp.verified);
    assert_eq!(bad_resp.amount_motes, 0);
    assert!(bad_resp.recipient_view_pk.is_empty());
    assert!(bad_resp.recipient_spend_pk.is_empty());
    assert!(bad_resp.recipient_address.is_empty());
}

#[test]
fn rollover_epoch_crash_recovery_preserves_settled_ledger_and_consensus_history() {
    use veylith_crypto::{encode_hex, DeterministicRng, StealthKeypair};
    use veylith_storage::{LedgerStore, RedbLedgerStore};

    let dir = std::env::temp_dir().join(format!("veylith_rollover_crash_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let cfg = NodeConfig {
        seed: 9301,
        mode: NodeMode::Demo,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(4),
    };

    let mut rng = DeterministicRng::from_seed(9302);
    let alice = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );

    {
        let store = Arc::new(RedbLedgerStore::open(&dir).expect("open redb"));
        let mut engine = NodeEngine::new_with_store(cfg.clone(), Some(store.clone()), {
            let mut krng = DeterministicRng::from_seed(cfg.seed);
            (0..4)
                .map(|_| veylith_crypto::TrapdoorValidatorKey::generate(&mut krng))
                .collect()
        })
        .expect("boot node");

        engine
            .faucet_shield("rollover-crash", &alice_addr, 5)
            .expect("shield in epoch 0");
        let epoch_before = engine.state_snapshot().epoch;
        let pre_rollover_consensus = store
            .load_consensus_state()
            .expect("load pre-rollover consensus")
            .expect("checkpoint exists");
        assert_eq!(engine.state_snapshot().tx_log.len(), 1);

        while engine.state_snapshot().epoch == epoch_before {
            engine.advance_round(&[]).expect("advance to rollover");
        }
        assert_eq!(engine.state_snapshot().epoch, epoch_before + 1);

        // Simulate crash between saving the rolled-over ledger and persisting the post-rollover consensus state.
        store
            .save_consensus_state(&pre_rollover_consensus)
            .expect("restore stale consensus state");
    }

    let store2 = Arc::new(RedbLedgerStore::open(&dir).expect("reopen redb"));
    let mut krng = DeterministicRng::from_seed(cfg.seed);
    let validators: Vec<_> = (0..4)
        .map(|_| veylith_crypto::TrapdoorValidatorKey::generate(&mut krng))
        .collect();
    let reopened =
        NodeEngine::new_with_store(cfg.clone(), Some(store2), validators).expect("recover state");
    let snap = reopened.state_snapshot();
    assert!(snap.epoch >= 2);
    assert_eq!(snap.tx_log.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn http_hardening_rejects_bare_lf_empty_headers_bad_ipv6_and_enforces_allowed_hosts() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use veylith_crypto::{encode_hex, DeterministicRng, StealthKeypair, TransparentKeypair};
    use veylith_ledger::{
        compute_transparent_tx_binding, TransparentOutput, VerifiedCryptoTx, VeyTx,
        TRANSPARENT_TX_SIG_DOMAIN,
    };

    let engine = Arc::new(RwLock::new(NodeEngine::new(9401).expect("boot node")));
    let (addr, _http) = spawn_http_server_with_options(
        "127.0.0.1:0",
        http::HttpServerOptions {
            allowed_hosts: vec![String::from("node.veylith.example")],
            ..http::HttpServerOptions::default()
        },
        Arc::clone(&engine),
    )
    .expect("bind hardened server");

    let send_raw = |raw: &str| -> String {
        let mut s = TcpStream::connect(addr).expect("connect");
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        s.write_all(raw.as_bytes()).expect("write");
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        if let Err(e) = s.read_to_end(&mut resp) {
            if resp.is_empty() {
                return format!("<read error: {e}>");
            }
        }
        String::from_utf8_lossy(&resp).into_owned()
    };

    let bare_lf = send_raw("GET /api/health HTTP/1.1\nHost: 127.0.0.1\n\n");
    assert!(
        bare_lf.starts_with("HTTP/1.1 400 "),
        "expected 400 on bare LF request, got: {bare_lf}"
    );

    let empty_hdr = send_raw("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\n\r\n");
    assert!(
        empty_hdr.starts_with("HTTP/1.1 400 "),
        "expected 400 on bare LF/empty header line, got: {empty_hdr}"
    );

    let colon_space_hdr = send_raw("GET /api/health HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n");
    assert!(
        colon_space_hdr.starts_with("HTTP/1.1 400 "),
        "expected 400 on whitespace before colon in header name, got: {colon_space_hdr}"
    );

    let obs_fold_hdr =
        send_raw("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n folded: val\r\n\r\n");
    assert!(
        obs_fold_hdr.starts_with("HTTP/1.1 400 "),
        "expected 400 on obs-fold header line, got: {obs_fold_hdr}"
    );

    let mut rng = DeterministicRng::from_seed(9402);
    let user = StealthKeypair::generate(&mut rng);
    let body = format!(
        r#"{{"address":"{}:{}","amount_vylt":1}}"#,
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );

    let bad_ipv6 = send_raw(&format!(
        "POST /api/faucet HTTP/1.1\r\nHost: [::1:8787\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    ));
    assert!(
        bad_ipv6.starts_with("HTTP/1.1 400 ") || bad_ipv6.starts_with("HTTP/1.1 403 "),
        "expected rejection for malformed IPv6 Host header, got: {bad_ipv6}"
    );

    let bad_origin = send_raw(&format!(
        "POST /api/faucet HTTP/1.1\r\nHost: evil.attacker.example\r\nOrigin: http://evil.attacker.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    ));
    assert!(
        bad_origin.starts_with("HTTP/1.1 403 "),
        "expected 403 for disallowed Host/Origin, got: {bad_origin}"
    );

    let ok_allowed = send_raw(&format!(
        "POST /api/faucet HTTP/1.1\r\nHost: node.veylith.example:8443\r\nOrigin: https://node.veylith.example:8443\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    ));
    assert!(
        ok_allowed.starts_with("HTTP/1.1 200 "),
        "expected 200 for allowed_hosts Host+Origin pair, got: {ok_allowed}"
    );

    // Unreferenced ledger-inadmissible gossip (unfunded Transparent account) must not enter pending_verified_txs.
    let unfunded = TransparentKeypair::generate(&mut rng);
    let to_pk = TransparentKeypair::generate(&mut rng).public_key();
    let outputs = vec![TransparentOutput {
        to_pubkey: to_pk,
        amount_motes: 100_000,
        memo_tag: None,
    }];
    let fee_motes = 10_000;
    let binding = compute_transparent_tx_binding(&unfunded.public_key(), 0, &outputs, fee_motes);
    let (sig_r, sig_s) = unfunded.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &binding);
    let spam_tx = VeyTx::Transparent {
        from_pubkey: unfunded.public_key(),
        nonce: 0,
        outputs,
        fee_motes,
        sig_r,
        sig_s,
    };
    let spam_vtx = VerifiedCryptoTx::verify(spam_tx).expect("valid crypto sig");
    let mut guard = engine.write().expect("write lock");
    let pending_before = guard.pending_verified_txs.len();
    let (admitted, _) = guard.apply_external_verified_batch(vec![spam_vtx]);
    assert_eq!(admitted, 0);
    assert_eq!(guard.pending_verified_txs.len(), pending_before);
}

#[test]
fn out_of_order_anchor_execution_and_veybatchair_wave_cert_summary() {
    use rand_core::OsRng;
    use veylith_consensus::{
        compute_batch_root, empty_batch_root, DagHeader, DAG_HEADER_SUITE_V1_TRAPDOOR,
    };
    use veylith_crypto::{
        derive_stealth_output, encrypt_note_memo, prove_blinding_excess, random_scalar,
        DeterministicRng, EpochTrapdoorSchedule, RangeProof64, StealthKeypair,
        TrapdoorValidatorKey,
    };
    use veylith_ledger::{
        compute_tx_binding, ShieldedOutput, VerifiedCryptoTx, VeyTx, MOTES_PER_VYLT,
    };
    use veylith_prover::CONJECTURED_SOUNDNESS_BITS;

    let mut rng = DeterministicRng::from_seed(9501);
    let vals: Vec<TrapdoorValidatorKey> = (0..7)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let cfg = NodeConfig {
        seed: 9501,
        mode: NodeMode::Demo,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: Some(vec![]),
        epoch_rounds: Some(16),
    };
    let mut engine =
        NodeEngine::new_with_store(cfg, None, vals.clone()).expect("boot 7-validator passive node");
    let epoch = engine.state_snapshot().epoch;
    let epoch_rounds = engine.epoch_rounds;
    let schedules: Vec<EpochTrapdoorSchedule> = vals
        .iter()
        .map(|v| v.prepare_epoch(epoch, epoch_rounds).expect("prepare epoch"))
        .collect();

    let recip = StealthKeypair::generate(&mut rng);
    let amount_motes = 5 * MOTES_PER_VYLT;
    let fee_motes = DEFAULT_FEE_MOTES;
    let transparent_in = amount_motes + fee_motes;
    let blind = random_scalar(&mut rng);
    let (stealth, shared) = derive_stealth_output(&recip.address(), random_scalar(&mut rng), 0)
        .expect("derive stealth output");
    let (commit, range_proof) = RangeProof64::prove(&mut rng, amount_motes, blind);
    let memo = encrypt_note_memo(shared, &stealth, amount_motes, blind, "ooo-anchor");
    let out = ShieldedOutput::new(stealth, commit, range_proof, memo);
    let anchor = engine.ledger.accumulator.root();
    let binding = compute_tx_binding(
        1,
        anchor,
        transparent_in,
        0,
        fee_motes,
        &[],
        &[out.commitment_hash],
    );
    let excess_proof = prove_blinding_excess(&mut OsRng, blind, &binding);
    let tx = VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: transparent_in,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out],
        fee_motes,
        excess_proof,
    };
    let vtx = VerifiedCryptoTx::verify(tx).expect("verify demo mixed tx");
    let tx_digest = NodeEngine::tx_digest(vtx.tx()).expect("tx digest");
    let batch_root = compute_batch_root(&[tx_digest]);
    engine.apply_remote_manifests(vec![(batch_root, vec![tx_digest])]);

    let make_hdr = |idx: usize, round: u64, parents: Vec<[u8; 32]>, br: [u8; 32]| -> DagHeader {
        let d = DagHeader::compute_digest(
            DAG_HEADER_SUITE_V1_TRAPDOOR,
            epoch,
            round,
            &vals[idx].burn_commitment,
            &parents,
            &br,
        );
        let sig = vals[idx]
            .sign_round_header(&schedules[idx], round, d)
            .expect("sign header");
        DagHeader::new(epoch, round, vals[idx].burn_commitment, parents, br, sig)
    };

    let leader0 = engine.dag.round_leader(0).expect("leader 0");
    let leader0_idx = vals
        .iter()
        .position(|v| v.burn_commitment == leader0)
        .expect("leader0 idx");
    let leader1 = engine.dag.round_leader(1).expect("leader 1");
    let leader1_idx = vals
        .iter()
        .position(|v| v.burn_commitment == leader1)
        .expect("leader1 idx");
    let non_voter_idx = if leader1_idx == 6 { 5 } else { 6 };

    let mut r0_digests = Vec::with_capacity(7);
    let mut r0_headers = Vec::with_capacity(7);
    for i in 0..7usize {
        let br = if i == leader0_idx {
            batch_root
        } else {
            empty_batch_root(epoch, 0)
        };
        let h = make_hdr(i, 0, vec![], br);
        r0_digests.push(h.digest());
        r0_headers.push(h);
    }

    let non_leader0_r0: Vec<[u8; 32]> = r0_digests
        .iter()
        .enumerate()
        .filter_map(|(i, d)| (i != leader0_idx).then_some(*d))
        .collect();
    let mut r1_digests = Vec::with_capacity(7);
    let mut r1_headers = Vec::with_capacity(7);
    for i in 0..7usize {
        let parents = if i == non_voter_idx {
            non_leader0_r0.clone()
        } else {
            r0_digests.clone()
        };
        let h = make_hdr(i, 1, parents, empty_batch_root(epoch, 1));
        r1_digests.push(h.digest());
        r1_headers.push(h);
    }

    let mut r1_voter_indices = vec![leader1_idx];
    for i in 0..7usize {
        if i != leader1_idx && i != non_voter_idx && r1_voter_indices.len() < 5 {
            r1_voter_indices.push(i);
        }
    }
    let r1_voters_subset: Vec<[u8; 32]> = r1_voter_indices.iter().map(|&i| r1_digests[i]).collect();
    let r1_four_voters_plus_nonvoter = vec![
        r1_digests[r1_voter_indices[0]],
        r1_digests[r1_voter_indices[1]],
        r1_digests[r1_voter_indices[2]],
        r1_digests[r1_voter_indices[3]],
        r1_digests[non_voter_idx],
    ];

    let early_indices: Vec<usize> = (0..7usize).take(5).collect();
    let delayed_idx = (0..7usize)
        .find(|i| !early_indices.contains(i))
        .expect("delayed certifier validator");
    let mut r2_early_digests = Vec::with_capacity(5);
    let mut r2_headers = Vec::with_capacity(5);
    for (pos, &i) in early_indices.iter().enumerate() {
        let parents = if pos < 4 {
            r1_voters_subset.clone()
        } else {
            r1_four_voters_plus_nonvoter.clone()
        };
        let h = make_hdr(i, 2, parents, empty_batch_root(epoch, 2));
        r2_early_digests.push(h.digest());
        r2_headers.push(h);
    }
    let mut r3_digests = Vec::with_capacity(7);
    let mut r3_headers = Vec::with_capacity(7);
    for i in 0..7usize {
        let h = make_hdr(i, 3, r2_early_digests.clone(), empty_batch_root(epoch, 3));
        r3_digests.push(h.digest());
        r3_headers.push(h);
    }
    let mut r4_digests = Vec::with_capacity(7);
    let mut r4_headers = Vec::with_capacity(7);
    for i in 0..7usize {
        let h = make_hdr(i, 4, r3_digests.clone(), empty_batch_root(epoch, 4));
        r4_digests.push(h.digest());
        r4_headers.push(h);
    }
    let mut r5_headers = Vec::with_capacity(7);
    for i in 0..7usize {
        r5_headers.push(make_hdr(
            i,
            5,
            r4_digests.clone(),
            empty_batch_root(epoch, 5),
        ));
    }

    let mut batch1 = Vec::new();
    batch1.extend(r0_headers);
    batch1.extend(r1_headers);
    batch1.extend(r2_headers);
    batch1.extend(r3_headers);
    batch1.extend(r4_headers);
    batch1.extend(r5_headers);
    let (admitted, _) = engine.apply_external_verified_batch(vec![vtx]);
    assert_eq!(admitted, 1);
    let _ = engine.apply_remote_headers(batch1);
    // Wave 1 (round 3) indirectly commits Wave 0 (round 0) first, preserving total order.
    assert_eq!(engine.dag.committed_rounds, vec![0, 3]);
    assert!(engine.executed_anchor_rounds.contains(&0));
    assert!(engine.executed_anchor_rounds.contains(&3));
    assert_eq!(engine.ledger.committed_outputs.len(), 1);
    let cert0 = engine
        .state_snapshot()
        .last_wave_cert
        .expect("VeyBatchAir wave certification after indirect Wave 0 commit");
    assert!(cert0.verified);
    assert_eq!(cert0.committed_round, 0);
    assert_eq!(cert0.tx_count, 1);
    assert_eq!(cert0.soundness_bits, CONJECTURED_SOUNDNESS_BITS);
    assert!(cert0.proof_bytes > 0);

    // Delayed 5th Round 2 certifier is idempotent once Wave 0 was indirectly committed.
    let h2_delayed = make_hdr(delayed_idx, 2, r1_voters_subset, empty_batch_root(epoch, 2));
    let _ = engine.apply_remote_headers(vec![h2_delayed]);

    assert_eq!(engine.dag.committed_rounds, vec![0, 3]);
    assert!(engine.executed_anchor_rounds.contains(&0));
    assert!(engine.executed_anchor_rounds.contains(&3));
    assert_eq!(engine.ledger.committed_outputs.len(), 1);
    assert_eq!(engine.state_snapshot().last_wave_cert, Some(cert0));
}

#[test]
fn multi_operator_p2p_equivocation_relays_slash_tx_and_converges() {
    use veylith_consensus::{DagHeader, DAG_HEADER_SUITE_V1_TRAPDOOR};
    use veylith_crypto::{hash32, DeterministicRng, TrapdoorValidatorKey};
    use veylith_net::{DandelionConfig, P2pNode};

    let mut rng = DeterministicRng::from_seed(9601);
    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();

    let dcfg = DandelionConfig::default();
    let mut p2ps: Vec<Arc<P2pNode>> = Vec::with_capacity(4);
    for idx in 0..4usize {
        let peers: Vec<SocketAddr> = p2ps.iter().map(|p| p.local_addr()).collect();
        let p = Arc::new(
            P2pNode::spawn("127.0.0.1:0", 1, 9610 + idx as u64, dcfg, peers)
                .expect("spawn p2p peer"),
        );
        p2ps.push(p);
    }

    let nodes: Vec<Arc<RwLock<NodeEngine>>> = (0..4usize)
        .map(|slot| {
            let cfg = NodeConfig {
                seed: 9601,
                mode: NodeMode::Demo,
                enable_faucet: true,
                faucet_cooldown_secs: 0,
                max_faucet_vylt: 100,
                validator_slots: Some(vec![slot]),
                epoch_rounds: Some(64),
            };
            let mut engine =
                NodeEngine::new_with_store(cfg, None, validators.clone()).expect("boot operator");
            engine.attach_p2p(Arc::clone(&p2ps[slot]));
            Arc::new(RwLock::new(engine))
        })
        .collect();

    let mesh_deadline = Instant::now() + Duration::from_secs(20);
    let mut last_announce = Instant::now() - Duration::from_secs(1);
    while Instant::now() < mesh_deadline && p2ps.iter().any(|p| p.known_peers().len() < 3) {
        if last_announce.elapsed() >= Duration::from_millis(250) {
            for p in &p2ps {
                p.announce_peers();
            }
            last_announce = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let sync_handles: Vec<_> = nodes
        .iter()
        .map(|n| spawn_p2p_sync_loop(Arc::clone(n), Arc::clone(&shutdown)))
        .collect();

    // Wait for all 4 operators to connect and receive all 4 boot Round 0 headers before equivocation.
    let r0_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < r0_deadline {
        if nodes.iter().all(|n| {
            n.read()
                .unwrap()
                .dag
                .headers
                .keys()
                .filter(|(hr, _)| *hr == 0)
                .count()
                >= 4
        }) {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let r0_diag: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let g = n.read().unwrap();
            let r0_cnt = g.dag.headers.keys().filter(|(hr, _)| *hr == 0).count();
            (
                i,
                r0_cnt,
                g.dag.headers.len(),
                g.state_snapshot().next_round,
                p2ps[i].known_peers().len(),
            )
        })
        .collect();
    assert!(
        nodes.iter().all(|n| {
            n.read()
                .unwrap()
                .dag
                .headers
                .keys()
                .filter(|(hr, _)| *hr == 0)
                .count()
                >= 4
        }),
        "all 4 operators must observe all Round 0 headers before equivocation: {r0_diag:?}"
    );

    // Operator 0 broadcasts a conflicting Round 0 header directly over P2P.
    let epoch = nodes[0].read().unwrap().state_snapshot().epoch;
    let sched0 = validators[0].prepare_epoch(epoch, 64).expect("sched 0");
    let conflict_root = hash32(b"veylith.test.p2p.equivocation", &[&epoch.to_le_bytes()]);
    let d_evil = DagHeader::compute_digest(
        DAG_HEADER_SUITE_V1_TRAPDOOR,
        epoch,
        0,
        &validators[0].burn_commitment,
        &[],
        &conflict_root,
    );
    let sig_evil = validators[0]
        .sign_round_header(&sched0, 0, d_evil)
        .expect("sign conflict");
    let evil = DagHeader::new(
        epoch,
        0,
        validators[0].burn_commitment,
        vec![],
        conflict_root,
        sig_evil,
    );
    let _ = p2ps[0].broadcast_header(evil);

    // Honest operators detect equivocation in apply_remote_headers, rebroadcast VeyTx::Slash immediately,
    // and execute the slash wave to convergence well below the 5s Dandelion embargo.
    let slash_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < slash_deadline {
        if nodes[1..]
            .iter()
            .all(|n| n.read().unwrap().ledger.total_slashed_motes > 0)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let diag: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let g = n.read().unwrap();
            let per_round: Vec<usize> = (0..8u64)
                .map(|r| g.dag.headers.keys().filter(|(hr, _)| *hr == r).count())
                .collect();
            let banned: Vec<bool> = p2ps
                .iter()
                .map(|p| p2ps[i].is_banned(&p.local_addr()))
                .collect();
            (
                i,
                g.state_snapshot().next_round,
                per_round,
                g.pending_verified_txs.len(),
                g.dag.committed_rounds.clone(),
                g.executed_anchor_rounds.clone(),
                g.ledger.total_slashed_motes,
                p2ps[i].received_headers_since_with_cursor(0).1,
                p2ps[i].received_txs_since_with_cursor(0).1,
                banned,
            )
        })
        .collect();
    let slashed_amounts: Vec<u64> = nodes[1..]
        .iter()
        .map(|n| n.read().unwrap().ledger.total_slashed_motes)
        .collect();
    assert!(
        slashed_amounts.iter().all(|&m| m > 0),
        "all honest operators must relay and apply VeyTx::Slash: {slashed_amounts:?}, diag={diag:?}"
    );
    assert_eq!(slashed_amounts[0], slashed_amounts[1]);
    assert_eq!(slashed_amounts[1], slashed_amounts[2]);

    shutdown.store(true, Ordering::Release);
    for h in sync_handles {
        let _ = h.join();
    }
}

#[test]
fn checkpoint_sync_bundle_roundtrip_and_tamper_rejection() {
    use veylith_crypto::{encode_hex, DeterministicRng, StealthKeypair};

    let mut rng = DeterministicRng::from_seed(9701);
    let alice = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );

    let mut source = NodeEngine::new(9702).expect("boot source node");
    source
        .faucet_shield("ckpt", &alice_addr, 7)
        .expect("shield tx");
    let source_snap = source.state_snapshot();

    let source_arc = Arc::new(RwLock::new(source));
    let (addr, _http) = spawn_http_server("127.0.0.1:0", source_arc).expect("bind rpc");
    let (st, body) = http_get_raw(addr, "/api/checkpoint");
    assert_eq!(st, 200);
    let bundle: CheckpointSyncBundle = serde_json::from_str(&body).expect("parse checkpoint json");
    assert_eq!(bundle.summary.committed_output_count, 1);
    assert_eq!(bundle.attestations.len(), 4);
    assert_eq!(
        bundle.summary.last_wave_cert.as_ref().map(|c| c.verified),
        Some(true)
    );

    let mut target = NodeEngine::new(9702).expect("boot target node");

    // Case 0: Missing quorum, forged signature, duplicate signer, and unknown validator must fail.
    let mut no_quorum = bundle.clone();
    no_quorum.attestations.truncate(2);
    assert!(target
        .import_verified_checkpoint(no_quorum)
        .unwrap_err()
        .contains("insufficient checkpoint quorum"));

    let mut bad_sig = bundle.clone();
    bad_sig.attestations[0].sig_s[0] ^= 0x01;
    assert!(target
        .import_verified_checkpoint(bad_sig)
        .unwrap_err()
        .contains("invalid validator Schnorr attestation"));

    let mut dup_signer = bundle.clone();
    dup_signer.attestations[1] = dup_signer.attestations[0].clone();
    assert!(target
        .import_verified_checkpoint(dup_signer)
        .unwrap_err()
        .contains("duplicate validator attestation"));

    let mut rogue_signer = bundle.clone();
    let rogue_val = veylith_crypto::TrapdoorValidatorKey::generate(&mut rng);
    let rogue_payload = veylith_crypto::checkpoint_attestation_sign_payload(
        rogue_signer.summary.epoch,
        rogue_signer.summary.next_round,
        &rogue_signer.bundle_digest,
    );
    let (rr, rs) = rogue_val.sign_checkpoint(&mut rng, &rogue_payload);
    rogue_signer.attestations[0] = CheckpointAttestation {
        validator_burn_commitment: rogue_val.burn_commitment,
        sig_r: rr,
        sig_s: rs,
        pq_sig: None,
    };
    assert!(target
        .import_verified_checkpoint(rogue_signer)
        .unwrap_err()
        .contains("unknown or slashed validator"));

    target
        .import_verified_checkpoint(bundle.clone())
        .expect("import verified checkpoint");
    let target_snap = target.state_snapshot();
    assert_eq!(target_snap.accumulator_root, source_snap.accumulator_root);
    assert_eq!(
        target_snap.shielded_pool_motes,
        source_snap.shielded_pool_motes
    );
    assert_eq!(target_snap.last_wave_cert, None);
    assert_eq!(
        target
            .executed_anchor_rounds
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        target.dag.committed_rounds
    );

    // Rate-limit enforcement on GET /api/checkpoint (12 reqs/min; 1 already used above).
    for _ in 0..11 {
        let (code, _) = http_get_raw(addr, "/api/checkpoint");
        assert_eq!(code, 200);
    }
    let (limited_code, _) = http_get_raw(addr, "/api/checkpoint");
    assert_eq!(limited_code, 429);

    // Case 1: Tampering summary or dag_headers invalidates bundle_digest.
    let mut bad_digest = bundle.clone();
    bad_digest.summary.accumulator_root[0] ^= 0xFF;
    assert!(target.import_verified_checkpoint(bad_digest).is_err());

    let mut stripped_headers = bundle.clone();
    stripped_headers.dag_headers.pop();
    assert!(target.import_verified_checkpoint(stripped_headers).is_err());

    // Case 2: Recomputing bundle_digest over an invariant-violating snapshot fails LedgerState::from_snapshot.
    let mut bad_invariants = bundle;
    bad_invariants.snapshot.shielded_pool_motes = bad_invariants
        .snapshot
        .shielded_pool_motes
        .saturating_add(bad_invariants.snapshot.genesis.total_motes);
    bad_invariants.summary.shielded_pool_motes = bad_invariants.snapshot.shielded_pool_motes;
    bad_invariants.bundle_digest = NodeEngine::compute_checkpoint_bundle_digest(
        bad_invariants.version,
        &bad_invariants.summary,
        &bad_invariants.snapshot,
        &bad_invariants.dag_headers,
    )
    .expect("recompute digest");
    assert!(target.import_verified_checkpoint(bad_invariants).is_err());
}

#[test]
fn peer_book_persistence_and_dns_seed_resolution() {
    use veylith_net::{load_peer_book_filtered, resolve_dns_seeds, DandelionConfig, P2pNode};

    assert!(resolve_dns_seeds(&[String::from("127.0.0.1:19401")], 4).is_empty());
    let resolved = resolve_dns_seeds(&[String::from("198.51.100.10:19401")], 4);
    assert_eq!(
        resolved,
        vec!["198.51.100.10:19401".parse::<SocketAddr>().expect("addr")]
    );

    let dir = std::env::temp_dir().join(format!("veylith_peerbook_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let book_path = dir.join("peers.json");

    let dcfg = DandelionConfig::default();
    let p_remote = Arc::new(
        P2pNode::spawn("127.0.0.1:0", 1, 9801, dcfg, Vec::new()).expect("spawn remote peer"),
    );
    let p_local = Arc::new(
        P2pNode::spawn("127.0.0.1:0", 1, 9802, dcfg, vec![p_remote.local_addr()])
            .expect("spawn local peer"),
    );

    let mut engine = NodeEngine::new(9803).expect("boot node");
    engine.attach_p2p(p_local);
    engine.set_peer_book_path(Some(book_path.clone()));
    let engine_arc = Arc::new(RwLock::new(engine));
    let shutdown = Arc::new(AtomicBool::new(false));
    let sync_h = spawn_p2p_sync_loop(Arc::clone(&engine_arc), Arc::clone(&shutdown));

    let deadline = Instant::now() + Duration::from_secs(35);
    while Instant::now() < deadline && !book_path.exists() {
        std::thread::sleep(Duration::from_millis(25));
    }
    shutdown.store(true, Ordering::Release);
    let _ = sync_h.join();

    let reloaded = load_peer_book_filtered(&book_path, None, true).expect("load peers.json");
    assert!(
        reloaded.contains(&p_remote.local_addr()),
        "persisted peer book must contain discovered peer {}: {:?}",
        p_remote.local_addr(),
        reloaded
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restart_preserves_equivocated_header_parent_and_dag_consistency() {
    use veylith_consensus::{empty_batch_root, DagHeader, DAG_HEADER_SUITE_V1_TRAPDOOR};
    use veylith_crypto::{DeterministicRng, EpochTrapdoorSchedule, TrapdoorValidatorKey};
    use veylith_storage::RedbLedgerStore;

    let dir = std::env::temp_dir().join(format!(
        "veylith_equivocation_parent_restart_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);

    let mut rng = DeterministicRng::from_seed(9901);
    let vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let cfg = NodeConfig {
        seed: 9901,
        mode: NodeMode::Demo,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: Some(vec![]),
        epoch_rounds: Some(16),
    };

    let (h_a_digest, h_b_digest, h1_citing_b_digest);
    {
        let store = Arc::new(RedbLedgerStore::open(&dir).expect("open redb"));
        let mut engine =
            NodeEngine::new_with_store(cfg.clone(), Some(store), vals.clone()).expect("boot node");
        let epoch = engine.state_snapshot().epoch;
        let schedules: Vec<EpochTrapdoorSchedule> = vals
            .iter()
            .map(|v| v.prepare_epoch(epoch, 16).expect("prepare epoch"))
            .collect();

        let make_hdr =
            |idx: usize, round: u64, parents: Vec<[u8; 32]>, batch_root: [u8; 32]| -> DagHeader {
                let d = DagHeader::compute_digest(
                    DAG_HEADER_SUITE_V1_TRAPDOOR,
                    epoch,
                    round,
                    &vals[idx].burn_commitment,
                    &parents,
                    &batch_root,
                );
                let sig = vals[idx]
                    .sign_round_header(&schedules[idx], round, d)
                    .expect("sign header");
                DagHeader::new(
                    epoch,
                    round,
                    vals[idx].burn_commitment,
                    parents,
                    batch_root,
                    sig,
                )
            };

        let mut r0_headers = Vec::with_capacity(4);
        let mut r0_digests = Vec::with_capacity(4);
        for i in 0..4usize {
            let h = make_hdr(i, 0, vec![], empty_batch_root(epoch, 0));
            r0_digests.push(h.digest());
            r0_headers.push(h);
        }
        h_a_digest = r0_digests[0];

        // Validator 0 equivocates at round 0 with conflicting header H_B.
        let conflict_root = veylith_crypto::hash32(b"veylith.test.hb.restart", &[&[1u8]]);
        let h_b = make_hdr(0, 0, vec![], conflict_root);
        h_b_digest = h_b.digest();
        assert_ne!(h_a_digest, h_b_digest);

        let _ = engine.apply_remote_headers(r0_headers);
        let (_, _, _, slash_txs) = engine.apply_remote_headers(vec![h_b]);
        assert_eq!(slash_txs.len(), 1);

        // Round 1 header explicitly cites conflicting H_B (plus peers 1 and 2) as a parent.
        let h1_citing_b = make_hdr(
            1,
            1,
            vec![h_b_digest, r0_digests[1], r0_digests[2]],
            empty_batch_root(epoch, 1),
        );
        h1_citing_b_digest = h1_citing_b.digest();
        let (inserted, _, _, _) = engine.apply_remote_headers(vec![h1_citing_b]);
        assert_eq!(inserted, 1);
        assert!(engine.dag.headers_by_digest.contains_key(&h_b_digest));
        assert!(engine
            .dag
            .headers_by_digest
            .contains_key(&h1_citing_b_digest));
    }

    let store2 = Arc::new(RedbLedgerStore::open(&dir).expect("reopen redb"));
    let reopened =
        NodeEngine::new_with_store(cfg, Some(store2), vals).expect("restart must succeed");
    assert!(reopened.dag.headers_by_digest.contains_key(&h_a_digest));
    assert!(reopened.dag.headers_by_digest.contains_key(&h_b_digest));
    assert!(reopened
        .dag
        .headers_by_digest
        .contains_key(&h1_citing_b_digest));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn http10_missing_host_ws_route_limit_and_testnet_batch_mixed_rejected() {
    use veylith_crypto::{
        derive_stealth_output, encrypt_note_memo, prove_blinding_excess, random_nonzero_scalar,
        random_scalar, DeterministicRng, RangeProof64, StealthKeypair,
    };
    use veylith_ledger::compute_tx_binding;

    let cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: false,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 10,
        validator_slots: None,
        ..NodeConfig::default()
    };
    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(cfg, None).expect("boot testnet node"),
    ));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind node");

    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /api/health HTTP/1.0\r\n\r\n").unwrap();
    s.flush().unwrap();
    let mut raw_resp = String::new();
    let _ = s.read_to_string(&mut raw_resp);
    assert!(
        raw_resp.starts_with("HTTP/1.1 403 "),
        "HTTP/1.0 missing Host on loopback must return 403, got: {raw_resp}"
    );

    let mut rng = DeterministicRng::from_seed(9944);
    let user = StealthKeypair::generate(&mut rng);
    let (stealth, shared) =
        derive_stealth_output(&user.address(), random_nonzero_scalar(&mut rng), 0).unwrap();
    let blind = random_scalar(&mut rng);
    let amt = 10 * MOTES_PER_VYLT;
    let (commit, range) = RangeProof64::prove(&mut rng, amt, blind);
    let memo = encrypt_note_memo(shared, &stealth, amt, blind, "mixed-batch");
    let out = ShieldedOutput::new(stealth, commit, range, memo);
    let anchor = LedgerState::bootstrap(100_000_000, [0u8; 32])
        .unwrap()
        .accumulator
        .root();
    let bind = compute_tx_binding(
        1,
        anchor,
        amt + DEFAULT_FEE_MOTES,
        0,
        DEFAULT_FEE_MOTES,
        &[],
        &[out.commitment_hash],
    );
    let drain_tx = VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: amt + DEFAULT_FEE_MOTES,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out],
        fee_motes: DEFAULT_FEE_MOTES,
        excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
    };
    let batch_json = serde_json::to_string(&vec![drain_tx]).unwrap();
    let (st_batch, _) = http_post_raw(addr, "/api/tx/batch", &batch_json);
    assert_eq!(st_batch, 403);

    // WS envelope targeting /api/onion (>64 KiB) is rejected early by read_ws_frame_with_route_limit.
    let mut envelope = Vec::new();
    envelope.push(1u8);
    let path = b"/api/onion";
    envelope.extend_from_slice(&(path.len() as u16).to_be_bytes());
    envelope.extend_from_slice(path);
    envelope.push(1u8);
    envelope.extend_from_slice(&((128 * 1024) as u32).to_be_bytes());
    envelope.extend_from_slice(&vec![0u8; 128 * 1024]);
    let mut wire = Vec::new();
    http::ws::write_ws_frame(
        &mut wire,
        http::ws::OP_BINARY,
        &envelope,
        Some([1, 2, 3, 4]),
    )
    .unwrap();
    let mut cursor = std::io::Cursor::new(wire);
    assert!(http::ws::read_ws_frame_with_route_limit(
        &mut cursor,
        MAX_HTTP_BODY_BYTES,
        true,
        rpc::node_route_max_body_bytes,
        std::time::Instant::now() + http::WS_IDLE_TIMEOUT,
    )
    .is_err());
}

#[test]
fn mid_epoch_slash_restart_tail_empty_and_next_epoch_header_buffering() {
    use veylith_consensus::{empty_batch_root, DagHeader, DAG_HEADER_SUITE_V1_TRAPDOOR};
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};
    use veylith_storage::RedbLedgerStore;

    let dir = std::env::temp_dir().join(format!("veylith_slash_tail_epoch_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let mut rng = DeterministicRng::from_seed(9955);
    let vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let cfg = NodeConfig {
        seed: 9955,
        mode: NodeMode::Demo,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: Some(vec![1, 2, 3]),
        epoch_rounds: Some(12),
    };

    let (epoch1, h_slash_r0_digest, next_epoch_hdr);
    {
        let store = Arc::new(RedbLedgerStore::open(&dir).expect("open redb"));
        let mut engine =
            NodeEngine::new_with_store(cfg.clone(), Some(store), vals.clone()).expect("boot node");
        epoch1 = engine.epoch;
        let sched0 = vals[0].prepare_epoch(epoch1, 12).unwrap();
        let make_h0 = |batch_seed: u8| {
            let batch_root = [batch_seed; 32];
            let d = DagHeader::compute_digest(
                DAG_HEADER_SUITE_V1_TRAPDOOR,
                epoch1,
                0,
                &vals[0].burn_commitment,
                &[],
                &batch_root,
            );
            let sig = vals[0].sign_round_header(&sched0, 0, d).unwrap();
            DagHeader::new(
                epoch1,
                0,
                vals[0].burn_commitment,
                Vec::new(),
                batch_root,
                sig,
            )
        };
        let ha = make_h0(11);
        let hb = make_h0(22);
        h_slash_r0_digest = ha.digest();
        let (_, _, _, slashes) = engine.apply_remote_headers(vec![ha, hb]);
        assert_eq!(slashes.len(), 1);
        assert!(engine.ledger.stakes.iter().any(|s| s.epoch == epoch1
            && s.burn_commitment == vals[0].burn_commitment
            && s.slashed));

        // Prepare epoch + 1 header for rollover buffering test below.
        let sched_next = vals[2].prepare_epoch(epoch1 + 1, 12).unwrap();
        let e2_root = empty_batch_root(epoch1 + 1, 0);
        let e2_d = DagHeader::compute_digest(
            DAG_HEADER_SUITE_V1_TRAPDOOR,
            epoch1 + 1,
            0,
            &vals[2].burn_commitment,
            &[],
            &e2_root,
        );
        let e2_sig = vals[2].sign_round_header(&sched_next, 0, e2_d).unwrap();
        next_epoch_hdr = DagHeader::new(
            epoch1 + 1,
            0,
            vals[2].burn_commitment,
            Vec::new(),
            e2_root,
            e2_sig,
        );
    }

    // Restart from persisted Redb store mid-epoch with validator 0 already slashed:
    // epoch1 DAG replay must succeed, tail round 10 must force empty batch_root, and rollover must drain buffered epoch+1 header.
    let store2 = Arc::new(RedbLedgerStore::open(&dir).expect("reopen redb"));
    let mut reopened =
        NodeEngine::new_with_store(cfg, Some(store2), vals.clone()).expect("restart mid-epoch");
    assert_eq!(reopened.epoch, epoch1);
    assert!(reopened
        .dag
        .headers_by_digest
        .contains_key(&h_slash_r0_digest));
    assert!(reopened
        .ledger
        .stakes
        .iter()
        .any(|s| s.epoch == epoch1 && s.burn_commitment == vals[0].burn_commitment && s.slashed));

    while reopened.next_round < 10 {
        reopened.advance_round(&[]).unwrap();
    }
    let (_, emitted_tail) = reopened
        .advance_round_collect_headers(&[[9u8; 32]])
        .unwrap();
    assert_eq!(emitted_tail[0].tx_batch_root, empty_batch_root(epoch1, 10));

    let (inserted, _, _, _) = reopened.apply_remote_headers(vec![next_epoch_hdr.clone()]);
    assert_eq!(inserted, 0);
    assert_eq!(reopened.pending_next_epoch_headers.len(), 1);

    reopened.advance_round(&[]).unwrap(); // round 11
    reopened.advance_round(&[]).unwrap(); // rolls over to epoch1 + 1 (excluding validator 0)
    assert_eq!(reopened.epoch, epoch1 + 1);
    assert!(reopened
        .dag
        .headers_by_digest
        .contains_key(&next_epoch_hdr.digest()));
    assert!(!reopened
        .dag
        .committee
        .iter()
        .any(|(bc, _)| *bc == vals[0].burn_commitment));

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ws_rejects_interleaved_control_frame_in_fragmented_message() {
    let mut wire = Vec::new();
    // First fragment: FIN=0, opcode=BINARY, masked=0, len=3 ("abc")
    wire.extend_from_slice(&[0x02, 0x03, b'a', b'b', b'c']);
    // Interleaved PING control frame: FIN=1, opcode=PING (0x09), masked=0, len=2 ("hi")
    wire.extend_from_slice(&[0x89, 0x02, b'h', b'i']);
    // Final fragment: FIN=1, opcode=CONT (0x00), masked=0, len=3 ("def")
    wire.extend_from_slice(&[0x80, 0x03, b'd', b'e', b'f']);

    let mut cur = std::io::Cursor::new(wire);
    let err = crate::http::ws::read_ws_frame(&mut cur, 1024, false)
        .expect_err("interleaved control frame during fragmentation must be rejected");
    assert!(err.contains("interleaved"));
}

#[test]
fn ws_fragmented_binary_rpc_enforces_route_limit_before_full_body_read() {
    // Encode a valid header for /api/faucet (16 KiB route limit) claiming a 200 KiB body,
    // split so fragment 1 has only 2 bytes and fragment 2 advertises 200 KiB but only provides 64 KiB.
    let path = b"/api/faucet";
    let claimed_body_len: u32 = 200 * 1024;
    let mut header = Vec::new();
    header.push(1u8); // POST
    header.extend_from_slice(&(path.len() as u16).to_be_bytes());
    header.extend_from_slice(path);
    header.push(0u8); // application/json
    header.extend_from_slice(&claimed_body_len.to_be_bytes());

    let mut wire = Vec::new();
    // Fragment 1: FIN=0, opcode=OP_BINARY, len=2
    wire.extend_from_slice(&[0x02, 0x02]);
    wire.extend_from_slice(&header[..2]);
    // Fragment 2: FIN=1, opcode=OP_CONT, extended 64-bit length = rest of header + 200 KiB
    let frag2_len = (header.len() - 2) + claimed_body_len as usize;
    wire.push(0x80);
    wire.push(127);
    wire.extend_from_slice(&(frag2_len as u64).to_be_bytes());
    // Provide only the first 64 KiB of fragment 2; if streaming check works, it rejects BEFORE hitting EOF.
    let mut partial = header[2..].to_vec();
    partial.resize(64 * 1024, b'A');
    wire.extend_from_slice(&partial);

    let mut cur = std::io::Cursor::new(wire);
    let err = crate::http::ws::read_ws_frame_with_route_limit(
        &mut cur,
        MAX_HTTP_BODY_BYTES,
        false,
        node_route_max_body_bytes,
        std::time::Instant::now() + http::WS_IDLE_TIMEOUT,
    )
    .expect_err("fragmented continuation exceeding route limit must fail during first chunk");
    assert!(
        err.contains("exceeds limit"),
        "expected route-limit rejection before EOF, got: {err}"
    );
}

#[test]
fn disclosure_endpoint_rate_limit_blocks_single_ip_flood() {
    let mut engine = NodeEngine::new(9811).expect("boot node");
    for _ in 0..DISCLOSURE_RATE_MAX_REQS {
        assert!(engine.check_disclosure_rate_limit("198.51.100.22").is_ok());
    }
    assert_eq!(
        engine
            .check_disclosure_rate_limit("198.51.100.22")
            .unwrap_err()
            .0,
        "429 Too Many Requests"
    );
    assert!(engine.check_disclosure_rate_limit("198.51.100.23").is_ok());
}

#[test]
fn multi_operator_four_nodes_aggregate_quorum_checkpoint_for_fifth_node_sync() {
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};
    use veylith_crypto::{DeterministicRng, StealthKeypair, TrapdoorValidatorKey};
    use veylith_net::{DandelionConfig, P2pNode};

    let mut rng = DeterministicRng::from_seed(9901);
    let vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();

    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 10_000,
        embargo_ms: 150,
    };
    let mut p2ps: Vec<Arc<P2pNode>> = Vec::with_capacity(4);
    for i in 0..4usize {
        let p2p =
            P2pNode::spawn("127.0.0.1:0", 9910 + i as u64, 1, dcfg, Vec::new()).expect("spawn p2p");
        p2ps.push(Arc::new(p2p));
    }
    let addrs: Vec<std::net::SocketAddr> = p2ps.iter().map(|p| p.local_addr()).collect();
    for (i, p) in p2ps.iter().enumerate() {
        let peers: Vec<std::net::SocketAddr> = addrs
            .iter()
            .enumerate()
            .filter_map(|(j, a)| (j != i).then_some(*a))
            .collect();
        p.set_peers(peers);
        for (j, peer_p2p) in p2ps.iter().enumerate() {
            if j != i {
                p.pin_tcp_peer(peer_p2p.local_addr(), peer_p2p.tcp_peer_pin())
                    .expect("pin peer tcp pubkey");
            }
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let mut engines: Vec<Arc<RwLock<NodeEngine>>> = Vec::with_capacity(4);
    let mut loops = Vec::with_capacity(4);
    for (i, p2p) in p2ps.iter().enumerate() {
        let cfg = NodeConfig {
            seed: 9901,
            mode: NodeMode::Demo,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![i]),
            epoch_rounds: Some(32),
        };
        let mut eng = NodeEngine::new_with_store(cfg, None, vals.clone()).expect("boot slot");
        eng.attach_p2p(Arc::clone(p2p));
        let shared = Arc::new(RwLock::new(eng));
        loops.push(spawn_p2p_sync_loop(
            Arc::clone(&shared),
            Arc::clone(&shutdown),
        ));
        engines.push(shared);
    }

    // Trigger a wave across the 4-operator mesh via faucet claim on node 0.
    let recipient = StealthKeypair::generate(&mut rng);
    let recip_addr = veylith_crypto::format_stealth_address(&recipient.address());
    let gossip = {
        let mut g = engines[0].write().expect("lock 0");
        g.faucet_shield_with_status_deferred("127.0.0.1", &recip_addr, 5)
            .expect("faucet")
            .1
    };
    gossip.flush();

    let deadline = Instant::now() + Duration::from_secs(25);
    let mut quorum_bundle = None;
    while Instant::now() < deadline {
        if let Ok(g0) = engines[0].read() {
            if !g0.ledger.committed_outputs.is_empty() && (g0.epoch > 1 || g0.next_round >= 3) {
                if let Ok(bundle) = g0.export_checkpoint_bundle() {
                    if bundle.attestations.len() >= g0.dag.quorum() {
                        quorum_bundle = Some(bundle);
                        break;
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    // Verify idle quiescence after the tx settles: under bounded wave confirmation, validators
    // must stabilize well below epoch_rounds (32) within epoch 1 rather than racing through empty rounds.
    if quorum_bundle.is_some() {
        let quiesce_deadline = Instant::now() + Duration::from_secs(3);
        let mut last_round = engines[0].read().expect("lock 0").next_round;
        let mut stable_ticks = 0usize;
        while Instant::now() < quiesce_deadline && stable_ticks < 3 {
            std::thread::sleep(Duration::from_millis(150));
            let cur = {
                let g0 = engines[0].read().expect("lock 0");
                (g0.epoch, g0.next_round)
            };
            assert!(
                cur.0 == 1 && cur.1 <= 24,
                "idle validators must quiesce after tx finality without empty-round runaway (epoch={}, next_round={})",
                cur.0,
                cur.1
            );
            if cur.1 == last_round {
                stable_ticks += 1;
            } else {
                last_round = cur.1;
                stable_ticks = 0;
            }
        }
        assert!(
            stable_ticks >= 3,
            "idle validators failed to reach round quiescence within 3s (last_round={last_round})"
        );
    }

    shutdown.store(true, Ordering::Release);
    for h in loops {
        let _ = h.join();
    }

    let bundle = quorum_bundle.unwrap_or_else(|| {
        let diag: Vec<String> = engines
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let g = e.read().unwrap();
                let b = g.export_checkpoint_bundle().unwrap();
                let sd = NodeEngine::compute_checkpoint_state_digest(
                    b.version,
                    &b.summary,
                    &b.snapshot,
                )
                .unwrap();
                format!(
                    "n{i}(ep={},r={},out={},att={},anc={:?},ehr={:02x}{:02x},hdrs={},wcr={:?},sd={:02x}{:02x})",
                    g.epoch,
                    g.next_round,
                    g.ledger.committed_outputs.len(),
                    b.attestations.len(),
                    g.executed_anchor_rounds,
                    b.summary.executed_headers_root[0],
                    b.summary.executed_headers_root[1],
                    g.dag.all_headers().count(),
                    b.summary.last_wave_cert.as_ref().map(|c| c.committed_round),
                    sd[0],
                    sd[1],
                )
            })
            .collect();
        panic!(
            "node 0 must aggregate 2f+1 peer checkpoint attestations; state={}",
            diag.join(", ")
        );
    });
    assert!(
        bundle.attestations.len() >= 3,
        "expected >= 3 quorum attestations, got {}",
        bundle.attestations.len()
    );

    // Boot a fresh 5th observer node and verify it imports node 0's quorum-signed checkpoint.
    let fifth_cfg = NodeConfig {
        seed: 9901,
        mode: NodeMode::Demo,
        enable_faucet: false,
        faucet_cooldown_secs: 60,
        max_faucet_vylt: 100,
        validator_slots: Some(vec![]),
        epoch_rounds: Some(32),
    };
    let mut fifth = NodeEngine::new_with_store(fifth_cfg, None, vals).expect("boot 5th node");
    let expected_root = bundle.summary.accumulator_root;
    let expected_round = bundle.summary.next_round;
    fifth
        .import_verified_checkpoint(bundle)
        .expect("5th node must accept quorum-signed checkpoint from single-slot operator");
    assert_eq!(fifth.ledger.accumulator.root(), expected_root);
    assert_eq!(fifth.next_round, expected_round);
}

#[test]
fn tx_verify_budget_and_cheap_prefilter_block_spam_before_crypto() {
    use veylith_crypto::{DeterministicRng, TransparentKeypair};
    use veylith_ledger::{
        compute_transparent_tx_binding, TransparentAccount, TransparentOutput, MAX_BASE_FEE_MOTES,
        TRANSPARENT_TX_SIG_DOMAIN,
    };

    let mut rng = DeterministicRng::from_seed(9921);
    let mut engine = NodeEngine::new(9921).expect("boot node");
    let sender = TransparentKeypair::generate(&mut rng);
    let recv = TransparentKeypair::generate(&mut rng);
    engine.ledger.transparent_accounts.insert(
        sender.public_key(),
        TransparentAccount {
            balance_motes: 100_000_000,
            nonce: 3,
        },
    );

    let make_tx = |from: [u8; 32], nonce: u64, fee_motes: u64| VeyTx::Transparent {
        from_pubkey: from,
        nonce,
        outputs: vec![TransparentOutput {
            to_pubkey: recv.public_key(),
            amount_motes: 1_000,
            memo_tag: None,
        }],
        fee_motes,
        sig_r: [0u8; 32],
        sig_s: [0u8; 32],
    };

    // Cheap O(1) prefilter rejects low fee, over-cap fee, stale nonce, and unknown account.
    assert!(engine
        .precheck_tx_cheap(&make_tx(sender.public_key(), 3, 1))
        .unwrap_err()
        .1
        .contains("below active base fee"));
    assert!(engine
        .precheck_tx_cheap(&make_tx(sender.public_key(), 3, MAX_BASE_FEE_MOTES + 1))
        .unwrap_err()
        .1
        .contains("exceeds maximum"));
    assert!(engine
        .precheck_tx_cheap(&make_tx(sender.public_key(), 2, DEFAULT_FEE_MOTES))
        .unwrap_err()
        .1
        .contains("stale transparent nonce"));
    assert!(engine
        .precheck_tx_cheap(&make_tx(recv.public_key(), 0, DEFAULT_FEE_MOTES))
        .unwrap_err()
        .1
        .contains("unknown transparent sender"));
    assert!(engine
        .precheck_tx_cheap(&make_tx(sender.public_key(), 3, DEFAULT_FEE_MOTES))
        .is_ok());

    // Verify invalid-crypto penalty accelerates per-IP tx verification 429 throttling on POST /api/tx.
    let shared = Arc::new(RwLock::new(engine));
    let outputs = vec![TransparentOutput {
        to_pubkey: recv.public_key(),
        amount_motes: 1_000,
        memo_tag: None,
    }];
    let binding =
        compute_transparent_tx_binding(&sender.public_key(), 3, &outputs, DEFAULT_FEE_MOTES);
    let (sig_r, mut sig_s) = sender.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &binding);
    sig_s[0] ^= 0x01; // corrupt signature so cheap prefilter passes and crypto verification fails
    let bad_crypto_tx = VeyTx::Transparent {
        from_pubkey: sender.public_key(),
        nonce: 3,
        outputs,
        fee_motes: DEFAULT_FEE_MOTES,
        sig_r,
        sig_s,
    };
    let body = serde_json::to_vec(&bad_crypto_tx).expect("encode bad tx");
    let cost_per_invalid = 1 + crate::TX_VERIFY_INVALID_PENALTY;
    let max_attempts = crate::TX_VERIFY_MAX_UNITS / cost_per_invalid;
    let mut hit_429 = false;
    let peer_a: std::net::SocketAddr = "203.0.113.77:51001".parse().unwrap();
    let peer_b: std::net::SocketAddr = "203.0.113.78:51002".parse().unwrap();
    for _ in 0..=max_attempts + 1 {
        let req = crate::http::HttpRequest {
            method: String::from("POST"),
            path: String::from("/api/tx"),
            query: String::new(),
            headers: vec![(
                String::from("content-type"),
                String::from("application/json"),
            )],
            body: body.clone(),
            peer_addr: Some(peer_a),
        };
        let reply = crate::rpc::dispatch_post_rpc(&req, &shared);
        if reply.status_line.starts_with("429 ") {
            hit_429 = true;
            break;
        }
        assert!(reply.status_line.starts_with("400 "));
    }
    assert!(
        hit_429,
        "repeated invalid-crypto /api/tx requests must trigger 429 budget throttle"
    );

    // Distinct IP remains unthrottled.
    let other_req = crate::http::HttpRequest {
        method: String::from("POST"),
        path: String::from("/api/tx"),
        query: String::new(),
        headers: vec![(
            String::from("content-type"),
            String::from("application/json"),
        )],
        body,
        peer_addr: Some(peer_b),
    };
    let other_reply = crate::rpc::dispatch_post_rpc(&other_req, &shared);
    assert!(other_reply.status_line.starts_with("400 "));
}

#[test]
fn rollover_epoch_rotates_committee_from_dynamic_validator_bonds_and_excludes_unbonding() {
    use veylith_crypto::{DeterministicRng, TransparentKeypair, TrapdoorValidatorKey};
    use veylith_ledger::{TransparentAccount, MIN_VALIDATOR_SELF_BOND_MOTES};

    let mut rng = DeterministicRng::from_seed(9931);
    let vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let cfg = NodeConfig {
        seed: 9931,
        mode: NodeMode::Demo,
        enable_faucet: false,
        faucet_cooldown_secs: 60,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(8),
    };
    let mut engine = NodeEngine::new_with_store(cfg, None, vals.clone()).expect("boot node");
    let epoch1 = engine.epoch;

    // Register dynamic ValidatorBondRecords for all 4 validators, then start unbonding validator 3.
    let mut op_ids = Vec::with_capacity(4);
    for (i, v) in vals.iter().enumerate() {
        let op = TransparentKeypair::generate(&mut rng);
        let bond_motes = MIN_VALIDATOR_SELF_BOND_MOTES + (i as u64) * 1_000_000_000;
        engine.ledger.transparent_accounts.insert(
            op.public_key(),
            TransparentAccount {
                balance_motes: bond_motes,
                nonce: 0,
            },
        );
        engine
            .ledger
            .register_validator_bond(op.public_key(), v.burn_commitment, bond_motes)
            .expect("register validator bond");
        op_ids.push(op.public_key());
    }
    engine
        .ledger
        .request_validator_unbond(op_ids[3], epoch1)
        .expect("begin unbonding for validator 3");

    // Advance through epoch 1 to trigger epoch rollover.
    while engine.epoch == epoch1 {
        engine.advance_round(&[]).expect("advance round");
    }
    assert_eq!(engine.epoch, epoch1 + 1);
    assert_eq!(engine.dag.committee.len(), 3);
    assert!(!engine.dag.committee.contains_key(&vals[3].burn_commitment));
    for v in &vals[0..3] {
        assert!(engine.dag.committee.contains_key(&v.burn_commitment));
    }
    // Verify epoch 2 stake records carry the dynamic bond amounts.
    let expected_v2_bond = MIN_VALIDATOR_SELF_BOND_MOTES + 2 * 1_000_000_000;
    assert!(engine.ledger.stakes.iter().any(|s| {
        s.epoch == epoch1 + 1
            && s.burn_commitment == vals[2].burn_commitment
            && s.staked_motes == expected_v2_bond
    }));
}

#[test]
fn pass5_checkpoint_rejects_inflated_next_round_and_ws_fragment_tightens_limit_and_byzantine_att_cap(
) {
    use veylith_net::P2pCheckpointAttestation;

    // 1. C1: Inflating unauthenticated summary.next_round past verified DAG frontier must be rejected.
    let mut producer = NodeEngine::new_with_config(
        NodeConfig {
            seed: 9501,
            mode: NodeMode::Demo,
            epoch_rounds: Some(16),
            ..NodeConfig::default()
        },
        None,
    )
    .expect("boot producer");
    producer.advance_round(&[]).expect("r0");
    producer.advance_round(&[]).expect("r1");
    let mut tampered = producer.export_checkpoint_bundle().expect("export bundle");
    tampered.summary.next_round = 16;
    tampered.bundle_digest = NodeEngine::compute_checkpoint_bundle_digest(
        tampered.version,
        &tampered.summary,
        &tampered.snapshot,
        &tampered.dag_headers,
    )
    .expect("recompute bundle digest");
    let mut consumer = NodeEngine::new_with_config(
        NodeConfig {
            seed: 9501,
            mode: NodeMode::Demo,
            epoch_rounds: Some(16),
            ..NodeConfig::default()
        },
        None,
    )
    .expect("boot consumer");
    let err = consumer
        .import_verified_checkpoint(tampered.clone())
        .expect_err("unsigned inflated next_round must fail signature check");
    assert!(
        err.contains("invalid validator Schnorr attestation"),
        "expected Schnorr rejection for unsigned next_round tamper, got: {err}"
    );
    // Even if a malicious quorum signs inflated summary.next_round = 16 without matching DAG headers,
    // import must still reject the frontier mismatch.
    let mut rng_re = DeterministicRng::from_seed(9509);
    let sd_tampered = NodeEngine::compute_checkpoint_state_digest(
        tampered.version,
        &tampered.summary,
        &tampered.snapshot,
    )
    .expect("state digest");
    let sd_tampered_payload = veylith_crypto::checkpoint_attestation_sign_payload(
        tampered.summary.epoch,
        tampered.summary.next_round,
        &sd_tampered,
    );
    tampered.attestations = producer
        .validators
        .iter()
        .map(|v| {
            let (r, s) = v.sign_checkpoint(&mut rng_re, &sd_tampered_payload);
            CheckpointAttestation {
                validator_burn_commitment: v.burn_commitment,
                sig_r: r,
                sig_s: s,
                pq_sig: None,
            }
        })
        .collect();
    let err2 = consumer
        .import_verified_checkpoint(tampered)
        .expect_err("quorum-signed inflated next_round must still be rejected");
    assert!(
        err2.contains("mismatches verified DAG frontier"),
        "got: {err2}"
    );

    // 2. H4: A single Byzantine validator flooding distinct checkpoint digests cannot evict honest quorum digests.
    let (honest_atts, _) = producer
        .collect_local_checkpoint_attestations()
        .expect("local attestations");
    let local_digest = honest_atts[0].bundle_digest;
    producer.ingest_remote_checkpoint_attestations(honest_atts.clone());
    let mut rng = DeterministicRng::from_seed(9502);
    let byz = producer.validators[0].clone();
    let mut spam = Vec::new();
    for i in 0..40u64 {
        let d = veylith_crypto::hash32(b"byz.spam.ckpt", &[&i.to_le_bytes()]);
        let spam_payload = veylith_crypto::checkpoint_attestation_sign_payload(
            producer.epoch,
            producer.next_round,
            &d,
        );
        let (r, s) = byz.sign_checkpoint(&mut rng, &spam_payload);
        spam.push(P2pCheckpointAttestation {
            epoch: producer.epoch,
            next_round: producer.next_round,
            bundle_digest: d,
            validator_burn_commitment: byz.burn_commitment,
            sig_r: r,
            sig_s: s,
            pq_sig: None,
        });
    }
    let accepted = producer.ingest_remote_checkpoint_attestations(spam);
    assert!(
        accepted <= 4,
        "per-signer digest cap must bound Byzantine spam to <= 4, got {accepted}"
    );
    let exported = producer.export_checkpoint_bundle().expect("export intact");
    assert_eq!(
        exported.attestations.len(),
        4,
        "honest attestations for {local_digest:?} must survive Byzantine spam"
    );

    // 3. M1: After OP_BINARY parses an /api/health envelope (16 KiB route limit), a subsequent OP_CONT
    // declaring 128 KiB must be rejected at the frame header before reading payload bytes.
    let path = b"/api/health";
    let mut env_prefix = Vec::new();
    env_prefix.push(0u8); // GET
    env_prefix.extend_from_slice(&(path.len() as u16).to_be_bytes());
    env_prefix.extend_from_slice(path);
    env_prefix.push(0u8); // JSON
    env_prefix.extend_from_slice(&0u32.to_be_bytes());
    let mut wire = Vec::new();
    // Fragment 1: FIN=0, OP_BINARY, carries complete envelope header for /api/health.
    wire.push(http::ws::OP_BINARY);
    wire.push(env_prefix.len() as u8);
    wire.extend_from_slice(&env_prefix);
    // Fragment 2: FIN=1, OP_CONT, declares 128 KiB payload (with 0 payload bytes attached!).
    wire.push(0x80 | http::ws::OP_CONT);
    wire.push(127);
    wire.extend_from_slice(&(128u64 * 1024).to_be_bytes());
    let mut cur = std::io::Cursor::new(wire);
    let ws_err = http::ws::read_ws_frame_with_route_limit(
        &mut cur,
        MAX_HTTP_BODY_BYTES,
        false,
        rpc::node_route_max_body_bytes,
        std::time::Instant::now() + http::WS_IDLE_TIMEOUT,
    )
    .expect_err("oversized continuation after route header must reject immediately");
    assert!(
        ws_err.contains("exceeds limit"),
        "expected tightened route limit rejection before EOF, got: {ws_err}"
    );
}

#[test]
fn checkpoint_blocks_single_validator_quorum_bypass_frontier_skip_and_ws_non_binary() {
    use veylith_consensus::{empty_batch_root, DagHeader};
    use veylith_crypto::DeterministicRng;

    let cfg = NodeConfig {
        seed: 9601,
        mode: NodeMode::Demo,
        epoch_rounds: Some(16),
        ..NodeConfig::default()
    };
    let mut producer = NodeEngine::new_with_config(cfg.clone(), None).expect("bootstrap producer");
    let mut consumer = NodeEngine::new_with_config(cfg, None).expect("bootstrap consumer");

    // Advance 3 rounds so producer has a valid multi-round checkpoint.
    for _ in 0..3 {
        let _ = producer.advance_round(&[]).expect("advance round");
    }
    let valid_bundle = producer.export_checkpoint_bundle().expect("export valid");

    // 1. CRITICAL: Single Byzantine validator strips other 3 validators from snapshot.stakes and signs alone.
    let mut forged = valid_bundle.clone();
    let byz = producer.validators[0].clone();
    forged
        .snapshot
        .stakes
        .retain(|s| s.burn_commitment == byz.burn_commitment);
    forged.dag_headers.clear();
    forged.summary.next_round = consumer.next_round + 1;
    forged.summary.executed_anchor_count = 0;
    forged.summary.executed_headers_root =
        NodeEngine::compute_executed_headers_root(&std::collections::HashSet::new());
    forged.bundle_digest = NodeEngine::compute_checkpoint_bundle_digest(
        forged.version,
        &forged.summary,
        &forged.snapshot,
        &forged.dag_headers,
    )
    .expect("recompute forged bundle digest");
    let mut rng = DeterministicRng::from_seed(9601);
    let forged_state_digest = NodeEngine::compute_checkpoint_state_digest(
        forged.version,
        &forged.summary,
        &forged.snapshot,
    )
    .expect("recompute forged state digest");
    let forged_sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(
        forged.summary.epoch,
        forged.summary.next_round,
        &forged_state_digest,
    );
    let (r, s) = byz.sign_checkpoint(&mut rng, &forged_sign_payload);
    forged.attestations = vec![CheckpointAttestation {
        validator_burn_commitment: byz.burn_commitment,
        sig_r: r,
        sig_s: s,
        pq_sig: None,
    }];
    let err = consumer
        .import_verified_checkpoint(forged)
        .expect_err("single-validator committee shrinkage bypass MUST be rejected");
    assert!(
        err.contains("same-epoch checkpoint committee mismatches")
            || err.contains("trusted local committee"),
        "unexpected error: {err}"
    );

    // 2. HIGH: Injecting a single uncertified frontier header at round `next_round` must not advance next_round.
    let mut frontier_bundle = valid_bundle.clone();
    let frontier_r = frontier_bundle.summary.next_round;
    let prev_parents: Vec<[u8; 32]> = frontier_bundle
        .dag_headers
        .iter()
        .filter(|h| h.round == frontier_r - 1)
        .map(DagHeader::digest)
        .collect();
    let br = empty_batch_root(producer.epoch, frontier_r);
    let d_frontier = DagHeader::compute_digest(
        veylith_consensus::DAG_HEADER_SUITE_V1_TRAPDOOR,
        producer.epoch,
        frontier_r,
        &byz.burn_commitment,
        &prev_parents,
        &br,
    );
    let sched0 = byz
        .prepare_epoch(producer.epoch, producer.epoch_rounds)
        .expect("sched0");
    let sig_f = byz
        .sign_round_header(&sched0, frontier_r, d_frontier)
        .expect("sign frontier");
    let uncertified_hdr = DagHeader::new(
        producer.epoch,
        frontier_r,
        byz.burn_commitment,
        prev_parents,
        br,
        sig_f,
    );
    frontier_bundle.dag_headers.push(uncertified_hdr);
    frontier_bundle.bundle_digest = NodeEngine::compute_checkpoint_bundle_digest(
        frontier_bundle.version,
        &frontier_bundle.summary,
        &frontier_bundle.snapshot,
        &frontier_bundle.dag_headers,
    )
    .expect("recompute frontier bundle digest");
    consumer
        .import_verified_checkpoint(frontier_bundle)
        .expect("valid quorum frontier import succeeds");
    assert_eq!(
        consumer.next_round, frontier_r,
        "uncertified single frontier header at round {frontier_r} must not advance next_round"
    );

    // 3. LOW: Non-binary WebSocket data frame (OP_TEXT) on RPC WS route must reject before reading payload.
    let mut text_wire = Vec::new();
    text_wire.push(0x80 | http::ws::OP_TEXT);
    text_wire.push(127);
    text_wire.extend_from_slice(&(1024u64 * 1024).to_be_bytes());
    let mut text_cur = std::io::Cursor::new(text_wire);
    let text_err = http::ws::read_ws_frame_with_route_limit(
        &mut text_cur,
        MAX_HTTP_BODY_BYTES,
        false,
        rpc::node_route_max_body_bytes,
        std::time::Instant::now() + http::WS_IDLE_TIMEOUT,
    )
    .expect_err("OP_TEXT on RPC WS must fail immediately before reading payload");
    assert!(
        text_err.contains("binary frames"),
        "expected binary-frame rejection, got: {text_err}"
    );
}

#[test]
fn pass7_rollover_gating_next_epoch_author_cap_and_checkpoint_replay_guard() {
    use veylith_consensus::{empty_batch_root, DagHeader};
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9701);
    let vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();

    // 1. Multi-operator node must NOT roll over after proposing final round without final-round quorum,
    // and MUST auto-rollover once final-round quorum arrives via apply_remote_headers.
    let mut nodes: Vec<NodeEngine> = (0..4)
        .map(|slot| {
            let cfg = NodeConfig {
                seed: 9702,
                mode: NodeMode::Testnet,
                enable_faucet: false,
                faucet_cooldown_secs: 60,
                max_faucet_vylt: 100,
                validator_slots: Some(vec![slot]),
                epoch_rounds: Some(8),
            };
            NodeEngine::new_with_store(cfg, None, vals.clone()).expect("boot slot node")
        })
        .collect();

    // Exchange bootstrap round-0 headers and advance all 4 nodes to round 6.
    let mut r0_hdrs = Vec::new();
    for node in &nodes {
        r0_hdrs.extend(node.dag.all_headers().cloned());
    }
    for node in &mut nodes {
        let _ = node.apply_remote_headers(r0_hdrs.clone());
    }
    for round in 1..7u64 {
        let mut round_hdrs = Vec::new();
        for node in &mut nodes {
            if node.next_round == round {
                let (r, hdrs) = node.advance_round_collect_headers(&[]).expect("advance");
                assert_eq!(r, round);
                round_hdrs.extend(hdrs);
            }
        }
        // Only deliver headers up to `round` without letting nodes auto-propose round 7 yet.
        for node in &mut nodes {
            for h in &round_hdrs {
                if h.round == round {
                    let _ = node.dag.insert_header(h.clone());
                }
            }
        }
    }
    // Node 0 proposes final round 7 alone -> next_round reaches 8 == epoch_rounds, but only 1 header at round 7.
    let (r7, n0_r7) = nodes[0].advance_round_collect_headers(&[]).expect("n0 r7");
    assert_eq!(r7, 7);
    assert_eq!(nodes[0].epoch, 1);
    assert_eq!(nodes[0].next_round, 8);
    // Attempting to advance again MUST refuse premature rollover without final-round quorum.
    let err = nodes[0]
        .advance_round_collect_headers(&[])
        .expect_err("must not prematurely roll over without final-round quorum");
    assert!(
        err.contains("final-round quorum"),
        "unexpected rollover gate error: {err}"
    );
    assert_eq!(nodes[0].epoch, 1);

    // 2. Per-author cap in pending_next_epoch_headers: Byzantine author 0 flooding 100 epoch-2 headers
    // cannot evict honest author 1's buffered epoch-2 header.
    let sched_byz = vals[0].prepare_epoch(2, 8).expect("byz ep2");
    let sched_hon = vals[1].prepare_epoch(2, 8).expect("hon ep2");
    let hon_br = empty_batch_root(2, 0);
    let hon_d = DagHeader::compute_digest(
        veylith_consensus::DAG_HEADER_SUITE_V1_TRAPDOOR,
        2,
        0,
        &vals[1].burn_commitment,
        &[],
        &hon_br,
    );
    let hon_sig = vals[1]
        .sign_round_header(&sched_hon, 0, hon_d)
        .expect("hon sig");
    let hon_ep2 = DagHeader::new(2, 0, vals[1].burn_commitment, vec![], hon_br, hon_sig);
    let _ = nodes[0].apply_remote_headers(vec![hon_ep2.clone()]);
    let mut byz_flood = Vec::new();
    for i in 0..80u64 {
        let br = veylith_crypto::hash32(b"byz.ep2.flood", &[&i.to_le_bytes()]);
        let d = DagHeader::compute_digest(
            veylith_consensus::DAG_HEADER_SUITE_V1_TRAPDOOR,
            2,
            0,
            &vals[0].burn_commitment,
            &[],
            &br,
        );
        let sig = vals[0]
            .sign_round_header(&sched_byz, 0, d)
            .expect("byz sig");
        byz_flood.push(DagHeader::new(
            2,
            0,
            vals[0].burn_commitment,
            vec![],
            br,
            sig,
        ));
    }
    let _ = nodes[0].apply_remote_headers(byz_flood);
    let byz_count = nodes[0]
        .pending_next_epoch_headers
        .iter()
        .filter(|h| h.author_burn_commitment == vals[0].burn_commitment)
        .count();
    assert!(
        byz_count <= 32,
        "per-author cap must hold Byzantine pending_next_epoch_headers <= 32, got {byz_count}"
    );
    assert!(
        nodes[0]
            .pending_next_epoch_headers
            .iter()
            .any(|h| h.digest() == hon_ep2.digest()),
        "honest validator epoch-2 header must survive Byzantine flood"
    );

    // Deliver round 7 headers from nodes 1 and 2 -> reaches quorum at final round -> auto-rollover to epoch 2!
    let (_, n1_r7) = nodes[1].advance_round_collect_headers(&[]).expect("n1 r7");
    let (_, n2_r7) = nodes[2].advance_round_collect_headers(&[]).expect("n2 r7");
    let mut quorum_r7 = Vec::new();
    quorum_r7.extend(n0_r7);
    quorum_r7.extend(n1_r7);
    quorum_r7.extend(n2_r7);
    let _ = nodes[0].apply_remote_headers(quorum_r7);
    assert_eq!(
        nodes[0].epoch, 2,
        "node 0 must auto-rollover to epoch 2 once final-round quorum arrives"
    );

    // 3. Equal-round checkpoint replay must be rejected.
    let cfg_demo = NodeConfig {
        seed: 9703,
        mode: NodeMode::Demo,
        epoch_rounds: Some(16),
        ..NodeConfig::default()
    };
    let mut prod = NodeEngine::new_with_config(cfg_demo.clone(), None).expect("prod");
    let mut cons = NodeEngine::new_with_config(cfg_demo, None).expect("cons");
    prod.advance_round(&[]).expect("r");
    let bundle = prod.export_checkpoint_bundle().expect("export");
    cons.import_verified_checkpoint(bundle.clone())
        .expect("first forward import succeeds");
    let replay_err = cons
        .import_verified_checkpoint(bundle)
        .expect_err("equal-round checkpoint replay must be rejected");
    assert!(
        replay_err.contains("precedes local"),
        "expected equal-round replay rejection, got: {replay_err}"
    );
}

#[test]
fn pass8_epoch_sealing_prevents_final_wave_fork_and_blocks_checkpoint_rollback_and_faucet_overlap()
{
    use veylith_crypto::{encode_hex, DeterministicRng, StealthKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9801);
    let vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();

    // 1. Multi-operator epoch_rounds = 16 (n=4, f=1 => seal_min_round = 9, waves 9 and 12).
    // Node A and Node B both execute sealing anchor round 9. At final wave 12, Node B receives
    // all 4 round-14 headers (committing wave 12 in its DAG) while Node A only receives 3
    // round-14 headers (2 certifiers + 1 non-certifier -> wave 12 NOT committed in Node A's DAG).
    // Both nodes MUST stop executing at sealing anchor round 9 and roll over to epoch 2 with
    // identical ledger root, executed_headers, rewards, and committee.
    let mut nodes: Vec<NodeEngine> = (0..4)
        .map(|slot| {
            let cfg = NodeConfig {
                seed: 9802,
                mode: NodeMode::Testnet,
                enable_faucet: false,
                faucet_cooldown_secs: 60,
                max_faucet_vylt: 100,
                validator_slots: Some(vec![slot]),
                epoch_rounds: Some(16),
            };
            NodeEngine::new_with_store(cfg, None, vals.clone()).expect("boot slot node")
        })
        .collect();
    assert_eq!(nodes[0].epoch_seal_min_round(), 9);

    let mut r0_hdrs = Vec::new();
    for node in &nodes {
        r0_hdrs.extend(node.dag.all_headers().cloned());
    }
    for node in &mut nodes {
        let _ = node.apply_remote_headers(r0_hdrs.clone());
    }
    // Advance all 4 nodes through round 11 (wave 9 commits at round 11 and seals epoch).
    for round in 1..=11u64 {
        let mut round_hdrs = Vec::new();
        for node in &mut nodes {
            if node.next_round == round {
                let (r, hdrs) = node.advance_round_collect_headers(&[]).expect("advance");
                assert_eq!(r, round);
                round_hdrs.extend(hdrs);
            }
        }
        for node in &mut nodes {
            for h in &round_hdrs {
                if h.round == round {
                    let _ = node.dag.insert_header(h.clone());
                }
            }
            let _ = node.execute_committed_anchors();
        }
    }
    assert!(nodes[0].executed_anchor_rounds.contains(&9));
    assert!(nodes[1].executed_anchor_rounds.contains(&9));

    // Construct the exact final-wave (round 12) disagreement scenario:
    // - Pick a non-leader validator `non_voter_idx` to NOT receive wave-12 leader's header at round 12
    //   and to receive only 2 voters + its own non-voter at round 13, so its round-14 header is NOT
    //   a certifier of A_12, while the other 3 validators ARE certifiers of A_12.
    let leader12_burn = nodes[0].dag.round_leader(12).expect("leader 12");
    let leader12_idx = vals
        .iter()
        .position(|v| v.burn_commitment == leader12_burn)
        .expect("leader12 idx");
    let non_voter_idx = (leader12_idx + 3) % 4;
    let voters: Vec<usize> = (0..4).filter(|&i| i != non_voter_idx).collect();
    let withheld_cert_idx = voters[2];
    let kept_certs = [voters[0], voters[1]];

    // Round 12: all 4 propose. `non_voter_idx` omits `leader12_idx` (receives the other 3).
    let mut r12_hdrs = Vec::new();
    for node in &mut nodes {
        let (r, hdrs) = node.advance_round_collect_headers(&[]).expect("r12");
        assert_eq!(r, 12);
        r12_hdrs.push(hdrs[0].clone());
    }
    for (idx, node) in nodes.iter_mut().enumerate() {
        for (h_idx, h) in r12_hdrs.iter().enumerate() {
            if idx == non_voter_idx && h_idx == leader12_idx {
                continue;
            }
            let _ = node.dag.insert_header(h.clone());
        }
    }

    // Round 13: `voters` vote for A_12; `non_voter_idx` cites 3 non-leader headers (not a voter).
    // Deliver only `{kept_certs[0], kept_certs[1], non_voter_idx}` to `non_voter_idx` so its
    // round-14 header cites only 2 voters (not a certifier).
    let mut r13_hdrs = Vec::new();
    for node in &mut nodes {
        let (r, hdrs) = node.advance_round_collect_headers(&[]).expect("r13");
        assert_eq!(r, 13);
        r13_hdrs.push(hdrs[0].clone());
    }
    // Deliver `r12[leader12_idx]` to `non_voter_idx` AFTER round-13 proposal so it can accept
    // `r13[kept_certs[0]]` and `r13[kept_certs[1]]` (which cite `A_12`), while omitting `withheld_cert_idx`
    // so `r14[non_voter_idx]` cites only 2 voters (NOT a certifier of `A_12`).
    let _ = nodes[non_voter_idx]
        .dag
        .insert_header(r12_hdrs[leader12_idx].clone());
    for (idx, node) in nodes.iter_mut().enumerate() {
        for (h_idx, h) in r13_hdrs.iter().enumerate() {
            if idx == non_voter_idx && h_idx == withheld_cert_idx {
                continue;
            }
            let _ = node.dag.insert_header(h.clone());
        }
    }

    // Round 14: `voters` produce 3 certifiers; `non_voter_idx` produces a valid non-certifier.
    // Deliver `{kept_certs[0], kept_certs[1], non_voter_idx}` (omitting `withheld_cert_idx`)
    // before round 15 so round-15 quorum headers do NOT cite `r14[withheld_cert_idx]`.
    let mut r14_hdrs = Vec::new();
    for node in &mut nodes {
        let (r, hdrs) = node.advance_round_collect_headers(&[]).expect("r14");
        assert_eq!(r, 14);
        r14_hdrs.push(hdrs[0].clone());
    }
    let _ = nodes[non_voter_idx]
        .dag
        .insert_header(r13_hdrs[withheld_cert_idx].clone());
    let node_a = kept_certs[0];
    let node_b = kept_certs[1];
    let r15_participants = [node_a, node_b, non_voter_idx];
    for &n_idx in &r15_participants {
        for &h_idx in &r15_participants {
            let _ = nodes[n_idx].dag.insert_header(r14_hdrs[h_idx].clone());
        }
    }

    // Round 15 (final round): participants propose citing `{r14[node_a], r14[node_b], r14[non_voter]}`.
    let mut r15_quorum = Vec::new();
    for &n_idx in &r15_participants {
        let (r, hdrs) = nodes[n_idx]
            .advance_round_collect_headers(&[])
            .expect("r15");
        assert_eq!(r, 15);
        r15_quorum.extend(hdrs);
    }

    // Deliver the 3rd certifier `r14[withheld_cert_idx]` ONLY to Node B, causing Node B's DAG to
    // commit final wave 12 while Node A's DAG has only 2 certifiers and does NOT commit wave 12.
    let _ = nodes[node_b]
        .dag
        .insert_header(r14_hdrs[withheld_cert_idx].clone());
    let _ = nodes[node_a].execute_committed_anchors();
    let _ = nodes[node_b].execute_committed_anchors();
    assert!(nodes[node_b].dag.committed_rounds.contains(&12));
    assert!(!nodes[node_a].dag.committed_rounds.contains(&12));
    assert!(!nodes[node_a].executed_anchor_rounds.contains(&12));
    assert!(!nodes[node_b].executed_anchor_rounds.contains(&12));

    // Deliver round-15 quorum -> BOTH Node A and Node B roll over to epoch 2 with IDENTICAL state!
    let _ = nodes[node_a].apply_remote_headers(r15_quorum.clone());
    let _ = nodes[node_b].apply_remote_headers(r15_quorum);
    assert_eq!(nodes[node_a].epoch, 2);
    assert_eq!(nodes[node_b].epoch, 2);
    assert_eq!(
        nodes[node_a].ledger.accumulator.root(),
        nodes[node_b].ledger.accumulator.root()
    );
    assert_eq!(
        nodes[node_a].ledger.validator_rewards_motes,
        nodes[node_b].ledger.validator_rewards_motes
    );
    assert_eq!(
        nodes[node_a].ledger.fee_market.base_fee_motes,
        nodes[node_b].ledger.fee_market.base_fee_motes
    );

    // 2. Same-epoch checkpoint with strict next_round < local.next_round must be rejected even if
    // executed_anchor_count is higher (prevents rollback behind anti-equivocation WAL).
    let cfg_demo = NodeConfig {
        seed: 9803,
        mode: NodeMode::Demo,
        epoch_rounds: Some(16),
        ..NodeConfig::default()
    };
    let mut older_more_anchors = NodeEngine::new_with_config(cfg_demo.clone(), None).unwrap();
    let mut newer_local = NodeEngine::new_with_config(cfg_demo, None).unwrap();
    for _ in 0..4 {
        older_more_anchors.advance_round(&[]).unwrap();
    }
    for _ in 0..6 {
        newer_local.advance_round(&[]).unwrap();
    }
    // Simulate newer_local having fewer executed anchors (e.g. missing manifest) while at higher next_round.
    newer_local.executed_anchor_count = 0;
    let older_bundle = older_more_anchors.export_checkpoint_bundle().unwrap();
    assert!(older_bundle.summary.next_round < newer_local.next_round);
    assert!(older_bundle.summary.executed_anchor_count > newer_local.executed_anchor_count);
    let rollback_err = newer_local
        .import_verified_checkpoint(older_bundle)
        .expect_err("strict next_round rollback in same epoch must be rejected");
    assert!(rollback_err.contains("precedes local"));

    // 3. Faucet per-IP in-flight reservation (429) and Testnet pending-finality rejection (503).
    let mut faucet_node = NodeEngine::new_with_config(
        NodeConfig {
            seed: 9804,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 60,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![0]),
            epoch_rounds: Some(16),
        },
        None,
    )
    .unwrap();
    let user = StealthKeypair::generate(&mut rng);
    let addr = format!(
        "{}:{}",
        encode_hex(&user.address().view_pk),
        encode_hex(&user.address().spend_pk)
    );
    let job1 = faucet_node
        .prepare_faucet_shield("198.51.100.10", &addr, 10)
        .expect("first faucet prepare succeeds");
    // Same IP concurrent prepare -> 429 before Bulletproof proving.
    let dup_ip = faucet_node
        .prepare_faucet_shield("198.51.100.10", &addr, 10)
        .err()
        .expect("same-IP concurrent faucet must fail");
    assert_eq!(dup_ip.0, "429 Too Many Requests");
    // Different IP while Testnet nonce is in flight -> 503 before Bulletproof proving.
    let diff_ip = faucet_node
        .prepare_faucet_shield("198.51.100.11", &addr, 10)
        .err()
        .expect("overlapping testnet faucet nonce must fail with 503");
    assert_eq!(diff_ip.0, "503 Service Unavailable");
    faucet_node.abort_faucet_shield(&job1);

    // 4. POST /api/onion rejects application/json with 415 Unsupported Media Type.
    let json_onion_req = http::HttpRequest {
        method: String::from("POST"),
        path: String::from("/api/onion"),
        query: String::new(),
        headers: vec![
            (String::from("host"), String::from("127.0.0.1:8080")),
            (
                String::from("content-type"),
                String::from("application/json"),
            ),
        ],
        body: b"[]".to_vec(),
        peer_addr: None,
    };
    let err = http::validate_post_security(&json_onion_req)
        .expect_err("JSON POST /api/onion must return 415");
    assert_eq!(err.0, "415 Unsupported Media Type");

    // 5. Bounded JSON deserializers reject oversized crypto/prover vectors.
    let z32 = [0u8; 32];
    let over_memo = serde_json::json!({
        "ciphertext": vec![0u8; veylith_crypto::MEMO_PLAINTEXT_LEN + 1],
        "tag": z32,
    });
    assert!(serde_json::from_value::<veylith_crypto::EncryptedMemo>(over_memo).is_err());
    let over_merkle = serde_json::json!({
        "leaf_index": 0,
        "siblings": vec![(z32, false); veylith_crypto::MAX_MERKLE_PROOF_DEPTH + 1],
    });
    assert!(serde_json::from_value::<veylith_crypto::MerkleProof>(over_merkle).is_err());
    let over_ring = serde_json::json!({
        "m": 6,
        "a_commit": z32,
        "b_commit": z32,
        "c_commit": z32,
        "d_commit": z32,
        "x_commits": vec![z32; (veylith_crypto::triptych::MAX_RING_LOG2 as usize) + 1],
        "y_commits": [],
        "z_commits": [],
        "f_scalars": [],
        "z1": z32,
        "z2": z32,
        "z_a": z32,
        "z_b": z32,
    });
    assert!(serde_json::from_value::<veylith_crypto::RingSpendProof>(over_ring).is_err());
}

#[test]
fn pq_only_mode_warmup_redb_restart_rollover_equivocation_and_checkpoint_sync() {
    use veylith_consensus::DAG_HEADER_SUITE_V2_MLDSA;
    use veylith_crypto::{is_pq_id, DeterministicRng, MlDsa65Keypair, TrapdoorValidatorKey};
    use veylith_storage::RedbLedgerStore;

    let tmp_dir = std::env::temp_dir().join(format!(
        "veylith_pq_node_lifecycle_{}_{}",
        std::process::id(),
        veylith_net::current_unix_secs()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");

    let cfg = NodeConfig {
        seed: 77_001,
        mode: NodeMode::Demo,
        epoch_rounds: Some(8),
        ..NodeConfig::default()
    };
    let mut rng = DeterministicRng::from_seed(cfg.seed);
    let classical: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<MlDsa65Keypair> =
        load_or_generate_pq_validator_keys(Some(&tmp_dir)).expect("generate CSPRNG PQ keys");
    let pq_vals_reloaded =
        load_or_generate_pq_validator_keys(Some(&tmp_dir)).expect("reload persisted PQ keys");
    assert_eq!(pq_vals.len(), 4);
    for (a, b) in pq_vals.iter().zip(pq_vals_reloaded.iter()) {
        assert_eq!(a.validator_id(), b.validator_id());
    }

    // 1. Fresh PQ-only genesis warms up strictly with ML-DSA-65 suite-2 headers.
    let store: Arc<dyn veylith_storage::LedgerStore> =
        Arc::new(RedbLedgerStore::open(&tmp_dir).expect("open redb"));
    let producer = NodeEngine::new_with_store_and_faucet_pq(
        cfg.clone(),
        Some(Arc::clone(&store)),
        classical.clone(),
        pq_vals.clone(),
        None,
        None,
        true,
    )
    .expect("boot PQ producer");
    assert!(producer.ledger.pq_only_mode);
    assert!(producer.dag.pq_only_mode);
    assert!(producer.dag.committee.keys().all(is_pq_id));
    assert!(!producer.dag.headers.is_empty());
    assert!(producer
        .dag
        .all_headers()
        .all(|h| h.crypto_suite == DAG_HEADER_SUITE_V2_MLDSA && h.pq_sig.is_some()));

    // 2. Crash/restart reload from Redb rejects --legacy-v1 (flag=false) and preserves PQ state with flag=true.
    drop(producer);
    let legacy_err = NodeEngine::new_with_store_and_faucet_pq(
        cfg.clone(),
        Some(Arc::clone(&store)),
        classical.clone(),
        pq_vals_reloaded.clone(),
        None,
        None,
        false,
    )
    .err()
    .expect("reloading persisted PQ DB with legacy flag=false must be rejected");
    assert!(
        legacy_err.contains("irreversibly in pq_only_mode"),
        "got: {legacy_err}"
    );
    let mut restarted = NodeEngine::new_with_store_and_faucet_pq(
        cfg.clone(),
        Some(Arc::clone(&store)),
        classical.clone(),
        pq_vals_reloaded.clone(),
        None,
        None,
        true,
    )
    .expect("reload PQ producer from redb");
    assert!(restarted.ledger.pq_only_mode);
    assert!(restarted.dag.pq_only_mode);
    assert!(restarted.dag.committee.keys().all(is_pq_id));

    // 3. Boot consumer at round 3, advance producer to round 6, test PQ checkpoint sync + downgrade rejection.
    let mut consumer = NodeEngine::new_with_store_and_faucet_pq(
        cfg.clone(),
        None,
        classical.clone(),
        pq_vals.clone(),
        None,
        None,
        true,
    )
    .expect("boot PQ consumer");
    for _ in 0..3 {
        restarted.advance_round(&[]).expect("advance PQ round");
    }
    let bundle = restarted
        .export_checkpoint_bundle()
        .expect("export PQ checkpoint bundle");
    assert_eq!(bundle.attestations.len(), 4);
    assert!(bundle.attestations.iter().all(|a| a.pq_sig.is_some()));

    // Attempted downgrade of pq_only_mode in checkpoint must be rejected.
    let mut downgrade = bundle.clone();
    downgrade.snapshot.pq_only_mode = false;
    downgrade.bundle_digest = NodeEngine::compute_checkpoint_bundle_digest(
        downgrade.version,
        &downgrade.summary,
        &downgrade.snapshot,
        &downgrade.dag_headers,
    )
    .expect("digest");
    let err = consumer
        .import_verified_checkpoint(downgrade)
        .expect_err("pq_only_mode downgrade via checkpoint must fail");
    assert!(
        err.contains("cannot downgrade active pq_only_mode"),
        "unexpected error: {err}"
    );

    // Stripping pq_sig must be rejected.
    let mut stripped = bundle.clone();
    stripped.attestations[0].pq_sig = None;
    let err = consumer
        .import_verified_checkpoint(stripped)
        .expect_err("classical attestation under pq_only_mode must fail");
    assert!(
        err.contains("classical checkpoint attestation rejected"),
        "unexpected error: {err}"
    );

    // Valid PQ checkpoint import succeeds and preserves pq_only_mode.
    consumer
        .import_verified_checkpoint(bundle)
        .expect("import verified PQ checkpoint");
    assert!(consumer.ledger.pq_only_mode);
    assert!(consumer.dag.pq_only_mode);
    assert_eq!(consumer.next_round, restarted.next_round);

    // 4. Epoch 1 -> 2 rollover preserves PQ committee, PQ headers, and pq_only_mode.
    while restarted.epoch == 1 {
        restarted.advance_round(&[]).expect("advance to PQ epoch 2");
    }
    assert_eq!(restarted.epoch, 2);
    assert!(restarted.ledger.pq_only_mode);
    assert!(restarted.dag.pq_only_mode);
    assert!(restarted.dag.committee.keys().all(is_pq_id));
    assert!(restarted
        .dag
        .all_headers()
        .all(|h| h.crypto_suite == DAG_HEADER_SUITE_V2_MLDSA));

    // 5. PQ equivocation slashing burns ML-DSA-65 validator stake.
    let eq = restarted
        .trigger_equivocation()
        .expect("trigger PQ equivocation");
    assert!(eq.burned_motes > 0);
    assert_eq!(restarted.active_validator_indices().len(), 3);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn pq_only_rpc_rejects_malformed_v1_at_preparse_and_serves_pq_faucet() {
    use veylith_crypto::{
        format_transparent_address, DeterministicRng, MlDsa65Keypair, TrapdoorValidatorKey,
    };

    let cfg = NodeConfig {
        seed: 78_001,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(16),
    };
    let mut rng = DeterministicRng::from_seed(cfg.seed);
    let classical: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<MlDsa65Keypair> = (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
    let pq_faucet = MlDsa65Keypair::generate(&mut rng);
    let pq_faucet_pk = pq_faucet.account_id();

    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_store_and_faucet_pq_full(
            cfg,
            None,
            classical,
            pq_vals,
            None,
            Some(pq_faucet),
            Some(pq_faucet_pk),
            true,
        )
        .expect("boot PQ-only faucet node"),
    ));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind http");

    // 1. Malformed binary classical v1 tx (tag 4 = Transparent + 2 garbage bytes) rejects at byte 0.
    let (st_bin, body_bin) =
        http_post_bytes(addr, "/api/tx", "application/octet-stream", &[4u8, 0xFF]);
    assert_eq!(st_bin, 400);
    assert!(
        body_bin.contains("sunset") || body_bin.contains("classical"),
        "expected byte-0 sunset rejection, got: {body_bin}"
    );

    // 2. Malformed JSON classical v1 tx rejects at pre-parse before serde_json field decoding.
    let (st_json, body_json) = http_post_raw(addr, "/api/tx", r#"{"Transparent":{"garbage":123}}"#);
    assert_eq!(st_json, 400);
    assert!(
        body_json.contains("pq_only_mode"),
        "expected JSON pre-parse rejection, got: {body_json}"
    );

    // 3. Malformed JSON batch containing a classical variant rejects before batch deserialization.
    let (st_batch, body_batch) = http_post_raw(
        addr,
        "/api/tx/batch",
        r#"[{"PqTransparent":{}},{"Shielded":{"bad":true}}]"#,
    );
    assert_eq!(st_batch, 400);
    assert!(
        body_batch.contains("pq_only_mode"),
        "expected batch JSON pre-parse rejection, got: {body_batch}"
    );

    // 4. Malformed 2-byte v1 onion packet rejects at byte 0 before length/body parsing.
    let (st_onion, body_onion) =
        http_post_bytes(addr, "/api/onion", "application/octet-stream", &[1u8, 0x00]);
    assert_eq!(st_onion, 400);
    assert!(
        body_onion.contains("version") || body_onion.contains("unsupported"),
        "expected byte-0 onion version rejection, got: {body_onion}"
    );

    // 5. PQ-only faucet rejects classical addresses and funds suite-v2 PQ VYLTP addresses via ML-DSA-65.
    let classical_recipient = veylith_crypto::TransparentKeypair::generate(&mut rng);
    let cl_addr = format_transparent_address(&classical_recipient.public_key());
    let (st_cl_faucet, _) = http_post_raw(
        addr,
        "/api/faucet",
        &format!(r#"{{"address":"{cl_addr}","amount_vylt":10}}"#),
    );
    assert_eq!(st_cl_faucet, 400);

    let pq_recipient = MlDsa65Keypair::generate(&mut rng);
    let pq_addr = format_transparent_address(&pq_recipient.account_id());
    let (st_pq_faucet, body_pq_faucet) = http_post_raw(
        addr,
        "/api/faucet",
        &format!(r#"{{"address":"{pq_addr}","amount_vylt":25}}"#),
    );
    assert_eq!(st_pq_faucet, 200, "PQ faucet failed: {body_pq_faucet}");
    let (st_acct, body_acct) = http_get_raw(addr, &format!("/api/account?address={pq_addr}"));
    assert_eq!(st_acct, 200);
    let acct: TransparentAccountResponse = serde_json::from_str(&body_acct).expect("parse account");
    assert_eq!(acct.balance_motes, 25 * veylith_ledger::MOTES_PER_VYLT);
}

#[test]
fn pass10_persisted_db_policy_mismatches_and_classical_faucet_override_rejected() {
    use veylith_crypto::{MlDsa65Keypair, TransparentKeypair, TrapdoorValidatorKey};
    use veylith_storage::{FileLedgerStore, LedgerStore};

    let mut rng = DeterministicRng::from_seed(10_101);
    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_validators: Vec<MlDsa65Keypair> =
        (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
    let cl_faucet = TransparentKeypair::generate(&mut rng);
    let pq_faucet = MlDsa65Keypair::generate(&mut rng);

    // 1. Classical faucet_pubkey_override is rejected under pq_only_mode = true.
    let err_override = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 10_102,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            epoch_rounds: Some(8),
            ..NodeConfig::default()
        },
        None,
        validators.clone(),
        pq_validators.clone(),
        None,
        None,
        Some(cl_faucet.public_key()),
        true,
    )
    .err()
    .expect("classical faucet_pubkey_override must be rejected in pq_only_mode");
    assert!(err_override.contains("suite-v2 PQ"), "got: {err_override}");

    // 2. Persisted PQ DB rejects restart with pq_only_mode = false (--legacy-v1).
    let dir_pq = std::env::temp_dir().join(format!("veylith-pass10-pq-db-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_pq);
    let store_pq: Arc<dyn LedgerStore> = Arc::new(FileLedgerStore::new(&dir_pq));
    {
        let mut eng = NodeEngine::new_with_store_and_faucet_pq_full(
            NodeConfig {
                seed: 10_103,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                epoch_rounds: Some(8),
                ..NodeConfig::default()
            },
            Some(Arc::clone(&store_pq)),
            validators.clone(),
            pq_validators.clone(),
            None,
            Some(pq_faucet.clone()),
            Some(pq_faucet.account_id()),
            true,
        )
        .expect("boot pq persisted node");
        eng.advance_round(&[]).expect("advance pq r0");
    }
    let err_legacy_on_pq = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 10_103,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            epoch_rounds: Some(8),
            ..NodeConfig::default()
        },
        Some(Arc::clone(&store_pq)),
        validators.clone(),
        pq_validators.clone(),
        Some(cl_faucet.clone()),
        None,
        Some(cl_faucet.public_key()),
        false,
    )
    .err()
    .expect("legacy-v1 restart on persisted PQ DB must fail");
    assert!(
        err_legacy_on_pq.contains("irreversibly in pq_only_mode"),
        "got: {err_legacy_on_pq}"
    );
    let _ = std::fs::remove_dir_all(&dir_pq);

    // 3. Persisted active classical v1 DB rejects restart with pq_only_mode = true (default).
    let dir_cl = std::env::temp_dir().join(format!("veylith-pass10-cl-db-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_cl);
    let store_cl: Arc<dyn LedgerStore> = Arc::new(FileLedgerStore::new(&dir_cl));
    {
        let mut eng = NodeEngine::new_with_store_and_faucet_pq_full(
            NodeConfig {
                seed: 10_104,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                epoch_rounds: Some(8),
                ..NodeConfig::default()
            },
            Some(Arc::clone(&store_cl)),
            validators.clone(),
            pq_validators.clone(),
            Some(cl_faucet.clone()),
            None,
            Some(cl_faucet.public_key()),
            false,
        )
        .expect("boot classical persisted node");
        eng.advance_round(&[]).expect("advance classical r0");
    }
    let err_pq_on_cl = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 10_104,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            epoch_rounds: Some(8),
            ..NodeConfig::default()
        },
        Some(Arc::clone(&store_cl)),
        validators,
        pq_validators,
        None,
        Some(pq_faucet.clone()),
        Some(pq_faucet.account_id()),
        true,
    )
    .err()
    .expect("pq-only restart on mid-epoch classical DB must fail");
    assert!(
        err_pq_on_cl.contains("active classical v1 epoch"),
        "got: {err_pq_on_cl}"
    );
    let _ = std::fs::remove_dir_all(&dir_cl);
}

#[test]
fn checkpoint_attestation_stale_round_eviction_and_lagging_peer_header_catchup() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(11_201);
    let vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();

    // 1. Honest peers advancing past 4 rounds must replace their older-round attestations
    //    instead of hitting a permanent per-signer lockout for the rest of the epoch.
    let mut node0 = NodeEngine::new_with_store(
        NodeConfig {
            seed: 11_202,
            mode: NodeMode::Demo,
            validator_slots: Some(vec![0]),
            epoch_rounds: Some(16),
            ..NodeConfig::default()
        },
        None,
        vals.clone(),
    )
    .expect("boot node 0");
    let mut all_slot_ref = NodeEngine::new_with_store(
        NodeConfig {
            seed: 11_202,
            mode: NodeMode::Demo,
            validator_slots: None,
            epoch_rounds: Some(16),
            ..NodeConfig::default()
        },
        None,
        vals.clone(),
    )
    .expect("boot reference node");

    for r in 0..8u64 {
        all_slot_ref.advance_round(&[]).expect("advance ref round");
        let round_hdrs: Vec<_> = all_slot_ref
            .dag
            .canonical_headers()
            .filter_map(|((hr, _), h)| (hr == r).then_some(h.clone()))
            .collect();
        let _ = node0.apply_remote_headers(round_hdrs);
        let _ = node0.collect_local_checkpoint_attestations();
        let (peer_atts, _) = all_slot_ref
            .collect_local_checkpoint_attestations()
            .expect("ref attestations");
        let accepted = node0.ingest_remote_checkpoint_attestations(peer_atts);
        assert!(
            accepted >= 3,
            "round {r} must accept all peer attestations past the 4-digest window, got {accepted}"
        );
    }
    let final_bundle = node0.export_checkpoint_bundle().expect("export round 8");
    assert_eq!(
        final_bundle.attestations.len(),
        4,
        "all 4 committee attestations must aggregate at round 8"
    );

    // 2. When 3 validators advance to round 7 while validator 3 stalls at round 1,
    //    uncertified_local_headers() must emit the missing causal headers (rounds 0..6)
    //    so validator 3 catches up through a single connected peer.
    let mut peer1 = NodeEngine::new_with_store(
        NodeConfig {
            seed: 11_203,
            mode: NodeMode::Demo,
            validator_slots: Some(vec![1]),
            epoch_rounds: Some(16),
            ..NodeConfig::default()
        },
        None,
        vals.clone(),
    )
    .expect("boot peer 1");
    let mut lagging3 = NodeEngine::new_with_store(
        NodeConfig {
            seed: 11_203,
            mode: NodeMode::Demo,
            validator_slots: Some(vec![3]),
            epoch_rounds: Some(16),
            ..NodeConfig::default()
        },
        None,
        vals.clone(),
    )
    .expect("boot lagging peer 3");

    // Advance rounds 0..7 with only validators 0, 1, 2 (quorum = 3) so validator 3 is absent after boot.
    let mut three_val_ref = NodeEngine::new_with_store(
        NodeConfig {
            seed: 11_203,
            mode: NodeMode::Demo,
            validator_slots: Some(vec![0, 1, 2]),
            epoch_rounds: Some(16),
            ..NodeConfig::default()
        },
        None,
        vals,
    )
    .expect("boot 3-validator ref");
    for r in 0..7u64 {
        three_val_ref
            .advance_round(&[])
            .expect("advance 3-val round");
        let round_hdrs: Vec<_> = three_val_ref
            .dag
            .canonical_headers()
            .filter_map(|((hr, _), h)| (hr == r).then_some(h.clone()))
            .collect();
        let _ = peer1.apply_remote_headers(round_hdrs);
    }
    assert!(
        peer1.next_round >= 7,
        "peer1 must reach round >= 7, got {}",
        peer1.next_round
    );
    assert_eq!(lagging3.next_round, 1, "lagging3 starts stalled at round 1");

    let catchup = peer1.uncertified_local_headers();
    assert!(
        catchup.iter().any(|h| h.round <= 2),
        "catchup headers must reach back to earliest incomplete round parents"
    );
    let _ = lagging3.apply_remote_headers(catchup);
    assert!(
        lagging3.next_round >= 7,
        "lagging3 must catch up to round >= 7 from peer1 rebroadcast, got {}",
        lagging3.next_round
    );
}

#[test]
fn pq_observer_node_boots_from_public_genesis_committee_syncs_p2p_and_imports_checkpoint() {
    use veylith_crypto::{
        encode_hex, format_transparent_address, DeterministicRng, MlDsa65Keypair,
        TrapdoorValidatorKey,
    };
    use veylith_net::{DandelionConfig, P2pNode};

    let mut rng = DeterministicRng::from_seed(12_001);
    let cl_vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<MlDsa65Keypair> = (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
    let pq_faucet = MlDsa65Keypair::generate(&mut rng);
    let faucet_addr = format_transparent_address(&pq_faucet.account_id());

    // Build public-only PqGenesisCommitteeConfig JSON (zero secret keys).
    let genesis_cfg = PqGenesisCommitteeConfig {
        version: 1,
        epoch_rounds: Some(16),
        faucet_pubkey: Some(faucet_addr.clone()),
        committee: pq_vals
            .iter()
            .map(|kp| GenesisCommitteeMemberDto {
                validator_id: encode_hex(&kp.validator_id()),
                pk_commitment: encode_hex(&kp.public_key().pk_commitment()),
            })
            .collect(),
    };
    let (parsed_committee, parsed_faucet_pk, parsed_epoch_rounds) = genesis_cfg
        .parse_and_validate()
        .expect("validate genesis committee");
    assert_eq!(parsed_committee.len(), 4);
    assert_eq!(parsed_faucet_pk, Some(pq_faucet.account_id()));
    assert_eq!(parsed_epoch_rounds, Some(16));

    // Tampered genesis configs (bad version, duplicate validator, non-PQ ID, zero pk) must fail closed.
    let mut bad_dup = genesis_cfg.clone();
    bad_dup.committee[1] = bad_dup.committee[0].clone();
    assert!(bad_dup.parse_and_validate().is_err());
    let mut bad_zero_pk = genesis_cfg.clone();
    bad_zero_pk.committee[0].pk_commitment = encode_hex(&[0u8; 32]);
    assert!(bad_zero_pk.parse_and_validate().is_err());

    // Boot 2 PQ validator nodes (slots [0, 1] + [2, 3], matching live 2-host topology) and 1 zero-secret observer.
    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 10_000,
        embargo_ms: 50,
    };
    let p2p_v1 =
        Arc::new(P2pNode::spawn("127.0.0.1:0", 12_010, 1, dcfg, Vec::new()).expect("spawn v1 p2p"));
    let p2p_v2 =
        Arc::new(P2pNode::spawn("127.0.0.1:0", 12_011, 1, dcfg, Vec::new()).expect("spawn v2 p2p"));
    let p2p_obs = Arc::new(
        P2pNode::spawn("127.0.0.1:0", 12_012, 1, dcfg, Vec::new()).expect("spawn obs p2p"),
    );
    let peers_all = [p2p_v1.clone(), p2p_v2.clone(), p2p_obs.clone()];
    for (i, p) in peers_all.iter().enumerate() {
        let mut others = Vec::new();
        for (j, other) in peers_all.iter().enumerate() {
            if i != j {
                others.push(other.local_addr());
                p.pin_tcp_peer(other.local_addr(), other.tcp_peer_pin())
                    .expect("pin peer");
            }
        }
        p.set_peers(others);
    }

    let mut v1 = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 12_002,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![0, 1]),
            epoch_rounds: Some(16),
        },
        None,
        cl_vals.clone(),
        pq_vals.clone(),
        None,
        Some(pq_faucet.clone()),
        Some(pq_faucet.account_id()),
        true,
    )
    .expect("boot v1");
    v1.attach_p2p(Arc::clone(&p2p_v1));

    let mut v2 = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 12_002,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 60,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![2, 3]),
            epoch_rounds: Some(16),
        },
        None,
        cl_vals,
        pq_vals,
        None,
        None,
        Some(pq_faucet.account_id()),
        true,
    )
    .expect("boot v2");
    v2.attach_p2p(Arc::clone(&p2p_v2));

    let mut obs = NodeEngine::new_pq_observer(
        NodeConfig {
            seed: 12_099, // unrelated seed; observer trusts only parsed_committee
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 60,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: parsed_epoch_rounds,
        },
        None,
        parsed_committee.clone(),
        parsed_faucet_pk,
    )
    .expect("boot pq observer");
    assert_eq!(obs.state_snapshot().validators.len(), 4);
    assert!(obs.ledger.pq_only_mode);
    obs.attach_p2p(Arc::clone(&p2p_obs));

    let v1_arc = Arc::new(RwLock::new(v1));
    let v2_arc = Arc::new(RwLock::new(v2));
    let obs_arc = Arc::new(RwLock::new(obs));
    let shutdown = Arc::new(AtomicBool::new(false));
    let handles = vec![
        spawn_p2p_sync_loop(Arc::clone(&v1_arc), Arc::clone(&shutdown)),
        spawn_p2p_sync_loop(Arc::clone(&v2_arc), Arc::clone(&shutdown)),
        spawn_p2p_sync_loop(Arc::clone(&obs_arc), Arc::clone(&shutdown)),
    ];

    // Claim PQ faucet on v1 -> P2P gossip must finalize on v1, v2, and zero-secret observer.
    let recip_mldsa = MlDsa65Keypair::generate(&mut rng);
    let recip_vyltp = format_transparent_address(&recip_mldsa.account_id());
    let gossip = {
        let mut g = v1_arc.write().expect("lock v1");
        g.faucet_shield_with_status_deferred("127.0.0.1", &recip_vyltp, 5)
            .expect("pq faucet")
            .1
    };
    gossip.flush();

    let deadline = Instant::now() + Duration::from_secs(35);
    let mut quorum_bundle = None;
    while Instant::now() < deadline {
        let obs_bal = obs_arc
            .read()
            .unwrap()
            .ledger
            .transparent_accounts
            .get(&recip_mldsa.account_id())
            .map(|a| a.balance_motes)
            .unwrap_or(0);
        if obs_bal == 5 * veylith_ledger::MOTES_PER_VYLT {
            if let Ok(bundle) = v1_arc.read().unwrap().export_checkpoint_bundle() {
                if bundle.attestations.len() >= 3 {
                    quorum_bundle = Some(bundle);
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }

    shutdown.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }

    let obs_bal = obs_arc
        .read()
        .unwrap()
        .ledger
        .transparent_accounts
        .get(&recip_mldsa.account_id())
        .map(|a| a.balance_motes)
        .unwrap_or(0);
    assert_eq!(
        obs_bal,
        5 * veylith_ledger::MOTES_PER_VYLT,
        "zero-secret PQ observer must sync and finalize live P2P PQ faucet tx"
    );

    // A fresh zero-secret observer must also verify & import the 2f+1 ML-DSA-65 quorum checkpoint.
    let bundle = quorum_bundle.unwrap_or_else(|| {
        let g1 = v1_arc.read().unwrap();
        let g2 = v2_arc.read().unwrap();
        let b1 = g1.export_checkpoint_bundle().unwrap();
        let b2 = g2.export_checkpoint_bundle().unwrap();
        panic!(
            "v1 must aggregate 2f+1 ML-DSA-65 quorum attestations; v1(ep={},r={},att={},anc={:?}), v2(ep={},r={},att={},anc={:?})",
            g1.epoch,
            g1.next_round,
            b1.attestations.len(),
            g1.executed_anchor_rounds,
            g2.epoch,
            g2.next_round,
            b2.attestations.len(),
            g2.executed_anchor_rounds,
        );
    });
    let mut fresh_obs = NodeEngine::new_pq_observer(
        NodeConfig {
            seed: 99_999,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 60,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: parsed_epoch_rounds,
        },
        None,
        parsed_committee,
        parsed_faucet_pk,
    )
    .expect("boot fresh observer");
    fresh_obs
        .import_verified_checkpoint(bundle)
        .expect("fresh observer must import verified PQ quorum checkpoint");
    assert_eq!(
        fresh_obs
            .ledger
            .transparent_accounts
            .get(&recip_mldsa.account_id())
            .map(|a| a.balance_motes),
        Some(5 * veylith_ledger::MOTES_PER_VYLT)
    );
}

#[test]
fn offline_validator_catches_up_after_missed_committed_wave_over_p2p() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use veylith_crypto::{
        format_transparent_address, DeterministicRng, MlDsa65Keypair, TrapdoorValidatorKey,
    };
    use veylith_net::DandelionConfig;

    let mut rng = DeterministicRng::from_seed(9966);
    let cl_vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<MlDsa65Keypair> = (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
    let faucet_kp = MlDsa65Keypair::generate(&mut rng);
    let recip = MlDsa65Keypair::generate(&mut rng);
    let recip_addr = format_transparent_address(&recip.account_id());

    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 10_000,
        embargo_ms: 50,
    };
    let mut engines: Vec<Arc<RwLock<NodeEngine>>> = Vec::new();
    let mut p2ps: Vec<Arc<P2pNode>> = Vec::new();
    // Spawn only validators 0, 1, 2 initially; validator 3 is completely offline during tx finality.
    for i in 0..3 {
        let p2p = Arc::new(
            P2pNode::spawn("127.0.0.1:0", 9966 + i as u64, 1, dcfg, Vec::new()).expect("spawn p2p"),
        );
        p2p.enable_pq_only_mode();
        p2ps.push(p2p);
    }
    for (i, p) in p2ps.iter().enumerate() {
        let mut others = Vec::new();
        for (j, other) in p2ps.iter().enumerate() {
            if i != j {
                others.push(other.local_addr());
                p.pin_tcp_peer(other.local_addr(), other.tcp_peer_pin())
                    .expect("pin peer");
            }
        }
        p.set_peers(others);
    }
    for (i, p2p) in p2ps.iter().enumerate() {
        let cfg = NodeConfig {
            seed: 9966,
            mode: NodeMode::Testnet,
            enable_faucet: i == 0,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![i]),
            epoch_rounds: Some(32),
        };
        let mut eng = NodeEngine::new_with_store_and_faucet_pq_full(
            cfg,
            None,
            cl_vals.clone(),
            pq_vals.clone(),
            None,
            if i == 0 {
                Some(faucet_kp.clone())
            } else {
                None
            },
            Some(faucet_kp.account_id()),
            true,
        )
        .expect("boot PQ validator");
        eng.attach_p2p(Arc::clone(p2p));
        engines.push(Arc::new(RwLock::new(eng)));
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for eng in &engines {
        handles.push(spawn_p2p_sync_loop(Arc::clone(eng), Arc::clone(&shutdown)));
    }

    // Submit 1 VYLT faucet tx on node 0 while node 3 is offline.
    let gossip = {
        let mut g0 = engines[0].write().expect("lock 0");
        g0.faucet_shield_with_status_deferred("127.0.0.1", &recip_addr, 1)
            .expect("pq faucet")
            .1
    };
    gossip.flush();

    // Wait for surviving 3/4 validators to finalize 1 VYLT and quiesce.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut finalized_3 = false;
    while Instant::now() < deadline {
        let all_three = (0..3).all(|i| {
            engines[i]
                .read()
                .unwrap()
                .ledger
                .transparent_accounts
                .get(&recip.account_id())
                .map(|a| a.balance_motes)
                == Some(veylith_ledger::MOTES_PER_VYLT)
        });
        if all_three {
            finalized_3 = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(finalized_3, "3/4 surviving validators must finalize 1 VYLT");

    // Now boot validator 3 from scratch AFTER the committed wave already executed on 0..=2.
    let p2p3 =
        Arc::new(P2pNode::spawn("127.0.0.1:0", 9969, 1, dcfg, Vec::new()).expect("spawn p2p 3"));
    p2p3.enable_pq_only_mode();
    let mut peers3 = Vec::new();
    for p in &p2ps {
        peers3.push(p.local_addr());
        p2p3.pin_tcp_peer(p.local_addr(), p.tcp_peer_pin())
            .expect("pin peer on 3");
        p.pin_tcp_peer(p2p3.local_addr(), p2p3.tcp_peer_pin())
            .expect("pin 3 on peer");
        let mut cur = p.known_peers();
        cur.push(p2p3.local_addr());
        p.set_peers(cur);
    }
    p2p3.set_peers(peers3);
    let mut eng3 = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 9966,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(vec![3]),
            epoch_rounds: Some(32),
        },
        None,
        cl_vals,
        pq_vals,
        None,
        None,
        Some(faucet_kp.account_id()),
        true,
    )
    .expect("boot PQ validator 3");
    eng3.attach_p2p(Arc::clone(&p2p3));
    engines.push(Arc::new(RwLock::new(eng3)));
    handles.push(spawn_p2p_sync_loop(
        Arc::clone(&engines[3]),
        Arc::clone(&shutdown),
    ));

    let catchup_deadline = Instant::now() + Duration::from_secs(30);
    let mut full_quorum_4 = false;
    while Instant::now() < catchup_deadline {
        let bal3 = engines[3]
            .read()
            .unwrap()
            .ledger
            .transparent_accounts
            .get(&recip.account_id())
            .map(|a| a.balance_motes);
        if bal3 == Some(veylith_ledger::MOTES_PER_VYLT) {
            if let (Ok(b0), Ok(b3)) = (
                engines[0].read().unwrap().export_checkpoint_bundle(),
                engines[3].read().unwrap().export_checkpoint_bundle(),
            ) {
                if b0.attestations.len() == 4 && b3.attestations.len() == 4 {
                    full_quorum_4 = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    shutdown.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }

    assert!(
        full_quorum_4,
        "restarted validator 3 must catch up over P2P after missed committed wave and restore 4/4 quorum: {:?}",
        engines
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let g = e.read().unwrap();
                let att = g
                    .export_checkpoint_bundle()
                    .map(|b| b.attestations.len())
                    .unwrap_or(0);
                let bal = g
                    .ledger
                    .transparent_accounts
                    .get(&recip.account_id())
                    .map(|a| a.balance_motes)
                    .unwrap_or(0);
                format!("n{i}(r={},bal={},att={att})", g.next_round, bal)
            })
            .collect::<Vec<_>>()
    );
    let r0 = engines[0].read().unwrap().next_round;
    let r3 = engines[3].read().unwrap().next_round;
    assert_eq!(r0, r3, "restarted validator 3 must match peers' next_round");
    assert!(
        r0 <= 12,
        "validators must remain quiescent (next_round={r0})"
    );
}

#[test]
fn pq_frontier_checkpoint_stays_bounded_and_restores_across_restart() {
    let mut rng = veylith_crypto::DeterministicRng::from_seed(14_101);
    let cl_vals: Vec<veylith_crypto::TrapdoorValidatorKey> = (0..4)
        .map(|_| veylith_crypto::TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<veylith_crypto::MlDsa65Keypair> = (0..4)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = (i as u8) + 61;
            s[31] = 0xD1;
            veylith_crypto::MlDsa65Keypair::from_seed(&s).expect("pq val")
        })
        .collect();
    let faucet_kp = veylith_crypto::MlDsa65Keypair::from_seed(&[0xD2; 32]).expect("faucet");
    let recip = veylith_crypto::MlDsa65Keypair::from_seed(&[0xD3; 32]).expect("recip");
    let recip_addr = recip.public_key().transparent_address();

    let mut eng = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 14_101,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: Some(128),
        },
        None,
        cl_vals,
        pq_vals.clone(),
        None,
        Some(faucet_kp.clone()),
        None,
        true,
    )
    .expect("boot pq single-node engine");

    // Advance well past CHECKPOINT_FRONTIER_ROUNDS (6) so frontier pruning activates.
    for _ in 0..2 {
        eng.faucet_shield_with_status_deferred("127.0.0.1", &recip_addr, 1)
            .expect("pq faucet claim");
    }
    assert!(
        eng.next_round > CHECKPOINT_FRONTIER_ROUNDS + 2,
        "expected next_round > {}, got {}",
        CHECKPOINT_FRONTIER_ROUNDS + 2,
        eng.next_round
    );

    let bundle = eng
        .export_checkpoint_bundle()
        .expect("export frontier checkpoint");
    assert!(
        bundle.frontier_start_round > 0,
        "expected pruned frontier_start_round > 0 at next_round={}",
        eng.next_round
    );
    assert!(
        bundle.dag_headers.len() <= (CHECKPOINT_FRONTIER_ROUNDS as usize + 4) * 4,
        "pruned checkpoint carried too many headers: {}",
        bundle.dag_headers.len()
    );
    assert!(!bundle.executed_anchor_rounds.is_empty());
    assert!(!bundle.executed_header_digests.is_empty());
    let encoded_bytes = serde_json::to_vec(&bundle).expect("serialize frontier bundle");
    assert!(
        encoded_bytes.len() < 1024 * 1024,
        "compact frontier PQ checkpoint should stay well under 1 MiB, got {} bytes",
        encoded_bytes.len()
    );

    // Import into a fresh zero-secret PQ observer backed by RedbLedgerStore, then reload from disk.
    let tmp_dir = std::env::temp_dir().join(format!(
        "veylith_frontier_ckpt_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db_path = tmp_dir.join("ledger.redb");
    let store: Arc<dyn veylith_storage::LedgerStore> =
        Arc::new(veylith_storage::RedbLedgerStore::open(&db_path).expect("open redb"));
    let genesis_committee: Vec<veylith_consensus::EpochValidator> = pq_vals
        .iter()
        .map(|kp| veylith_consensus::EpochValidator {
            burn_commitment: kp.validator_id(),
            epoch_slope_root: kp.public_key().pk_commitment(),
        })
        .collect();
    let mut obs = NodeEngine::new_pq_observer(
        NodeConfig {
            seed: 14_199,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(Vec::new()),
            epoch_rounds: Some(128),
        },
        Some(Arc::clone(&store)),
        genesis_committee.clone(),
        Some(faucet_kp.account_id()),
    )
    .expect("boot pq observer");

    obs.import_verified_checkpoint(bundle.clone())
        .expect("observer must import pruned frontier checkpoint");
    assert_eq!(obs.next_round, bundle.summary.next_round);
    assert_eq!(
        obs.ledger
            .transparent_accounts
            .get(&recip.account_id())
            .map(|a| a.balance_motes),
        Some(2 * veylith_ledger::MOTES_PER_VYLT)
    );
    drop(obs);
    drop(store);

    // Reopen RedbLedgerStore and verify frontier-seeded PersistedConsensusState reloads without error.
    let store2: Arc<dyn veylith_storage::LedgerStore> =
        Arc::new(veylith_storage::RedbLedgerStore::open(&db_path).expect("reopen redb"));
    let reloaded = NodeEngine::new_pq_observer(
        NodeConfig {
            seed: 14_199,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(Vec::new()),
            epoch_rounds: Some(128),
        },
        Some(store2),
        genesis_committee,
        Some(faucet_kp.account_id()),
    )
    .expect("frontier-imported observer must reload across restart");
    assert_eq!(reloaded.next_round, bundle.summary.next_round);
    assert_eq!(
        reloaded
            .ledger
            .transparent_accounts
            .get(&recip.account_id())
            .map(|a| a.balance_motes),
        Some(2 * veylith_ledger::MOTES_PER_VYLT)
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn natted_pq_observer_catches_up_via_outbound_p2p_pull_sync_without_inbound_peers() {
    let mut rng = veylith_crypto::DeterministicRng::from_seed(14_201);
    let cl_vals: Vec<veylith_crypto::TrapdoorValidatorKey> = (0..4)
        .map(|_| veylith_crypto::TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<veylith_crypto::MlDsa65Keypair> = (0..4)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = (i as u8) + 71;
            s[31] = 0xE1;
            veylith_crypto::MlDsa65Keypair::from_seed(&s).expect("pq val")
        })
        .collect();
    let faucet_kp = veylith_crypto::MlDsa65Keypair::from_seed(&[0xE2; 32]).expect("faucet");
    let recip = veylith_crypto::MlDsa65Keypair::from_seed(&[0xE3; 32]).expect("recip");
    let recip_addr = recip.public_key().transparent_address();

    let dcfg = veylith_net::DandelionConfig {
        fluff_prob_bps: 10_000,
        ..veylith_net::DandelionConfig::default()
    };
    let p2p_val =
        Arc::new(P2pNode::spawn("127.0.0.1:0", 14_210, 1, dcfg, Vec::new()).expect("val p2p"));
    p2p_val.enable_pq_only_mode();

    let mut eng_val = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 14_201,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: Some(128),
        },
        None,
        cl_vals,
        pq_vals.clone(),
        None,
        Some(faucet_kp.clone()),
        None,
        true,
    )
    .expect("boot pq validator");
    eng_val.attach_p2p(Arc::clone(&p2p_val));
    for _ in 0..4 {
        eng_val
            .faucet_shield_with_status_deferred("127.0.0.1", &recip_addr, 1)
            .expect("pq faucet");
    }
    let target_round = eng_val.next_round;
    assert!(
        target_round > 12,
        "expected target_round > 12 to exercise CheckpointBundle P2P pull-sync, got {target_round}"
    );
    let val_arc = Arc::new(RwLock::new(eng_val));
    let shutdown = Arc::new(AtomicBool::new(false));
    let h_val = spawn_p2p_sync_loop(Arc::clone(&val_arc), Arc::clone(&shutdown));

    // Boot a zero-secret PQ observer whose address is NEVER added to p2p_val (simulating home NAT).
    let p2p_obs = Arc::new(
        P2pNode::spawn("127.0.0.1:0", 14_211, 1, dcfg, vec![p2p_val.local_addr()])
            .expect("obs p2p"),
    );
    p2p_obs.enable_pq_only_mode();
    p2p_obs
        .pin_tcp_peer(p2p_val.local_addr(), p2p_val.tcp_peer_pin())
        .expect("pin val on obs");

    let genesis_committee: Vec<veylith_consensus::EpochValidator> = pq_vals
        .iter()
        .map(|kp| veylith_consensus::EpochValidator {
            burn_commitment: kp.validator_id(),
            epoch_slope_root: kp.public_key().pk_commitment(),
        })
        .collect();
    let mut eng_obs = NodeEngine::new_pq_observer(
        NodeConfig {
            seed: 14_299,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: Some(Vec::new()),
            epoch_rounds: Some(128),
        },
        None,
        genesis_committee,
        Some(faucet_kp.account_id()),
    )
    .expect("boot natted observer");
    eng_obs.attach_p2p(Arc::clone(&p2p_obs));
    let obs_arc = Arc::new(RwLock::new(eng_obs));
    let h_obs = spawn_p2p_sync_loop(Arc::clone(&obs_arc), Arc::clone(&shutdown));

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut synced = false;
    while Instant::now() < deadline {
        let g = obs_arc.read().unwrap();
        let bal = g
            .ledger
            .transparent_accounts
            .get(&recip.account_id())
            .map(|a| a.balance_motes);
        if g.next_round >= target_round && bal == Some(4 * veylith_ledger::MOTES_PER_VYLT) {
            synced = true;
            break;
        }
        drop(g);
        std::thread::sleep(Duration::from_millis(50));
    }

    shutdown.store(true, Ordering::Release);
    let _ = h_obs.join();
    let _ = h_val.join();

    assert!(
        synced,
        "NATted observer must catch up via outbound P2P pull-sync without validator dialing back"
    );
}

#[test]
fn frontier_checkpoint_sync_mid_epoch_settles_identical_epoch_rewards_at_rollover() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};
    use veylith_storage::RedbLedgerStore;

    let mut rng = DeterministicRng::from_seed(14_301);
    let cl_vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<veylith_crypto::MlDsa65Keypair> = (0..4usize)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = (i as u8) + 81;
            s[31] = 0xF1;
            veylith_crypto::MlDsa65Keypair::from_seed(&s).expect("pq val")
        })
        .collect();
    let faucet_kp = veylith_crypto::MlDsa65Keypair::from_seed(&[0xF2; 32]).expect("faucet");
    let recip = veylith_crypto::MlDsa65Keypair::from_seed(&[0xF3; 32]).expect("recip");
    let recip_addr = recip.public_key().transparent_address();

    let cfg = NodeConfig {
        seed: 14_301,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(32),
    };
    let mut producer = NodeEngine::new_with_store_and_faucet_pq_full(
        cfg.clone(),
        None,
        cl_vals.clone(),
        pq_vals.clone(),
        None,
        Some(faucet_kp.clone()),
        None,
        true,
    )
    .expect("boot producer");

    // Advance past mid-epoch so a frontier checkpoint prunes >50% of Epoch 1 rounds.
    producer
        .faucet_shield("127.0.0.1", &recip_addr, 5)
        .expect("faucet tx");
    while producer.next_round < 22 {
        producer.advance_round(&[]).expect("advance mid-epoch");
    }
    let bundle = producer
        .export_checkpoint_bundle()
        .expect("export pruned mid-epoch checkpoint");
    assert!(
        bundle.frontier_start_round >= 12,
        "expected pruned frontier_start_round >= 12, got {}",
        bundle.frontier_start_round
    );
    assert_eq!(bundle.summary.epoch_participation.len(), 4);

    // Tampered epoch_participation must be rejected by signature verification.
    let mut tampered = bundle.clone();
    tampered.summary.epoch_participation[0].1 = 1;
    let mut reject_node = NodeEngine::new_with_store_and_faucet_pq_full(
        cfg.clone(),
        None,
        cl_vals.clone(),
        pq_vals.clone(),
        None,
        Some(faucet_kp.clone()),
        None,
        true,
    )
    .expect("boot reject node");
    assert!(
        reject_node.import_verified_checkpoint(tampered).is_err(),
        "tampered epoch_participation in checkpoint must be rejected"
    );

    // Import pruned checkpoint into follower backed by RedbLedgerStore, then restart it from disk
    // to verify checkpoint_prior_participation survives persistence.
    let dir = std::env::temp_dir().join(format!(
        "veylith_mid_epoch_rollover_parity_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    {
        let store = Arc::new(RedbLedgerStore::open(&dir).expect("open redb"));
        let mut follower = NodeEngine::new_with_store_and_faucet_pq_full(
            cfg.clone(),
            Some(store),
            cl_vals.clone(),
            pq_vals.clone(),
            None,
            Some(faucet_kp.clone()),
            None,
            true,
        )
        .expect("boot follower");
        follower
            .import_verified_checkpoint(bundle)
            .expect("import pruned checkpoint");
    }

    let store2 = Arc::new(RedbLedgerStore::open(&dir).expect("reopen redb"));
    let mut follower = NodeEngine::new_with_store_and_faucet_pq_full(
        cfg,
        Some(store2),
        cl_vals,
        pq_vals,
        None,
        Some(faucet_kp),
        None,
        true,
    )
    .expect("restart follower from redb");

    // Advance both producer (full Epoch 1 history) and restarted follower (pruned frontier only)
    // across Epoch 1 -> Epoch 2 rollover and assert bit-for-bit identical reward settlement.
    while producer.epoch == 1 {
        let (_, hdrs) = producer
            .advance_round_collect_headers(&[])
            .expect("advance producer toward rollover");
        let _ = follower.apply_remote_headers(hdrs);
        if follower.epoch == 1 && follower.next_round < producer.next_round {
            let _ = follower.advance_round(&[]);
        }
    }
    while follower.epoch == 1 {
        follower.advance_round(&[]).expect("rollover follower");
    }

    assert_eq!(producer.epoch, 2);
    assert_eq!(follower.epoch, 2);
    assert!(
        producer.ledger.total_minted_rewards_motes > 0,
        "producer must settle positive epoch 1 rewards"
    );
    assert_eq!(
        follower.ledger.total_minted_rewards_motes, producer.ledger.total_minted_rewards_motes,
        "pruned-checkpoint follower must settle identical epoch 1 minted rewards"
    );
    assert_eq!(
        follower.ledger.validator_rewards_pool_motes, producer.ledger.validator_rewards_pool_motes,
        "pruned-checkpoint follower must settle identical validator_rewards_pool_motes"
    );
    assert_eq!(
        follower.ledger.validator_tips_motes, producer.ledger.validator_tips_motes,
        "pruned-checkpoint follower must settle identical validator_tips_motes"
    );
    assert_eq!(
        follower.state_snapshot().validator_rewards_pool_motes,
        follower.ledger.validator_rewards_pool_motes
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recent_applied_txs_enforces_byte_budget_cap_under_stark_flood() {
    use veylith_prover::{NoteV2PublicInputs, NoteV2TransferProof};

    let mut engine = NodeEngine::new(9001).expect("devnet engine");
    let oversized_proof = NoteV2TransferProof {
        public_inputs: NoteV2PublicInputs {
            fcmp_root: [1u64; 4],
            init_nf_digest: [0u64; 4],
            final_nf_digest: [0u64; 4],
            init_out_digest: [0u64; 4],
            final_out_digest: [0u64; 4],
            transparent_in_motes: 0,
            transparent_out_motes: 0,
            fee_motes: 10_000,
            spend_count: 1,
            output_count: 1,
            tx_binding_digest: [0u64; 4],
            trace_rows: 256,
        },
        nullifiers: vec![[2u64; 4]],
        output_commitments: vec![[3u64; 4]],
        proof_json: vec![b'a'; 900 * 1024],
    };
    let stark_tx = VeyTx::PqShielded {
        anchor_root: [1u64; 4],
        outputs: Vec::new(),
        fee_motes: 10_000,
        proof: Box::new(oversized_proof),
    };
    let one_bytes = stark_tx.approx_heap_bytes();
    assert!(one_bytes >= 900 * 1024);

    for i in 0u16..64 {
        let mut digest = [0u8; 32];
        digest[..2].copy_from_slice(&i.to_le_bytes());
        engine.record_recent_applied_tx(digest, stark_tx.clone());
        let (cnt, bytes) = engine.recent_applied_tx_stats();
        assert!(
            bytes <= crate::engine::MAX_RECENT_APPLIED_TX_BYTES,
            "byte budget exceeded at i={i}: {bytes}"
        );
        assert!(cnt <= crate::engine::MAX_RECENT_APPLIED_TXS);
    }
    let (final_cnt, final_bytes) = engine.recent_applied_tx_stats();
    assert!(
        final_cnt < 64,
        "byte cap must evict STARK txs well before 256-count cap (got {final_cnt})"
    );
    assert!(final_bytes <= crate::engine::MAX_RECENT_APPLIED_TX_BYTES);
    assert!(final_bytes >= 30 * 1024 * 1024);
}

#[test]
fn detached_pq_checkpoint_stays_compact_rejects_tampered_notes_and_syncs_observer_over_p2p() {
    use veylith_crypto::pq_kem::HybridKemKeypair;
    use veylith_crypto::{
        DeterministicRng, EncryptedMemo, TrapdoorValidatorKey, MEMO_PLAINTEXT_LEN,
    };
    use veylith_ledger::{IndexedPqOutput, PqShieldedOutput};

    let mut rng = DeterministicRng::from_seed(14_401);
    let cl_vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<veylith_crypto::MlDsa65Keypair> = (0..4usize)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = (i as u8) + 121;
            s[31] = 0xE1;
            veylith_crypto::MlDsa65Keypair::from_seed(&s).expect("pq val")
        })
        .collect();
    let faucet_kp = veylith_crypto::MlDsa65Keypair::from_seed(&[0xE2; 32]).expect("faucet");
    let dcfg = veylith_net::DandelionConfig {
        fluff_prob_bps: 10_000,
        ..veylith_net::DandelionConfig::default()
    };
    let p2p_val = Arc::new(
        veylith_net::P2pNode::spawn("127.0.0.1:0", 14_410, 1, dcfg, Vec::new()).expect("val p2p"),
    );
    p2p_val.enable_pq_only_mode();

    let mut eng_val = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 14_401,
            mode: NodeMode::Testnet,
            enable_faucet: true,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: Some(128),
        },
        None,
        cl_vals,
        pq_vals.clone(),
        None,
        Some(faucet_kp.clone()),
        None,
        true,
    )
    .expect("boot pq validator");
    eng_val.attach_p2p(Arc::clone(&p2p_val));

    // Populate 40 valid PQ shielded notes (> CHECKPOINT_INLINE_PQ_OUTPUTS_CAP = 32)
    // preserving exact turnstile conservation via LedgerState::from_snapshot.
    let kem = HybridKemKeypair::generate(&mut rng).expect("kem");
    let kem_pk = kem.public_key();
    let (_, sample_ct) = kem_pk.encapsulate(&mut rng).expect("encapsulate");
    let mut snap = eng_val.ledger.to_snapshot();
    let mut tree = veylith_prover::FcmpTree::default();
    let mut roots = vec![tree.root()];
    let note_count = CHECKPOINT_INLINE_PQ_OUTPUTS_CAP + 8;
    for i in 0..note_count {
        let cm = [i as u64 + 100, 11, 22, 33];
        tree.append(cm).expect("append cm");
        roots.push(tree.root());
        snap.pq_committed_outputs.push(IndexedPqOutput {
            leaf_index: i,
            output: PqShieldedOutput {
                note_commitment: cm,
                kem_ct: sample_ct.clone(),
                memo: EncryptedMemo {
                    ciphertext: vec![(i & 0xFF) as u8; MEMO_PLAINTEXT_LEN],
                    tag: [0x3Cu8; 32],
                },
            },
        });
    }
    let shield_total = (note_count as u64) * veylith_ledger::MOTES_PER_VYLT;
    let faucet_acct = snap
        .transparent_accounts
        .iter_mut()
        .find(|(id, _)| *id == faucet_kp.account_id())
        .expect("faucet account present");
    faucet_acct.1.balance_motes -= shield_total;
    snap.pq_shielded_pool_motes += shield_total;
    snap.valid_fcmp_roots = roots;
    eng_val.ledger = veylith_ledger::LedgerState::from_snapshot(snap).expect("valid 40-note snap");

    // Advance past DELTA_PULL_MAX_ROUND_GAP so P2P pull-sync serves a detached CheckpointBundle.
    for _ in 0..16 {
        eng_val.advance_round(&[]).expect("advance round");
    }
    let target_round = eng_val.next_round;
    let expected_root = eng_val.ledger.pq_note_tree.root();
    let all_pq_outputs = eng_val.ledger.pq_committed_outputs.clone();

    let detached = eng_val
        .export_checkpoint_bundle()
        .expect("export detached bundle");
    assert!(
        detached.pq_outputs_detached,
        "checkpoint with > {CHECKPOINT_INLINE_PQ_OUTPUTS_CAP} PQ notes must detach outputs"
    );
    assert!(detached.snapshot.pq_committed_outputs.is_empty());
    assert_eq!(detached.summary.pq_output_count, note_count);
    assert_eq!(detached.summary.pq_fcmp_root, Some(expected_root));
    assert_eq!(
        detached.summary.pq_outputs_digest,
        Some(veylith_ledger::compute_pq_outputs_digest(&all_pq_outputs))
    );
    let detached_bytes = serde_json::to_vec(&detached).unwrap().len();
    let inline_notes_bytes = serde_json::to_vec(&all_pq_outputs).unwrap().len();
    assert!(
        inline_notes_bytes > 100_000,
        "expected > 100 KB of omitted PQ note payloads, got {inline_notes_bytes} B"
    );
    assert!(
        detached_bytes < 512 * 1024,
        "detached checkpoint must stay compact (< 512 KiB), got {detached_bytes} B"
    );

    let genesis_committee: Vec<veylith_consensus::EpochValidator> = pq_vals
        .iter()
        .map(|kp| veylith_consensus::EpochValidator {
            burn_commitment: kp.validator_id(),
            epoch_slope_root: kp.public_key().pk_commitment(),
        })
        .collect();
    let make_obs = || {
        NodeEngine::new_pq_observer(
            NodeConfig {
                seed: 14_499,
                mode: NodeMode::Testnet,
                enable_faucet: false,
                faucet_cooldown_secs: 0,
                max_faucet_vylt: 100,
                validator_slots: Some(Vec::new()),
                epoch_rounds: Some(128),
            },
            None,
            genesis_committee.clone(),
            Some(faucet_kp.account_id()),
        )
        .expect("boot observer")
    };

    // 1. Pre-fetch quorum gate must reject sub-quorum / forged detached bundles before fetching notes.
    let mut forged = detached.clone();
    forged.attestations.clear();
    let mut check_obs = make_obs();
    assert!(
        check_obs
            .verify_checkpoint_quorum_for_detached_fetch(&forged)
            .is_err(),
        "sub-quorum detached checkpoint must be rejected before note fetch"
    );
    assert!(check_obs
        .verify_checkpoint_quorum_for_detached_fetch(&detached)
        .is_ok());

    // 2. Direct import with missing or truncated PQ notes must fail.
    assert!(check_obs
        .import_verified_checkpoint(detached.clone())
        .is_err());
    assert!(check_obs
        .import_verified_checkpoint_with_pq_outputs(
            detached.clone(),
            all_pq_outputs[..note_count - 1].to_vec(),
        )
        .is_err());

    // 3. Flipping a single memo byte (leaving note_commitment & pq_fcmp_root identical!) must fail.
    let mut tampered_memo = all_pq_outputs.clone();
    tampered_memo[7].output.memo.ciphertext[0] ^= 0x01;
    assert!(
        check_obs
            .import_verified_checkpoint_with_pq_outputs(detached.clone(), tampered_memo)
            .is_err(),
        "tampered memo ciphertext must be rejected by attested pq_outputs_digest"
    );

    // 4. Authentic detached import succeeds identically.
    check_obs
        .import_verified_checkpoint_with_pq_outputs(detached, all_pq_outputs.clone())
        .expect("authentic detached checkpoint import");
    assert_eq!(check_obs.ledger.pq_committed_outputs, all_pq_outputs);
    assert_eq!(check_obs.ledger.pq_note_tree.root(), expected_root);

    // 5. End-to-end live P2P observer pull-sync across detached checkpoint + paginated PqNotesPage.
    let val_arc = Arc::new(RwLock::new(eng_val));
    let shutdown = Arc::new(AtomicBool::new(false));
    let h_val = spawn_p2p_sync_loop(Arc::clone(&val_arc), Arc::clone(&shutdown));

    let p2p_obs = Arc::new(
        veylith_net::P2pNode::spawn("127.0.0.1:0", 14_411, 1, dcfg, vec![p2p_val.local_addr()])
            .expect("obs p2p"),
    );
    p2p_obs.enable_pq_only_mode();
    p2p_obs
        .pin_tcp_peer(p2p_val.local_addr(), p2p_val.tcp_peer_pin())
        .expect("pin val on obs");
    let mut live_obs = make_obs();
    live_obs.attach_p2p(Arc::clone(&p2p_obs));
    let obs_arc = Arc::new(RwLock::new(live_obs));
    let h_obs = spawn_p2p_sync_loop(Arc::clone(&obs_arc), Arc::clone(&shutdown));

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut synced = false;
    while Instant::now() < deadline {
        let g = obs_arc.read().unwrap();
        if g.next_round >= target_round
            && g.ledger.pq_committed_outputs.len() == note_count
            && g.ledger.pq_note_tree.root() == expected_root
            && g.ledger.pq_shielded_pool_motes == shield_total
        {
            synced = true;
            break;
        }
        drop(g);
        std::thread::sleep(Duration::from_millis(50));
    }

    shutdown.store(true, Ordering::Release);
    let _ = h_obs.join();
    let _ = h_val.join();
    assert!(
        synced,
        "observer must hydrate detached PQ checkpoint via P2P paginated PqNotesPage"
    );
}

#[test]
fn verify_pq_disclosure_validates_opening_and_rejects_tamper_or_non_canonical_limbs() {
    use veylith_crypto::poseidon2::GOLDILOCKS_MODULUS;
    use veylith_crypto::pq_kem::HybridKemKeypair;
    use veylith_crypto::{
        DeterministicRng, EncryptedMemo, TrapdoorValidatorKey, MEMO_PLAINTEXT_LEN,
    };
    use veylith_ledger::{IndexedPqOutput, PqShieldedOutput};

    let mut rng = DeterministicRng::from_seed(14_501);
    let cl_vals: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_vals: Vec<veylith_crypto::MlDsa65Keypair> = (0..4usize)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = (i as u8) + 141;
            s[31] = 0xD1;
            veylith_crypto::MlDsa65Keypair::from_seed(&s).expect("pq val")
        })
        .collect();
    let faucet_kp = veylith_crypto::MlDsa65Keypair::from_seed(&[0xD2; 32]).expect("faucet");
    let mut eng = NodeEngine::new_with_store_and_faucet_pq_full(
        NodeConfig {
            seed: 14_501,
            mode: NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: Some(64),
        },
        None,
        cl_vals,
        pq_vals,
        None,
        Some(faucet_kp.clone()),
        None,
        true,
    )
    .expect("boot pq node");

    let kem = HybridKemKeypair::generate(&mut rng).expect("kem");
    let (_, ct) = kem.public_key().encapsulate(&mut rng).expect("encapsulate");
    let owner_pk = [11u64, 22, 33, 44];
    let value_motes = 2 * veylith_ledger::MOTES_PER_VYLT;
    let rho = 777u64;
    let rcm = 888u64;
    let cm = veylith_prover::compute_note_commitment(owner_pk, value_motes, 0, rho, rcm);

    let mut snap = eng.ledger.to_snapshot();
    let mut tree = veylith_prover::FcmpTree::default();
    let r0 = tree.root();
    tree.append(cm).expect("append");
    let r1 = tree.root();
    snap.pq_committed_outputs.push(IndexedPqOutput {
        leaf_index: 0,
        output: PqShieldedOutput {
            note_commitment: cm,
            kem_ct: ct,
            memo: EncryptedMemo {
                ciphertext: vec![0xAA; MEMO_PLAINTEXT_LEN],
                tag: [0xBB; 32],
            },
        },
    });
    let acct = snap
        .transparent_accounts
        .iter_mut()
        .find(|(id, _)| *id == faucet_kp.account_id())
        .expect("faucet acct");
    acct.1.balance_motes -= value_motes;
    snap.pq_shielded_pool_motes += value_motes;
    snap.valid_fcmp_roots = vec![r0, r1];
    eng.ledger = veylith_ledger::LedgerState::from_snapshot(snap).expect("load snap");

    let valid_req = VerifyPqDisclosureRequest {
        leaf_index: 0,
        owner_pk,
        value_motes,
        rho,
        rcm,
    };
    let ok = eng.verify_pq_disclosure(&valid_req).expect("verify ok");
    assert!(ok.verified);
    assert_eq!(ok.value_motes, value_motes);
    assert_eq!(ok.owner_pk, owner_pk);
    assert_eq!(ok.note_commitment, cm);

    // Wrong value must return verified=false.
    let mut wrong_val = valid_req.clone();
    wrong_val.value_motes += 1;
    assert!(!eng.verify_pq_disclosure(&wrong_val).unwrap().verified);

    // Non-canonical Goldilocks limb must return verified=false even if reduced mod p matches.
    let mut non_canon = valid_req.clone();
    non_canon.rho = GOLDILOCKS_MODULUS + rho;
    assert!(!eng.verify_pq_disclosure(&non_canon).unwrap().verified);

    // Value exceeding 59-bit bound or zero must return verified=false.
    let mut zero_val = valid_req.clone();
    zero_val.value_motes = 0;
    assert!(!eng.verify_pq_disclosure(&zero_val).unwrap().verified);

    // Out-of-bounds leaf index returns Err.
    let mut bad_leaf = valid_req;
    bad_leaf.leaf_index = 99;
    assert!(eng.verify_pq_disclosure(&bad_leaf).is_err());
}

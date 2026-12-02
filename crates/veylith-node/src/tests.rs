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
    node.ledger
        .mint_bridged_asset_note(
            ShieldedOutput::new_asset(btc, stealth_btc, commit_btc, range_btc, memo_btc),
            500,
        )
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
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));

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
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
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
    let _ = health_stream.set_read_timeout(Some(Duration::from_secs(2)));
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
    let deadline = Instant::now() + Duration::from_secs(3);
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
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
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
    let mut stream = TcpStream::connect(addr).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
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

fn http_get_raw(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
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
    let r0_deadline = Instant::now() + Duration::from_secs(4);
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

    let commit_deadline = Instant::now() + Duration::from_secs(5);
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

    let deadline = Instant::now() + Duration::from_secs(6);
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
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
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
    let r0_deadline = Instant::now() + Duration::from_secs(5);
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

    let fund_deadline = Instant::now() + Duration::from_secs(6);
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

    let conv_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < conv_deadline {
        let all_done = nodes.iter().all(|n| {
            let g = n.read().unwrap();
            g.ledger.spent_nullifiers.contains(&nf) && g.ledger.committed_outputs.len() == 2
        });
        if all_done {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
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

    // /api/tx enforces its tightened 512 KiB limit and /api/onion enforces 64 KiB.
    let over_tx = vec![b'x'; 600 * 1024];
    let (tx_413, _) = http_post_bytes(addr, "/api/tx", "application/octet-stream", &over_tx);
    assert_eq!(
        tx_413, 413,
        "expected HTTP 413 for >512 KiB /api/tx payload"
    );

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
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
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

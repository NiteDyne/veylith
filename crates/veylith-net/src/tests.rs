use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::*;
use veylith_consensus::DagHeader;
use veylith_crypto::{
    derive_key_image_nullifier, derive_stealth_output, encrypt_note_memo, prove_blinding_excess,
    prove_spend_auth, random_scalar, DeterministicRng, RangeProof64, StealthKeypair,
};
use veylith_ledger::{
    compute_tx_binding, LedgerState, ShieldedOutput, ShieldedSpend, MOTES_PER_VYLT,
};

fn sample_shielded_tx(seed: u64) -> VeyTx {
    let mut rng = DeterministicRng::from_seed(seed);
    let mut ledger = LedgerState::bootstrap(100_000_000, [1u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);

    let (out_a, shared_a) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let blind_a = random_scalar(&mut rng);
    let amt = 500 * MOTES_PER_VYLT;
    let fee = 10_000u64;
    let (c_a, r_a) = RangeProof64::prove(&mut rng, amt, blind_a);
    let note_a = ShieldedOutput::new(
        out_a,
        c_a,
        r_a,
        encrypt_note_memo(shared_a, &out_a, amt, blind_a, "mesh-seed"),
    );
    let a0 = ledger.accumulator.root();
    let bnd0 = compute_tx_binding(1, a0, amt + fee, 0, fee, &[], &[note_a.commitment_hash]);
    ledger
        .apply_tx(&VeyTx::Mixed {
            anchor_root: a0,
            transparent_in_motes: amt + fee,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![note_a.clone()],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, blind_a, &bnd0),
        })
        .unwrap();

    let anchor = ledger.accumulator.root();
    let proof_a = ledger.accumulator.prove(0).unwrap();
    let (alice_sk, _) = alice.recover_output(&note_a.stealth).unwrap();
    let nf = derive_key_image_nullifier(alice_sk, &note_a.commitment_hash);

    let (out_b, shared_b) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let blind_b = random_scalar(&mut rng);
    let (c_b, r_b) = RangeProof64::prove(&mut rng, amt - fee, blind_b);
    let note_b = ShieldedOutput::new(
        out_b,
        c_b,
        r_b,
        encrypt_note_memo(shared_b, &out_b, amt - fee, blind_b, "mesh-tx"),
    );
    let binding = compute_tx_binding(
        0,
        anchor,
        0,
        0,
        fee,
        &[(note_a.commitment_hash, nf)],
        &[note_b.commitment_hash],
    );
    let (_, auth) = prove_spend_auth(&mut rng, alice_sk, &note_a.commitment_hash, &binding);

    VeyTx::Shielded {
        anchor_root: anchor,
        inputs: vec![ShieldedSpend {
            asset_id: note_a.asset_id,
            stealth: note_a.stealth,
            value_commit: note_a.value_commit,
            memo_digest: note_a.memo.digest(),
            nullifier: nf,
            membership_proof: proof_a,
            spend_auth: auth,
        }],
        outputs: vec![note_b],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, blind_b - blind_a, &binding),
    }
}

#[test]
fn dandelion_router_rotates_stem_relays_across_epochs_and_triggers_embargo_fallback() {
    let mut router = DandelionRouter::new(
        42,
        DandelionConfig {
            stem_out_degree: 2,
            fluff_prob_bps: 2500,
            embargo_ms: 500,
        },
    );
    let peers: Vec<SocketAddr> = (9000..9008u16)
        .map(|p| format!("127.0.0.1:{p}").parse().unwrap())
        .collect();

    let relays_e1 = router.stem_relays_for_epoch(1, &peers);
    let relays_e2 = router.stem_relays_for_epoch(2, &peers);
    assert_eq!(relays_e1.len(), 2);
    assert_eq!(relays_e2.len(), 2);
    assert_ne!(
        relays_e1, relays_e2,
        "stem relays must rotate across epochs"
    );

    let tx = sample_shielded_tx(50);
    let digest = PreVerifyGate::tx_digest(&tx).unwrap();
    router.track_embargo(digest, tx, 1_000);
    assert!(router.expired_embargoes(1_499).is_empty());
    let expired = router.expired_embargoes(1_500);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].0, digest);
}

#[test]
fn live_4_node_dandelion_stem_to_fluff_propagates_shielded_tx_across_mesh() {
    let cfg = DandelionConfig {
        stem_out_degree: 2,
        fluff_prob_bps: 3500,
        embargo_ms: 150,
    };
    let mut nodes = Vec::new();
    for i in 0..4u64 {
        nodes.push(P2pNode::spawn("127.0.0.1:0", 700 + i, 1, cfg, Vec::new()).unwrap());
    }
    let addrs: Vec<SocketAddr> = nodes.iter().map(P2pNode::local_addr).collect();
    for (i, node) in nodes.iter().enumerate() {
        let peers: Vec<SocketAddr> = addrs
            .iter()
            .enumerate()
            .filter_map(|(j, a)| (j != i).then_some(*a))
            .collect();
        node.set_peers(peers);
    }

    let tx = sample_shielded_tx(99);
    nodes[0]
        .submit_local_tx(tx.clone())
        .expect("origin node accepts valid shielded tx into stem phase");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if nodes.iter().all(|n| n.received_txs().contains(&tx)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    for (i, node) in nodes.iter().enumerate() {
        assert!(
            node.received_txs().contains(&tx),
            "node {i} did not receive Dandelion++ fluffed tx"
        );
    }
    let total_stem_hops: usize = nodes.iter().skip(1).map(P2pNode::stem_hops_seen).sum();
    assert!(
        total_stem_hops >= 1,
        "transaction must traverse at least one Dandelion++ Stem hop before Fluff"
    );

    for node in &mut nodes {
        node.shutdown();
    }
}

#[test]
fn preverify_gate_blocks_forged_tx_and_oversized_frame_and_bans_peer() {
    let mut table = PeerTable::default();
    let peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();
    assert!(!table.is_banned(&peer));
    table.adjust(peer, PENALTY_OVERSIZED_FRAME);
    assert!(!table.is_banned(&peer));
    table.adjust(peer, PENALTY_OVERSIZED_FRAME);
    assert!(table.is_banned(&peer));

    let mut victim =
        P2pNode::spawn("127.0.0.1:0", 11, 1, DandelionConfig::default(), Vec::new()).unwrap();
    let mut peer_node =
        P2pNode::spawn("127.0.0.1:0", 12, 1, DandelionConfig::default(), Vec::new()).unwrap();
    victim.set_peers(vec![peer_node.local_addr()]);
    peer_node.set_peers(vec![victim.local_addr()]);

    let mut forged = sample_shielded_tx(105);
    if let VeyTx::Shielded { outputs, .. } = &mut forged {
        outputs[0].range_proof.a_commit[0] ^= 0xFF;
    }
    assert!(PreVerifyGate::preverify_tx(&forged).is_err());

    let mut stream = EncryptedPeerStream::connect(&victim.local_addr()).unwrap();
    let adv_local = stream.inner_mut().local_addr().unwrap();
    let bad_msg = WireMessage::TxFluff(Box::new(forged));
    for _ in 0..4 {
        let _ = stream.write_msg(&bad_msg);
        std::thread::sleep(Duration::from_millis(15));
    }

    let ban_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < ban_deadline && !victim.is_banned(&adv_local) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        victim.is_banned(&adv_local),
        "offending peer must be auto-banned"
    );
    assert!(
        victim.received_txs().is_empty(),
        "victim node must not accept forged tx"
    );
    assert!(
        peer_node.received_txs().is_empty(),
        "honest peer must never receive forged tx relayed by victim"
    );

    let mut dos_stream = EncryptedPeerStream::connect(&victim.local_addr()).unwrap();
    let dos_local = dos_stream.inner_mut().local_addr().unwrap();
    let fake_len = (5 * 1024 * 1024u32).to_be_bytes();
    let _ = dos_stream.inner_mut().write_all(&fake_len);
    let _ = dos_stream.inner_mut().flush();

    let pen_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < pen_deadline && victim.peer_score(&dos_local) == 0 {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(victim.peer_score(&dos_local), PENALTY_OVERSIZED_FRAME);

    victim.shutdown();
    peer_node.shutdown();
}

#[test]
fn binary_wire_tx_fluff_under_26kb() {
    let tx = sample_shielded_tx(99);
    let encoded = encode_wire_message(&WireMessage::TxFluff(Box::new(tx))).unwrap();
    assert!(
        encoded.len() < 3_000,
        "binary WireMessage::TxFluff with 672B Bulletproofs ({} bytes) should be under 3 KB",
        encoded.len()
    );
    assert_eq!(
        decode_wire_message(&encoded).unwrap(),
        WireMessage::TxFluff(Box::new(sample_shielded_tx(99)))
    );
}

#[test]
fn encrypted_wire_capture_hides_plaintext_tokens_and_rejects_bit_flip() {
    let tx = sample_shielded_tx(305);
    let msg = WireMessage::TxFluff(Box::new(tx));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let recv_thread = std::thread::spawn(move || {
        let (raw_srv, _) = listener.accept().unwrap();
        let mut srv = EncryptedPeerStream::accept(raw_srv).unwrap();
        srv.read_msg()
    });

    let tap_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_ref = Arc::clone(&captured);
    let tap_thread = std::thread::spawn(move || {
        let (mut inbound, _) = tap_listener.accept().unwrap();
        let mut outbound = TcpStream::connect(addr).unwrap();
        let mut in_clone = inbound.try_clone().unwrap();
        let mut out_clone = outbound.try_clone().unwrap();
        let s2c = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = out_clone.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let _ = in_clone.write_all(&buf[..n]);
            }
        });
        let mut buf = [0u8; 4096];
        while let Ok(n) = inbound.read(&mut buf) {
            if n == 0 {
                break;
            }
            if let Ok(mut g) = captured_ref.lock() {
                g.extend_from_slice(&buf[..n]);
            }
            if outbound.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = outbound.shutdown(std::net::Shutdown::Both);
        let _ = s2c.join();
    });

    let mut cli = EncryptedPeerStream::connect(&tap_addr).unwrap();
    cli.write_msg(&msg).unwrap();
    drop(cli);
    let received = recv_thread
        .join()
        .unwrap()
        .expect("encrypted frame decodes");
    assert_eq!(received, msg);
    let _ = tap_thread.join();

    let raw_bytes = captured.lock().unwrap().clone();
    assert!(!raw_bytes.is_empty());
    for needle in [
        b"TxFluff".as_slice(),
        b"TxStem".as_slice(),
        b"DagHeaderBroadcast".as_slice(),
    ] {
        assert!(
            !raw_bytes.windows(needle.len()).any(|w| w == needle),
            "plaintext protocol string leaked on encrypted TCP wire"
        );
    }

    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    let bad_srv = std::thread::spawn(move || {
        let (raw_srv, _) = bad_listener.accept().unwrap();
        let mut srv = EncryptedPeerStream::accept(raw_srv).unwrap();
        srv.read_msg()
    });
    let tamper_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tamper_addr = tamper_listener.local_addr().unwrap();
    let tamper_thread = std::thread::spawn(move || {
        let (mut inbound, _) = tamper_listener.accept().unwrap();
        let mut outbound = TcpStream::connect(bad_addr).unwrap();
        let mut h1 = vec![0u8; crate::wire::TCP_HANDSHAKE_MSG1_LEN];
        inbound.read_exact(&mut h1).unwrap();
        outbound.write_all(&h1).unwrap();
        let mut h2 = vec![0u8; crate::wire::TCP_HANDSHAKE_MSG2_LEN];
        outbound.read_exact(&mut h2).unwrap();
        inbound.write_all(&h2).unwrap();
        let mut h3 = vec![0u8; crate::wire::TCP_HANDSHAKE_MSG3_LEN];
        inbound.read_exact(&mut h3).unwrap();
        outbound.write_all(&h3).unwrap();
        let mut frame = Vec::new();
        inbound.read_to_end(&mut frame).unwrap();
        if frame.len() > 10 {
            frame[6] ^= 0x01;
        }
        let _ = outbound.write_all(&frame);
    });
    let mut cli2 = EncryptedPeerStream::connect(&tamper_addr).unwrap();
    cli2.write_msg(&msg).unwrap();
    drop(cli2);
    let _ = tamper_thread.join();
    assert!(matches!(
        bad_srv.join().unwrap(),
        Err(NetError::Serialization(_))
    ));
}

#[test]
fn three_node_pex_discovery_and_header_broadcast() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let mut node_a =
        P2pNode::spawn("127.0.0.1:0", 1, 1, DandelionConfig::default(), Vec::new()).unwrap();
    let mut node_b =
        P2pNode::spawn("127.0.0.1:0", 2, 1, DandelionConfig::default(), Vec::new()).unwrap();
    let mut node_c =
        P2pNode::spawn("127.0.0.1:0", 3, 1, DandelionConfig::default(), Vec::new()).unwrap();

    let addr_c = node_c.local_addr();
    node_a.set_peers(vec![node_b.local_addr()]);
    node_b.set_peers(vec![addr_c]);
    node_c.set_peers(vec![node_b.local_addr()]);

    node_a.announce_peers();
    let learn_a_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < learn_a_deadline && !node_b.known_peers().contains(&node_a.local_addr())
    {
        std::thread::sleep(Duration::from_millis(15));
    }
    node_b.announce_peers();

    let pex_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < pex_deadline && !node_a.known_peers().contains(&addr_c) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        node_a.known_peers().contains(&addr_c),
        "node A must discover node C through node B PeerExchange"
    );

    let mut rng = DeterministicRng::from_seed(808);
    let val = TrapdoorValidatorKey::generate(&mut rng);
    let sched = val.prepare_epoch(1, 16).unwrap();
    let placeholder = val.sign_round_header(&sched, 0, [0u8; 32]).unwrap();
    let mut hdr = DagHeader::new(
        1,
        0,
        val.burn_commitment,
        Vec::new(),
        [0x55; 32],
        placeholder,
    );
    let d = hdr.digest();
    hdr.round_sig = val.sign_round_header(&sched, 0, d).unwrap();
    node_a.broadcast_header(hdr.clone()).unwrap();

    let hdr_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < hdr_deadline && !node_c.received_headers_since(0).contains(&hdr) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(node_c.received_headers_since(0).contains(&hdr));

    node_a.shutdown();
    node_b.shutdown();
    node_c.shutdown();
}

#[test]
fn preverify_header_rejects_forged_sig_and_peer_table_bans_external_ip_across_ports() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(555);
    let key = TrapdoorValidatorKey::generate(&mut rng);
    let sched = key.prepare_epoch(1, 8).unwrap();
    let placeholder = key.sign_round_header(&sched, 0, [0u8; 32]).unwrap();
    let mut hdr = DagHeader::new(
        1,
        0,
        key.burn_commitment,
        Vec::new(),
        [9u8; 32],
        placeholder,
    );
    let digest = hdr.digest();
    hdr.round_sig = key.sign_round_header(&sched, 0, digest).unwrap();
    assert_eq!(PreVerifyGate::preverify_header(&hdr).unwrap(), digest);

    let mut bad_suite = hdr.clone();
    bad_suite.crypto_suite = 0x42;
    assert!(!is_supported_dag_header_suite(bad_suite.crypto_suite));
    assert!(matches!(
        PreVerifyGate::preverify_header(&bad_suite),
        Err(NetError::InvalidHeader(_))
    ));

    let mut forged = hdr;
    forged.round_sig.response[0] ^= 0x55;
    assert!(PreVerifyGate::preverify_header(&forged).is_err());

    let mut table = PeerTable::default();
    let p1: SocketAddr = "203.0.113.10:40001".parse().unwrap();
    let p2: SocketAddr = "203.0.113.10:40002".parse().unwrap();
    table.adjust(p1, PENALTY_OVERSIZED_FRAME);
    table.adjust(p1, PENALTY_OVERSIZED_FRAME);
    assert!(table.is_banned(&p1));
    assert!(
        table.is_banned(&p2),
        "non-loopback IP ban must block reconnects from new ephemeral ports"
    );
}

#[test]
fn quic_mesh_dandelion_pex_and_header_broadcast() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let dcfg = DandelionConfig {
        stem_out_degree: 1,
        fluff_prob_bps: 3500,
        embargo_ms: 150,
    };
    let mut node_a =
        P2pNode::spawn_with_transport("127.0.0.1:0", P2pTransport::Quic, 101, 1, dcfg, Vec::new())
            .unwrap();
    let mut node_b =
        P2pNode::spawn_with_transport("127.0.0.1:0", P2pTransport::Quic, 102, 1, dcfg, Vec::new())
            .unwrap();
    let mut node_c =
        P2pNode::spawn_with_transport("127.0.0.1:0", P2pTransport::Quic, 103, 1, dcfg, Vec::new())
            .unwrap();

    let addr_c = node_c.local_addr();
    node_a.set_peers(vec![node_b.local_addr()]);
    node_b.set_peers(vec![addr_c]);
    node_c.set_peers(vec![node_b.local_addr()]);

    node_a.announce_peers();
    std::thread::sleep(Duration::from_millis(60));
    node_b.announce_peers();

    let pex_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < pex_deadline && !node_a.known_peers().contains(&addr_c) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        node_a.known_peers().contains(&addr_c),
        "QUIC node A must discover C via node B PEX"
    );

    let tx = sample_shielded_tx(412);
    node_a
        .submit_local_tx(tx.clone())
        .expect("QUIC origin submits tx");

    let tx_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < tx_deadline
        && (!node_b.received_txs().contains(&tx) || !node_c.received_txs().contains(&tx))
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(node_b.received_txs().contains(&tx));
    assert!(node_c.received_txs().contains(&tx));

    let mut rng = DeterministicRng::from_seed(919);
    let val = TrapdoorValidatorKey::generate(&mut rng);
    let sched = val.prepare_epoch(1, 16).unwrap();
    let placeholder = val.sign_round_header(&sched, 0, [0u8; 32]).unwrap();
    let mut hdr = DagHeader::new(
        1,
        0,
        val.burn_commitment,
        Vec::new(),
        [0x33; 32],
        placeholder,
    );
    let d = hdr.digest();
    hdr.round_sig = val.sign_round_header(&sched, 0, d).unwrap();
    node_a.broadcast_header(hdr.clone()).unwrap();

    let hdr_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < hdr_deadline && !node_c.received_headers_since(0).contains(&hdr) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(node_c.received_headers_since(0).contains(&hdr));

    node_a.shutdown();
    node_b.shutdown();
    node_c.shutdown();
}

#[test]
fn quic_rejects_oversized_or_malformed_frames_and_bans_peer() {
    let mut victim = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::Quic,
        51,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();

    let mut forged = sample_shielded_tx(505);
    if let VeyTx::Shielded { outputs, .. } = &mut forged {
        outputs[0].range_proof.a_commit[0] ^= 0xFF;
    }
    let forged_msgs = [
        WireMessage::TxFluff(Box::new(forged.clone())),
        WireMessage::TxFluff(Box::new(forged)),
    ];
    let adv_addr = crate::quic::test_support::raw_client_send_oversized_and_bad_frames(
        victim.local_addr(),
        &forged_msgs,
        Some(5 * 1024 * 1024),
    )
    .expect("send adversarial QUIC frames");

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !victim.is_banned(&adv_addr) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        victim.is_banned(&adv_addr),
        "2 forged payloads + oversized frame must ban offending QUIC peer"
    );
    assert!(victim.received_txs().is_empty());

    victim.shutdown();
}

#[test]
fn obfs_bridge_hides_wire_traffic_and_silently_drops_active_probers() {
    use std::net::Shutdown;
    use veylith_crypto::onion::{build_onion_packet, ONION_PACKET_BYTES};

    let mut victim = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        81,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();

    let mut tls_probe = TcpStream::connect(victim.local_addr()).unwrap();
    let probe_addr = tls_probe.local_addr().unwrap();
    let _ = tls_probe.set_read_timeout(Some(Duration::from_millis(800)));
    let mut fake_tls = vec![0x16, 0x03, 0x01, 0x00, 0x7b];
    fake_tls.extend_from_slice(&[0xAB; 123]);
    tls_probe.write_all(&fake_tls).unwrap();
    let _ = tls_probe.shutdown(Shutdown::Write);
    let mut probe_reply = Vec::new();
    let _ = tls_probe.read_to_end(&mut probe_reply);
    assert!(
        probe_reply.is_empty(),
        "active TLS DPI prober must receive 0 response bytes, got {}",
        probe_reply.len()
    );

    let mut http_probe = TcpStream::connect(victim.local_addr()).unwrap();
    let _ = http_probe.set_read_timeout(Some(Duration::from_millis(800)));
    http_probe
        .write_all(b"GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n")
        .unwrap();
    let _ = http_probe.shutdown(Shutdown::Write);
    let mut http_reply = Vec::new();
    let _ = http_probe.read_to_end(&mut http_reply);
    assert!(http_reply.is_empty());

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && victim.peer_score(&probe_addr) == 0 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(victim.peer_score(&probe_addr) < 0);

    let bridge_key = BridgeKeypair::from_seed(9090);
    let server_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let srv_key = bridge_key.clone();
    let tx = sample_shielded_tx(8181);
    let tx_expected = tx.clone();

    let tap_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();

    let srv_handle = std::thread::spawn(move || {
        let (sock, _) = server_listener.accept().unwrap();
        let mut obfs = ObfsBridgeStream::accept(sock, &srv_key).unwrap();
        let msg = obfs.read_msg().unwrap();
        assert_eq!(msg, WireMessage::TxFluff(Box::new(tx_expected)));
    });

    let tap_handle = std::thread::spawn(move || {
        let (mut c_sock, _) = tap_listener.accept().unwrap();
        let mut s_sock = TcpStream::connect(server_addr).unwrap();
        let mut c2s_wire = Vec::new();
        let mut c_read = c_sock.try_clone().unwrap();
        let mut s_write = s_sock.try_clone().unwrap();
        let fwd_c2s = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = c_read.read(&mut buf) {
                if n == 0 {
                    let _ = s_write.shutdown(Shutdown::Write);
                    break;
                }
                c2s_wire.extend_from_slice(&buf[..n]);
                if s_write.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            c2s_wire
        });
        let mut buf = [0u8; 4096];
        while let Ok(n) = s_sock.read(&mut buf) {
            if n == 0 {
                let _ = c_sock.shutdown(Shutdown::Write);
                break;
            }
            if c_sock.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        fwd_c2s.join().unwrap()
    });

    let mut client = ObfsBridgeStream::connect(&tap_addr, &bridge_key.public()).unwrap();
    client
        .write_msg(&WireMessage::TxFluff(Box::new(tx.clone())))
        .unwrap();
    drop(client);
    let captured = tap_handle.join().unwrap();
    srv_handle.join().unwrap();

    let wire_str = String::from_utf8_lossy(&captured);
    assert!(!wire_str.contains("Shielded") && !wire_str.contains("HTTP"));
    assert!(captured.len() >= 100);
    assert_eq!(
        build_onion_packet(
            &mut DeterministicRng::from_seed(11),
            &[veylith_crypto::onion::OnionHop {
                node_pubkey: victim.onion_pubkey(),
                next_addr: None,
            }],
            b"ok",
        )
        .unwrap()
        .encode_bytes()
        .unwrap()
        .len(),
        ONION_PACKET_BYTES
    );

    let mut peer_node = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        82,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    victim.set_peers(vec![peer_node.local_addr()]);
    victim
        .add_bridge_peer(peer_node.local_addr(), peer_node.onion_pubkey())
        .unwrap();
    peer_node
        .add_bridge_peer(victim.local_addr(), victim.onion_pubkey())
        .unwrap();
    victim.submit_local_tx(tx.clone()).unwrap();

    let tx_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < tx_deadline && !peer_node.received_txs().contains(&tx) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(peer_node.received_txs().contains(&tx));

    peer_node.shutdown();
    victim.shutdown();
}

#[test]
fn two_hop_sphinx_onion_relay_hides_tx_from_entry_and_delivers_to_exit() {
    use veylith_crypto::onion::{build_onion_packet, OnionHop, ONION_PACKET_BYTES};

    let mut node_entry = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        101,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let mut node_exit = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        102,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let mut node_observer = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        103,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();

    node_entry
        .add_bridge_peer(node_exit.local_addr(), node_exit.onion_pubkey())
        .unwrap();
    node_exit.set_peers(vec![node_observer.local_addr()]);
    node_exit
        .add_bridge_peer(node_observer.local_addr(), node_observer.onion_pubkey())
        .unwrap();

    let tx = sample_shielded_tx(7007);
    let hops = vec![
        OnionHop {
            node_pubkey: node_entry.onion_pubkey(),
            next_addr: Some(node_exit.local_addr().to_string()),
        },
        OnionHop {
            node_pubkey: node_exit.onion_pubkey(),
            next_addr: None,
        },
    ];
    let mut rng = DeterministicRng::from_seed(555);
    let packet = build_onion_packet(&mut rng, &hops, &tx.encode_binary()).unwrap();
    assert_eq!(packet.encode_bytes().unwrap().len(), ONION_PACKET_BYTES);

    let mut client =
        ObfsBridgeStream::connect(&node_entry.local_addr(), &node_entry.onion_pubkey()).unwrap();
    client
        .write_msg(&WireMessage::OnionRelay(Box::new(packet.clone())))
        .unwrap();
    drop(client);

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline
        && (!node_exit.received_txs().contains(&tx) || !node_observer.received_txs().contains(&tx))
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        node_exit.received_txs().contains(&tx),
        "exit node must peel and recover tx"
    );
    assert!(
        node_observer.received_txs().contains(&tx),
        "exit node must propagate peeled tx into Dandelion++ mesh"
    );
    assert!(
        node_entry.received_txs().is_empty(),
        "entry relay must NOT learn plaintext transaction"
    );
    assert_eq!(node_entry.stem_hops_seen(), 0);

    let mut replay_client =
        ObfsBridgeStream::connect(&node_entry.local_addr(), &node_entry.onion_pubkey()).unwrap();
    let replay_addr = replay_client.local_addr().unwrap();
    replay_client
        .write_msg(&WireMessage::OnionRelay(Box::new(packet)))
        .unwrap();
    drop(replay_client);
    let replay_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < replay_deadline && node_entry.peer_score(&replay_addr) == 0 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(node_entry.peer_score(&replay_addr) <= PENALTY_INVALID_PAYLOAD);

    node_observer.shutdown();
    node_exit.shutdown();
    node_entry.shutdown();
}

#[test]
fn obfs_bridge_rejects_replayed_client_handshake_with_zero_bytes() {
    use std::net::Shutdown;

    let mut bridge = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        601,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let bridge_addr = bridge.local_addr();
    let bridge_pk = bridge.onion_pubkey();

    let tap_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tap_addr = tap_listener.local_addr().unwrap();
    let tap_thread = std::thread::spawn(move || {
        let (mut c_sock, _) = tap_listener.accept().unwrap();
        let mut s_sock = TcpStream::connect(bridge_addr).unwrap();
        let mut c_read = c_sock.try_clone().unwrap();
        let mut s_write = s_sock.try_clone().unwrap();
        let c2s = std::thread::spawn(move || {
            let mut captured_hello = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = c_read.read(&mut buf) {
                if n == 0 {
                    let _ = s_write.shutdown(Shutdown::Write);
                    break;
                }
                captured_hello.extend_from_slice(&buf[..n]);
                if s_write.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            captured_hello
        });
        let mut buf = [0u8; 4096];
        while let Ok(n) = s_sock.read(&mut buf) {
            if n == 0 {
                let _ = c_sock.shutdown(Shutdown::Write);
                break;
            }
            if c_sock.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        c2s.join().unwrap()
    });

    let mut legit = ObfsBridgeStream::connect(&tap_addr, &bridge_pk).unwrap();
    let tx = sample_shielded_tx(602);
    legit
        .write_msg(&WireMessage::TxFluff(Box::new(tx.clone())))
        .unwrap();
    drop(legit);
    let captured = tap_thread.join().unwrap();
    assert!(captured.len() >= 65);

    let tx_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < tx_deadline && !bridge.received_txs().contains(&tx) {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(bridge.received_txs().contains(&tx));

    let mut replay_sock = TcpStream::connect(bridge_addr).unwrap();
    let replay_peer = replay_sock.local_addr().unwrap();
    let _ = replay_sock.set_read_timeout(Some(Duration::from_millis(800)));
    replay_sock.write_all(&captured).unwrap();
    let _ = replay_sock.shutdown(Shutdown::Write);
    let mut reply_buf = Vec::new();
    let _ = replay_sock.read_to_end(&mut reply_buf);
    assert!(
        reply_buf.is_empty(),
        "replayed ObfsBridge handshake must emit 0 response bytes, got {}",
        reply_buf.len()
    );

    let score_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < score_deadline && bridge.peer_score(&replay_peer) == 0 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(bridge.peer_score(&replay_peer) <= PENALTY_INVALID_PAYLOAD);

    bridge.shutdown();
}

#[test]
fn onion_relay_blocks_ssrf_to_unknown_next_hop() {
    use veylith_crypto::onion::{build_onion_packet, OnionHop};

    let mut relay = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        701,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();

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

    let fake_exit = OnionKeypair::from_seed(702);
    let pkt = build_onion_packet(
        &mut DeterministicRng::from_seed(703),
        &[
            OnionHop {
                node_pubkey: relay.onion_pubkey(),
                next_addr: Some(trap_addr.to_string()),
            },
            OnionHop {
                node_pubkey: fake_exit.public(),
                next_addr: None,
            },
        ],
        b"ssrf-probe",
    )
    .unwrap();

    let mut cli = ObfsBridgeStream::connect(&relay.local_addr(), &relay.onion_pubkey()).unwrap();
    let cli_addr = cli.local_addr().unwrap();
    cli.write_msg(&WireMessage::OnionRelay(Box::new(pkt.clone())))
        .unwrap();
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(
        relay.peer_score(&cli_addr),
        0,
        "previous relay hop must not be penalized for inner next_addr"
    );
    assert_eq!(
        trap_hits.load(Ordering::Acquire),
        0,
        "unknown onion next_hop must never be dialed"
    );

    // Replaying the same outer OnionRelay packet IS penalized as a hop replay.
    cli.write_msg(&WireMessage::OnionRelay(Box::new(pkt)))
        .unwrap();
    drop(cli);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && relay.peer_score(&cli_addr) == 0 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(relay.peer_score(&cli_addr) <= PENALTY_INVALID_PAYLOAD);
    assert_eq!(trap_hits.load(Ordering::Acquire), 0);

    stop_trap.store(true, Ordering::Release);
    let _ = trap_thread.join();
    relay.shutdown();
}

#[test]
fn p2p_cursor_eviction_reports_gap_and_resyncs_next_cursor() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let mut node = P2pNode::spawn("127.0.0.1:0", 777, 1, DandelionConfig::default(), vec![])
        .expect("spawn p2p node");

    let mut rng = DeterministicRng::from_seed(778);
    let key = TrapdoorValidatorKey::generate(&mut rng);
    let sched = key.prepare_epoch(1, 64).unwrap();
    let placeholder = key.sign_round_header(&sched, 0, [0u8; 32]).unwrap();
    let mut hdr = DagHeader::new(
        1,
        0,
        key.burn_commitment,
        Vec::new(),
        [0x11; 32],
        placeholder,
    );
    let d = hdr.digest();
    hdr.round_sig = key.sign_round_header(&sched, 0, d).unwrap();
    let sample_tx = sample_shielded_tx(779);

    {
        let mut guard = node.inner.lock().unwrap();
        for _ in 0..(MAX_TRACKED_HEADERS + 5) {
            guard.push_header(hdr.clone());
        }
        for _ in 0..(MAX_TRACKED_TXS + 3) {
            guard.push_tx(sample_tx.clone());
        }
    }

    let (hdrs, next_hdr, hdr_dropped) = node.received_headers_since_with_cursor(0);
    assert!(hdr_dropped);
    assert_eq!(hdrs.len(), MAX_TRACKED_HEADERS);
    assert_eq!(next_hdr, MAX_TRACKED_HEADERS + 5);

    let (hdrs2, next_hdr2, hdr_dropped2) = node.received_headers_since_with_cursor(next_hdr);
    assert!(!hdr_dropped2);
    assert!(hdrs2.is_empty());
    assert_eq!(next_hdr2, next_hdr);

    let (txs, next_tx, tx_dropped) = node.received_txs_since_with_cursor(0);
    assert!(tx_dropped);
    assert_eq!(txs.len(), MAX_TRACKED_TXS);
    assert_eq!(next_tx, MAX_TRACKED_TXS + 3);

    let (txs2, next_tx2, tx_dropped2) = node.received_txs_since_with_cursor(next_tx);
    assert!(!tx_dropped2);
    assert!(txs2.is_empty());
    assert_eq!(next_tx2, next_tx);

    node.shutdown();
}

#[test]
fn batch_manifest_wire_codec_and_p2p_relay_rejects_mismatched_root() {
    use veylith_consensus::compute_batch_root;

    let d1 = [0x11; 32];
    let d2 = [0x22; 32];
    let digests = vec![d1, d2];
    let root = compute_batch_root(&digests);

    let msg = WireMessage::BatchManifest {
        batch_root: root,
        tx_digests: digests.clone(),
    };
    let encoded = encode_wire_message(&msg).expect("encode valid manifest");
    assert_eq!(decode_wire_message(&encoded).unwrap(), msg);

    let mut bad_root = encoded.clone();
    bad_root[1] ^= 0x01;
    assert!(decode_wire_message(&bad_root).is_err());

    let empty = WireMessage::BatchManifest {
        batch_root: compute_batch_root(&[]),
        tx_digests: vec![],
    };
    assert!(encode_wire_message(&empty).is_err());

    let bad_msg = WireMessage::BatchManifest {
        batch_root: [0x99; 32],
        tx_digests: digests.clone(),
    };
    assert!(encode_wire_message(&bad_msg).is_err());

    let mut node_a = P2pNode::spawn("127.0.0.1:0", 901, 1, DandelionConfig::default(), vec![])
        .expect("spawn node_a");
    let mut node_b = P2pNode::spawn("127.0.0.1:0", 902, 1, DandelionConfig::default(), vec![])
        .expect("spawn node_b");
    node_a.set_peers(vec![node_b.local_addr()]);

    node_a
        .broadcast_manifest(root, digests.clone())
        .expect("broadcast manifest");

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got = Vec::new();
    while Instant::now() < deadline {
        let (items, next, dropped) = node_b.received_manifests_since_with_cursor(0);
        assert!(!dropped);
        if !items.is_empty() {
            got = items;
            assert_eq!(next, 1);
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(got, vec![(root, digests)]);

    node_a.shutdown();
    node_b.shutdown();
}

#[test]
fn quic_mtls_authenticates_pinned_peers_and_blocks_mitm_impersonation() {
    let mut node_a = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::Quic,
        911,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .expect("spawn QUIC node_a");
    let mut node_b = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::Quic,
        912,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .expect("spawn QUIC node_b");

    let addr_b = node_b.local_addr();
    let id_b = node_b.local_quic_peer_id().expect("node_b QUIC peer id");
    assert_ne!(
        node_a.local_quic_peer_id().expect("node_a QUIC peer id"),
        id_b
    );

    // Unauthenticated client lacking an mTLS client cert must be rejected.
    assert_eq!(
        quic::test_support::raw_unauthenticated_client_connect(addr_b),
        Err(NetError::InvalidHandshake)
    );

    // Pinned legitimate peer ID allows authenticated delivery.
    node_a.set_peers(vec![addr_b]);
    node_a.pin_quic_peer(addr_b, id_b);
    let tx_ok = sample_shielded_tx(1001);
    node_a
        .submit_local_tx(tx_ok.clone())
        .expect("submit authenticated tx");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !node_b.received_txs().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(node_b.received_txs(), vec![tx_ok]);

    // Wrong peer ID pin (MITM / cert swap) blocks outbound relay and penalizes peer.
    let mut wrong_id = id_b;
    wrong_id[0] ^= 0xFF;
    node_a.pin_quic_peer(addr_b, wrong_id);
    let tx_blocked = sample_shielded_tx(1002);
    let err = node_a
        .sender
        .send_wire(&addr_b, &WireMessage::TxFluff(Box::new(tx_blocked)));
    assert_eq!(err, Err(NetError::InvalidHandshake));
    assert!(node_a.peer_score(&addr_b) < 0);

    // Non-loopback inbound IP pin applies across ephemeral source ports, and TOFU uses bounded LRU eviction without evicting pinned peers.
    let pinned_addr: SocketAddr = "203.0.113.10:9000".parse().unwrap();
    let pinned = Mutex::new(HashMap::from([(pinned_addr, [0xAA; 32])]));
    let tofu = Mutex::new(quic::TofuCache::default());
    let eph_addr: SocketAddr = "203.0.113.10:41234".parse().unwrap();
    assert_eq!(
        quic::check_peer_identity_against_pins(eph_addr, [0xAA; 32], &pinned, &tofu, false),
        Ok([0xAA; 32])
    );
    assert_eq!(
        quic::check_peer_identity_against_pins(eph_addr, [0xBB; 32], &pinned, &tofu, false),
        Err(NetError::InvalidHandshake)
    );
    assert_eq!(
        quic::check_peer_identity_against_pins(eph_addr, [0xBB; 32], &pinned, &tofu, true),
        Err(NetError::InvalidHandshake)
    );
    for idx in 0..512u16 {
        let addr = SocketAddr::from(([198, 51, 100, (idx / 250) as u8], 10000 + idx));
        assert!(
            quic::check_peer_identity_against_pins(addr, [0x11; 32], &pinned, &tofu, true).is_ok()
        );
    }
    let first_tofu = SocketAddr::from(([198, 51, 100, 0], 10000));
    let second_tofu = SocketAddr::from(([198, 51, 100, 0], 10001));
    // Re-touch oldest TOFU peer so LRU promotes it and evicts the next-oldest peer on overflow.
    assert_eq!(
        quic::check_peer_identity_against_pins(first_tofu, [0x11; 32], &pinned, &tofu, true),
        Ok([0x11; 32])
    );
    let overflow_addr: SocketAddr = "198.51.100.99:19999".parse().unwrap();
    assert_eq!(
        quic::check_peer_identity_against_pins(overflow_addr, [0x22; 32], &pinned, &tofu, true),
        Ok([0x22; 32])
    );
    // Key mismatch on active TOFU entry still fails closed.
    assert_eq!(
        quic::check_peer_identity_against_pins(overflow_addr, [0x33; 32], &pinned, &tofu, true),
        Err(NetError::InvalidHandshake)
    );
    {
        let cache = tofu.lock().unwrap();
        assert_eq!(cache.len(), 512);
        assert!(cache.contains_key(&first_tofu));
        assert!(!cache.contains_key(&second_tofu));
        assert!(cache.contains_key(&overflow_addr));
    }
    // Explicitly pinned peer stays sticky despite TOFU churn, including IPv4-mapped IPv6 forms.
    let mapped_pinned: SocketAddr = "[::ffff:203.0.113.10]:9000".parse().unwrap();
    assert_eq!(
        quic::check_peer_identity_against_pins(mapped_pinned, [0xAA; 32], &pinned, &tofu, true),
        Ok([0xAA; 32])
    );
    assert_eq!(
        quic::check_peer_identity_against_pins(mapped_pinned, [0xCC; 32], &pinned, &tofu, true),
        Err(NetError::InvalidHandshake)
    );
    assert_eq!(
        quic::check_peer_identity_against_pins(pinned_addr, [0xAA; 32], &pinned, &tofu, true),
        Ok([0xAA; 32])
    );
    assert_eq!(
        quic::check_peer_identity_against_pins(pinned_addr, [0xCC; 32], &pinned, &tofu, true),
        Err(NetError::InvalidHandshake)
    );

    node_a.shutdown();
    node_b.shutdown();
}

struct TempDirGuard {
    path: std::path::PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "veylith_net_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn peer_book_atomic_save_load_roundtrip_and_overwrite() {
    let dir = TempDirGuard::new("peer_book_roundtrip");
    let book_path = dir.path.join("nested").join("peers.json");

    // Non-existent peer book returns empty list without error.
    assert_eq!(
        load_peer_book(&book_path).unwrap(),
        Vec::<SocketAddr>::new()
    );

    let peers_v1: Vec<SocketAddr> = vec![
        "203.0.113.10:9002".parse().unwrap(),
        "[2001:db8::1]:9003".parse().unwrap(),
    ];
    save_peer_book(&book_path, &peers_v1).unwrap();
    assert_eq!(load_peer_book(&book_path).unwrap(), peers_v1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&book_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Overwrite existing peer book atomically and ensure no leftover temp files remain.
    let peers_v2: Vec<SocketAddr> = vec!["198.51.100.42:9100".parse().unwrap()];
    save_peer_book(&book_path, &peers_v2).unwrap();
    assert_eq!(load_peer_book(&book_path).unwrap(), peers_v2);

    let entries: Vec<_> = std::fs::read_dir(book_path.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].file_name(), "peers.json");
}

#[test]
fn peer_book_rejects_corrupt_wrong_version_and_oversized_files() {
    let dir = TempDirGuard::new("peer_book_reject");

    let corrupt_path = dir.path.join("corrupt.json");
    std::fs::write(&corrupt_path, b"{not valid json").unwrap();
    assert!(matches!(
        load_peer_book(&corrupt_path),
        Err(NetError::Serialization(_))
    ));

    let bad_ver_path = dir.path.join("bad_ver.json");
    std::fs::write(
        &bad_ver_path,
        br#"{"version":99,"peers":["127.0.0.1:9000"]}"#,
    )
    .unwrap();
    assert!(matches!(
        load_peer_book(&bad_ver_path),
        Err(NetError::Serialization(_))
    ));

    let extra_field_path = dir.path.join("extra_field.json");
    std::fs::write(
        &extra_field_path,
        br#"{"version":1,"peers":[],"extra":123}"#,
    )
    .unwrap();
    assert!(matches!(
        load_peer_book(&extra_field_path),
        Err(NetError::Serialization(_))
    ));

    let oversized_path = dir.path.join("oversized.json");
    let oversized_len = usize::try_from(MAX_PEER_BOOK_FILE_BYTES).unwrap() + 128;
    std::fs::write(&oversized_path, vec![b' '; oversized_len]).unwrap();
    assert!(matches!(
        load_peer_book(&oversized_path),
        Err(NetError::Serialization(_))
    ));
}

#[test]
fn peer_book_filters_unspecified_duplicates_banned_loopback_and_enforces_cap() {
    let dir = TempDirGuard::new("peer_book_filter");
    let book_path = dir.path.join("peers.json");

    let mut noisy: Vec<SocketAddr> = vec![
        "0.0.0.0:9000".parse().unwrap(),
        "[::]:9000".parse().unwrap(),
        "[::ffff:0.0.0.0]:9000".parse().unwrap(),
        "255.255.255.255:9000".parse().unwrap(),
        "224.0.0.1:9000".parse().unwrap(),
        "203.0.113.1:0".parse().unwrap(),
        "127.0.0.1:9001".parse().unwrap(),
        "127.0.0.1:9001".parse().unwrap(),
    ];
    for idx in 0..(MAX_PERSISTED_PEERS + 50) {
        let a = ((idx / 250) + 1) as u8;
        let b = (idx % 250) as u8;
        noisy.push(SocketAddr::from(([198, 51, a, b], 9500)));
    }

    save_peer_book(&book_path, &noisy).unwrap();
    let loaded = load_peer_book(&book_path).unwrap();
    assert_eq!(loaded.len(), MAX_PERSISTED_PEERS);
    assert_eq!(loaded[0], "198.51.1.0:9500".parse::<SocketAddr>().unwrap());
    assert!(loaded.iter().all(is_valid_peer_addr));
    assert!(loaded.iter().all(|a| !is_loopback_ip(&a.ip())));
    let unique: std::collections::HashSet<SocketAddr> = loaded.iter().copied().collect();
    assert_eq!(unique.len(), loaded.len());

    // Defense-in-depth: hand-edited peer book with invalid/private/loopback/>512 entries is filtered on load.
    let mut polluted = noisy;
    polluted.insert(0, "169.254.169.254:80".parse().unwrap());
    polluted.insert(1, "10.0.0.1:8080".parse().unwrap());
    let raw_path = dir.path.join("hand_edited.json");
    let raw_json = serde_json::json!({
        "version": 1,
        "peers": polluted,
    });
    std::fs::write(&raw_path, serde_json::to_vec(&raw_json).unwrap()).unwrap();
    let loaded_raw = load_peer_book(&raw_path).unwrap();
    assert_eq!(loaded_raw.len(), MAX_PERSISTED_PEERS);
    assert!(loaded_raw.iter().all(is_valid_peer_addr));
    assert!(loaded_raw
        .iter()
        .all(|a| !is_loopback_ip(&a.ip()) && !is_private_or_internal_ip(&a.ip())));

    // Banned and loopback filtering helpers.
    let mut table = PeerTable::default();
    let banned_peer: SocketAddr = "203.0.113.99:9000".parse().unwrap();
    let loopback_peer: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let mapped_loopback: SocketAddr = "[::ffff:127.0.0.1]:9002".parse().unwrap();
    let clean_peer: SocketAddr = "198.51.100.77:9000".parse().unwrap();
    table.adjust(banned_peer, BAN_SCORE_THRESHOLD);

    let input = vec![
        banned_peer,
        loopback_peer,
        mapped_loopback,
        clean_peer,
        clean_peer,
    ];
    let filtered = filter_peer_addrs(&input, Some(&table), false, 16);
    assert_eq!(filtered, vec![clean_peer]);

    let filtered_path = dir.path.join("filtered.json");
    let saved_count = save_peer_book_filtered(&filtered_path, &input, Some(&table), false).unwrap();
    assert_eq!(saved_count, 1);
    assert_eq!(load_peer_book(&filtered_path).unwrap(), vec![clean_peer]);
    assert_eq!(
        load_peer_book_filtered(&filtered_path, Some(&table), false).unwrap(),
        vec![clean_peer]
    );
}

#[test]
fn resolve_dns_seeds_bounds_deduplicates_and_drops_invalid_seeds() {
    let seeds = vec![
        String::new(),
        String::from("   "),
        String::from("not-a-valid-seed"),
        String::from("999.999.999.999:9000"),
        String::from("nonexistent.invalid:9000"),
        String::from("0.0.0.0:9000"),
        String::from("[::]:9000"),
        String::from("[::ffff:0.0.0.0]:9000"),
        String::from("127.0.0.1:0"),
        String::from("127.0.0.1:9101"),
        String::from("[::1]:9102"),
        String::from("localhost:9103"),
        String::from("169.254.169.254:80"),
        String::from("10.0.0.1:8080"),
        String::from("[fc00::1]:9000"),
        String::from("203.0.113.5:9104"),
        String::from("203.0.113.5:9104"),
        String::from("198.51.100.7:9105"),
        String::from("[2001:db8::2]:9106"),
    ];

    assert!(resolve_dns_seeds(&seeds, 0).is_empty());

    let resolved_all = resolve_dns_seeds(&seeds, 16);
    assert_eq!(
        resolved_all,
        vec![
            "203.0.113.5:9104".parse().unwrap(),
            "198.51.100.7:9105".parse().unwrap(),
            "[2001:db8::2]:9106".parse().unwrap(),
        ]
    );
    assert!(resolved_all.iter().all(is_valid_peer_addr));

    let capped = resolve_dns_seeds(&seeds, 2);
    assert_eq!(
        capped,
        vec![
            "203.0.113.5:9104".parse().unwrap(),
            "198.51.100.7:9105".parse().unwrap(),
        ]
    );
}

#[test]
fn preverify_tx_verifies_slash_signatures_and_rejects_forgeries() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(1414);
    let key = TrapdoorValidatorKey::generate(&mut rng);
    let sched = key.prepare_epoch(1, 16).unwrap();

    let digest_a = [0x11; 32];
    let digest_b = [0x22; 32];
    let sig_a = key.sign_round_header(&sched, 0, digest_a).unwrap();
    let sig_b = key.sign_round_header(&sched, 0, digest_b).unwrap();

    let valid_slash = VeyTx::Slash {
        burn_commitment: key.burn_commitment,
        digest_a,
        sig_a: Box::new(sig_a.clone()),
        digest_b,
        sig_b: Box::new(sig_b.clone()),
    };
    assert!(PreVerifyGate::preverify_tx(&valid_slash).is_ok());

    let mut forged_sig = sig_b.clone();
    forged_sig.response[0] ^= 0x01;
    let forged_slash = VeyTx::Slash {
        burn_commitment: key.burn_commitment,
        digest_a,
        sig_a: Box::new(sig_a.clone()),
        digest_b,
        sig_b: Box::new(forged_sig),
    };
    assert!(PreVerifyGate::preverify_tx(&forged_slash).is_err());

    let same_challenge_slash = VeyTx::Slash {
        burn_commitment: key.burn_commitment,
        digest_a,
        sig_a: Box::new(sig_a.clone()),
        digest_b,
        sig_b: Box::new(sig_a),
    };
    assert!(PreVerifyGate::preverify_tx(&same_challenge_slash).is_err());
}

#[test]
fn ipv4_mapped_and_broadcast_addresses_are_filtered_in_peer_table_and_pex() {
    let mut table = PeerTable::default();
    let v4_peer: SocketAddr = "203.0.113.10:9000".parse().unwrap();
    let mapped_v4_peer: SocketAddr = "[::ffff:203.0.113.10]:9001".parse().unwrap();
    table.adjust(v4_peer, BAN_SCORE_THRESHOLD);
    assert!(table.is_banned(&mapped_v4_peer));

    let mapped_loopback: SocketAddr = "[::ffff:127.0.0.1]:9002".parse().unwrap();
    let mapped_loopback_other_port: SocketAddr = "[::ffff:127.0.0.1]:9003".parse().unwrap();
    table.adjust(mapped_loopback, BAN_SCORE_THRESHOLD);
    assert!(table.is_banned(&mapped_loopback));
    assert!(!table.is_banned(&mapped_loopback_other_port));

    let node = P2pNode::spawn("127.0.0.1:0", 2026, 1, DandelionConfig::default(), vec![]).unwrap();
    let mut g = node.inner.lock().unwrap();
    g.local_addr = "0.0.0.0:9000".parse().unwrap();
    assert!(g.build_pex_payload().is_empty());

    g.local_addr = "203.0.113.5:9000".parse().unwrap();
    let added = g.add_discovered_peers(vec![
        "255.255.255.255:9000".parse().unwrap(),
        "[::ffff:0.0.0.0]:9000".parse().unwrap(),
        "[::ffff:127.0.0.1]:9000".parse().unwrap(),
        "198.51.100.10:9000".parse().unwrap(),
    ]);
    assert_eq!(added, 1);
    assert_eq!(g.peers, vec!["198.51.100.10:9000".parse().unwrap()]);
    drop(g);
    drop(node);
}

#[test]
fn pex_blocks_private_metadata_ips_and_cannot_authorize_onion_relay() {
    use veylith_crypto::onion::{build_onion_packet, OnionHop};

    let mut relay = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        2027,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();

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

    // Inject internal/private/metadata targets via PEX and also inject trap_addr while local is loopback.
    let mut cli = ObfsBridgeStream::connect(&relay.local_addr(), &relay.onion_pubkey()).unwrap();
    let cli_addr = cli.local_addr().unwrap();
    let pex_payload: Vec<SocketAddr> = vec![
        "10.0.0.1:8080".parse().unwrap(),
        "172.16.5.4:8080".parse().unwrap(),
        "192.168.1.1:6379".parse().unwrap(),
        "169.254.169.254:80".parse().unwrap(),
        "100.64.0.1:9000".parse().unwrap(),
        "[fc00::1]:9000".parse().unwrap(),
        "[fe80::1]:9000".parse().unwrap(),
        "[::ffff:169.254.169.254]:80".parse().unwrap(),
        "[::ffff:10.0.0.1]:8080".parse().unwrap(),
        trap_addr,
        "198.51.100.77:9000".parse().unwrap(),
    ];
    cli.write_msg(&WireMessage::PeerExchange(pex_payload))
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline
        && !relay
            .known_peers()
            .contains(&"198.51.100.77:9000".parse().unwrap())
    {
        std::thread::sleep(Duration::from_millis(15));
    }

    let known = relay.known_peers();
    assert!(known.contains(&"198.51.100.77:9000".parse().unwrap()));
    assert!(known.contains(&trap_addr));
    for blocked in [
        "10.0.0.1:8080",
        "172.16.5.4:8080",
        "192.168.1.1:6379",
        "169.254.169.254:80",
        "100.64.0.1:9000",
        "[fc00::1]:9000",
        "[fe80::1]:9000",
        "[::ffff:169.254.169.254]:80",
        "[::ffff:10.0.0.1]:8080",
    ] {
        assert!(!known.contains(&blocked.parse().unwrap()));
    }

    // Even when trap_addr was ingested via PEX, is_known_relay_peer and OnionRelay MUST reject it.
    assert!(!relay.is_known_relay_peer(&trap_addr));
    assert!(!relay.is_known_relay_peer(&"198.51.100.77:9000".parse().unwrap()));

    let fake_exit = OnionKeypair::from_seed(2028);
    let pkt = build_onion_packet(
        &mut DeterministicRng::from_seed(2029),
        &[
            OnionHop {
                node_pubkey: relay.onion_pubkey(),
                next_addr: Some(trap_addr.to_string()),
            },
            OnionHop {
                node_pubkey: fake_exit.public(),
                next_addr: None,
            },
        ],
        b"ssrf-pex-bypass-attempt",
    )
    .unwrap();
    cli.write_msg(&WireMessage::OnionRelay(Box::new(pkt.clone())))
        .unwrap();
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(relay.peer_score(&cli_addr), 0);
    assert_eq!(trap_hits.load(Ordering::Acquire), 0);
    cli.write_msg(&WireMessage::OnionRelay(Box::new(pkt)))
        .unwrap();
    drop(cli);

    let pen_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < pen_deadline && relay.peer_score(&cli_addr) == 0 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(relay.peer_score(&cli_addr) <= PENALTY_INVALID_PAYLOAD);
    assert_eq!(trap_hits.load(Ordering::Acquire), 0);

    // Explicitly registering the peer via set_peers authorizes relay lookup.
    relay.set_peers(vec![trap_addr]);
    assert!(relay.is_known_relay_peer(&trap_addr));

    stop_trap.store(true, Ordering::Release);
    let _ = trap_thread.join();
    relay.shutdown();
}

#[test]
fn handle_peer_stream_closes_silent_idle_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let inner = Arc::new(Mutex::new(NodeInner {
        epoch: 1,
        local_addr: addr,
        start: Instant::now(),
        configured_peers: HashSet::new(),
        peers: Vec::new(),
        pex_failures: HashMap::new(),
        pex_cooldown: HashMap::new(),
        pex_last_from: HashMap::new(),
        peer_msg_rate: HashMap::new(),
        consensus_peer_rate: HashMap::new(),
        consensus_author_rate: HashMap::new(),
        committee_keys: HashSet::new(),
        bridge_keys: Arc::new(Mutex::new(HashMap::new())),
        router: DandelionRouter::new(1, DandelionConfig::default()),
        gate: PreVerifyGate::default(),
        peer_table: PeerTable::default(),
        onion_key: OnionKeypair::from_seed(1),
        onion_tag_order: VecDeque::new(),
        onion_tags: HashSet::new(),
        received_tx_base: 0,
        received_txs: VecDeque::new(),
        stem_hops_seen: 0,
        fluff_order: VecDeque::new(),
        fluffed_digests: HashSet::new(),
        received_header_base: 0,
        received_headers: VecDeque::new(),
        received_manifest_base: 0,
        received_manifests: VecDeque::new(),
        received_attestation_base: 0,
        received_attestations: VecDeque::new(),
        sync_responder: None,
        sync_req_last_from: HashMap::new(),
        pq_notes_responder: None,
        pq_notes_req_last_from: HashMap::new(),
        pq_only_mode: Arc::new(AtomicBool::new(false)),
    }));
    let shutdown = Arc::new(AtomicBool::new(false));
    let srv_inner = Arc::clone(&inner);
    let srv_shutdown = Arc::clone(&shutdown);
    let srv_sender = OutboundSender::Tcp {
        identity: Arc::new(OnionKeypair::from_seed(1)),
        pinned_peers: Arc::new(Mutex::new(HashMap::new())),
        tofu_peers: Arc::new(Mutex::new(quic::TofuCache::default())),
        inner: Arc::clone(&inner),
        conn_pool: Arc::new(Mutex::new(HashMap::new())),
        inflight_outbound: Arc::new(AtomicUsize::new(0)),
        pex_inflight_outbound: Arc::new(AtomicUsize::new(0)),
        onion_inflight_outbound: Arc::new(AtomicUsize::new(0)),
    };
    let srv_handle = std::thread::spawn(move || {
        let (sock, peer_addr) = listener.accept().unwrap();
        handle_peer_stream_with_idle_limit(
            sock,
            peer_addr,
            srv_inner,
            srv_shutdown,
            None,
            ObfsReplayFilter::default(),
            srv_sender,
            Duration::from_millis(250),
            3,
        );
    });

    // Keep client stream open without sending frames; server handler must exit on idle cap.
    let _silent_client = EncryptedPeerStream::connect(&addr).unwrap();
    let start = Instant::now();
    srv_handle.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn ipv6_slash64_conn_bucket_and_discovered_peer_isolation() {
    use std::net::IpAddr;

    let a: IpAddr = "2001:db8:1:2::10".parse().unwrap();
    let b: IpAddr = "2001:db8:1:2:dead:beef::99".parse().unwrap();
    let c: IpAddr = "2001:db8:1:3::10".parse().unwrap();
    assert_eq!(
        discovery::conn_rate_limit_ip(a),
        discovery::conn_rate_limit_ip(b)
    );
    assert_ne!(
        discovery::conn_rate_limit_ip(a),
        discovery::conn_rate_limit_ip(c)
    );

    let mut node =
        P2pNode::spawn("127.0.0.1:0", 2029, 1, DandelionConfig::default(), vec![]).unwrap();
    let pex_peer: SocketAddr = "203.0.113.44:9000".parse().unwrap();
    assert_eq!(node.add_discovered_peers(vec![pex_peer]), 1);
    assert!(node.known_peers().contains(&pex_peer));
    assert!(!node.is_known_relay_peer(&pex_peer));
    node.shutdown();
}

#[test]
fn obfs_bridge_rejects_mitm_server_hello_without_static_secret() {
    let victim_key = BridgeKeypair::from_seed(7771);
    let victim_pk = victim_key.public();
    let mitm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mitm_addr = mitm_listener.local_addr().unwrap();

    // MITM knows victim_pk (public) but NOT victim_key's secret scalar.
    let mitm_thread = std::thread::spawn(move || {
        let (mut sock, _) = mitm_listener.accept().unwrap();
        let mut client_hdr = vec![0u8; crate::obfs::OBFS_CLIENT_HDR_LEN];
        sock.read_exact(&mut client_hdr).unwrap();
        let mut client_nonce = [0u8; 16];
        client_nonce.copy_from_slice(&client_hdr[0..16]);

        let km_len = 32 + 8 + veylith_crypto::pq_kem::HYBRID_KEM_PUBLIC_KEY_LEN;
        let mut h = blake3::Hasher::new_keyed(&victim_pk);
        h.update(b"veylith.obfs.client_mask.v3");
        h.update(&client_nonce);
        let mut mask_out = vec![0u8; km_len + 1];
        h.finalize_xof().fill(&mut mask_out);
        let mut e_pub = [0u8; 32];
        for i in 0..32 {
            e_pub[i] = client_hdr[16 + i] ^ mask_out[i];
        }
        let mut ts_le = [0u8; 8];
        for i in 0..8 {
            ts_le[i] = client_hdr[16 + 32 + i] ^ mask_out[32 + i];
        }
        let mut client_kem_pk = [0u8; veylith_crypto::pq_kem::HYBRID_KEM_PUBLIC_KEY_LEN];
        for i in 0..client_kem_pk.len() {
            client_kem_pk[i] = client_hdr[16 + 40 + i] ^ mask_out[40 + i];
        }
        let pad_len = usize::from(client_hdr[16 + km_len + 16] ^ mask_out[km_len]);
        if pad_len > 0 {
            let mut drain = vec![0u8; pad_len];
            sock.read_exact(&mut drain).unwrap();
        }

        // Forge server hello with a tag keyed on public victim_pk instead of shared_static.
        let srv_nonce = [0x42u8; 16];
        let fake_srv_kp = BridgeKeypair::from_seed(8882);
        let s_pub = fake_srv_kp.public();
        let fake_ct = [0x11u8; veylith_crypto::pq_kem::HYBRID_KEM_CIPHERTEXT_LEN];
        let srv_km_len = 32 + fake_ct.len();
        let mut sh = blake3::Hasher::new_keyed(&victim_pk);
        sh.update(b"veylith.obfs.srv_mask.v2");
        sh.update(&srv_nonce);
        let mut srv_mask = vec![0u8; srv_km_len + 1];
        sh.finalize_xof().fill(&mut srv_mask);
        let mut masked_srv = vec![0u8; srv_km_len];
        for i in 0..32 {
            masked_srv[i] = s_pub[i] ^ srv_mask[i];
        }
        for i in 0..fake_ct.len() {
            masked_srv[32 + i] = fake_ct[i] ^ srv_mask[32 + i];
        }
        let masked_pad_len = srv_mask[srv_km_len];

        let mut th = blake3::Hasher::new_keyed(&victim_pk);
        th.update(b"veylith.obfs.srv_auth.v5");
        th.update(&client_nonce);
        th.update(&e_pub);
        th.update(&ts_le);
        th.update(&client_kem_pk);
        th.update(&srv_nonce);
        th.update(&s_pub);
        th.update(&fake_ct);
        th.update(&[masked_pad_len]);
        let forged_tag = th.finalize();

        let mut reply = Vec::with_capacity(crate::obfs::OBFS_SERVER_HDR_LEN);
        reply.extend_from_slice(&srv_nonce);
        reply.extend_from_slice(&masked_srv);
        reply.extend_from_slice(&forged_tag.as_bytes()[..16]);
        reply.push(masked_pad_len);
        let _ = sock.write_all(&reply);
    });

    let err = ObfsBridgeStream::connect(&mitm_addr, &victim_pk)
        .err()
        .expect("MITM without static secret must fail server auth during handshake");
    assert!(
        format!("{err}").contains("bridge server authentication failed"),
        "unexpected error: {err}"
    );
    mitm_thread.join().unwrap();
}

#[test]
fn quic_nonblocking_relay_does_not_stall_on_blackholed_peer() {
    // Bind a UDP socket that never answers QUIC handshakes to simulate a blackholed peer.
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();

    let mut sender_node = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::Quic,
        9301,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let mut relay_node = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::Quic,
        9302,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let mut sink_node = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::Quic,
        9303,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();

    // Put the blackholed peer FIRST before sink_node in relay_node's peer list.
    relay_node.set_peers(vec![blackhole_addr, sink_node.local_addr()]);
    sender_node.set_peers(vec![relay_node.local_addr()]);

    let tx = sample_shielded_tx(9304);
    let started = Instant::now();
    sender_node
        .sender
        .send_wire(
            &relay_node.local_addr(),
            &WireMessage::TxFluff(Box::new(tx.clone())),
        )
        .unwrap();

    // Because relay_wire is non-blocking on QUIC, sink_node receives the tx well under the 800ms blackhole timeout.
    let deadline = Instant::now() + Duration::from_millis(650);
    while Instant::now() < deadline {
        if sink_node.received_txs().contains(&tx) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        sink_node.received_txs().contains(&tx),
        "blackholed peer stalled QUIC relay dispatch (elapsed={:?})",
        started.elapsed()
    );

    sender_node.shutdown();
    relay_node.shutdown();
    sink_node.shutdown();
    drop(blackhole);
}

#[test]
fn tcp_p2p_mutual_auth_enforces_pin_and_tofu_blocks_mitm() {
    let mut node_a = P2pNode::spawn(
        "127.0.0.1:0",
        9401,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let mut node_b = P2pNode::spawn(
        "127.0.0.1:0",
        9402,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let b_addr = node_b.local_addr();
    let wrong_pk = OnionKeypair::from_seed(9999).peer_v4_pin();

    // Explicit pin with wrong v4 identity pin must fail with InvalidHandshake and penalize the peer.
    node_a.pin_tcp_peer(b_addr, wrong_pk).unwrap();
    assert!(node_a.is_pinned_tcp_peer(&b_addr));
    let msg = WireMessage::PeerExchange(Vec::new());
    let err = node_a.sender.send_wire(&b_addr, &msg).unwrap_err();
    assert_eq!(err, NetError::InvalidHandshake);
    assert!(node_a.peer_score(&b_addr) < 0);

    // Pinning the real PQ v4 pin succeeds.
    node_a.pin_tcp_peer(b_addr, node_b.tcp_peer_pin()).unwrap();
    node_a.sender.send_wire(&b_addr, &msg).unwrap();

    // Verify TOFU blocks silent static-key substitution on an unpinned peer.
    let mut tofu_client = P2pNode::spawn(
        "127.0.0.1:0",
        9403,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    tofu_client.sender.send_wire(&b_addr, &msg).unwrap();
    assert!(tofu_client
        .tcp_tofu_peers
        .lock()
        .unwrap()
        .contains_key(&b_addr));

    // Shut down node_b and bind an imposter with a different static key on the exact same address.
    node_b.shutdown();
    let mut imposter = P2pNode::spawn(
        &b_addr.to_string(),
        9404,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    assert_ne!(imposter.onion_pubkey(), node_b.onion_pubkey());
    let mitm_err = tofu_client.sender.send_wire(&b_addr, &msg).unwrap_err();
    assert_eq!(mitm_err, NetError::InvalidHandshake);

    imposter.shutdown();
    tofu_client.shutdown();
    node_a.shutdown();
}

#[test]
fn p2p_checkpoint_attestation_preverifies_relays_and_penalizes_forged_sig() {
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9501);
    let val = TrapdoorValidatorKey::generate(&mut rng);
    let bundle_digest = hash32(b"veylith.test.ckpt_digest.v1", &[b"epoch-1-round-3"]);
    let sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(1, 3, &bundle_digest);
    let (sig_r, sig_s) = val.sign_checkpoint(&mut rng, &sign_payload);
    let att = P2pCheckpointAttestation {
        epoch: 1,
        next_round: 3,
        bundle_digest,
        validator_burn_commitment: val.burn_commitment,
        sig_r,
        sig_s,
        pq_sig: None,
    };

    // Verify canonical binary wire round-trip (tag 6).
    let encoded = encode_wire_message(&WireMessage::CheckpointAttest(att.clone())).unwrap();
    assert_eq!(encoded[0], 6);
    assert_eq!(
        decode_wire_message(&encoded).unwrap(),
        WireMessage::CheckpointAttest(att.clone())
    );

    let mut node_a = P2pNode::spawn(
        "127.0.0.1:0",
        9502,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let mut node_b = P2pNode::spawn(
        "127.0.0.1:0",
        9503,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    let mut node_c = P2pNode::spawn(
        "127.0.0.1:0",
        9504,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .unwrap();
    node_a.set_peers(vec![node_b.local_addr()]);
    node_b.set_peers(vec![node_a.local_addr(), node_c.local_addr()]);
    node_c.set_peers(vec![node_b.local_addr()]);

    node_a
        .broadcast_checkpoint_attestation(att.clone())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut received = Vec::new();
    while Instant::now() < deadline {
        let (items, _, _) = node_c.received_checkpoint_attestations_since_with_cursor(0);
        if !items.is_empty() {
            received = items;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(received, vec![att.clone()]);

    // Forged Schnorr signature must be rejected and penalize the sender without reaching node_c.
    let mut forged = att.clone();
    forged.sig_s[0] ^= 0x01;
    assert!(PreVerifyGate::preverify_checkpoint_attestation(&forged).is_err());
    let mut raw_cli = EncryptedPeerStream::connect(&node_b.local_addr()).unwrap();
    raw_cli
        .write_msg(&WireMessage::CheckpointAttest(forged))
        .unwrap();
    std::thread::sleep(Duration::from_millis(80));
    let (items_c, _, _) = node_c.received_checkpoint_attestations_since_with_cursor(0);
    assert_eq!(items_c.len(), 1);

    node_a.shutdown();
    node_b.shutdown();
    node_c.shutdown();
}

#[test]
fn checkpoint_attestation_dedup_ignores_unbound_meta_and_pex_failures_evict_only_pex() {
    let mut rng = DeterministicRng::from_seed(9401);
    let val = veylith_crypto::TrapdoorValidatorKey::generate(&mut rng);
    let digest = [0x5A; 32];
    let sign_payload = veylith_crypto::checkpoint_attestation_sign_payload(1, 10, &digest);
    let (sig_r, sig_s) = val.sign_checkpoint(&mut rng, &sign_payload);
    let att_a = P2pCheckpointAttestation {
        epoch: 1,
        next_round: 10,
        bundle_digest: digest,
        validator_burn_commitment: val.burn_commitment,
        sig_r,
        sig_s,
        pq_sig: None,
    };
    let att_b = P2pCheckpointAttestation {
        epoch: 999,
        next_round: 777_777,
        ..att_a.clone()
    };
    assert!(PreVerifyGate::preverify_checkpoint_attestation(&att_a).is_ok());
    assert!(
        PreVerifyGate::preverify_checkpoint_attestation(&att_b).is_err(),
        "mutating epoch or next_round must invalidate checkpoint attestation signature"
    );
    assert_ne!(
        PreVerifyGate::checkpoint_attestation_key(&att_a),
        PreVerifyGate::checkpoint_attestation_key(&att_b),
        "authenticated (epoch, next_round) must separate checkpoint dedup keys"
    );

    // Unreachable PEX peer is evicted after 3 failures; configured peer is retained and not self-banned.
    let cfg_dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let pex_dead: SocketAddr = "127.0.0.1:2".parse().unwrap();
    let mut node = P2pNode::spawn(
        "127.0.0.1:0",
        77,
        1,
        DandelionConfig::default(),
        vec![cfg_dead],
    )
    .unwrap();
    assert_eq!(node.add_discovered_peers(vec![pex_dead]), 1);
    assert!(node.known_peers().contains(&pex_dead));
    assert!(node.known_peers().contains(&cfg_dead));
    let dummy_msg = WireMessage::PeerExchange(vec![]);
    for _ in 0..3 {
        let _ = node.sender.send_wire(&pex_dead, &dummy_msg);
        let _ = node.sender.send_wire(&cfg_dead, &dummy_msg);
    }
    assert!(!node.known_peers().contains(&pex_dead));
    assert!(node.known_peers().contains(&cfg_dead));

    // Configured/pinned peer failing handshake must not permanently ban itself.
    let mut rogue =
        P2pNode::spawn("127.0.0.1:0", 78, 1, DandelionConfig::default(), vec![]).unwrap();
    let other_kp = OnionKeypair::generate(&mut rng);
    node.set_peers(vec![rogue.local_addr()]);
    node.pin_tcp_peer(rogue.local_addr(), other_kp.public())
        .unwrap();
    for _ in 0..10 {
        assert_eq!(
            node.sender.send_wire(&rogue.local_addr(), &dummy_msg),
            Err(NetError::InvalidHandshake)
        );
    }
    assert!(!node.is_banned(&rogue.local_addr()));

    rogue.shutdown();
    node.shutdown();
}

#[test]
fn peer_table_never_unbans_groups_ipv6_64_and_p2p_gates_committee_and_pex_cooldown() {
    use std::collections::HashSet;
    use veylith_crypto::{DeterministicRng, TrapdoorValidatorKey};

    // 1. adjust_with_floor with negative delta must never raise an already-banned peer above ban threshold.
    let mut pt = PeerTable::default();
    let target: SocketAddr = "203.0.113.10:9000".parse().unwrap();
    for _ in 0..5 {
        pt.adjust(target, PENALTY_INVALID_PAYLOAD);
    }
    assert!(pt.is_banned(&target));
    let (score_after, banned_after) =
        pt.adjust_with_floor(target, PENALTY_INVALID_PAYLOAD, BAN_SCORE_THRESHOLD + 1);
    assert!(banned_after);
    assert!(score_after <= BAN_SCORE_THRESHOLD);

    // 2. Two IPv6 peers sharing a /64 prefix share ip_scores.
    let v6_a: SocketAddr = "[2001:db8:abcd:1::1]:9000".parse().unwrap();
    let v6_b: SocketAddr = "[2001:db8:abcd:1::9999]:9001".parse().unwrap();
    for _ in 0..4 {
        pt.adjust(v6_a, PENALTY_INVALID_PAYLOAD);
    }
    assert!(pt.is_banned(&v6_a));
    assert!(pt.is_banned(&v6_b));

    // 3. Evicted PEX peer enters negative cooldown and cannot be immediately re-injected.
    let pex_dead: SocketAddr = "127.0.0.1:3".parse().unwrap();
    let mut node =
        P2pNode::spawn("127.0.0.1:0", 79, 1, DandelionConfig::default(), vec![]).unwrap();
    assert_eq!(node.add_discovered_peers(vec![pex_dead]), 1);
    let dummy_msg = WireMessage::PeerExchange(vec![]);
    for _ in 0..3 {
        let _ = node.sender.send_wire(&pex_dead, &dummy_msg);
    }
    assert!(!node.known_peers().contains(&pex_dead));
    assert_eq!(node.add_discovered_peers(vec![pex_dead]), 0);

    // 4. Non-committee DagHeaderBroadcast and CheckpointAttest are dropped & penalized when committee_keys set.
    let mut rng = DeterministicRng::from_seed(7802);
    let allowed_val = TrapdoorValidatorKey::generate(&mut rng);
    let rogue_val = TrapdoorValidatorKey::generate(&mut rng);
    let mut committee = HashSet::new();
    committee.insert(allowed_val.burn_commitment);
    node.set_committee_keys(committee);

    let rogue_peer: SocketAddr = "198.51.100.44:9001".parse().unwrap();
    let rogue_payload = veylith_crypto::checkpoint_attestation_sign_payload(1, 2, &[0x55; 32]);
    let (sig_r, sig_s) = rogue_val.sign_checkpoint(&mut rng, &rogue_payload);
    let rogue_att = P2pCheckpointAttestation {
        epoch: 1,
        next_round: 2,
        bundle_digest: [0x55; 32],
        validator_burn_commitment: rogue_val.burn_commitment,
        sig_r,
        sig_s,
        pq_sig: None,
    };
    for _ in 0..4 {
        dispatch_inbound_wire_message(
            WireMessage::CheckpointAttest(rogue_att.clone()),
            rogue_peer,
            &node.inner,
            &node.sender,
        );
    }
    assert!(node.is_banned(&rogue_peer));
    assert!(node.inner.lock().unwrap().received_attestations.is_empty());

    // 5. Empty PeerExchange no-op returns false so it cannot reset connection idle timers.
    assert!(!dispatch_inbound_wire_message(
        WireMessage::PeerExchange(vec![]),
        "198.51.100.55:9001".parse().unwrap(),
        &node.inner,
        &node.sender,
    ));

    // 6. Inbound handshake mismatches from a shared /64 IPv6 prefix with a configured peer never ban it.
    let cfg_v6: SocketAddr = "[2001:db8:cafe:1::10]:9000".parse().unwrap();
    let spoof_v6: SocketAddr = "[2001:db8:cafe:1::99]:54321".parse().unwrap();
    node.set_peers(vec![cfg_v6]);
    for _ in 0..10 {
        penalize_identity_mismatch(&node.inner, &node.tcp_pinned_peers, spoof_v6);
    }
    assert!(!node.is_banned(&cfg_v6));

    // 7. Forged consensus frames from attacker IPs must NOT consume an honest committee validator's author rate budget.
    let honest_val = TrapdoorValidatorKey::generate(&mut rng);
    node.set_committee_keys(HashSet::from([honest_val.burn_commitment]));
    let forged_att = P2pCheckpointAttestation {
        epoch: 1,
        next_round: 3,
        bundle_digest: [0x77; 32],
        validator_burn_commitment: honest_val.burn_commitment,
        sig_r: [0x11; 32],
        sig_s: [0x22; 32],
        pq_sig: None,
    };
    for ip_idx in 1..=50u8 {
        let atk_peer: SocketAddr = format!("203.0.113.{ip_idx}:9001").parse().unwrap();
        for _ in 0..3 {
            assert!(!dispatch_inbound_wire_message(
                WireMessage::CheckpointAttest(forged_att.clone()),
                atk_peer,
                &node.inner,
                &node.sender,
            ));
        }
    }
    let hon_payload = veylith_crypto::checkpoint_attestation_sign_payload(1, 3, &[0x88; 32]);
    let (hon_r, hon_s) = honest_val.sign_checkpoint(&mut rng, &hon_payload);
    let valid_att = P2pCheckpointAttestation {
        epoch: 1,
        next_round: 3,
        bundle_digest: [0x88; 32],
        validator_burn_commitment: honest_val.burn_commitment,
        sig_r: hon_r,
        sig_s: hon_s,
        pq_sig: None,
    };
    let honest_peer: SocketAddr = "198.51.100.77:9001".parse().unwrap();
    assert!(
        dispatch_inbound_wire_message(
            WireMessage::CheckpointAttest(valid_att),
            honest_peer,
            &node.inner,
            &node.sender,
        ),
        "honest validator attestation must still pass after forged flood from attacker IPs"
    );

    // 8. PQ ML-DSA-65 checkpoint attestation wire roundtrip (tag 7) & pq_only_mode rejection.
    let pq_val = veylith_crypto::MlDsa65Keypair::generate(&mut rng);
    let pq_digest = [0x99u8; 32];
    let pq_payload = veylith_crypto::checkpoint_attestation_sign_payload(1, 4, &pq_digest);
    let pq_sig = pq_val
        .sign(
            &mut rng,
            veylith_crypto::MLDSA65_CHECKPOINT_DOMAIN,
            &pq_payload,
        )
        .expect("sign pq checkpoint");
    let pq_att = P2pCheckpointAttestation::new_pq(
        1,
        4,
        pq_digest,
        pq_val.validator_id(),
        pq_val.public_key(),
        pq_sig,
    );
    let pq_enc = encode_wire_message(&WireMessage::CheckpointAttest(pq_att.clone())).unwrap();
    assert_eq!(pq_enc[0], 7);
    assert_eq!(
        decode_wire_message(&pq_enc).unwrap(),
        WireMessage::CheckpointAttest(pq_att.clone())
    );
    assert!(PreVerifyGate::preverify_checkpoint_attestation(&pq_att).is_ok());

    node.set_committee_keys(HashSet::from([
        honest_val.burn_commitment,
        pq_val.validator_id(),
    ]));
    node.enable_pq_only_mode();
    let hon2_payload = veylith_crypto::checkpoint_attestation_sign_payload(1, 4, &[0xAA; 32]);
    let (hon_r2, hon_s2) = honest_val.sign_checkpoint(&mut rng, &hon2_payload);
    let cl_att = P2pCheckpointAttestation {
        epoch: 1,
        next_round: 4,
        bundle_digest: [0xAA; 32],
        validator_burn_commitment: honest_val.burn_commitment,
        sig_r: hon_r2,
        sig_s: hon_s2,
        pq_sig: None,
    };
    assert!(!dispatch_inbound_wire_message(
        WireMessage::CheckpointAttest(cl_att),
        honest_peer,
        &node.inner,
        &node.sender,
    ));
    assert!(dispatch_inbound_wire_message(
        WireMessage::CheckpointAttest(pq_att),
        honest_peer,
        &node.inner,
        &node.sender,
    ));

    // 8. Discovery SSRF filter rejects NAT64 (64:ff9b::/96, 64:ff9b:1::/48), 6to4 (2002::/16), and Teredo (2001:0::/32).
    for blocked in [
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::1",
        "2002:7f00:1::1",
        "2001:0::1",
    ] {
        let ip: std::net::IpAddr = blocked.parse().unwrap();
        assert!(
            discovery::is_private_or_internal_ip(&ip),
            "expected {blocked} to be rejected by discovery SSRF filter"
        );
    }

    node.shutdown();
}

#[test]
fn pq_only_wire_codec_rejects_malformed_v1_payloads_before_body_parsing() {
    // Classical VeyTx tags 0..=6 with truncated 1-byte garbage bodies must fail with
    // ClassicalSuiteSunset at byte 0 rather than entering classical field decoders.
    for wire_tag in [0u8, 1u8] {
        for tx_tag in 0u8..=6u8 {
            let malformed = [wire_tag, tx_tag, 0xFF, 0xFF];
            let err = decode_wire_message_with_policy(&malformed, true)
                .expect_err("pq_only must reject classical v1 tx tag at byte 0");
            assert!(
                err.to_string().contains("sunset") || err.to_string().contains("classical"),
                "expected ClassicalSuiteSunset before body parse, got: {err}"
            );
        }
    }
    // Classical DagHeader v1 (version=1) and v2 suite=1 must reject before parent/sig parsing.
    for hdr_prefix in [&[2u8, 1u8, 0xAA][..], &[2u8, 2u8, 1u8, 0xAA][..]] {
        let err = decode_wire_message_with_policy(hdr_prefix, true)
            .expect_err("pq_only must reject classical v1 DagHeader at byte 0..2");
        assert!(
            err.to_string().contains("suite"),
            "expected UnsupportedCryptoSuite before body parse, got: {err}"
        );
    }
    // Classical OnionPacket v1 (version=1) with 2-byte truncated body rejects with UnsupportedVersion.
    let err_onion = decode_wire_message_with_policy(&[4u8, 1u8, 0xBB], true)
        .expect_err("pq_only must reject classical v1 onion at byte 0");
    assert!(
        err_onion.to_string().contains("version") || err_onion.to_string().contains("unsupported"),
        "expected UnsupportedVersion before onion length/body parse, got: {err_onion}"
    );
    // Classical tag-6 Schnorr checkpoint attestation rejects at byte 0 with 0 body bytes.
    let err_ckpt = decode_wire_message_with_policy(&[6u8], true)
        .expect_err("pq_only must reject tag-6 classical checkpoint attestation at byte 0");
    assert!(
        err_ckpt.to_string().contains("pq_only_mode"),
        "got: {err_ckpt}"
    );
}

#[test]
fn pass10_pq_onion_exit_rejects_classical_v1_without_penalizing_relay() {
    let onion_kp = veylith_crypto::onion::OnionKeypair::from_seed(9902);
    let onion_pub = onion_kp.public();
    let onion_kem_pub = onion_kp.kem_public();
    let mut node = P2pNode::spawn_with_onion_key(
        "127.0.0.1:0",
        P2pTransport::Tcp,
        9901,
        1,
        DandelionConfig::default(),
        vec![],
        onion_kp,
    )
    .expect("bind exit node");
    node.enable_pq_only_mode();

    let honest_relay: SocketAddr = "198.51.100.88:9000".parse().unwrap();
    let mut rng = DeterministicRng::from_seed(9903);
    // Classical v1 VeyTx tag 0 with truncated garbage body wrapped in a valid v2 PQ Sphinx packet.
    let classical_payload = vec![0u8, 0xDE, 0xAD, 0xBE, 0xEF];
    for _ in 0..8 {
        let pkt = veylith_crypto::onion::build_pq_onion_packet(
            &mut rng,
            &[veylith_crypto::onion::PqOnionHop {
                node_pubkey: onion_pub,
                kem_pubkey: onion_kem_pub.clone(),
                next_addr: None,
            }],
            &classical_payload,
        )
        .expect("build valid v2 pq onion");
        assert!(
            !dispatch_inbound_wire_message(
                WireMessage::OnionRelay(Box::new(pkt)),
                honest_relay,
                &node.inner,
                &node.sender,
            ),
            "pq_only onion exit must reject classical v1 tx payload"
        );
    }
    assert!(
        !node.is_banned(&honest_relay),
        "innocent forwarding relay must never be penalized or banned for encrypted exit payloads"
    );
    node.shutdown();
}

#[test]
fn pq_notes_wire_roundtrip_validation_and_live_p2p_range_pull() {
    use veylith_crypto::pq_kem::HybridKemKeypair;
    use veylith_crypto::{EncryptedMemo, MEMO_PLAINTEXT_LEN};
    use veylith_ledger::{IndexedPqOutput, PqShieldedOutput};

    let mut rng = DeterministicRng::from_seed(9910);
    let kem = HybridKemKeypair::generate(&mut rng).expect("kem");
    let kem_pk = kem.public_key();
    let (_, sample_ct) = kem_pk.encapsulate(&mut rng).expect("encapsulate");

    let make_item = |idx: usize| IndexedPqOutput {
        leaf_index: idx,
        output: PqShieldedOutput {
            note_commitment: [idx as u64 + 1, 7, 13, 19],
            kem_ct: sample_ct.clone(),
            memo: EncryptedMemo {
                ciphertext: vec![(idx & 0xFF) as u8; MEMO_PLAINTEXT_LEN],
                tag: [0x5Au8; 32],
            },
        },
    };

    let all_items: Vec<IndexedPqOutput> = (0..300usize).map(make_item).collect();
    let req = WireMessage::PqNotesRequest {
        from_leaf: 0,
        limit: 128,
    };
    let enc_req = encode_wire_message(&req).expect("encode req");
    assert_eq!(
        decode_wire_message_with_policy(&enc_req, true).unwrap(),
        req
    );
    assert!(encode_wire_message(&WireMessage::PqNotesRequest {
        from_leaf: 0,
        limit: 0,
    })
    .is_err());

    let page = WireMessage::PqNotesPage {
        from_leaf: 10,
        total_outputs: 300,
        outputs: all_items[10..20].to_vec(),
    };
    let enc_page = encode_wire_message(&page).expect("encode page");
    assert_eq!(
        decode_wire_message_with_policy(&enc_page, true).unwrap(),
        page
    );

    // Non-contiguous leaf index must be rejected by the wire decoder.
    let mut bad_items = all_items[10..12].to_vec();
    bad_items[1].leaf_index = 99;
    let bad_enc = encode_wire_message(&WireMessage::PqNotesPage {
        from_leaf: 10,
        total_outputs: 300,
        outputs: bad_items,
    })
    .expect("encode bad page");
    assert!(decode_wire_message_with_policy(&bad_enc, true).is_err());

    let dcfg = DandelionConfig {
        fluff_prob_bps: 10_000,
        ..DandelionConfig::default()
    };
    let mut server = P2pNode::spawn("127.0.0.1:0", 9911, 1, dcfg, Vec::new()).expect("srv");
    server.enable_pq_only_mode();
    let stored = Arc::new(all_items.clone());
    let stored_cb = Arc::clone(&stored);
    server.set_pq_notes_responder(Arc::new(move |from_leaf, limit| {
        let total = stored_cb.len();
        let start = (from_leaf as usize).min(total);
        let end = start.saturating_add(limit).min(total);
        (total as u64, stored_cb[start..end].to_vec())
    }));

    let mut client =
        P2pNode::spawn("127.0.0.1:0", 9912, 1, dcfg, vec![server.local_addr()]).expect("cli");
    client.enable_pq_only_mode();
    client
        .pin_tcp_peer(server.local_addr(), server.tcp_peer_pin())
        .expect("pin srv");

    // Unsolicited PqNotesPage on inbound gossip must be rejected.
    assert!(!dispatch_inbound_wire_message(
        page,
        server.local_addr(),
        &client.inner,
        &client.sender,
    ));

    // Live multi-page P2P pull (300 notes = 256 + 44 across two pages on one authenticated stream).
    let pulled = client
        .pull_pq_notes_range(server.local_addr(), 0, 300)
        .expect("pull 300 pq notes across 2 pages");
    assert_eq!(pulled, all_items);

    // Incremental delta pull starting at leaf 250 returns only the last 50 notes.
    let delta = client
        .pull_pq_notes_range(server.local_addr(), 250, 300)
        .expect("pull tail 50 pq notes");
    assert_eq!(delta, all_items[250..300].to_vec());

    client.shutdown();
    server.shutdown();
}

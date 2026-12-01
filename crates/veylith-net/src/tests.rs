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
        let mut h_in = [0u8; 32];
        inbound.read_exact(&mut h_in).unwrap();
        outbound.write_all(&h_in).unwrap();
        let mut h_out = [0u8; 32];
        outbound.read_exact(&mut h_out).unwrap();
        inbound.write_all(&h_out).unwrap();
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
    std::thread::sleep(Duration::from_millis(50));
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
    let mut hdr = DagHeader {
        epoch: 1,
        round: 0,
        author_burn_commitment: val.burn_commitment,
        parents: Vec::new(),
        tx_batch_root: [0x55; 32],
        round_sig: placeholder,
    };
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
    let mut hdr = DagHeader {
        epoch: 1,
        round: 0,
        author_burn_commitment: key.burn_commitment,
        parents: Vec::new(),
        tx_batch_root: [9u8; 32],
        round_sig: placeholder,
    };
    let digest = hdr.digest();
    hdr.round_sig = key.sign_round_header(&sched, 0, digest).unwrap();
    assert_eq!(PreVerifyGate::preverify_header(&hdr).unwrap(), digest);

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
    let mut hdr = DagHeader {
        epoch: 1,
        round: 0,
        author_burn_commitment: val.burn_commitment,
        parents: Vec::new(),
        tx_batch_root: [0x33; 32],
        round_sig: placeholder,
    };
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
    cli.write_msg(&WireMessage::OnionRelay(Box::new(pkt)))
        .unwrap();
    drop(cli);

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && relay.peer_score(&cli_addr) == 0 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(relay.peer_score(&cli_addr) <= PENALTY_INVALID_PAYLOAD);
    assert_eq!(
        trap_hits.load(Ordering::Acquire),
        0,
        "unknown onion next_hop must never be dialed"
    );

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
    let mut hdr = DagHeader {
        epoch: 1,
        round: 0,
        author_burn_commitment: key.burn_commitment,
        parents: Vec::new(),
        tx_batch_root: [0x11; 32],
        round_sig: placeholder,
    };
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

    // Non-loopback inbound IP pin applies across ephemeral source ports, and TOFU fails closed at cap.
    let pinned = Mutex::new(HashMap::from([(
        "203.0.113.10:9000".parse().unwrap(),
        [0xAA; 32],
    )]));
    let tofu = Mutex::new(HashMap::new());
    let eph_addr: SocketAddr = "203.0.113.10:41234".parse().unwrap();
    assert_eq!(
        quic::check_peer_identity_against_pins(eph_addr, [0xAA; 32], &pinned, &tofu, false),
        Ok([0xAA; 32])
    );
    assert_eq!(
        quic::check_peer_identity_against_pins(eph_addr, [0xBB; 32], &pinned, &tofu, false),
        Err(NetError::InvalidHandshake)
    );
    for idx in 0..512u16 {
        let addr = SocketAddr::from(([198, 51, 100, (idx / 250) as u8], 10000 + idx));
        assert!(
            quic::check_peer_identity_against_pins(addr, [0x11; 32], &pinned, &tofu, true).is_ok()
        );
    }
    let overflow_addr: SocketAddr = "198.51.100.99:19999".parse().unwrap();
    assert_eq!(
        quic::check_peer_identity_against_pins(overflow_addr, [0x11; 32], &pinned, &tofu, true),
        Err(NetError::InvalidHandshake)
    );

    node_a.shutdown();
    node_b.shutdown();
}

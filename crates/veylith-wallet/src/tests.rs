use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::keystore::{
    apply_keystore_stream, derive_keystore_keys_legacy_v1, keystore_mac, LEGACY_WALLET_VERSION,
};
use crate::*;
use veylith_crypto::onion::OnionHop;
use veylith_crypto::{
    decode_hex32, derive_stealth_output, encode_hex, encrypt_note_memo, random_scalar, AssetId,
    DeterministicRng, MerkleAccumulator, RangeProof64, StealthKeypair, TransparentKeypair,
};
use veylith_ledger::{ShieldedOutput, VeyTx, MOTES_PER_VYLT};
use veylith_net::{current_unix_secs, BridgeTicket};
use veylith_node::{
    spawn_http_server, NodeEngine, NotesResponse, OnionSubmitResponse, DEFAULT_FEE_MOTES,
};

#[test]
fn live_loopback_wallet_shield_send_scan_and_disclosure_e2e() {
    let engine = Arc::new(RwLock::new(NodeEngine::new(20261125).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    let mut rng = DeterministicRng::from_seed(999);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    store.create_wallet(&mut rng, "bob").unwrap();

    let alice_kp = store.get_keypair("alice").unwrap();
    let bob_kp = store.get_keypair("bob").unwrap();

    // 1. Alice shields 500 VYLT from OpsGasFloat over live TCP HTTP RPC.
    let shield_res = shield_to_address(&mut rng, &client, &alice_kp.address(), 500, "cli-shield")
        .expect("shield tx accepted");
    assert!(!shield_res.tx_digest.is_empty());

    let notes_after_shield = client.fetch_notes().unwrap();
    let alice_notes_1 = scan_notes(&alice_kp, &notes_after_shield);
    assert_eq!(alice_notes_1.len(), 1);
    assert_eq!(alice_notes_1[0].value_motes, 500 * MOTES_PER_VYLT);

    // 2. Alice privately sends 175 VYLT to Bob (with change back to Alice).
    let send_tx = build_shielded_send_tx(
        &mut rng,
        &client,
        &alice_kp,
        &bob_kp.address(),
        175 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "wallet-cli-e2e",
    )
    .expect("build shielded send");
    client.submit_tx(&send_tx).expect("submit shielded send");

    let notes_after_send = client.fetch_notes().unwrap();
    let alice_unspent: u64 = scan_notes(&alice_kp, &notes_after_send)
        .into_iter()
        .filter(|n| !n.spent)
        .map(|n| n.value_motes)
        .sum();
    let bob_notes = scan_notes(&bob_kp, &notes_after_send);

    assert_eq!(alice_unspent, 325 * MOTES_PER_VYLT - DEFAULT_FEE_MOTES);
    assert_eq!(bob_notes.len(), 1);
    assert_eq!(bob_notes[0].value_motes, 175 * MOTES_PER_VYLT);
    assert_eq!(bob_notes[0].memo_text, "wallet-cli-e2e");

    // 3. Bob generates a Scoped Payment Disclosure Proof and verifies via node public endpoint.
    let disc_proof = create_disclosure(
        &mut rng,
        &client,
        &bob_kp,
        bob_notes[0].leaf_index,
        "audit-check",
    )
    .expect("create disclosure");

    let verify_resp =
        verify_disclosure_via_node(&client, bob_notes[0].leaf_index, "audit-check", &disc_proof)
            .expect("verify disclosure");
    assert!(verify_resp.verified);
    assert_eq!(verify_resp.amount_motes, 175 * MOTES_PER_VYLT);

    // 4. Exact-balance drain from Bob (change_motes == 0) still emits canonical 2 outputs,
    //    computes Merkle witnesses 100% locally, and hides dummy notes from wallet scans.
    let bob_drain_amount = bob_notes[0].value_motes - DEFAULT_FEE_MOTES;
    let drain_tx = build_shielded_send_tx(
        &mut rng,
        &client,
        &bob_kp,
        &alice_kp.address(),
        bob_drain_amount,
        DEFAULT_FEE_MOTES,
        "exact-drain",
    )
    .expect("build exact-drain shielded tx");
    if let VeyTx::Shielded { outputs, .. } = &drain_tx {
        assert_eq!(outputs.len(), 2, "must pad exact spends to 2 outputs");
    } else {
        panic!("expected Shielded tx");
    }
    client.submit_tx(&drain_tx).expect("submit exact-drain tx");

    let final_notes = client.fetch_notes().unwrap();
    let bob_unspent = scan_notes(&bob_kp, &final_notes)
        .into_iter()
        .filter(|n| !n.spent)
        .count();
    assert_eq!(
        bob_unspent, 0,
        "0-mote dummy padding must not pollute wallet"
    );

    let alice_final_unspent: u64 = scan_notes(&alice_kp, &final_notes)
        .into_iter()
        .filter(|n| !n.spent)
        .map(|n| n.value_motes)
        .sum();
    assert_eq!(
        alice_final_unspent,
        (500 * MOTES_PER_VYLT) - (2 * DEFAULT_FEE_MOTES)
    );
}

#[test]
fn scan_notes_ignores_fake_memo_and_separates_masp_assets() {
    use veylith_crypto::encrypt_asset_note_memo;
    use veylith_node::CommittedOutputDto;

    let mut rng = DeterministicRng::from_seed(303);
    let alice = StealthKeypair::generate(&mut rng);
    let btc = AssetId::derive(b"bridged:btc");

    let (s_v, sh_v) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b_v = random_scalar(&mut rng);
    let (c_v, r_v) = RangeProof64::prove(&mut rng, 100 * MOTES_PER_VYLT, b_v);
    let valid_vylt = ShieldedOutput::new(
        s_v,
        c_v,
        r_v,
        encrypt_note_memo(sh_v, &s_v, 100 * MOTES_PER_VYLT, b_v, "real-vylt"),
    );

    let (s_b, sh_b) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 1).unwrap();
    let b_b = random_scalar(&mut rng);
    let (c_b, r_b) = RangeProof64::prove_asset(&mut rng, btc, 777, b_b);
    let valid_btc = ShieldedOutput::new_asset(
        btc,
        s_b,
        c_b,
        r_b,
        encrypt_asset_note_memo(sh_b, &s_b, btc, 777, b_b, "real-btc"),
    );

    // Spoofed memo claiming 5000 VYLT inside a zero-value commitment.
    let (s_f, sh_f) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 2).unwrap();
    let b_f = random_scalar(&mut rng);
    let (c_f, r_f) = RangeProof64::prove(&mut rng, 0, b_f);
    let spoofed = ShieldedOutput::new(
        s_f,
        c_f,
        r_f,
        encrypt_note_memo(sh_f, &s_f, 5_000 * MOTES_PER_VYLT, b_f, "fake"),
    );

    let dto = |leaf_index: usize, output: ShieldedOutput| CommittedOutputDto {
        leaf_index,
        commitment_hash: encode_hex(&output.commitment_hash),
        output_pubkey: encode_hex(&output.stealth.output_pubkey),
        tx_pubkey: encode_hex(&output.stealth.tx_pubkey),
        value_commit: encode_hex(&output.value_commit.0),
        range_proof_bits: veylith_crypto::bulletproof::BITS,
        memo_ciphertext_hex: encode_hex(&output.memo.ciphertext),
        spent: false,
        demo_owner: None,
        demo_value_motes: None,
        demo_memo: None,
        output,
    };

    let mut acc = MerkleAccumulator::default();
    acc.append(valid_vylt.commitment_hash);
    acc.append(valid_btc.commitment_hash);
    acc.append(spoofed.commitment_hash);
    let resp = NotesResponse {
        anchor_root: encode_hex(&acc.root()),
        spent_nullifiers: vec![],
        outputs: vec![dto(0, valid_vylt), dto(1, valid_btc), dto(2, spoofed)],
        from_leaf: 0,
        total_outputs: 3,
        has_more: false,
    };

    let scanned = scan_notes(&alice, &resp);
    assert_eq!(scanned.len(), 2, "spoofed commitment note must be ignored");
    let vylt_sum: u64 = scanned
        .iter()
        .filter(|n| n.asset_id == AssetId::NATIVE_VYLT)
        .map(|n| n.value_motes)
        .sum();
    assert_eq!(vylt_sum, 100 * MOTES_PER_VYLT);
}

#[test]
fn wallet_store_atomic_save_and_backup_recovery() {
    let dir = std::env::temp_dir().join(format!("veylith_wallet_bak_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("wallet.json");
    let bak_path = dir.join("wallet.json.bak");

    let mut rng = DeterministicRng::from_seed(304);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    store.save(&path).unwrap();

    fs::rename(&path, &bak_path).unwrap();
    assert!(!path.exists());
    assert!(bak_path.exists());

    let recovered = WalletStore::load(&path).expect("recover wallet from bak");
    assert!(recovered.get_entry("alice").is_ok());
    assert!(path.exists());
    assert!(!bak_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn encrypted_wallet_store_roundtrip_wrong_password_and_tamper_rejection() {
    let dir = std::env::temp_dir().join(format!("veylith_wallet_enc_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("wallet.enc.json");

    let mut rng = DeterministicRng::from_seed(305);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    let expected_addr = store.get_entry("alice").unwrap().formatted_address();

    store
        .save_encrypted(&mut rng, &path, "correct-horse-battery")
        .expect("save encrypted");
    assert!(WalletStore::is_encrypted_file(&path));
    assert!(
        WalletStore::load(&path).is_err(),
        "plaintext loader must refuse encrypted keystore"
    );
    assert!(
        WalletStore::load_encrypted(&path, "wrong-password").is_err(),
        "wrong passphrase must fail MAC verification"
    );

    let unlocked =
        WalletStore::load_encrypted(&path, "correct-horse-battery").expect("unlock keystore");
    assert_eq!(
        unlocked.get_entry("alice").unwrap().formatted_address(),
        expected_addr
    );

    // Tamper a single hex character in ciphertext -> MAC must reject before decrypting.
    let mut raw = fs::read_to_string(&path).unwrap();
    let flipped = if raw.contains("\"mac_hex\": \"0") {
        raw.replacen("\"mac_hex\": \"0", "\"mac_hex\": \"1", 1)
    } else {
        raw.replacen("\"mac_hex\": \"", "\"mac_hex\": \"ff", 1)
    };
    raw = flipped;
    // Ensure exact length by flipping one char inside ciphertext_hex instead:
    let orig = fs::read_to_string(&path).unwrap();
    let needle = "\"ciphertext_hex\": \"";
    if let Some(pos) = orig.find(needle) {
        let mut bytes = orig.into_bytes();
        let idx = pos + needle.len();
        bytes[idx] = if bytes[idx] == b'0' { b'1' } else { b'0' };
        raw = String::from_utf8(bytes).unwrap();
    }
    fs::write(&path, raw).unwrap();
    assert!(
        WalletStore::load_encrypted(&path, "correct-horse-battery").is_err(),
        "tampered ciphertext must fail MAC verification"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_vylt_motes_handles_exact_decimals_and_rejects_invalid_inputs() {
    assert_eq!(parse_vylt_motes("10").unwrap(), 10 * MOTES_PER_VYLT);
    assert_eq!(parse_vylt_motes("1.5").unwrap(), 1_500_000_000);
    assert_eq!(parse_vylt_motes("0.000000001").unwrap(), 1);
    assert_eq!(parse_vylt_motes(".25").unwrap(), 250_000_000);
    assert_eq!(parse_vylt_motes("42.").unwrap(), 42 * MOTES_PER_VYLT);

    assert!(parse_vylt_motes("0").is_err());
    assert!(parse_vylt_motes("0.000").is_err());
    assert!(parse_vylt_motes("-1.5").is_err());
    assert!(parse_vylt_motes("1.2.3").is_err());
    assert!(parse_vylt_motes("0.0000000001").is_err());
    assert!(parse_vylt_motes("abc").is_err());
}

#[test]
fn keystore_v2_balloon_legacy_v1_compat_and_entry_key_validation() {
    let dir = std::env::temp_dir().join(format!("veylith_wallet_sec_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut rng = DeterministicRng::from_seed(306);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();

    // 1. Keypair verification rejects corrupted public key mismatch and zero scalar.
    let mut tampered_entry = store.get_entry("alice").unwrap().clone();
    tampered_entry.view_pk_hex = encode_hex(&[0x42; 32]);
    assert!(tampered_entry.to_keypair().is_err());
    let mut zero_entry = store.get_entry("alice").unwrap().clone();
    zero_entry.spend_sk_hex = encode_hex(&[0u8; 32]);
    assert!(zero_entry.to_keypair().is_err());

    // 2. Encrypted v2 keystore uses memory-hard Balloon parameters and rejects invalid KDF bounds.
    let v2_path = dir.join("v2.enc.json");
    store.save_encrypted(&mut rng, &v2_path, "pw-v2").unwrap();
    let raw_v2 = fs::read_to_string(&v2_path).unwrap();
    assert!(raw_v2.contains("\"version\": 2"));
    assert!(raw_v2.contains("\"kdf_mem_blocks\": 262144"));

    let downgrade_path = dir.join("downgrade.enc.json");
    fs::write(
        &downgrade_path,
        raw_v2.replace("\"kdf_mem_blocks\": 262144", "\"kdf_mem_blocks\": 8"),
    )
    .unwrap();
    assert!(WalletStore::load_encrypted(&downgrade_path, "pw-v2").is_err());

    // 3. Legacy v1 keystore decrypts and migrates to v2 format.
    let legacy_path = dir.join("v1.enc.json");
    let salt = [7u8; 32];
    let plain = serde_json::to_vec(&store).unwrap();
    let (enc_key, mac_key) = derive_keystore_keys_legacy_v1("pw-v1", &salt, 100);
    let ct = apply_keystore_stream(&enc_key, &salt, &plain);
    let mac = keystore_mac(&mac_key, LEGACY_WALLET_VERSION, 100, 0, &salt, &ct);
    let legacy_json = serde_json::json!({
        "encrypted": true,
        "version": 1,
        "kdf_rounds": 100,
        "salt_hex": encode_hex(&salt),
        "ciphertext_hex": encode_hex(&ct),
        "mac_hex": encode_hex(&mac),
    });
    fs::write(
        &legacy_path,
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let loaded_v1 = WalletStore::load_encrypted(&legacy_path, "pw-v1").expect("legacy v1 unlocks");
    assert!(loaded_v1.get_entry("alice").is_ok());

    // 4. Unsupported URL scheme, CRLF injection, and transport metadata checks.
    assert!(RpcClient::new("ftp://127.0.0.1:8787")
        .fetch_health()
        .is_err());
    assert!(RpcClient::new("127.0.0.1:8787\r\nX-Injected: 1")
        .fetch_health()
        .is_err());
    assert!(RpcClient::new("127.0.0.1:8787").is_loopback());
    assert!(RpcClient::new("https://localhost:8787").is_loopback());
    assert!(RpcClient::new("wss://127.0.0.1:8787/api/ws").is_tls());
    assert!(RpcClient::new("https://localhost:8787").is_transport_encrypted());
    assert!(!RpcClient::new("10.0.0.5:8787").is_loopback());
    assert!(!RpcClient::new("10.0.0.5:8787").is_transport_encrypted());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rpc_client_routes_onion_host_through_rfc1928_socks5_without_local_dns() {
    use std::net::TcpListener;

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_thread = std::thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut req_buf = [0u8; 512];
        let n = s.read(&mut req_buf).unwrap();
        let req_str = std::str::from_utf8(&req_buf[..n]).unwrap();
        assert!(req_str.contains("GET /api/health HTTP/1.1"));
        assert!(req_str.contains("Host: example-hidden.onion:8787"));
        let body = r#"{"status":"ok","mode":"testnet","epoch":1,"next_round":3,"p2p_peers":4,"faucet_enabled":false}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(resp.as_bytes()).unwrap();
        s.flush().unwrap();
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let seen_domain = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let seen_domain_ref = std::sync::Arc::clone(&seen_domain);
    let proxy_thread = std::thread::spawn(move || {
        let (mut cli, _) = proxy.accept().unwrap();
        let mut greet = [0u8; 3];
        cli.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [0x05, 0x01, 0x00]);
        cli.write_all(&[0x05, 0x00]).unwrap();

        let mut hdr = [0u8; 4];
        cli.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 0x05);
        assert_eq!(hdr[1], 0x01); // CONNECT
        assert_eq!(
            hdr[3], 0x03,
            "domain names/.onion must use ATYP=0x03 remote DNS"
        );
        let mut len_b = [0u8; 1];
        cli.read_exact(&mut len_b).unwrap();
        let mut dom = vec![0u8; usize::from(len_b[0])];
        cli.read_exact(&mut dom).unwrap();
        *seen_domain_ref.lock().unwrap() = String::from_utf8(dom).unwrap();
        let mut port_b = [0u8; 2];
        cli.read_exact(&mut port_b).unwrap();
        assert_eq!(u16::from_be_bytes(port_b), 8787);

        cli.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .unwrap();

        let mut dst = TcpStream::connect(upstream_addr).unwrap();
        let mut cli_r = cli.try_clone().unwrap();
        let mut dst_w = dst.try_clone().unwrap();
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            if let Ok(n) = cli_r.read(&mut buf) {
                if n > 0 {
                    let _ = dst_w.write_all(&buf[..n]);
                    let _ = dst_w.flush();
                }
            }
        });
        let mut buf = [0u8; 1024];
        while let Ok(n) = dst.read(&mut buf) {
            if n == 0 {
                break;
            }
            let _ = cli.write_all(&buf[..n]);
        }
        let _ = cli.flush();
        let _ = t.join();
    });

    let client =
        RpcClient::with_socks5_proxy("example-hidden.onion:8787", Some(proxy_addr.to_string()));
    let health = client
        .fetch_health()
        .expect("SOCKS5 routed fetch_health succeeds");
    assert_eq!(health.status, "ok");
    assert_eq!(health.p2p_peers, 4);
    assert_eq!(seen_domain.lock().unwrap().as_str(), "example-hidden.onion");

    proxy_thread.join().unwrap();
    upstream_thread.join().unwrap();
}

#[test]
fn rfc6455_accept_vector_and_https_over_socks5_proxy() {
    use std::net::TcpListener;
    use veylith_node::http::{ws, HttpServerOptions, TlsServerConfig};
    use veylith_node::{spawn_http_server_with_options, NodeConfig, NodeEngine, NodeMode};

    // RFC 6455 Section 1.3 normative Sec-WebSocket-Accept vector.
    assert_eq!(
        ws::compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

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
    let (tls, cert_pem) = TlsServerConfig::generate_self_signed(&allowed).unwrap();
    let (node_addr, _nh) = spawn_http_server_with_options(
        "127.0.0.1:0",
        HttpServerOptions {
            tls: Some(tls),
            allowed_hosts: allowed,
            ..HttpServerOptions::default()
        },
        engine,
    )
    .unwrap();

    // Untrusted HTTPS client without pinned custom CA must fail TLS handshake.
    assert!(
        RpcClient::new(format!("https://{node_addr}"))
            .fetch_health()
            .is_err(),
        "self-signed node without pinned CA must be rejected"
    );

    // Domain-fronted WSS client (dialing 127.0.0.1:port edge while sending Host: origin.veylith.test) works end-to-end.
    let fronted = RpcClient::new("wss://origin.veylith.test")
        .with_front_domain(Some(node_addr.to_string()))
        .with_custom_ca_pem(&cert_pem)
        .unwrap();
    assert_eq!(fronted.fetch_health().unwrap().status, "ok");

    // Route two sequential RPCs (HTTPS + WSS) through a mock RFC 1928 SOCKS5 proxy to the TLS node.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxy_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut cli, _) = proxy.accept().unwrap();
            let mut greet = [0u8; 3];
            cli.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            cli.write_all(&[0x05, 0x00]).unwrap();

            let mut hdr = [0u8; 4];
            cli.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 0x05);
            assert_eq!(hdr[1], 0x01);
            match hdr[3] {
                0x01 => {
                    let mut b = [0u8; 6];
                    cli.read_exact(&mut b).unwrap();
                }
                0x03 => {
                    let mut l = [0u8; 1];
                    cli.read_exact(&mut l).unwrap();
                    let mut b = vec![0u8; usize::from(l[0]) + 2];
                    cli.read_exact(&mut b).unwrap();
                }
                _ => panic!("unexpected ATYP"),
            }
            cli.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .unwrap();

            let mut dst = TcpStream::connect(node_addr).unwrap();
            let mut cli_r = cli.try_clone().unwrap();
            let mut dst_w = dst.try_clone().unwrap();
            let c2s = std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(n) = cli_r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if dst_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = dst_w.flush();
                }
                let _ = dst_w.shutdown(std::net::Shutdown::Write);
            });
            let mut buf = [0u8; 2048];
            while let Ok(n) = dst.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if cli.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = cli.flush();
            }
            let _ = cli.shutdown(std::net::Shutdown::Write);
            let _ = c2s.join();
        }
    });

    let mut rng = DeterministicRng::from_seed(777);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    let alice_addr = store.get_entry("alice").unwrap().formatted_address();

    let https_socks = RpcClient::with_socks5_proxy(
        format!("https://localhost:{}", node_addr.port()),
        Some(proxy_addr.to_string()),
    )
    .with_custom_ca_pem(&cert_pem)
    .unwrap();
    let faucet_resp = https_socks.request_faucet(&alice_addr, 25).unwrap();
    assert!(!faucet_resp.tx_digest.is_empty());

    let wss_socks = RpcClient::with_socks5_proxy(
        format!("wss://localhost:{}", node_addr.port()),
        Some(proxy_addr.to_string()),
    )
    .with_custom_ca_pem(&cert_pem)
    .unwrap();
    let state = wss_socks.fetch_state().unwrap();
    assert_eq!(state.shielded_pool_motes, 25 * MOTES_PER_VYLT);

    proxy_thread.join().unwrap();
}

#[test]
fn wallet_submits_shielded_tx_via_two_hop_onion_rpc() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use veylith_net::{DandelionConfig, P2pNode, P2pTransport};
    use veylith_node::{spawn_http_server, spawn_p2p_sync_loop, NodeConfig, NodeEngine, NodeMode};

    let test_cfg = NodeConfig {
        seed: 20261125,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        ..NodeConfig::default()
    };
    let entry_engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(test_cfg.clone(), None).expect("boot entry engine"),
    ));
    let exit_engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(test_cfg, None).expect("boot exit engine"),
    ));

    let entry_p2p = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        301,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .expect("boot entry P2P");
    let exit_p2p = P2pNode::spawn_with_transport(
        "127.0.0.1:0",
        P2pTransport::ObfsBridge,
        302,
        1,
        DandelionConfig::default(),
        Vec::new(),
    )
    .expect("boot exit P2P");
    let exit_p2p_addr = exit_p2p.local_addr();
    let exit_pk = exit_p2p.onion_pubkey();
    entry_p2p
        .add_bridge_peer(exit_p2p_addr, exit_pk)
        .expect("register exit bridge peer on entry");

    entry_engine
        .write()
        .unwrap()
        .attach_p2p(Arc::new(entry_p2p));
    exit_engine.write().unwrap().attach_p2p(Arc::new(exit_p2p));

    let shutdown = Arc::new(AtomicBool::new(false));
    let sync_handle = spawn_p2p_sync_loop(Arc::clone(&exit_engine), Arc::clone(&shutdown));

    let (entry_http_addr, _entry_h) =
        spawn_http_server("127.0.0.1:0", Arc::clone(&entry_engine)).expect("entry http");
    let (exit_http_addr, _exit_h) =
        spawn_http_server("127.0.0.1:0", Arc::clone(&exit_engine)).expect("exit http");

    let entry_client = RpcClient::new(format!("http://{entry_http_addr}"));
    let exit_client = RpcClient::new(format!("http://{exit_http_addr}"));

    let entry_health = entry_client.fetch_health().expect("entry health");
    let exit_health = exit_client.fetch_health().expect("exit health");
    let entry_pk = decode_hex32(
        entry_health
            .onion_pubkey
            .as_deref()
            .expect("entry advertises onion_pubkey"),
    )
    .expect("valid entry onion pubkey");
    let exit_pk_from_health = decode_hex32(
        exit_health
            .onion_pubkey
            .as_deref()
            .expect("exit advertises onion_pubkey"),
    )
    .expect("valid exit onion pubkey");
    assert_eq!(exit_pk_from_health, exit_pk);

    let mut rng = DeterministicRng::from_seed(9494);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    store.create_wallet(&mut rng, "bob").unwrap();
    let alice_kp = store.get_keypair("alice").unwrap();
    let bob_kp = store.get_keypair("bob").unwrap();
    let alice_addr = store.get_entry("alice").unwrap().formatted_address();

    exit_client
        .request_faucet(&alice_addr, 30)
        .expect("fund alice on exit");

    let tx1 = build_shielded_send_tx(
        &mut rng,
        &exit_client,
        &alice_kp,
        &bob_kp.address(),
        10 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "onion-2hop",
    )
    .expect("build tx1");

    let route2 = vec![
        OnionHop {
            node_pubkey: entry_pk,
            next_addr: Some(exit_p2p_addr.to_string()),
        },
        OnionHop {
            node_pubkey: exit_pk,
            next_addr: None,
        },
    ];
    let resp1 = entry_client
        .submit_tx_via_onion(&route2, &tx1)
        .expect("submit 2-hop onion tx");
    assert_eq!(resp1, OnionSubmitResponse::Relayed);

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut bob_received = 0u64;
    while Instant::now() < deadline {
        let notes = exit_client.fetch_notes().expect("fetch exit notes");
        bob_received = scan_notes(&bob_kp, &notes)
            .into_iter()
            .filter(|n| !n.spent)
            .map(|n| n.value_motes)
            .sum();
        if bob_received == 10 * MOTES_PER_VYLT && !notes.spent_nullifiers.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        bob_received,
        10 * MOTES_PER_VYLT,
        "2-hop onion tx must settle on exit ledger"
    );
    assert!(
        entry_engine
            .read()
            .unwrap()
            .ledger
            .spent_nullifiers
            .is_empty(),
        "entry relay must not see or apply inner tx"
    );

    // Also verify single-hop direct onion exit via POST /api/onion returns Committed(resp).
    let tx2 = build_shielded_send_tx(
        &mut rng,
        &exit_client,
        &alice_kp,
        &bob_kp.address(),
        5 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "onion-1hop",
    )
    .expect("build tx2");
    let resp2 = exit_client
        .submit_tx_via_onion(
            &[OnionHop {
                node_pubkey: exit_pk,
                next_addr: None,
            }],
            &tx2,
        )
        .expect("submit 1-hop onion tx");
    match resp2 {
        OnionSubmitResponse::Committed(sub) => {
            assert!(!sub.tx_digest.is_empty());
        }
        OnionSubmitResponse::Relayed => panic!("expected Committed response on exit hop"),
    }
    let notes2 = exit_client.fetch_notes().expect("fetch exit notes 2");
    let bob_total: u64 = scan_notes(&bob_kp, &notes2)
        .into_iter()
        .filter(|n| !n.spent)
        .map(|n| n.value_motes)
        .sum();
    assert_eq!(bob_total, 15 * MOTES_PER_VYLT);

    shutdown.store(true, Ordering::Release);
    let _ = sync_handle.join();
}

#[test]
fn live_wallet_ring_shielded_and_bridge_rendezvous_e2e() {
    use veylith_crypto::onion::OnionKeypair;
    use veylith_net::BridgeKeypair;
    use veylith_node::{NodeConfig, NodeMode};

    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_config(
            NodeConfig {
                seed: 6161,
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
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind http");
    let client = RpcClient::new(addr.to_string());

    let mut rng = DeterministicRng::from_seed(7171);
    let bridge_kp = BridgeKeypair::generate(&mut rng);
    let onion_kp = OnionKeypair::generate(&mut rng);
    let ticket = BridgeTicket::sign(
        &mut rng,
        &bridge_kp,
        onion_kp.public(),
        String::from("bridge-relay.example:9443"),
        String::from("obfs-bridge"),
        current_unix_secs(),
        3_600,
    )
    .unwrap();
    let ann = client.announce_bridge(&ticket).expect("announce bridge");
    assert!(ann.accepted);
    let listed = client.fetch_bridges().expect("fetch verified bridges");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].endpoint, "bridge-relay.example:9443");

    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    store.create_wallet(&mut rng, "bob").unwrap();
    let alice = store.get_keypair("alice").unwrap();
    let bob = store.get_keypair("bob").unwrap();
    let alice_addr = store.get_entry("alice").unwrap().formatted_address();

    // Mint 10 decoy/faucet notes on-chain so ring_size = 8 is available.
    client.request_faucet(&alice_addr, 50).unwrap();
    for _ in 0..9 {
        let decoy = StealthKeypair::generate(&mut rng);
        let decoy_addr = format!(
            "{}:{}",
            encode_hex(&decoy.address().view_pk),
            encode_hex(&decoy.address().spend_pk)
        );
        client.request_faucet(&decoy_addr, 5).unwrap();
    }

    let ring_tx = build_ring_shielded_send_tx(
        &mut rng,
        &client,
        &alice,
        &bob.address(),
        12 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "hidden-leaf-e2e",
        8,
    )
    .expect("build RingShielded tx");
    match &ring_tx {
        VeyTx::RingShielded { inputs, .. } => assert_eq!(inputs[0].ring_indices.len(), 8),
        _ => panic!("expected RingShielded variant"),
    }
    client.submit_tx(&ring_tx).expect("commit RingShielded tx");

    let notes = client.fetch_notes().unwrap();
    let bob_notes = scan_notes(&bob, &notes);
    assert_eq!(bob_notes.len(), 1);
    assert_eq!(bob_notes[0].value_motes, 12 * MOTES_PER_VYLT);
    assert_eq!(bob_notes[0].memo_text, "hidden-leaf-e2e");
}

#[test]
fn live_wallet_unshield_transparent_transfer_and_reshield_e2e() {
    let engine = Arc::new(RwLock::new(NodeEngine::new(424242).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine.clone()).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    let mut rng = DeterministicRng::from_seed(5555);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    store.create_wallet(&mut rng, "exchange").unwrap();
    store.create_wallet(&mut rng, "decoy").unwrap();

    let alice = store.get_keypair("alice").unwrap();
    let alice_stealth_addr = store.get_entry("alice").unwrap().formatted_address();
    let decoy_stealth_addr = store.get_entry("decoy").unwrap().formatted_address();
    let alice_pub = store
        .get_entry("alice")
        .unwrap()
        .transparent_keypair()
        .unwrap();
    let exch_pub_addr = store
        .get_entry("exchange")
        .unwrap()
        .public_address()
        .unwrap();
    let exch_pk = store.resolve_transparent_pubkey(&exch_pub_addr).unwrap();
    let bob_custody = TransparentKeypair::generate(&mut rng);

    client
        .request_faucet(&alice_stealth_addr, 80)
        .expect("faucet");
    engine
        .write()
        .unwrap()
        .faucet_shield("127.0.0.2", &decoy_stealth_addr, 1)
        .expect("decoy faucet");

    // 1) Alice unshields 50 VYLT to exchange deposit address with memo_tag 90001 using hidden-index RingSpend.
    let unshield_amt = 50 * MOTES_PER_VYLT;
    let tx_u = build_unshield_tx(
        &mut rng,
        &client,
        &alice,
        exch_pk,
        unshield_amt,
        Some(90_001),
        DEFAULT_FEE_MOTES,
    )
    .expect("build_unshield_tx");
    match &tx_u {
        VeyTx::Unshield {
            inputs,
            shielded_change,
            ..
        } => {
            assert!(inputs[0].ring_indices.len() >= 2);
            assert_eq!(shielded_change.len(), 1);
        }
        _ => panic!("expected Unshield"),
    }
    let resp_u = client.submit_tx(&tx_u).expect("submit unshield");
    let rec_u = client.fetch_tx(&resp_u.tx_digest).expect("fetch_tx");
    assert_eq!(rec_u.kind, "Unshield");

    let exch_acct = client
        .fetch_transparent_account(&exch_pub_addr)
        .expect("fetch exchange account");
    assert_eq!(exch_acct.balance_motes, unshield_amt);
    assert_eq!(exch_acct.nonce, 0);
    assert_eq!(exch_acct.recent_txs.len(), 1);
    assert_eq!(exch_acct.recent_txs[0].memo_tag, Some(90_001));

    // 2) Exchange transfers 30 VYLT to Alice's public address and 5 VYLT to cold custody.
    let exch_kp = store
        .get_entry("exchange")
        .unwrap()
        .transparent_keypair()
        .unwrap();
    let tx_t = build_transparent_send_tx(
        &mut rng,
        &client,
        &exch_kp,
        alice_pub.public_key(),
        30 * MOTES_PER_VYLT,
        Some(7),
        DEFAULT_FEE_MOTES,
    )
    .expect("build_transparent_send_tx");
    client.submit_tx(&tx_t).expect("submit transparent send");

    let tx_cold = build_transparent_send_tx(
        &mut rng,
        &client,
        &exch_kp,
        bob_custody.public_key(),
        5 * MOTES_PER_VYLT,
        None,
        DEFAULT_FEE_MOTES,
    )
    .expect("build cold sweep");
    client.submit_tx(&tx_cold).expect("submit cold sweep");

    let exch_after = client.fetch_transparent_account(&exch_pub_addr).unwrap();
    assert_eq!(exch_after.nonce, 2);
    assert_eq!(
        exch_after.balance_motes,
        unshield_amt - 35 * MOTES_PER_VYLT - 2 * DEFAULT_FEE_MOTES
    );

    // 3) Alice shields 20 VYLT from her public address back into shielded notes.
    let shield_amt = 20 * MOTES_PER_VYLT;
    let tx_s = build_shield_from_public_tx(
        &mut rng,
        &client,
        &alice_pub,
        &alice.address(),
        shield_amt,
        DEFAULT_FEE_MOTES,
        "deposit-to-private",
    )
    .expect("build_shield_from_public_tx");
    client.submit_tx(&tx_s).expect("submit shield from public");

    let alice_pub_after = client
        .fetch_transparent_account(&alice_pub.address())
        .unwrap();
    assert_eq!(alice_pub_after.nonce, 1);
    assert_eq!(
        alice_pub_after.balance_motes,
        30 * MOTES_PER_VYLT - shield_amt - DEFAULT_FEE_MOTES
    );

    let notes = client.fetch_notes().unwrap();
    let alice_unspent: u64 = scan_notes(&alice, &notes)
        .into_iter()
        .filter(|n| !n.spent)
        .map(|n| n.value_motes)
        .sum();
    assert_eq!(
        alice_unspent,
        (80 * MOTES_PER_VYLT - unshield_amt - DEFAULT_FEE_MOTES) + shield_amt
    );
}

#[test]
fn wallet_canonical_two_outputs_randomizes_recipient_slot() {
    let mut rng = DeterministicRng::from_seed(3031);
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);

    let mut seen_slot_zero = false;
    let mut seen_slot_one = false;
    for _ in 0..32 {
        let (outputs, _) = crate::tx::build_canonical_two_outputs(
            &mut rng,
            &alice,
            &bob.address(),
            10 * MOTES_PER_VYLT,
            5 * MOTES_PER_VYLT,
            "slot-shuffle",
        )
        .expect("build canonical two outputs");
        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].stealth.output_index, 0);
        assert_eq!(outputs[1].stealth.output_index, 1);

        let r0 = bob.recover_output(&outputs[0].stealth).is_some();
        let r1 = bob.recover_output(&outputs[1].stealth).is_some();
        assert_ne!(r0, r1, "exactly one slot must belong to recipient");
        if r0 {
            seen_slot_zero = true;
        } else {
            seen_slot_one = true;
        }
    }
    assert!(
        seen_slot_zero && seen_slot_one,
        "recipient must appear across both slot 0 and slot 1"
    );
}

#[test]
fn wallet_recency_weighted_decoy_sampling_skews_newer_notes_with_tail_coverage() {
    let mut rng = DeterministicRng::from_seed(4042);
    let total = 100usize;
    let mut older_half = 0usize;
    let mut newer_half = 0usize;
    for _ in 0..2_000 {
        let idx = crate::tx::sample_recency_weighted_index(&mut rng, total);
        assert!(idx < total);
        if idx < total / 2 {
            older_half += 1;
        } else {
            newer_half += 1;
        }
    }
    assert!(
        newer_half > older_half * 3,
        "expected strong recency skew toward newer outputs (newer={newer_half}, older={older_half})"
    );
    assert!(
        older_half > 50,
        "expected non-zero full-history tail sampling (older={older_half})"
    );
}

#[test]
fn wallet_exact_unshield_pads_dummy_change_and_submits_cleanly() {
    let engine = Arc::new(RwLock::new(NodeEngine::new(5053).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine.clone()).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    let mut rng = DeterministicRng::from_seed(5054);
    let alice = StealthKeypair::generate(&mut rng);
    let decoy = StealthKeypair::generate(&mut rng);
    let exch = TransparentKeypair::generate(&mut rng);
    let alice_addr = veylith_crypto::format_stealth_address(&alice.address());
    let decoy_addr = veylith_crypto::format_stealth_address(&decoy.address());
    client.request_faucet(&alice_addr, 10).expect("faucet 10");
    engine
        .write()
        .unwrap()
        .faucet_shield("127.0.0.2", &decoy_addr, 1)
        .expect("decoy faucet 1");

    let exact_unshield = 10 * MOTES_PER_VYLT - DEFAULT_FEE_MOTES;
    let tx = build_unshield_tx(
        &mut rng,
        &client,
        &alice,
        exch.public_key(),
        exact_unshield,
        Some(777),
        DEFAULT_FEE_MOTES,
    )
    .expect("build exact-balance unshield");
    match &tx {
        VeyTx::Unshield {
            inputs,
            shielded_change,
            ..
        } => {
            assert!(inputs[0].ring_indices.len() >= 2);
            assert_eq!(
                shielded_change.len(),
                1,
                "exact-balance unshield must emit padded 1-note change"
            );
        }
        _ => panic!("expected Unshield"),
    }
    client.submit_tx(&tx).expect("submit padded exact unshield");

    let exch_acct = client
        .fetch_transparent_account(&exch.address())
        .expect("fetch exch account");
    assert_eq!(exch_acct.balance_motes, exact_unshield);
    let notes = client.fetch_notes().expect("fetch notes");
    let spendable: u64 = scan_notes(&alice, &notes)
        .into_iter()
        .filter(|n| !n.spent)
        .map(|n| n.value_motes)
        .sum();
    assert_eq!(spendable, 0);
}

#[test]
fn wallet_preferred_private_send_switches_to_ringshielded_at_min_ring_size() {
    let engine = Arc::new(RwLock::new(NodeEngine::new(6064).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    let mut rng = DeterministicRng::from_seed(6065);
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );
    client.request_faucet(&alice_addr, 50).expect("faucet 50");

    // Only 1 note on-chain -> falls back to VeyTx::Shielded.
    let tx1 = build_preferred_private_send_tx(
        &mut rng,
        &client,
        &alice,
        &bob.address(),
        10 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "first-hop",
    )
    .expect("build initial preferred send");
    assert!(matches!(tx1, VeyTx::Shielded { .. }));
    client.submit_tx(&tx1).expect("submit initial send");

    // Now >= MIN_RING_SIZE notes exist on-chain -> upgrades automatically to VeyTx::RingShielded.
    let tx2 = build_preferred_private_send_tx(
        &mut rng,
        &client,
        &alice,
        &bob.address(),
        5 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "ring-hop",
    )
    .expect("build ring-preferred send");
    assert!(matches!(tx2, VeyTx::RingShielded { .. }));
    client.submit_tx(&tx2).expect("submit ring send");
}

#[test]
fn wallet_pick_ring_members_rejects_out_of_bounds_without_panic() {
    let engine = Arc::new(RwLock::new(NodeEngine::new(7075).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    let mut rng = DeterministicRng::from_seed(7076);
    let alice = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );
    client.request_faucet(&alice_addr, 10).expect("faucet 10");
    let mut notes = client.fetch_notes().expect("fetch notes");

    assert!(crate::tx::pick_ring_members(&mut rng, &notes, 1, 1).is_err());
    assert!(crate::tx::pick_ring_members(&mut rng, &notes, 0, 2).is_err());
    assert!(crate::tx::pick_ring_members(&mut rng, &notes, 0, 0).is_err());

    notes.outputs[0].leaf_index = 99;
    assert!(crate::tx::pick_ring_members(&mut rng, &notes, 0, 1).is_err());
}

#[test]
fn incremental_note_sync_paginates_appends_merkle_and_recovers_on_node_reset() {
    use veylith_node::{NodeConfig, NodeMode};

    let cfg = NodeConfig {
        seed: 8080,
        mode: NodeMode::Testnet,
        enable_faucet: true,
        faucet_cooldown_secs: 0,
        max_faucet_vylt: 100,
        validator_slots: None,
        epoch_rounds: Some(64),
    };
    let engine_a = Arc::new(RwLock::new(
        NodeEngine::new_with_config(cfg.clone(), None).expect("boot node A"),
    ));
    let (addr_a, _ha) = spawn_http_server("127.0.0.1:0", engine_a).expect("bind node A");
    let client_a = RpcClient::new(addr_a.to_string());

    let mut rng = DeterministicRng::from_seed(8081);
    let alice = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );

    for _ in 0..5 {
        client_a
            .request_faucet(&alice_addr, 10)
            .expect("mint initial note");
    }

    let mut sync = NoteSyncState::new();
    let added1 = sync
        .sync_from_client_with_page_size(&client_a, 2)
        .expect("initial multi-page sync");
    assert_eq!(added1, 5);
    assert_eq!(sync.synced_leaves(), 5);
    assert_eq!(sync.generation(), 0);
    assert!(sync.verify_anchor().is_ok());

    for _ in 0..2 {
        client_a
            .request_faucet(&alice_addr, 15)
            .expect("mint delta note");
    }
    let added2 = sync
        .sync_from_client_with_page_size(&client_a, 2)
        .expect("delta incremental sync");
    assert_eq!(added2, 2);
    assert_eq!(sync.synced_leaves(), 7);
    assert_eq!(sync.generation(), 0);
    assert!(sync.verify_anchor().is_ok());
    let owned = sync.scan_for_keypair(&alice);
    assert_eq!(owned.len(), 7);

    // Syncing the same state against a fresh node with fewer notes resets and recovers.
    let engine_b = Arc::new(RwLock::new(
        NodeEngine::new_with_config(NodeConfig { seed: 9091, ..cfg }, None).expect("boot node B"),
    ));
    let (addr_b, _hb) = spawn_http_server("127.0.0.1:0", engine_b).expect("bind node B");
    let client_b = RpcClient::new(addr_b.to_string());
    client_b
        .request_faucet(&alice_addr, 20)
        .expect("mint node B note");

    let added3 = sync
        .sync_from_client_with_page_size(&client_b, 2)
        .expect("reset recovery sync");
    assert_eq!(added3, 1);
    assert_eq!(sync.generation(), 1);
    assert_eq!(sync.synced_leaves(), 1);
    assert!(sync.verify_anchor().is_ok());
    assert_eq!(
        sync.scan_for_keypair(&alice)[0].value_motes,
        20 * MOTES_PER_VYLT
    );
}

#[test]
fn wallet_formats_native_vylt_addresses_tolerates_legacy_and_emits_turnstile_warnings() {
    use veylith_crypto::{
        AddressNetwork, LEGACY_TRANSPARENT_ADDR_PREFIX, PUBLIC_ADDR_PREFIX_MAINNET,
        PUBLIC_ADDR_PREFIX_TESTNET, SHIELDED_ADDR_PREFIX_MAINNET, SHIELDED_ADDR_PREFIX_TESTNET,
    };

    let mut rng = DeterministicRng::from_seed(9191);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    let entry = store.get_entry("alice").unwrap();

    let stealth_main = entry.formatted_address();
    let stealth_test = entry.formatted_address_for_network(AddressNetwork::Testnet);
    let pub_main = entry.public_address().unwrap();
    let pub_test = entry
        .public_address_for_network(AddressNetwork::Testnet)
        .unwrap();

    assert!(stealth_main.starts_with(SHIELDED_ADDR_PREFIX_MAINNET));
    assert_eq!(stealth_main.len(), 117);
    assert!(stealth_test.starts_with(SHIELDED_ADDR_PREFIX_TESTNET));
    assert_eq!(stealth_test.len(), 116);
    assert!(pub_main.starts_with(PUBLIC_ADDR_PREFIX_MAINNET));
    assert_eq!(pub_main.len(), 66);
    assert!(pub_test.starts_with(PUBLIC_ADDR_PREFIX_TESTNET));
    assert_eq!(pub_test.len(), 66);

    let kp = entry.to_keypair().unwrap();
    let tkp = entry.transparent_keypair().unwrap();
    assert_eq!(store.resolve_address(&stealth_main).unwrap(), kp.address());
    assert_eq!(store.resolve_address(&stealth_test).unwrap(), kp.address());
    let legacy_stealth = format!("{}:{}", entry.view_pk_hex, entry.spend_pk_hex);
    assert_eq!(
        store.resolve_address(&legacy_stealth).unwrap(),
        kp.address()
    );

    assert_eq!(
        store.resolve_transparent_pubkey(&pub_main).unwrap(),
        tkp.public_key()
    );
    assert_eq!(
        store.resolve_transparent_pubkey(&pub_test).unwrap(),
        tkp.public_key()
    );
    let legacy_pub = format!(
        "{LEGACY_TRANSPARENT_ADDR_PREFIX}{}",
        encode_hex(&tkp.public_key())
    );
    assert_eq!(
        store.resolve_transparent_pubkey(&legacy_pub).unwrap(),
        tkp.public_key()
    );

    let round_ext_unshield =
        turnstile_privacy_warnings(TurnstileFlow::Unshield, 25 * MOTES_PER_VYLT, false);
    assert_eq!(round_ext_unshield.len(), 1);
    assert!(
        round_ext_unshield[0].contains("Unshield")
            || round_ext_unshield[0].contains("Turnstile exit")
    );

    let non_round_self_unshield = turnstile_privacy_warnings(
        TurnstileFlow::Unshield,
        12 * MOTES_PER_VYLT + 1_234_567,
        true,
    );
    assert_eq!(non_round_self_unshield.len(), 3);

    let round_self_shield =
        turnstile_privacy_warnings(TurnstileFlow::ShieldFromPublic, 5 * MOTES_PER_VYLT, true);
    assert_eq!(round_self_shield.len(), 2);
    assert!(round_self_shield[0].contains("Turnstile entry"));
}

#[test]
fn ring_decoy_selection_excludes_cross_asset_and_sibling_inputs() {
    use std::collections::HashSet;
    use veylith_crypto::{random_nonzero_scalar, AssetId};
    use veylith_node::{CommittedOutputDto, NotesResponse};

    let mut rng = DeterministicRng::from_seed(9101);
    let alice = StealthKeypair::generate(&mut rng);
    let decoy_owner = StealthKeypair::generate(&mut rng);
    let custom_asset = AssetId([9u8; 32]);

    let make_note = |rng: &mut DeterministicRng,
                     leaf_index: usize,
                     asset_id: AssetId,
                     owner: &StealthKeypair|
     -> CommittedOutputDto {
        let tx_sk = random_nonzero_scalar(rng);
        let (stealth, shared) = derive_stealth_output(&owner.address(), tx_sk, 0).unwrap();
        let blind = random_scalar(rng);
        let (value_commit, range_proof) = RangeProof64::prove(rng, 50, blind);
        let memo = encrypt_note_memo(shared, &stealth, 50, blind, "note");
        let output = ShieldedOutput::new_asset(asset_id, stealth, value_commit, range_proof, memo);
        CommittedOutputDto {
            leaf_index,
            commitment_hash: encode_hex(&output.commitment_hash),
            output_pubkey: String::new(),
            tx_pubkey: String::new(),
            value_commit: String::new(),
            range_proof_bits: 64,
            memo_ciphertext_hex: String::new(),
            spent: false,
            demo_owner: None,
            demo_value_motes: None,
            demo_memo: None,
            output,
        }
    };

    let notes = NotesResponse {
        anchor_root: String::new(),
        spent_nullifiers: Vec::new(),
        outputs: vec![
            make_note(&mut rng, 0, AssetId::NATIVE_VYLT, &alice),
            make_note(&mut rng, 1, AssetId::NATIVE_VYLT, &alice),
            make_note(&mut rng, 2, custom_asset, &decoy_owner),
            make_note(&mut rng, 3, custom_asset, &decoy_owner),
            make_note(&mut rng, 4, AssetId::NATIVE_VYLT, &decoy_owner),
        ],
        from_leaf: 0,
        total_outputs: 5,
        has_more: false,
    };

    let excluded = HashSet::from([0usize, 1usize]);
    let (indices, _, _) =
        crate::tx::pick_ring_members_excluding(&mut rng, &notes, 0, 2, &excluded).unwrap();
    assert_eq!(indices, vec![0, 4]);
    assert!(crate::tx::pick_ring_members_excluding(&mut rng, &notes, 0, 4, &excluded).is_err());
}

#[test]
fn transport_security_invariants_loopback_and_header_conflict() {
    let conflict_head =
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(crate::transport::try_parse_http_head(conflict_head).is_err());

    assert!(!RpcClient::new("http://127.0.0.1:8080")
        .with_front_domain(Some(String::from("cdn.example:443")))
        .is_loopback());
    assert!(!RpcClient::new("https://origin.example")
        .with_front_domain(Some(String::from("127.0.0.1:8080")))
        .is_loopback());
    assert!(RpcClient::new("http://[::ffff:127.0.0.1]:8080").is_loopback());
}

#[test]
fn transport_rejects_oversized_response_headers_signed_chunk_and_ws_ping_flood() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // 1. Oversized HTTP response headers (> 16 KiB without CRLFCRLF) rejected promptly.
    let hdr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hdr_addr = hdr_listener.local_addr().unwrap();
    let hdr_srv = std::thread::spawn(move || {
        let (mut sock, _) = hdr_listener.accept().unwrap();
        let mut req_buf = [0u8; 512];
        let _ = sock.read(&mut req_buf);
        let flood = format!(
            "HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n{{}}",
            "A".repeat(20_000)
        );
        let _ = sock.write_all(flood.as_bytes());
    });
    let hdr_err = RpcClient::new(format!("http://{hdr_addr}"))
        .fetch_health()
        .expect_err("oversized response headers must be rejected");
    assert!(
        hdr_err.contains("response headers exceeded"),
        "unexpected err: {hdr_err}"
    );
    let _ = hdr_srv.join();

    // 2. Non-RFC '+1' chunk size rejected.
    let chunk_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let chunk_addr = chunk_listener.local_addr().unwrap();
    let chunk_srv = std::thread::spawn(move || {
        let (mut sock, _) = chunk_listener.accept().unwrap();
        let mut req_buf = [0u8; 512];
        let _ = sock.read(&mut req_buf);
        let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\n{}\r\n0\r\n\r\n";
        let _ = sock.write_all(resp.as_bytes());
    });
    let chunk_err = RpcClient::new(format!("http://{chunk_addr}"))
        .fetch_health()
        .expect_err("signed hex chunk size must be rejected");
    assert!(
        chunk_err.contains("invalid hex HTTP chunk size"),
        "unexpected err: {chunk_err}"
    );
    let _ = chunk_srv.join();

    // 3. Hostile WebSocket server flooding > WS_CLIENT_MAX_PINGS PING frames is terminated.
    let ws_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_srv = std::thread::spawn(move || {
        let (mut sock, _) = ws_listener.accept().unwrap();
        let mut req_buf = [0u8; 2048];
        let n = sock.read(&mut req_buf).unwrap();
        let req_str = String::from_utf8_lossy(&req_buf[..n]);
        let key = req_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_owned())
            })
            .unwrap();
        let accept = veylith_node::http::ws::compute_websocket_accept(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).unwrap();
        let _ = veylith_node::http::ws::read_ws_frame(&mut sock, 64 * 1024, true);
        for _ in 0..24 {
            if veylith_node::http::ws::write_ws_frame(
                &mut sock,
                veylith_node::http::ws::OP_PING,
                b"p",
                None,
            )
            .is_err()
            {
                break;
            }
            if veylith_node::http::ws::read_ws_frame(&mut sock, 1024, true).is_err() {
                break;
            }
        }
    });
    let ws_err = RpcClient::new(format!("ws://{ws_addr}/api/ws"))
        .fetch_health()
        .expect_err("WS ping flood must terminate client");
    assert!(
        ws_err.contains("exceeded maximum WebSocket ping frames"),
        "unexpected err: {ws_err}"
    );
    let _ = ws_srv.join();
}

#[test]
fn is_transport_encrypted_requires_tls_or_onion_service() {
    let clear_socks = RpcClient::with_socks5_proxy(
        "http://198.51.100.10:8787",
        Some(String::from("127.0.0.1:9050")),
    );
    assert!(
        !clear_socks.is_transport_encrypted(),
        "plaintext HTTP over SOCKS5 to clearnet IP is not end-to-end encrypted"
    );

    let onion_socks = RpcClient::with_socks5_proxy(
        "http://veylithnodeexamplev3address.onion:8787",
        Some(String::from("127.0.0.1:9050")),
    );
    assert!(onion_socks.is_transport_encrypted());

    let tls_direct = RpcClient::new("https://198.51.100.10:8787");
    assert!(tls_direct.is_transport_encrypted());

    // Loopback target routed through a non-loopback SOCKS5 proxy must NOT count as loopback.
    let remote_proxy = RpcClient::with_socks5_proxy(
        "http://127.0.0.1:8787",
        Some(String::from("198.51.100.77:1080")),
    );
    assert!(
        !remote_proxy.is_loopback(),
        "loopback target via remote SOCKS5 proxy traverses the network"
    );
    let local_proxy = RpcClient::with_socks5_proxy(
        "http://127.0.0.1:8787",
        Some(String::from("127.0.0.1:9050")),
    );
    assert!(local_proxy.is_loopback());
}

#[test]
fn pq_phase1_hybrid_mlkem_stealth_output_roundtrip_spend_and_pq_sphinx_onion_e2e() {
    use veylith_crypto::onion::PqOnionHop;
    use veylith_crypto::pq_kem::HybridKemPublicKey;
    use veylith_ledger::ShieldedOutput;

    let engine = Arc::new(RwLock::new(NodeEngine::new(8801).expect("boot node")));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    // 1. Health endpoint advertises paired ML-KEM-768 onion_kem_pubkey.
    let health = client.fetch_health().expect("health");
    let kem_hex = health
        .onion_kem_pubkey
        .as_deref()
        .expect("health must expose onion_kem_pubkey");
    let kem_bytes = veylith_crypto::decode_hex(kem_hex).expect("valid kem hex");
    let node_kem_pk = HybridKemPublicKey::from_bytes(&kem_bytes).expect("valid node kem pk");
    let node_onion_pk =
        decode_hex32(health.onion_pubkey.as_deref().expect("onion_pubkey")).expect("onion pk");

    let mut rng = DeterministicRng::from_seed(8802);
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let charlie = StealthKeypair::generate(&mut rng);
    let alice_addr = format!(
        "{}:{}",
        encode_hex(&alice.address().view_pk),
        encode_hex(&alice.address().spend_pk)
    );
    client.request_faucet(&alice_addr, 100).expect("faucet 100");

    // 2. Hybrid PQ send (Alice -> Bob): BOTH slots carry pq_kem_ct (zero change-slot leak),
    // and binary codec roundtrips + tamper/strip detection hold.
    let bob_kem_pk = bob.hybrid_kem_public_key().expect("bob independent pq kem");
    let tx_pq = build_preferred_private_send_tx_with_pq(
        &mut rng,
        &client,
        &alice,
        &bob.address(),
        Some(&bob_kem_pk),
        40 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "pq-hndl-note",
    )
    .expect("build hybrid PQ send");
    let pq_outputs = match &tx_pq {
        VeyTx::Shielded { outputs, .. } | VeyTx::RingShielded { outputs, .. } => outputs,
        _ => panic!("expected shielded tx"),
    };
    assert_eq!(pq_outputs.len(), 2);
    assert!(
        pq_outputs.iter().all(|o| o.pq_kem_ct.is_some()),
        "both recipient and change slots must carry pq_kem_ct to avoid slot fingerprinting"
    );
    for out in pq_outputs {
        let bin = out.encode_binary();
        let decoded = ShieldedOutput::decode_binary(&bin).expect("decode hybrid PQ output");
        assert_eq!(&decoded, out);
        assert!(
            bob.recover_output(&out.stealth).is_none(),
            "classical view_sk alone must NOT recover hybrid PQ stealth output"
        );
        // Stripping pq_kem_ct must invalidate commitment_hash.
        let mut stripped = out.clone();
        stripped.pq_kem_ct = None;
        assert!(stripped.verify_integrity_without_range().is_err());
    }

    // 3. Submit the hybrid PQ tx wrapped inside a v2 hybrid PQ Sphinx onion (`ONION_VERSION_PQ`) via binary /api/onion.
    let onion_resp = client
        .submit_tx_via_pq_onion(
            &[PqOnionHop {
                node_pubkey: node_onion_pk,
                kem_pubkey: node_kem_pk,
                next_addr: None,
            }],
            &tx_pq,
        )
        .expect("submit v2 PQ Sphinx onion over binary HTTP");
    assert!(matches!(
        onion_resp,
        veylith_node::OnionSubmitResponse::Committed(_)
    ));

    // 4. Bob scans his hybrid PQ note and spends it via RingShielded to Charlie with hybrid PQ!
    let notes_after = client.fetch_notes().expect("notes after PQ send");
    let bob_notes = scan_notes(&bob, &notes_after);
    assert_eq!(bob_notes.len(), 1);
    assert_eq!(bob_notes[0].value_motes, 40 * MOTES_PER_VYLT);
    assert_eq!(bob_notes[0].memo_text, "pq-hndl-note");

    let charlie_kem_pk = charlie
        .hybrid_kem_public_key()
        .expect("charlie independent pq kem");
    let tx_bob_ring = build_preferred_private_send_tx_with_pq(
        &mut rng,
        &client,
        &bob,
        &charlie.address(),
        Some(&charlie_kem_pk),
        15 * MOTES_PER_VYLT,
        DEFAULT_FEE_MOTES,
        "pq-ring-spend",
    )
    .expect("Bob spends hybrid PQ note via RingShielded");
    assert!(matches!(tx_bob_ring, VeyTx::RingShielded { .. }));
    client
        .submit_tx(&tx_bob_ring)
        .expect("submit Bob PQ ring spend");

    let notes_final = client.fetch_notes().expect("notes final");
    let charlie_notes = scan_notes(&charlie, &notes_final);
    assert_eq!(charlie_notes.len(), 1);
    assert_eq!(charlie_notes[0].value_motes, 15 * MOTES_PER_VYLT);
    assert_eq!(charlie_notes[0].memo_text, "pq-ring-spend");
}

#[test]
fn pq_only_wallet_end_to_end_mldsa_veynote_v2_and_classical_sunset() {
    let mut rng = DeterministicRng::from_seed(9393);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "alice").unwrap();
    store.create_wallet(&mut rng, "bob").unwrap();
    let alice = store.get_entry("alice").unwrap().clone();
    let bob = store.get_entry("bob").unwrap().clone();

    let alice_pq = alice.pq_signing_keypair().expect("alice mldsa");
    let bob_pq = bob.pq_signing_keypair().expect("bob mldsa");
    let alice_id = alice_pq.account_id();
    let bob_id = bob_pq.account_id();
    let alice_addr = alice.pq_public_address().expect("alice VYLTP");
    let bob_addr = bob.pq_public_address().expect("bob VYLTP");
    assert_eq!(
        veylith_crypto::parse_transparent_address(&alice_addr).unwrap(),
        alice_id
    );

    // Boot a PQ-only testnet node from genesis round 0 with Alice's PQ account funded from OpsGasFloat.
    let validators: Vec<veylith_crypto::TrapdoorValidatorKey> = (0..4)
        .map(|_| veylith_crypto::TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_validators: Vec<veylith_crypto::MlDsa65Keypair> = (0..4)
        .map(|_| veylith_crypto::MlDsa65Keypair::generate(&mut rng))
        .collect();
    let node_engine = NodeEngine::new_with_store_and_faucet_pq(
        veylith_node::NodeConfig {
            seed: 9394,
            mode: veylith_node::NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: Some(64),
        },
        None,
        validators,
        pq_validators,
        None,
        Some(alice_id),
        true,
    )
    .expect("boot PQ-only node");

    let engine = Arc::new(RwLock::new(node_engine));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    let state = client.fetch_state().expect("fetch state");
    assert!(state.pq_only_mode);
    assert_eq!(state.pq_shielded_pool_motes, 0);

    // 1. PqTransparent (Alice -> Bob VYLTP suite v2).
    let fee = DEFAULT_FEE_MOTES;
    let tx_pub = build_pq_transparent_tx(
        &mut rng,
        &client,
        &alice_pq,
        bob_id,
        10 * MOTES_PER_VYLT,
        fee,
        Some(4242),
    )
    .expect("build PqTransparent");
    client.submit_tx(&tx_pub).expect("submit PqTransparent");
    let bob_acct = client
        .fetch_transparent_account(&bob_addr)
        .expect("bob acct");
    assert_eq!(bob_acct.balance_motes, 10 * MOTES_PER_VYLT);

    // 2. PqShield (Bob t -> Alice VeyNote v2 STARK shielded note).
    let alice_kem_pk = alice
        .to_keypair()
        .unwrap()
        .hybrid_kem_public_key()
        .expect("alice kem pk");
    let bob_kem_pk = bob
        .to_keypair()
        .unwrap()
        .hybrid_kem_public_key()
        .expect("bob kem pk");
    let tx_shield = build_pq_shield_tx(
        &mut rng,
        &client,
        &bob_pq,
        alice.pq_note_owner_pk().unwrap(),
        &alice_kem_pk,
        6 * MOTES_PER_VYLT,
        fee,
        "pq-shield-e2e",
    )
    .expect("build PqShield");
    client.submit_tx(&tx_shield).expect("submit PqShield");

    let pq_notes = client.fetch_pq_notes().expect("fetch /api/pq_notes");
    let alice_notes = scan_pq_notes(&alice, &pq_notes).expect("scan alice pq notes");
    assert_eq!(alice_notes.len(), 1);
    assert_eq!(alice_notes[0].value_motes, 6 * MOTES_PER_VYLT);
    assert!(!alice_notes[0].spent);

    // 3. PqShielded private transfer with change (Alice -> Bob z_pq).
    let tx_priv = build_pq_shielded_tx(
        &mut rng,
        &client,
        &alice,
        bob.pq_note_owner_pk().unwrap(),
        &bob_kem_pk,
        2 * MOTES_PER_VYLT,
        fee,
        "pq-private-e2e",
    )
    .expect("build PqShielded");
    client.submit_tx(&tx_priv).expect("submit PqShielded");

    let pq_notes2 = client.fetch_pq_notes().expect("fetch pq_notes 2");
    let bob_notes = scan_pq_notes(&bob, &pq_notes2).expect("scan bob pq notes");
    assert_eq!(bob_notes.len(), 1);
    assert_eq!(bob_notes[0].value_motes, 2 * MOTES_PER_VYLT);
    assert_eq!(bob_notes[0].memo_text, "pq-private-e2e");

    // 4. PqUnshield (Bob z_pq -> Alice public VYLTP account).
    let tx_unshield = build_pq_unshield_tx(
        &mut rng,
        &client,
        &bob,
        alice_id,
        MOTES_PER_VYLT,
        fee,
        Some(8888),
    )
    .expect("build PqUnshield");
    client.submit_tx(&tx_unshield).expect("submit PqUnshield");

    // 5. Classical v1 tx is rejected under pq_only_mode.
    let cl_kp = alice.transparent_keypair().unwrap();
    let cl_outs = vec![veylith_ledger::TransparentOutput {
        to_pubkey: bob_id,
        amount_motes: 1_000,
        memo_tag: None,
    }];
    let cl_bind =
        veylith_ledger::compute_transparent_tx_binding(&cl_kp.public_key(), 0, &cl_outs, fee);
    let (cl_r, cl_s) = cl_kp.sign(
        &mut rng,
        veylith_ledger::TRANSPARENT_TX_SIG_DOMAIN,
        &cl_bind,
    );
    let cl_tx = VeyTx::Transparent {
        from_pubkey: cl_kp.public_key(),
        nonce: 0,
        outputs: cl_outs,
        fee_motes: fee,
        sig_r: cl_r,
        sig_s: cl_s,
    };
    assert!(client.submit_tx(&cl_tx).is_err());
}

#[test]
fn pass10_vyltpq_checksum_and_scan_pq_notes_root_and_dedup_integrity() {
    let mut rng = DeterministicRng::from_seed(10_201);
    let mut ws = WalletStore::default();
    let alice = ws
        .create_wallet(&mut rng, "alice")
        .expect("create alice")
        .clone();

    // 1. VYLTPQ address carries a 10-hex BLAKE3 checksum suffix and rejects any tamper or truncation.
    let pq_addr = alice.pq_private_address().expect("format VYLTPQ");
    let parts: Vec<&str> = pq_addr.split(':').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0], "VYLTPQ");
    assert_eq!(parts[3].len(), 10);
    parse_pq_private_address(&pq_addr).expect("valid checksummed VYLTPQ parses");

    // Flip last hex character in checksum -> rejected.
    let mut tampered = pq_addr.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    let err_chk = parse_pq_private_address(&tampered).expect_err("tampered checksum must fail");
    assert!(err_chk.contains("checksum"), "got: {err_chk}");

    // Unchecksummed 3-part format -> rejected.
    let unchecksummed = format!("{}:{}:{}", parts[0], parts[1], parts[2]);
    assert!(parse_pq_private_address(&unchecksummed).is_err());

    // 2. scan_pq_notes verifies FCMP root integrity and rejects forged/mismatched fcmp_root.
    let bad_resp = veylith_node::PqNotesResponse {
        fcmp_root: [1u64, 2, 3, 4],
        from_leaf: 0,
        total_outputs: 0,
        has_more: false,
        outputs: Vec::new(),
        spent_pq_nullifiers: Vec::new(),
    };
    let err_root = scan_pq_notes(&alice, &bad_resp).expect_err("forged fcmp_root must fail");
    assert!(err_root.contains("mismatches"), "got: {err_root}");
}

#[test]
fn compact_66_char_pq_address_register_bulk_resolve_and_forged_directory_rejection() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use veylith_crypto::{MlDsa65Keypair, TrapdoorValidatorKey};
    use veylith_node::{spawn_http_server, NodeConfig, NodeEngine, NodeMode, PqKeysResponse};

    let mut rng = DeterministicRng::from_seed(11_003);
    let validators: Vec<TrapdoorValidatorKey> = (0..4)
        .map(|_| TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_validators: Vec<MlDsa65Keypair> =
        (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
    let pq_faucet = MlDsa65Keypair::generate(&mut rng);
    let engine = Arc::new(RwLock::new(
        NodeEngine::new_with_store_and_faucet_pq_full(
            NodeConfig {
                seed: 11_004,
                mode: NodeMode::Testnet,
                enable_faucet: true,
                faucet_cooldown_secs: 0,
                epoch_rounds: Some(16),
                ..NodeConfig::default()
            },
            None,
            validators,
            pq_validators,
            None,
            Some(pq_faucet.clone()),
            Some(pq_faucet.account_id()),
            true,
        )
        .expect("boot pq node"),
    ));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind http");
    let client = RpcClient::new(addr.to_string());

    let mut ws = WalletStore::default();
    let alice = ws.create_wallet(&mut rng, "alice").expect("alice").clone();
    let bob = ws.create_wallet(&mut rng, "bob").expect("bob").clone();
    let bob_short = bob.pq_short_private_address().expect("bob short");
    assert_eq!(bob_short.len(), 66);
    assert!(bob_short.starts_with("VYLTZ"));

    // Unregistered 66-char address fails resolution with an error.
    let mut external_ws = WalletStore::default();
    let _ = external_ws.create_wallet(&mut rng, "alice_ext");
    assert!(external_ws
        .resolve_pq_private_target_with_client(&client, &bob_short)
        .is_err());

    // Fund Alice and Bob via PQ faucet, then register Bob's 66-char VYLTZ address on-chain.
    client
        .request_faucet(&alice.pq_public_address().unwrap(), 50)
        .expect("faucet alice");
    client
        .request_faucet(&bob.pq_public_address().unwrap(), 10)
        .expect("faucet bob");
    let fee = client.recommended_fee_motes().expect("fee");
    let reg_tx = build_register_pq_address_tx(&mut rng, &client, &bob, fee).expect("build reg");
    client.submit_tx(&reg_tx).expect("submit reg");

    // External sender resolves Bob's 66-char VYLTZ via bulk /api/pq_keys and shields directly to it!
    let (bob_owner_pk, bob_kem_pk) = external_ws
        .resolve_pq_private_target_with_client(&client, &bob_short)
        .expect("resolve registered 66-char VYLTZ");
    assert_eq!(bob_owner_pk, bob.pq_note_owner_pk().unwrap());
    let alice_pq = alice.pq_signing_keypair().unwrap();
    let shield_tx = build_pq_shield_tx(
        &mut rng,
        &client,
        &alice_pq,
        bob_owner_pk,
        &bob_kem_pk,
        5 * MOTES_PER_VYLT,
        fee,
        "to-66char-vyltz",
    )
    .expect("build PqShield to 66-char VYLTZ");
    client.submit_tx(&shield_tx).expect("submit PqShield");

    let pq_notes = client.fetch_pq_notes().expect("fetch pq_notes");
    let bob_notes = scan_pq_notes(&bob, &pq_notes).expect("scan bob");
    assert_eq!(bob_notes.len(), 1);
    assert_eq!(bob_notes[0].value_motes, 5 * MOTES_PER_VYLT);
    assert_eq!(bob_notes[0].memo_text, "to-66char-vyltz");

    // Malicious node returning a swapped kem_pubkey under Bob's address_id must be rejected locally.
    let bob_id = bob.pq_short_private_address_id().unwrap();
    let forged_resp = PqKeysResponse {
        entries: vec![veylith_ledger::PqAddressRecord {
            index: 0,
            address_id: bob_id,
            owner_pk: bob_owner_pk,
            kem_pubkey: alice.to_keypair().unwrap().hybrid_kem_public_key().unwrap(),
        }],
        from_index: 0,
        total_entries: 1,
        has_more: false,
    };
    let forged_body = serde_json::to_string(&forged_resp).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let evil_addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            forged_body.len(),
            forged_body
        );
        let _ = sock.write_all(resp.as_bytes());
    });
    let evil_client = RpcClient::new(format!("http://{evil_addr}"));
    let err = evil_client
        .resolve_pq_address_bundle(&bob_id)
        .expect_err("forged KEM bundle must fail local BLAKE3 verification");
    assert!(err.contains("forged PQ address bundle"), "got: {err}");
    let _ = srv.join();
}

#[test]
fn cex_pq_hd_derive_child_offline_sign_and_pq_disclosure_e2e() {
    use veylith_crypto::MlDsa65Keypair;

    let mut rng = DeterministicRng::from_seed(9_601);
    let mut store = WalletStore::default();
    store.create_wallet(&mut rng, "treasury").expect("treasury");
    store.create_wallet(&mut rng, "hot").expect("hot");

    let treasury_pq = store
        .get_entry("treasury")
        .unwrap()
        .pq_signing_keypair()
        .unwrap();
    let hot_entry = store.get_entry("hot").unwrap();
    let hot_master_seed = hot_entry.pq_signing_keypair().unwrap().to_seed();
    let user_deposit_kp = MlDsa65Keypair::derive_child(&hot_master_seed, 42).expect("child 42");
    let sweep_target_kp = MlDsa65Keypair::derive_child(&hot_master_seed, 0).expect("child 0");

    let validators: Vec<veylith_crypto::TrapdoorValidatorKey> = (0..4)
        .map(|_| veylith_crypto::TrapdoorValidatorKey::generate(&mut rng))
        .collect();
    let pq_validators: Vec<MlDsa65Keypair> =
        (0..4).map(|_| MlDsa65Keypair::generate(&mut rng)).collect();
    let node_engine = NodeEngine::new_with_store_and_faucet_pq(
        veylith_node::NodeConfig {
            seed: 9_601,
            mode: veylith_node::NodeMode::Testnet,
            enable_faucet: false,
            faucet_cooldown_secs: 0,
            max_faucet_vylt: 100,
            validator_slots: None,
            epoch_rounds: Some(64),
        },
        None,
        validators,
        pq_validators,
        None,
        Some(treasury_pq.account_id()),
        true,
    )
    .expect("boot PQ node");

    let engine = Arc::new(RwLock::new(node_engine));
    let (addr, _handle) = spawn_http_server("127.0.0.1:0", engine).expect("bind server");
    let client = RpcClient::new(addr.to_string());

    // 1. Deposit into derived child #42 with exchange memo_tag.
    let fee = DEFAULT_FEE_MOTES;
    let dep_amount = 5 * MOTES_PER_VYLT;
    let dep_tx = build_pq_transparent_tx_offline(
        &mut rng,
        &treasury_pq,
        0,
        user_deposit_kp.account_id(),
        dep_amount,
        fee,
        Some(900_042),
    )
    .expect("offline deposit tx");
    client.submit_tx(&dep_tx).expect("submit deposit");

    let dep_acct = client
        .fetch_transparent_account(&user_deposit_kp.public_key().transparent_address())
        .expect("fetch deposit acct");
    assert_eq!(dep_acct.balance_motes, dep_amount);
    assert_eq!(dep_acct.nonce, 0);

    // 2. Sweep from derived child #42 to cold/hot vault child #0 using air-gapped offline signing.
    let sweep_amount = dep_amount - fee;
    let sweep_tx = build_pq_transparent_tx_offline(
        &mut rng,
        &user_deposit_kp,
        dep_acct.nonce,
        sweep_target_kp.account_id(),
        sweep_amount,
        fee,
        Some(1),
    )
    .expect("offline sweep tx");
    client.submit_tx(&sweep_tx).expect("submit sweep");

    let vault_acct = client
        .fetch_transparent_account(&sweep_target_kp.public_key().transparent_address())
        .expect("fetch vault acct");
    assert_eq!(vault_acct.balance_motes, sweep_amount);

    // 3. Shield a PQ note to `hot`, create a scoped PQ disclosure opening, and verify via RPC.
    let shield_amount = 3 * MOTES_PER_VYLT;
    let hot_owner_pk = hot_entry.pq_note_owner_pk().unwrap();
    let hot_kem_pk = hot_entry
        .to_keypair()
        .unwrap()
        .hybrid_kem_public_key()
        .expect("hot kem pk");
    let shield_tx = build_pq_shield_tx(
        &mut rng,
        &client,
        &treasury_pq,
        hot_owner_pk,
        &hot_kem_pk,
        shield_amount,
        fee,
        "audit-proof",
    )
    .expect("pq shield");
    client.submit_tx(&shield_tx).expect("submit pq shield");

    let opening = create_pq_disclosure(&client, hot_entry, 0).expect("create pq disclosure");
    let verified = verify_pq_disclosure_via_node(&client, &opening).expect("verify pq disclosure");
    assert!(verified.verified);
    assert_eq!(verified.value_motes, shield_amount);
    assert_eq!(verified.owner_pk, hot_owner_pk);

    let mut bad_opening = opening;
    bad_opening.value_motes += 1;
    let rejected =
        verify_pq_disclosure_via_node(&client, &bad_opening).expect("verify tampered disclosure");
    assert!(!rejected.verified);
}

use crate::poseidon2::{poseidon2_hash, Goldilocks, Poseidon2Accumulator};
use crate::*;

#[test]
fn hex_roundtrip() {
    let bytes = [0x01u8, 0xAB, 0xFF, 0x00];
    let hex = encode_hex(&bytes);
    assert_eq!(hex, "01abff00");
    assert_eq!(decode_hex(&hex).as_deref(), Some(&bytes[..]));
    assert_eq!(decode_hex("0x01ABff00").as_deref(), Some(&bytes[..]));
    assert!(decode_hex("01a").is_none());
}

#[test]
fn goldilocks_field_axioms_randomized() {
    let mut rng = DeterministicRng::from_seed(700);
    for _ in 0..200 {
        let a = Goldilocks::new(rng.next_u64());
        let b = Goldilocks::new(rng.next_u64());
        let c = Goldilocks::new(rng.next_u64());

        assert_eq!(a + b, b + a);
        assert_eq!(a * b, b * a);
        assert_eq!((a + b) + c, a + (b + c));
        assert_eq!((a * b) * c, a * (b * c));
        assert_eq!(a * (b + c), (a * b) + (a * c));
        assert_eq!((a + b) - b, a);
        if a != Goldilocks::ZERO {
            let inv = a.inv().expect("non-zero element has inverse");
            assert_eq!(a * inv, Goldilocks::ONE);
        }
    }
}

#[test]
fn poseidon2_sponge_and_accumulator_determinism_and_avalanche() {
    let d1 = poseidon2_hash(1, &[Goldilocks(42), Goldilocks(99)]);
    let d2 = poseidon2_hash(1, &[Goldilocks(42), Goldilocks(100)]);
    assert_ne!(d1, d2);
    assert_eq!(d1, poseidon2_hash(1, &[Goldilocks(42), Goldilocks(99)]));

    let mut acc = Poseidon2Accumulator::default();
    let leaves: Vec<[u8; 32]> = (1..=6u8).map(|i| [i; 32]).collect();
    for leaf in &leaves {
        acc.append(*leaf);
    }
    let root = acc.root();
    let proof = acc.prove(4).unwrap();
    assert!(Poseidon2Accumulator::verify(root, leaves[4], &proof));
    assert!(!Poseidon2Accumulator::verify(root, [99u8; 32], &proof));

    let mut spoofed = proof;
    spoofed.leaf_index = 5;
    assert!(!Poseidon2Accumulator::verify(root, leaves[4], &spoofed));
}

#[test]
fn multi_asset_pedersen_balance_enforces_per_asset_conservation() {
    let mut rng = DeterministicRng::from_seed(701);
    let btc = AssetId::derive(b"bridged:btc");
    let usd = AssetId::derive(b"bridged:usd");

    let r_in_vylt = random_scalar(&mut rng);
    let r_in_btc = random_scalar(&mut rng);
    let r_in_usd = random_scalar(&mut rng);

    let r_out_vylt = random_scalar(&mut rng);
    let r_out_btc = random_scalar(&mut rng);
    let r_out_usd = random_scalar(&mut rng);

    let in_commits = [
        ValueCommitment::commit_asset(AssetId::NATIVE_VYLT, 1_000, r_in_vylt),
        ValueCommitment::commit_asset(btc, 2, r_in_btc),
        ValueCommitment::commit_asset(usd, 5_000, r_in_usd),
    ];
    let out_commits = [
        ValueCommitment::commit_asset(AssetId::NATIVE_VYLT, 990, r_out_vylt),
        ValueCommitment::commit_asset(btc, 2, r_out_btc),
        ValueCommitment::commit_asset(usd, 5_000, r_out_usd),
    ];

    let excess = (r_out_vylt + r_out_btc + r_out_usd) - (r_in_vylt + r_in_btc + r_in_usd);
    let binding = b"multi-asset-swap-binding";
    let proof = prove_blinding_excess(&mut rng, excess, binding);
    assert!(verify_mixed_pedersen_balance(
        0,
        0,
        &in_commits,
        &out_commits,
        10,
        binding,
        &proof
    ));

    // Attacker swaps 1 unit of USD into 1 unit of BTC -> orthogonal generators reject.
    let forged_out = [
        out_commits[0],
        ValueCommitment::commit_asset(btc, 3, r_out_btc),
        ValueCommitment::commit_asset(usd, 4_999, r_out_usd),
    ];
    assert!(!verify_mixed_pedersen_balance(
        0,
        0,
        &in_commits,
        &forged_out,
        10,
        binding,
        &proof
    ));
}

#[test]
fn range_proof64_edge_values_zero_one_max_and_wrong_asset() {
    let mut rng = DeterministicRng::from_seed(702);
    let btc = AssetId::derive(b"bridged:btc");
    for val in [0u64, 1u64, u64::MAX] {
        let blind = random_scalar(&mut rng);
        let (commit, proof) = RangeProof64::prove_asset(&mut rng, btc, val, blind);
        assert!(proof.verify_asset(btc, &commit));
        assert!(!proof.verify_asset(AssetId::NATIVE_VYLT, &commit));
    }
}

#[test]
fn dksap_v2_stealth_roundtrip() {
    let mut rng = DeterministicRng::from_seed(1);
    let bob = StealthKeypair::generate(&mut rng);
    let addr = bob.address();
    let tx_sk = random_scalar(&mut rng);
    let (out, sender_c) = derive_stealth_output(&addr, tx_sk, 0).unwrap();
    let (spend_sk, receiver_c) = bob.recover_output(&out).expect("bob must recognize output");
    assert_eq!(sender_c, receiver_c);
    assert_eq!(
        RistrettoPoint::mul_base(&spend_sk).compress().to_bytes(),
        out.output_pubkey
    );

    let mallory = StealthKeypair::generate(&mut rng);
    assert!(mallory.recover_output(&out).is_none());
}

#[test]
fn encrypted_memo_roundtrip_and_tamper_rejection() {
    let mut rng = DeterministicRng::from_seed(101);
    let bob = StealthKeypair::generate(&mut rng);
    let tx_sk = random_scalar(&mut rng);
    let (out, sender_c) = derive_stealth_output(&bob.address(), tx_sk, 0).unwrap();
    let (_, recv_c) = bob.recover_output(&out).unwrap();
    let blind = random_scalar(&mut rng);
    let btc = AssetId::derive(b"bridged:btc");

    let memo = encrypt_asset_note_memo(
        sender_c,
        &out,
        btc,
        42_000_000_000,
        blind,
        "restitution claim #1",
    );
    assert_eq!(memo.ciphertext.len(), MEMO_PLAINTEXT_LEN);

    let dec = decrypt_note_memo(recv_c, &out, &memo).expect("recipient must decrypt memo");
    assert_eq!(dec.asset_id, btc);
    assert_eq!(dec.value_motes, 42_000_000_000);
    assert_eq!(dec.blinding, blind);
    assert_eq!(dec.note_text, "restitution claim #1");

    let mut bad_ct = memo.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(decrypt_note_memo(recv_c, &out, &bad_ct).is_none());

    let mut bad_tag = memo.clone();
    bad_tag.tag[31] ^= 0x80;
    assert!(decrypt_note_memo(recv_c, &out, &bad_tag).is_none());

    assert!(decrypt_note_memo(random_scalar(&mut rng), &out, &memo).is_none());
}

#[test]
fn payment_disclosure_proves_amount_and_recipient_without_leaking_keys() {
    let mut rng = DeterministicRng::from_seed(102);
    let bob = StealthKeypair::generate(&mut rng);
    let carol = StealthKeypair::generate(&mut rng);
    let tx_sk = random_scalar(&mut rng);
    let (out, _) = derive_stealth_output(&bob.address(), tx_sk, 1).unwrap();
    let blind = random_scalar(&mut rng);
    let amount = 250_000_000_000u64;
    let commit = ValueCommitment::commit(amount, blind);
    let ctx = b"kraken-compliance-ticket-991";

    let recv_proof =
        prove_payment_disclosure_as_recipient(&mut rng, &bob, &out, &commit, amount, blind, ctx)
            .expect("recipient proof");
    assert!(verify_payment_disclosure(&out, &commit, ctx, &recv_proof));

    let send_proof = prove_payment_disclosure_as_sender(
        &mut rng,
        tx_sk,
        &bob.address(),
        &out,
        &commit,
        amount,
        blind,
        ctx,
    )
    .expect("sender proof");
    assert!(verify_payment_disclosure(&out, &commit, ctx, &send_proof));

    assert!(!verify_payment_disclosure(
        &out,
        &commit,
        b"other-auditor",
        &recv_proof
    ));

    let mut bad_amount = recv_proof.clone();
    bad_amount.amount_motes = amount + 1;
    assert!(!verify_payment_disclosure(&out, &commit, ctx, &bad_amount));

    let mut bad_recipient = recv_proof;
    bad_recipient.recipient = carol.address();
    assert!(!verify_payment_disclosure(
        &out,
        &commit,
        ctx,
        &bad_recipient
    ));
}

#[test]
fn pedersen_balance_holds_and_rejects_inflation() {
    let mut rng = DeterministicRng::from_seed(2);
    let r_in = random_scalar(&mut rng);
    let r_out1 = random_scalar(&mut rng);
    let r_out2 = r_in - r_out1;

    let cin = ValueCommitment::commit(1_000, r_in);
    let cout1 = ValueCommitment::commit(700, r_out1);
    let cout2 = ValueCommitment::commit(290, r_out2);

    assert!(verify_pedersen_balance(&[cin], &[cout1, cout2], 10));
    assert!(!verify_pedersen_balance(&[cin], &[cout1, cout2], 9));
}

#[test]
fn range_proof64_accepts_valid_u64_and_rejects_negative_wrap() {
    let mut rng = DeterministicRng::from_seed(3);
    let blind = random_scalar(&mut rng);
    let (commit, proof) = RangeProof64::prove(&mut rng, 500_000_000_000, blind);
    assert!(proof.verify(&commit));

    let neg_pt = RistrettoPoint::mul_base(&blind) - Scalar::from(100u64) * generator_h();
    let neg_commit = ValueCommitment(neg_pt.compress().to_bytes());
    assert!(!proof.verify(&neg_commit));

    let mut tampered = proof.clone();
    tampered.a_commit[0] ^= 0xFF;
    assert!(!tampered.verify(&commit));
}

#[test]
fn spend_auth_dleq_proves_ownership_and_rejects_wrong_key_or_forged_nullifier() {
    let mut rng = DeterministicRng::from_seed(4);
    let alice = StealthKeypair::generate(&mut rng);
    let mallory = StealthKeypair::generate(&mut rng);
    let (out, _) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let (alice_sk, _) = alice.recover_output(&out).unwrap();
    let cm = hash32(b"note", &[&out.output_pubkey]);
    let binding = b"tx-binding-digest";

    let (nf, proof) = prove_spend_auth(&mut rng, alice_sk, &cm, binding);
    assert!(verify_spend_auth(
        &out.output_pubkey,
        &cm,
        &nf,
        binding,
        &proof
    ));
    assert!(!verify_spend_auth(
        &out.output_pubkey,
        &cm,
        &nf,
        b"other-tx",
        &proof
    ));
    assert!(!verify_spend_auth(
        &out.output_pubkey,
        &cm,
        &[0xAA; 32],
        binding,
        &proof
    ));

    let (mallory_nf, mallory_proof) = prove_spend_auth(&mut rng, mallory.spend_sk, &cm, binding);
    assert!(!verify_spend_auth(
        &out.output_pubkey,
        &cm,
        &mallory_nf,
        binding,
        &mallory_proof
    ));
}

#[test]
fn merkle_accumulator_proves_and_rejects_tamper_and_wrong_index() {
    let mut acc = MerkleAccumulator::default();
    let leaves: Vec<[u8; 32]> = (0..5u8).map(|i| [i + 1; 32]).collect();
    for leaf in &leaves {
        acc.append(*leaf);
    }
    let root = acc.root();
    let proof = acc.prove(3).unwrap();
    assert!(MerkleAccumulator::verify(root, leaves[3], &proof));
    assert!(MerkleAccumulator::verify_with_depth(
        root, leaves[3], &proof, 3
    ));
    assert!(!MerkleAccumulator::verify_with_depth(
        root, leaves[3], &proof, 2
    ));
    assert!(!MerkleAccumulator::verify(root, [99u8; 32], &proof));

    let mut spoofed = proof;
    spoofed.leaf_index = 2;
    assert!(!MerkleAccumulator::verify(root, leaves[3], &spoofed));
}

#[test]
fn veil_stake_trapdoor_extracts_secret_only_on_double_sign() {
    let mut rng = DeterministicRng::from_seed(5);
    let key = TrapdoorValidatorKey::generate(&mut rng);
    let schedule = key.prepare_epoch(1, 16).unwrap();
    let digest_a = hash32(b"header", &[b"block-A"]);
    let digest_b = hash32(b"header", &[b"block-B"]);

    let sig_a = key.sign_round_header(&schedule, 7, digest_a).unwrap();
    assert!(verify_round_sig(
        key.burn_commitment,
        schedule.epoch_slope_root,
        schedule.epoch_rounds,
        digest_a,
        &sig_a
    ));
    assert!(extract_burn_secret(
        key.burn_commitment,
        schedule.epoch_slope_root,
        schedule.epoch_rounds,
        digest_a,
        &sig_a,
        digest_a,
        &sig_a
    )
    .is_none());

    let sig_b = key.sign_round_header(&schedule, 7, digest_b).unwrap();
    let extracted = extract_burn_secret(
        key.burn_commitment,
        schedule.epoch_slope_root,
        schedule.epoch_rounds,
        digest_a,
        &sig_a,
        digest_b,
        &sig_b,
    )
    .expect("double sign must reveal nf_burn_secret");
    assert_eq!(extracted, key.nf_burn_secret);
}

#[test]
fn veil_stake_rejects_swapped_slope_commitment_bypass() {
    let mut rng = DeterministicRng::from_seed(6);
    let key = TrapdoorValidatorKey::generate(&mut rng);
    let schedule = key.prepare_epoch(1, 16).unwrap();
    let digest_b = hash32(b"header", &[b"block-B"]);

    let k_evil = random_scalar(&mut rng);
    let evil_slope_commit = RistrettoPoint::mul_base(&k_evil).compress().to_bytes();
    let valid_sig = key.sign_round_header(&schedule, 7, digest_b).unwrap();
    let evil_c = hash_to_scalar(
        b"veylith.veil_stake.challenge.v2",
        &[
            &key.burn_commitment,
            &schedule.epoch_slope_root,
            &evil_slope_commit,
            &1u64.to_le_bytes(),
            &7u64.to_le_bytes(),
            &digest_b,
        ],
    );
    let evil_y = key.nf_burn_secret + evil_c * k_evil;
    let forged_sig = RoundTrapdoorSig {
        epoch: 1,
        round: 7,
        slope_commitment: evil_slope_commit,
        slope_proof: valid_sig.slope_proof,
        challenge: evil_c.to_bytes(),
        response: evil_y.to_bytes(),
    };

    assert!(!verify_round_sig(
        key.burn_commitment,
        schedule.epoch_slope_root,
        schedule.epoch_rounds,
        digest_b,
        &forged_sig
    ));
}

#[test]
fn rejects_identity_point_forgeries_across_stealth_spend_and_trapdoor() {
    let mut rng = DeterministicRng::from_seed(77);
    let cm = hash32(b"note", &[b"identity-test"]);
    let zero_pt = RistrettoPoint::default().compress().to_bytes();

    // Even with a mathematically consistent Schnorr proof for t = 0, identity keys must fail.
    let (zero_nf, zero_proof) = prove_spend_auth(&mut rng, Scalar::ZERO, &cm, b"bind");
    assert_eq!(zero_nf, zero_pt);
    assert!(!verify_spend_auth(
        &zero_pt,
        &cm,
        &zero_nf,
        b"bind",
        &zero_proof
    ));

    let recipient = StealthKeypair::generate(&mut rng);
    assert!(derive_stealth_output(&recipient.address(), Scalar::ZERO, 0).is_none());

    let zero_addr = StealthAddress {
        view_pk: zero_pt,
        spend_pk: recipient.address().spend_pk,
    };
    assert!(derive_stealth_output(&zero_addr, random_scalar(&mut rng), 0).is_none());

    let zero_spend_addr = StealthAddress {
        view_pk: recipient.address().view_pk,
        spend_pk: zero_pt,
    };
    assert!(derive_stealth_output(&zero_spend_addr, random_scalar(&mut rng), 0).is_none());

    // Identity validator burn_commitment must be rejected by verify_round_sig.
    let val = TrapdoorValidatorKey::generate(&mut rng);
    let sched = val.prepare_epoch(1, 8).unwrap();
    let sig = val.sign_round_header(&sched, 0, cm).unwrap();
    assert!(!verify_round_sig(
        zero_pt,
        sched.epoch_slope_root,
        sched.epoch_rounds,
        cm,
        &sig
    ));
}

#[test]
fn multi_asset_payment_disclosure_roundtrip_and_asset_mismatch_rejection() {
    let mut rng = DeterministicRng::from_seed(78);
    let btc = AssetId::derive(b"bridged:btc");
    let bob = StealthKeypair::generate(&mut rng);
    let tx_sk = random_nonzero_scalar(&mut rng);
    let (out, _) = derive_stealth_output(&bob.address(), tx_sk, 0).unwrap();
    let blind = random_nonzero_scalar(&mut rng);
    let amount = 42_000_000u64;
    let commit = ValueCommitment::commit_asset(btc, amount, blind);
    let ctx = b"otc-desk-settlement-5";

    let recv_proof = prove_asset_payment_disclosure_as_recipient(
        &mut rng, &bob, btc, &out, &commit, amount, blind, ctx,
    )
    .expect("recipient MASP disclosure");
    assert!(verify_payment_disclosure(&out, &commit, ctx, &recv_proof));

    let send_proof = prove_asset_payment_disclosure_as_sender(
        &mut rng,
        tx_sk,
        &bob.address(),
        btc,
        &out,
        &commit,
        amount,
        blind,
        ctx,
    )
    .expect("sender MASP disclosure");
    assert!(verify_payment_disclosure(&out, &commit, ctx, &send_proof));

    let mut wrong_asset = recv_proof;
    wrong_asset.asset_id = AssetId::NATIVE_VYLT;
    assert!(!verify_payment_disclosure(&out, &commit, ctx, &wrong_asset));
}

#[test]
fn range_proof64_edge_values_and_tamper_rejection() {
    let mut rng = DeterministicRng::from_seed(909);
    let values = [0u64, 1u64, (1u64 << 32) - 1, 1u64 << 63, u64::MAX];
    let custom_asset = AssetId::derive(b"edge-asset");
    for &val in &values {
        let blind = random_nonzero_scalar(&mut rng);
        let (commit, proof) = RangeProof64::prove_asset(&mut rng, custom_asset, val, blind);
        assert!(
            proof.verify_asset(custom_asset, &commit),
            "valid edge RangeProof64 for {val} must verify"
        );
        assert!(
            !proof.verify_asset(AssetId::NATIVE_VYLT, &commit),
            "cross-asset verification must fail"
        );

        let mut flipped_tau = proof.clone();
        flipped_tau.tau_x[0] ^= 1;
        assert!(!flipped_tau.verify_asset(custom_asset, &commit));

        let mut flipped_ipa = proof.clone();
        flipped_ipa.l_vec[0][0] ^= 1;
        assert!(!flipped_ipa.verify_asset(custom_asset, &commit));

        let mut flipped_a = proof.clone();
        flipped_a.a_final[0] ^= 1;
        assert!(!flipped_a.verify_asset(custom_asset, &commit));

        let mut flipped_commit = commit;
        flipped_commit.0[0] ^= 0x80;
        assert!(!proof.verify_asset(custom_asset, &flipped_commit));
    }
}

#[test]
fn bulletproof_every_field_tamper_and_batch_msm_rejects_one_bad_proof() {
    let mut rng = DeterministicRng::from_seed(1204);
    let btc = AssetId::derive(b"bridged:btc");
    let usd = AssetId::derive(b"bridged:usd");
    let items_owned: Vec<(AssetId, ValueCommitment, RangeProof64)> = vec![
        {
            let b = random_scalar(&mut rng);
            let (c, p) = RangeProof64::prove(&mut rng, 0, b);
            (AssetId::NATIVE_VYLT, c, p)
        },
        {
            let b = random_scalar(&mut rng);
            let (c, p) = RangeProof64::prove(&mut rng, u64::MAX, b);
            (AssetId::NATIVE_VYLT, c, p)
        },
        {
            let b = random_scalar(&mut rng);
            let (c, p) = RangeProof64::prove_asset(&mut rng, btc, 42_000_000, b);
            (btc, c, p)
        },
        {
            let b = random_scalar(&mut rng);
            let (c, p) = RangeProof64::prove_asset(&mut rng, usd, 1, b);
            (usd, c, p)
        },
    ];
    assert_eq!(
        std::mem::size_of::<RangeProof64>(),
        bulletproof::PROOF_BYTES
    );
    let refs: Vec<(AssetId, ValueCommitment, &RangeProof64)> =
        items_owned.iter().map(|(a, c, p)| (*a, *c, p)).collect();
    assert!(RangeProof64::verify_batch(&refs));

    // Corrupt every field one by one inside the batch and assert single-MSM batch rejects.
    for field_idx in 0..10 {
        let mut mutated = items_owned.clone();
        let c_target = mutated[2].1;
        {
            let p = &mut mutated[2].2;
            match field_idx {
                0 => p.a_commit[0] ^= 0x11,
                1 => p.s_commit[0] ^= 0x11,
                2 => p.t1_commit[0] ^= 0x11,
                3 => p.t2_commit[0] ^= 0x11,
                4 => p.tau_x[0] ^= 0x11,
                5 => p.mu[0] ^= 0x11,
                6 => p.t_hat[0] ^= 0x11,
                7 => p.l_vec[3][0] ^= 0x11,
                8 => p.r_vec[5][0] ^= 0x11,
                _ => p.b_final[0] ^= 0x11,
            }
            assert!(!p.verify_asset(btc, &c_target));
        }
        let mutated_refs: Vec<(AssetId, ValueCommitment, &RangeProof64)> =
            mutated.iter().map(|(a, c, pr)| (*a, *c, pr)).collect();
        assert!(!RangeProof64::verify_batch(&mutated_refs));
    }
}

#[test]
fn domain_hasher_matches_hash32_and_hash_to_scalar() {
    let mut h = DomainHasher::new(b"veylith.domain.test.v1", 3);
    h.update_part(b"alpha");
    h.update_part(&[]);
    h.update_part(b"omega-part");
    let expected = hash32(b"veylith.domain.test.v1", &[b"alpha", &[], b"omega-part"]);
    assert_eq!(h.finalize32(), expected);

    let mut hs = DomainHasher::new(b"veylith.domain.test.v1", 2);
    hs.update_part(b"left");
    hs.update_part(b"right");
    assert_eq!(
        hs.finalize_scalar(),
        hash_to_scalar(b"veylith.domain.test.v1", &[b"left", b"right"])
    );
}

#[test]
fn unified_key_image_matches_across_spend_modes() {
    let mut rng = DeterministicRng::from_seed(515);
    let sk = random_nonzero_scalar(&mut rng);
    let cm_a = [0x11u8; 32];
    let cm_b = [0x22u8; 32];
    assert_eq!(derive_key_image(sk), derive_key_image_nullifier(sk, &cm_a));
    assert_eq!(
        derive_key_image_nullifier(sk, &cm_a),
        derive_key_image_nullifier(sk, &cm_b)
    );
}

#[test]
fn incremental_merkle_accumulator_matches_naive_across_sizes() {
    fn naive_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() {
            return [0u8; 32];
        }
        let mut lvl: Vec<[u8; 32]> = leaves
            .iter()
            .map(|c| hash32(b"veylith.merkle.leaf.v1", &[c]))
            .collect();
        while lvl.len() > 1 {
            let mut next = Vec::new();
            for pair in lvl.chunks(2) {
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                next.push(hash32(b"veylith.merkle.node.v1", &[&pair[0], &right]));
            }
            lvl = next;
        }
        lvl[0]
    }

    let mut acc = MerkleAccumulator::default();
    assert_eq!(acc.root(), [0u8; 32]);
    let mut raw = Vec::new();
    for i in 0..33usize {
        let cm = hash32(b"test.leaf", &[&(i as u64).to_le_bytes()]);
        let idx = acc.append(cm);
        assert_eq!(idx, i);
        raw.push(cm);
        let root = acc.root();
        assert_eq!(root, naive_root(&raw), "root mismatch at N={}", i + 1);
        for (j, leaf_cm) in raw.iter().enumerate() {
            let proof = acc.prove(j).expect("proof exists");
            assert!(MerkleAccumulator::verify(root, *leaf_cm, &proof));
        }
    }
}

#[test]
fn incremental_poseidon2_accumulator_matches_naive_across_sizes() {
    use crate::poseidon2::{poseidon2_hash_bytes, Poseidon2Accumulator};

    fn naive_p2_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() {
            return [0u8; 32];
        }
        let mut lvl: Vec<[u8; 32]> = leaves
            .iter()
            .map(|c| poseidon2_hash_bytes(b"veylith.poseidon2.leaf.v1", &[c]))
            .collect();
        while lvl.len() > 1 {
            let mut next = Vec::new();
            for pair in lvl.chunks(2) {
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                next.push(poseidon2_hash_bytes(
                    b"veylith.poseidon2.node.v1",
                    &[&pair[0], &right],
                ));
            }
            lvl = next;
        }
        lvl[0]
    }

    let mut acc = Poseidon2Accumulator::default();
    assert_eq!(acc.root(), [0u8; 32]);
    let mut raw = Vec::new();
    for i in 0..17usize {
        let cm = hash32(b"test.p2.leaf", &[&(i as u64).to_le_bytes()]);
        assert_eq!(acc.append(cm), i);
        raw.push(cm);
        let root = acc.root();
        assert_eq!(root, naive_p2_root(&raw), "p2 root mismatch at N={}", i + 1);
        for (j, leaf_cm) in raw.iter().enumerate() {
            let proof = acc.prove(j).expect("p2 proof exists");
            assert!(Poseidon2Accumulator::verify(root, *leaf_cm, &proof));
        }
    }
}

#[test]
fn transparent_keypair_hd_derivation_address_and_schnorr_verification() {
    let mut rng = DeterministicRng::from_seed(808);
    let stealth = StealthKeypair::generate(&mut rng);
    let derived_a = TransparentKeypair::derive_from_spend_key(&stealth.spend_sk);
    let derived_b = TransparentKeypair::derive_from_spend_key(&stealth.spend_sk);
    assert_eq!(derived_a.public_key(), derived_b.public_key());
    let addr = derived_a.address();
    assert!(addr.starts_with(TRANSPARENT_ADDR_PREFIX));
    assert_eq!(parse_transparent_address(&addr), Ok(derived_a.public_key()));

    // Exchange HD child derivation produces distinct valid addresses per index.
    let seed = [0x42u8; 32];
    let child0 = TransparentKeypair::derive_child(&seed, 0);
    let child1 = TransparentKeypair::derive_child(&seed, 1);
    assert_ne!(child0.public_key(), child1.public_key());
    assert_eq!(
        parse_transparent_address(&child0.address()),
        Ok(child0.public_key())
    );

    // Domain-separated Schnorr signing & verification rejects wrong key, wrong domain, or identity point.
    let domain = b"veylith.sig.transparent.v1";
    let msg = b"tx-binding-digest";
    let (r, s) = child0.sign(&mut rng, domain, msg);
    assert!(verify_transparent_sig(
        &child0.public_key(),
        domain,
        msg,
        &r,
        &s
    ));
    assert!(!verify_transparent_sig(
        &child1.public_key(),
        domain,
        msg,
        &r,
        &s
    ));
    assert!(!verify_transparent_sig(
        &child0.public_key(),
        b"other",
        msg,
        &r,
        &s
    ));
    assert!(!verify_transparent_sig(
        &child0.public_key(),
        domain,
        b"bad",
        &r,
        &s
    ));

    let zero_pt = RistrettoPoint::default().compress().to_bytes();
    let bad_addr = format_transparent_address(&zero_pt);
    assert!(parse_transparent_address(&bad_addr).is_err());
    let bad_legacy_addr = format!("{LEGACY_TRANSPARENT_ADDR_PREFIX}{}", encode_hex(&zero_pt));
    assert!(parse_transparent_address(&bad_legacy_addr).is_err());
    assert!(parse_transparent_address("0x1234").is_err());
}

#[test]
fn native_crockford_addresses_checksum_padding_networks_and_pos_uris() {
    let mut rng = DeterministicRng::from_seed(909);
    let tkp = TransparentKeypair::generate(&mut rng);
    let skp = StealthKeypair::generate(&mut rng);
    let stealth = skp.address();

    let pub_main = format_transparent_address(&tkp.public_key());
    let pub_test =
        format_transparent_address_for_network(&tkp.public_key(), AddressNetwork::Testnet);
    let sh_main = format_stealth_address(&stealth);
    let sh_test = format_stealth_address_for_network(&stealth, AddressNetwork::Testnet);

    assert!(pub_main.starts_with(PUBLIC_ADDR_PREFIX_MAINNET));
    assert_eq!(pub_main.len(), 66);
    assert!(pub_test.starts_with(PUBLIC_ADDR_PREFIX_TESTNET));
    assert_eq!(pub_test.len(), 66);
    assert!(sh_main.starts_with(SHIELDED_ADDR_PREFIX_MAINNET));
    assert_eq!(sh_main.len(), 117);
    assert!(sh_test.starts_with(SHIELDED_ADDR_PREFIX_TESTNET));
    assert_eq!(sh_test.len(), 116);

    for addr in [&pub_main, &pub_test, &sh_main, &sh_test] {
        assert!(is_qr_alphanumeric(addr));
        assert!(!addr.contains('-'));
        assert!(!addr.contains('U'));
    }

    assert_eq!(
        parse_transparent_address_for_network(&pub_main, AddressNetwork::Mainnet),
        Ok(tkp.public_key())
    );
    assert!(parse_transparent_address_for_network(&pub_main, AddressNetwork::Testnet).is_err());
    assert_eq!(
        parse_transparent_address_for_network(&pub_test, AddressNetwork::Testnet),
        Ok(tkp.public_key())
    );
    assert_eq!(
        parse_stealth_address_for_network(&sh_main, AddressNetwork::Mainnet),
        Ok(stealth)
    );
    assert!(parse_stealth_address_for_network(&sh_main, AddressNetwork::Testnet).is_err());
    assert_eq!(
        parse_stealth_address_for_network(&sh_test, AddressNetwork::Testnet),
        Ok(stealth)
    );

    // Crockford input tolerance: lowercase and O->0, I/L->1 on body characters (not prefix).
    let prefix_len = PUBLIC_ADDR_PREFIX_MAINNET.len();
    let tolerant_pub = format!(
        "{}{}",
        &pub_main[..prefix_len].to_ascii_lowercase(),
        pub_main[prefix_len..]
            .to_ascii_lowercase()
            .replace('0', "o")
            .replace('1', "l")
    );
    assert_eq!(
        parse_transparent_address(&tolerant_pub),
        Ok(tkp.public_key())
    );

    // Transitional legacy formats still parse in general parsers, rejected in strict network parsers.
    let legacy_pub = format!(
        "{LEGACY_TRANSPARENT_ADDR_PREFIX}{}",
        encode_hex(&tkp.public_key())
    );
    assert_eq!(parse_transparent_address(&legacy_pub), Ok(tkp.public_key()));
    assert!(parse_transparent_address_for_network(&legacy_pub, AddressNetwork::Mainnet).is_err());
    let legacy_sh = format!(
        "{}:{}",
        encode_hex(&stealth.view_pk),
        encode_hex(&stealth.spend_pk)
    );
    assert_eq!(parse_stealth_address(&legacy_sh), Ok(stealth));
    assert!(parse_stealth_address_for_network(&legacy_sh, AddressNetwork::Mainnet).is_err());

    // Reject U, mid-address hyphens, single-char typo, checksum tampering, and prefix swap.
    let mut with_hyphen = pub_main.clone();
    with_hyphen.insert(10, '-');
    assert!(parse_transparent_address(&with_hyphen).is_err());

    let mut with_u = pub_main.clone();
    with_u.replace_range(10..11, "U");
    assert!(parse_transparent_address(&with_u).is_err());

    let mut typo_sh = sh_main.clone();
    let repl = if &typo_sh[20..21] == "A" { "B" } else { "A" };
    typo_sh.replace_range(20..21, repl);
    assert!(parse_stealth_address(&typo_sh).is_err());

    let swapped_net = format!("{PUBLIC_ADDR_PREFIX_TESTNET}{}", &pub_main[prefix_len..]);
    assert!(parse_transparent_address(&swapped_net).is_err());
    let swapped_sh_net = format!(
        "{SHIELDED_ADDR_PREFIX_TESTNET}{}",
        &sh_main[SHIELDED_ADDR_PREFIX_MAINNET.len()..]
    );
    assert!(parse_stealth_address(&swapped_sh_net).is_err());

    // Reject non-canonical trailing Crockford padding bit on 38-byte public addresses (bit 0 of final char).
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut chars: Vec<char> = pub_main.chars().collect();
    let last_char = chars.pop().unwrap();
    let idx = CROCKFORD
        .iter()
        .position(|&c| c as char == last_char)
        .unwrap();
    assert_eq!(
        idx & 1,
        0,
        "canonical encoder must emit zero trailing padding bit"
    );
    chars.push(CROCKFORD[idx ^ 1] as char);
    let non_canonical_pub: String = chars.into_iter().collect();
    assert!(parse_transparent_address(&non_canonical_pub).is_err());

    // Reject unknown suite version byte even with recomputed checksum.
    let mut bad_suite_raw = vec![0x02u8];
    bad_suite_raw.extend_from_slice(&tkp.public_key());
    let bad_dig = crate::hash32(
        b"veylith.address.checksum.v1",
        &[
            PUBLIC_ADDR_PREFIX_MAINNET.as_bytes(),
            &[0x02u8],
            &tkp.public_key(),
        ],
    );
    bad_suite_raw.extend_from_slice(&bad_dig[..5]);
    let bad_suite_addr = format!(
        "{PUBLIC_ADDR_PREFIX_MAINNET}{}",
        encode_crockford_base32(&bad_suite_raw)
    );
    assert!(parse_transparent_address(&bad_suite_addr).is_err());

    // POS QR-Alphanumeric URIs roundtrip and enforce strict syntax and checksums.
    let uri_pub = PaymentUri {
        target: ParsedAddress::Public {
            network: AddressNetwork::Mainnet,
            pubkey: tkp.public_key(),
        },
        amount_motes: Some(12_345_000_000),
        memo_tag: Some(90_001),
    };
    let encoded_pub = uri_pub.encode();
    assert!(is_qr_alphanumeric(&encoded_pub));
    assert!(!encoded_pub.contains('?'));
    assert!(!encoded_pub.contains('='));
    assert_eq!(PaymentUri::parse(&encoded_pub), Ok(uri_pub));

    let uri_sh = PaymentUri {
        target: ParsedAddress::Shielded {
            network: AddressNetwork::Testnet,
            address: stealth,
        },
        amount_motes: Some(500_000_000),
        memo_tag: None,
    };
    let encoded_sh = uri_sh.encode();
    assert!(is_qr_alphanumeric(&encoded_sh));
    assert_eq!(PaymentUri::parse(&encoded_sh), Ok(uri_sh));

    let uri_bare = PaymentUri {
        target: ParsedAddress::Public {
            network: AddressNetwork::Testnet,
            pubkey: tkp.public_key(),
        },
        amount_motes: None,
        memo_tag: Some(42),
    };
    assert_eq!(PaymentUri::parse(&uri_bare.encode()), Ok(uri_bare));

    assert!(PaymentUri::parse(&format!("VYLT:{legacy_pub}/10")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/0")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/+10")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/10.")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/.5")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/1.1234567890")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/M42/10")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}?amount=10")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/1/2")).is_err());
    assert!(PaymentUri::parse(&format!("VYLT:{pub_main}/M1/M2")).is_err());
}

#[test]
fn non_ascii_and_signed_hex_inputs_never_panic() {
    let split128 = format!("{}\u{00E9}{}", "a".repeat(63), "b".repeat(63));
    assert_eq!(split128.len(), 128);
    assert!(!split128.is_char_boundary(64));

    let cases = [
        "\u{FFFD}\u{FFFD}",
        "\u{00E9}x",
        "\u{00E9}\u{00E9}",
        "+a",
        "0x+a",
        "0X+a",
        &split128,
    ];
    for raw in cases {
        assert_eq!(decode_hex(raw), None);
        assert_eq!(decode_hex32(raw), None);
        assert!(parse_transparent_address(raw).is_err());
        assert!(parse_stealth_address(raw).is_err());
        let uri = format!("VYLT:{raw}");
        assert!(PaymentUri::parse(&uri).is_err());
    }
}

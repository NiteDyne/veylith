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
    use serde::de::value::{Error as DeError, U64Deserializer};
    use serde::Deserialize;

    let d1 = poseidon2_hash(1, &[Goldilocks::new(42), Goldilocks::new(99)]);
    let d2 = poseidon2_hash(1, &[Goldilocks::new(42), Goldilocks::new(100)]);
    assert_ne!(d1, d2);
    assert_eq!(
        d1,
        poseidon2_hash(1, &[Goldilocks::new(42), Goldilocks::new(99)])
    );

    // Non-canonical Goldilocks (>= P) must be rejected on deserialize.
    let non_canon: Result<Goldilocks, DeError> =
        Goldilocks::deserialize(U64Deserializer::new(crate::poseidon2::GOLDILOCKS_MODULUS));
    assert!(non_canon.is_err());
    assert_eq!(epoch_slope_tree_depth(u64::MAX), None);
    assert!(decode_crockford_base32("0", usize::MAX).is_err());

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

    let mut bad_recipient = recv_proof.clone();
    bad_recipient.recipient = carol.address();
    assert!(!verify_payment_disclosure(
        &out,
        &commit,
        ctx,
        &bad_recipient
    ));

    // Recipient-bound verification checks both view_pk and spend_pk.
    let details = verify_payment_disclosure_details(&out, &commit, ctx, &recv_proof)
        .expect("verified details");
    assert_eq!(details.recipient, bob.address());
    assert_eq!(details.amount_motes, amount);
    assert!(verify_payment_disclosure_for_recipient(
        &out,
        &commit,
        &bob.address(),
        ctx,
        &send_proof
    )
    .is_some());
    assert!(verify_payment_disclosure_for_recipient(
        &out,
        &commit,
        &carol.address(),
        ctx,
        &send_proof
    )
    .is_none());

    // Rogue-spend_pk spoofing: sender constructs an output with victim's view_pk paired with an
    // unspendable spend_pk = P - H(r * victim.view_pk, idx) * G. Recipient-bound verification
    // rejects it because full (view_pk, spend_pk) does not match victim.address().
    let attacker_spend = random_nonzero_scalar(&mut rng);
    let rogue_addr = StealthAddress {
        view_pk: carol.address().view_pk,
        spend_pk: RistrettoPoint::mul_base(&attacker_spend)
            .compress()
            .to_bytes(),
    };
    let (rogue_out, _) = derive_stealth_output(&rogue_addr, tx_sk, 2).unwrap();
    let rogue_proof = prove_payment_disclosure_as_sender(
        &mut rng,
        tx_sk,
        &rogue_addr,
        &rogue_out,
        &commit,
        amount,
        blind,
        ctx,
    )
    .expect("sender rogue proof");
    let rogue_verified = verify_payment_disclosure_details(&rogue_out, &commit, ctx, &rogue_proof)
        .expect("details verify against rogue_addr");
    assert_eq!(rogue_verified.recipient.view_pk, carol.address().view_pk);
    assert_ne!(rogue_verified.recipient.spend_pk, carol.address().spend_pk);
    assert!(verify_payment_disclosure_for_recipient(
        &rogue_out,
        &commit,
        &carol.address(),
        ctx,
        &rogue_proof
    )
    .is_none());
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
        schedule.epoch,
        schedule.epoch_rounds,
        digest_a,
        &sig_a
    ));
    assert!(!verify_round_sig(
        key.burn_commitment,
        schedule.epoch_slope_root,
        schedule.epoch + 1,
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
        schedule.epoch,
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
        sched.epoch,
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
        let empty = hash32(b"veylith.merkle.empty.v1", &[]);
        while lvl.len() > 1 {
            let mut next = Vec::new();
            for pair in lvl.chunks(2) {
                let right = if pair.len() == 2 { pair[1] } else { empty };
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
        let empty = poseidon2_hash_bytes(b"veylith.poseidon2.empty.v1", &[]);
        while lvl.len() > 1 {
            let mut next = Vec::new();
            for pair in lvl.chunks(2) {
                let right = if pair.len() == 2 { pair[1] } else { empty };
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

#[test]
fn pq_hybrid_kem_roundtrip_serialization_and_zeroize() {
    use serde::de::value::{Error as SerdeValueError, SeqDeserializer};
    use serde::Deserialize;

    let mut rng = DeterministicRng::from_seed(2_026_001);
    assert_eq!(CRYPTO_SUITE_V1_RISTRETTO, 0x01);
    assert_eq!(CRYPTO_SUITE_PQ0_HYBRID_MLKEM768, 0x02);
    assert_eq!(
        validate_crypto_suite(CRYPTO_SUITE_V1_RISTRETTO),
        Ok(CRYPTO_SUITE_V1_RISTRETTO)
    );
    assert_eq!(
        validate_crypto_suite(CRYPTO_SUITE_PQ0_HYBRID_MLKEM768),
        Ok(CRYPTO_SUITE_PQ0_HYBRID_MLKEM768)
    );
    assert_eq!(
        validate_crypto_suite(0x99),
        Err(PqKemError::UnsupportedCryptoSuite(0x99))
    );

    let kp = HybridKemKeypair::generate(&mut rng).expect("generate hybrid KEM keypair");
    let pk = kp.public_key();
    let pk_bytes = pk.to_bytes();
    assert_eq!(pk_bytes.len(), HYBRID_KEM_PUBLIC_KEY_LEN);
    assert_eq!(pk.to_byte_array().as_slice(), pk_bytes.as_slice());
    let pk_decoded = HybridKemPublicKey::from_bytes(&pk_bytes).expect("decode hybrid pk");
    assert_eq!(pk_decoded, pk);

    let sk_bytes = kp.to_secret_bytes();
    assert_eq!(sk_bytes.len(), HYBRID_KEM_SECRET_KEY_LEN);
    let kp_restored =
        HybridKemKeypair::from_secret_bytes(sk_bytes.as_slice()).expect("restore hybrid sk");
    assert_eq!(kp_restored.public_key(), pk);

    let (ss_enc, ct) = pk.encapsulate(&mut rng).expect("encapsulate hybrid KEM");
    let ct_bytes = ct.to_bytes();
    assert_eq!(ct_bytes.len(), HYBRID_KEM_CIPHERTEXT_LEN);
    assert_eq!(ct.to_byte_array().as_slice(), ct_bytes.as_slice());
    let ct_decoded = HybridKemCiphertext::from_bytes(&ct_bytes).expect("decode hybrid ct");
    assert_eq!(ct_decoded, ct);

    let ss_dec = kp.decapsulate(&ct_decoded).expect("decapsulate original");
    let ss_dec_restored = kp_restored
        .decapsulate(&ct_decoded)
        .expect("decapsulate restored");
    assert_eq!(*ss_enc, *ss_dec);
    assert_eq!(*ss_enc, *ss_dec_restored);
    assert_ne!(*ss_enc, [0u8; HYBRID_KEM_SHARED_SECRET_LEN]);

    // Deterministic seed keypair matches across invocations and differs across distinct seeds.
    let seed_a = [0x5Au8; 32];
    let seed_b = [0x5Bu8; 32];
    let det_a = HybridKemKeypair::from_seed(&seed_a).expect("det keygen A");
    let det_b = HybridKemKeypair::from_seed(&seed_a).expect("det keygen B");
    let det_c = HybridKemKeypair::from_seed(&seed_b).expect("det keygen C");
    assert_eq!(det_a.public_key(), det_b.public_key());
    assert_eq!(*det_a.to_secret_bytes(), *det_b.to_secret_bytes());
    assert_ne!(det_a.public_key(), det_c.public_key());

    // Serde Deserialize validates canonical public key and ciphertext byte sequences.
    let pk_de: SeqDeserializer<_, SerdeValueError> =
        SeqDeserializer::new(pk.to_bytes().into_iter());
    assert_eq!(
        HybridKemPublicKey::deserialize(pk_de).expect("serde pk"),
        pk
    );
    let ct_de: SeqDeserializer<_, SerdeValueError> =
        SeqDeserializer::new(ct.to_bytes().into_iter());
    assert_eq!(
        HybridKemCiphertext::deserialize(ct_de).expect("serde ct"),
        ct
    );

    // Zeroize wipes secret key material and prevents subsequent decapsulation.
    let mut wiped = kp;
    wiped.zeroize();
    assert_eq!(*wiped.to_secret_bytes(), [0u8; HYBRID_KEM_SECRET_KEY_LEN]);
    assert_eq!(wiped.decapsulate(&ct), Err(PqKemError::InvalidX25519Key));
}

#[test]
fn pq_hybrid_kem_rejects_wrong_key_tampered_ciphertext_and_low_order_points() {
    let mut rng = DeterministicRng::from_seed(2_026_002);
    let alice = HybridKemKeypair::generate(&mut rng).expect("alice keygen");
    let bob = HybridKemKeypair::generate(&mut rng).expect("bob keygen");

    let pk = alice.public_key();
    let (ss_enc, ct) = pk.encapsulate(&mut rng).expect("encapsulate");

    // Wrong recipient secret key produces an independent non-matching shared secret.
    let ss_wrong = bob.decapsulate(&ct).expect("implicit rejection decaps");
    assert_ne!(*ss_wrong, *ss_enc);

    // Tampered X25519 ciphertext byte changes the derived shared secret.
    let mut bad_x25519_ct = ct.to_bytes();
    bad_x25519_ct[0] ^= 0x01;
    let bad_x25519_ct =
        HybridKemCiphertext::from_bytes(&bad_x25519_ct).expect("parse tampered x25519 ct");
    let ss_bad_x = alice
        .decapsulate(&bad_x25519_ct)
        .expect("decaps tampered x25519 ct");
    assert_ne!(*ss_bad_x, *ss_enc);

    // Tampered ML-KEM-768 ciphertext byte triggers implicit rejection and KDF mismatch.
    let mut bad_mlkem_ct = ct.to_bytes();
    bad_mlkem_ct[X25519_CIPHERTEXT_LEN + 17] ^= 0x80;
    let bad_mlkem_ct =
        HybridKemCiphertext::from_bytes(&bad_mlkem_ct).expect("parse tampered mlkem ct");
    let ss_bad_ml = alice
        .decapsulate(&bad_mlkem_ct)
        .expect("decaps tampered mlkem ct");
    assert_ne!(*ss_bad_ml, *ss_enc);

    // All-zero X25519 public key and ciphertext bytes are rejected immediately.
    let mut zero_pk_bytes = pk.to_bytes();
    zero_pk_bytes[..X25519_PUBLIC_KEY_LEN].fill(0);
    assert_eq!(
        HybridKemPublicKey::from_bytes(&zero_pk_bytes),
        Err(PqKemError::InvalidX25519Key)
    );
    assert_eq!(
        HybridKemPublicKey::from_parts([0u8; 32], *pk.mlkem768_bytes()),
        Err(PqKemError::InvalidX25519Key)
    );

    // Non-canonical zero mod p (p = 2^255 - 19) is also rejected in constant time.
    let p_bytes: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    assert_eq!(
        HybridKemPublicKey::from_parts(p_bytes, *pk.mlkem768_bytes()),
        Err(PqKemError::InvalidX25519Key)
    );

    let mut zero_ct_bytes = ct.to_bytes();
    zero_ct_bytes[..X25519_CIPHERTEXT_LEN].fill(0);
    assert_eq!(
        HybridKemCiphertext::from_bytes(&zero_ct_bytes),
        Err(PqKemError::InvalidX25519Key)
    );

    // Low-order Curve25519 points (u = 1, u = p - 1, order-8 point) produce all-zero shared secret
    // under clamped scalar multiplication and must be rejected in constant time.
    let mut u_one = [0u8; 32];
    u_one[0] = 1;
    let u_p_minus_1: [u8; 32] = [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    let u_order8: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];

    for low_order in [u_one, u_p_minus_1, u_order8] {
        let low_pk = HybridKemPublicKey::from_parts(low_order, *pk.mlkem768_bytes())
            .expect("construct low-order pk");
        assert_eq!(
            low_pk.encapsulate(&mut rng),
            Err(PqKemError::LowOrderSharedSecret)
        );

        let low_ct = HybridKemCiphertext::from_parts(low_order, *ct.mlkem768_bytes())
            .expect("construct low-order ct");
        assert_eq!(
            alice.decapsulate(&low_ct),
            Err(PqKemError::LowOrderSharedSecret)
        );
    }
}

#[test]
fn pq_hybrid_kem_rejects_malformed_lengths_invalid_mlkem_and_checks_domain_separation() {
    use serde::de::value::{Error as SerdeValueError, SeqDeserializer};
    use serde::Deserialize;

    let mut rng = DeterministicRng::from_seed(2_026_003);
    let kp = HybridKemKeypair::generate(&mut rng).expect("keygen");
    let pk = kp.public_key();
    let (ss_enc, ct) = pk.encapsulate(&mut rng).expect("encapsulate");

    // Malformed public key lengths.
    assert_eq!(
        HybridKemPublicKey::from_bytes(&[]),
        Err(PqKemError::InvalidPublicKeyLength {
            expected: HYBRID_KEM_PUBLIC_KEY_LEN,
            actual: 0,
        })
    );
    assert_eq!(
        HybridKemPublicKey::from_bytes(&pk.to_bytes()[..HYBRID_KEM_PUBLIC_KEY_LEN - 1]),
        Err(PqKemError::InvalidPublicKeyLength {
            expected: HYBRID_KEM_PUBLIC_KEY_LEN,
            actual: HYBRID_KEM_PUBLIC_KEY_LEN - 1,
        })
    );
    let mut oversized_pk = pk.to_bytes();
    oversized_pk.push(0x42);
    assert_eq!(
        HybridKemPublicKey::from_bytes(&oversized_pk),
        Err(PqKemError::InvalidPublicKeyLength {
            expected: HYBRID_KEM_PUBLIC_KEY_LEN,
            actual: HYBRID_KEM_PUBLIC_KEY_LEN + 1,
        })
    );

    // Malformed ciphertext lengths.
    assert_eq!(
        HybridKemCiphertext::from_bytes(&[]),
        Err(PqKemError::InvalidCiphertextLength {
            expected: HYBRID_KEM_CIPHERTEXT_LEN,
            actual: 0,
        })
    );
    assert_eq!(
        HybridKemCiphertext::from_bytes(&ct.to_bytes()[..HYBRID_KEM_CIPHERTEXT_LEN - 1]),
        Err(PqKemError::InvalidCiphertextLength {
            expected: HYBRID_KEM_CIPHERTEXT_LEN,
            actual: HYBRID_KEM_CIPHERTEXT_LEN - 1,
        })
    );
    let mut oversized_ct = ct.to_bytes();
    oversized_ct.push(0x42);
    assert_eq!(
        HybridKemCiphertext::from_bytes(&oversized_ct),
        Err(PqKemError::InvalidCiphertextLength {
            expected: HYBRID_KEM_CIPHERTEXT_LEN,
            actual: HYBRID_KEM_CIPHERTEXT_LEN + 1,
        })
    );

    // Malformed secret key lengths, zero X25519 sk, and corrupted ML-KEM sk digest.
    let sk_bytes = kp.to_secret_bytes();
    assert_eq!(
        HybridKemKeypair::from_secret_bytes(&sk_bytes[..HYBRID_KEM_SECRET_KEY_LEN - 1])
            .unwrap_err(),
        PqKemError::InvalidSecretKeyLength {
            expected: HYBRID_KEM_SECRET_KEY_LEN,
            actual: HYBRID_KEM_SECRET_KEY_LEN - 1,
        }
    );
    let mut zero_x_sk = *sk_bytes;
    zero_x_sk[..X25519_SECRET_KEY_LEN].fill(0);
    assert_eq!(
        HybridKemKeypair::from_secret_bytes(&zero_x_sk).unwrap_err(),
        PqKemError::InvalidX25519Key
    );
    let mut bad_mlkem_sk = *sk_bytes;
    bad_mlkem_sk[HYBRID_KEM_SECRET_KEY_LEN - 40] ^= 0x01;
    assert_eq!(
        HybridKemKeypair::from_secret_bytes(&bad_mlkem_sk).unwrap_err(),
        PqKemError::InvalidMlKemSecretKey
    );

    // Out-of-range FIPS 203 ML-KEM-768 encapsulation key coefficients (>= q = 3329) are rejected.
    let mut bad_mlkem_pk = [0xffu8; MLKEM768_PUBLIC_KEY_LEN];
    bad_mlkem_pk[MLKEM768_PUBLIC_KEY_LEN - 32..].copy_from_slice(&[0x11; 32]);
    assert_eq!(
        HybridKemPublicKey::from_parts(*pk.x25519_bytes(), bad_mlkem_pk),
        Err(PqKemError::InvalidMlKemPublicKey)
    );

    // Serde rejects malformed length payloads.
    let bad_pk_de: SeqDeserializer<_, SerdeValueError> =
        SeqDeserializer::new(vec![1u8; 100].into_iter());
    assert!(HybridKemPublicKey::deserialize(bad_pk_de).is_err());
    let bad_ct_de: SeqDeserializer<_, SerdeValueError> =
        SeqDeserializer::new(vec![1u8; 100].into_iter());
    assert!(HybridKemCiphertext::deserialize(bad_ct_de).is_err());

    // Domain separation: HYBRID_KEM_KDF_DOMAIN binds public keys, ciphertexts, and suite byte.
    assert_eq!(HYBRID_KEM_KDF_DOMAIN, b"veylith.pq0.hybrid-kem.v1");
    let alt_domain_digest = hash32(
        b"veylith.pq0.hybrid-kem.alt",
        &[
            &[CRYPTO_SUITE_PQ0_HYBRID_MLKEM768],
            pk.x25519_bytes(),
            pk.mlkem768_bytes(),
            ct.x25519_bytes(),
            ct.mlkem768_bytes(),
        ],
    );
    assert_ne!(*ss_enc, alt_domain_digest);
}

#[test]
fn pq_hybrid_stealth_derivation_recovery_memo_and_domain_separation() {
    let mut rng = DeterministicRng::from_seed(2_026_004);
    let recipient_stealth = StealthKeypair::generate(&mut rng);
    let recipient_addr = recipient_stealth.address();
    let recipient_kem = HybridKemKeypair::generate(&mut rng).expect("recipient kem keygen");
    let wrong_stealth = StealthKeypair::generate(&mut rng);
    let wrong_kem = HybridKemKeypair::generate(&mut rng).expect("wrong kem keygen");

    let tx_secret = random_nonzero_scalar(&mut rng);
    let derived = derive_hybrid_stealth_secret(
        &mut rng,
        &recipient_addr,
        &recipient_kem.public_key(),
        tx_secret,
        7,
    )
    .expect("derive hybrid stealth secret");

    let recovered = recover_hybrid_stealth_secret(
        &recipient_stealth,
        &recipient_kem,
        &derived.output,
        &derived.kem_ciphertext,
    )
    .expect("recover hybrid stealth secret");

    assert_eq!(recovered.shared_secret(), derived.shared_secret());
    assert_eq!(recovered.shared_scalar(), derived.shared_scalar());
    assert_eq!(
        RistrettoPoint::mul_base(&recovered.one_time_spend_sk())
            .compress()
            .to_bytes(),
        derived.output.output_pubkey
    );

    // Hybrid stealth scalar binds with existing note memo encryption without altering v1.
    let blinding = random_nonzero_scalar(&mut rng);
    let memo = encrypt_note_memo(
        derived.shared_scalar(),
        &derived.output,
        42_000_000_000,
        blinding,
        "pq0-hybrid-stealth-memo",
    );
    let plain = decrypt_note_memo(recovered.shared_scalar(), &derived.output, &memo)
        .expect("decrypt hybrid stealth memo");
    assert_eq!(plain.value_motes, 42_000_000_000);
    assert_eq!(plain.blinding, blinding);
    assert_eq!(plain.note_text, "pq0-hybrid-stealth-memo");

    // Existing v1 DKSAP-v2 derivation remains operational and domain-separated from hybrid PQ-0.
    let (v1_out, v1_shared) =
        derive_stealth_output(&recipient_addr, tx_secret, 7).expect("v1 stealth derive");
    assert_ne!(v1_shared, derived.shared_scalar());
    assert_ne!(v1_out.output_pubkey, derived.output.output_pubkey);
    let (v1_spend, v1_rec) = recipient_stealth
        .recover_output(&v1_out)
        .expect("v1 stealth recover");
    assert_eq!(v1_rec, v1_shared);
    assert_eq!(
        RistrettoPoint::mul_base(&v1_spend).compress().to_bytes(),
        v1_out.output_pubkey
    );

    // Reject wrong stealth keys, wrong KEM keys, tampered ciphertexts, and swapped output index.
    assert_eq!(
        recover_hybrid_stealth_secret(
            &wrong_stealth,
            &recipient_kem,
            &derived.output,
            &derived.kem_ciphertext,
        )
        .unwrap_err(),
        PqKemError::InvalidStealthSecret
    );
    assert_eq!(
        recover_hybrid_stealth_secret(
            &recipient_stealth,
            &wrong_kem,
            &derived.output,
            &derived.kem_ciphertext,
        )
        .unwrap_err(),
        PqKemError::InvalidStealthSecret
    );

    let mut bad_ct_x = derived.kem_ciphertext.to_bytes();
    bad_ct_x[3] ^= 0x04;
    let bad_ct_x = HybridKemCiphertext::from_bytes(&bad_ct_x).expect("bad ct x25519");
    assert_eq!(
        recover_hybrid_stealth_secret(
            &recipient_stealth,
            &recipient_kem,
            &derived.output,
            &bad_ct_x,
        )
        .unwrap_err(),
        PqKemError::InvalidStealthSecret
    );

    let mut bad_ct_ml = derived.kem_ciphertext.to_bytes();
    bad_ct_ml[X25519_CIPHERTEXT_LEN + 9] ^= 0x20;
    let bad_ct_ml = HybridKemCiphertext::from_bytes(&bad_ct_ml).expect("bad ct mlkem");
    assert_eq!(
        recover_hybrid_stealth_secret(
            &recipient_stealth,
            &recipient_kem,
            &derived.output,
            &bad_ct_ml,
        )
        .unwrap_err(),
        PqKemError::InvalidStealthSecret
    );

    let mut bad_idx_out = derived.output;
    bad_idx_out.output_index = 8;
    assert_eq!(
        recover_hybrid_stealth_secret(
            &recipient_stealth,
            &recipient_kem,
            &bad_idx_out,
            &derived.kem_ciphertext,
        )
        .unwrap_err(),
        PqKemError::InvalidStealthSecret
    );

    // Reject zero tx_secret and identity stealth points.
    assert_eq!(
        derive_hybrid_stealth_secret(
            &mut rng,
            &recipient_addr,
            &recipient_kem.public_key(),
            Scalar::ZERO,
            0,
        )
        .unwrap_err(),
        PqKemError::InvalidStealthSecret
    );
    let mut bad_addr = recipient_addr;
    bad_addr.view_pk = RistrettoPoint::default().compress().to_bytes();
    assert_eq!(
        derive_hybrid_stealth_secret(
            &mut rng,
            &bad_addr,
            &recipient_kem.public_key(),
            tx_secret,
            0,
        )
        .unwrap_err(),
        PqKemError::InvalidStealthSecret
    );
}

#[test]
fn merkle_and_poseidon2_accumulators_reject_odd_leaf_duplication_cve_2012_2459() {
    let leaves = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];

    let mut blake_acc = MerkleAccumulator::default();
    for leaf in leaves {
        blake_acc.append(leaf);
    }
    let blake_root = blake_acc.root();
    let proof_2 = blake_acc.prove(2).expect("proof for leaf 2");
    assert!(MerkleAccumulator::verify(blake_root, leaves[2], &proof_2));
    // Under odd-node duplication, leaf_index=3 with leaf 2's value and proof_2's siblings would verify.
    let mut forged_blake = proof_2.clone();
    forged_blake.leaf_index = 3;
    assert!(
        !MerkleAccumulator::verify(blake_root, leaves[2], &forged_blake),
        "MerkleAccumulator must reject CVE-2012-2459 duplicated trailing leaf forgery"
    );

    let mut p2_acc = Poseidon2Accumulator::default();
    for leaf in leaves {
        p2_acc.append(leaf);
    }
    let p2_root = p2_acc.root();
    let p2_proof_2 = p2_acc.prove(2).expect("poseidon2 proof for leaf 2");
    assert!(Poseidon2Accumulator::verify(
        p2_root,
        leaves[2],
        &p2_proof_2
    ));
    let mut forged_p2 = p2_proof_2.clone();
    forged_p2.leaf_index = 3;
    assert!(
        !Poseidon2Accumulator::verify(p2_root, leaves[2], &forged_p2),
        "Poseidon2Accumulator must reject CVE-2012-2459 duplicated trailing leaf forgery"
    );
}

#[test]
fn hedged_schnorr_nonces_resist_reused_rng_state() {
    let mut key_rng = DeterministicRng::from_seed(9901);
    let tkp = TransparentKeypair::generate(&mut key_rng);
    let mut rng_a = DeterministicRng::from_seed(42);
    let mut rng_b = DeterministicRng::from_seed(42);
    let (r1, s1) = tkp.sign(&mut rng_a, b"veylith.test.hedged.v1", b"msg-one");
    let (r2, s2) = tkp.sign(&mut rng_b, b"veylith.test.hedged.v1", b"msg-two");
    assert_ne!(
        r1, r2,
        "reused RNG across messages must not reuse Schnorr nonce"
    );
    assert!(verify_transparent_sig(
        &tkp.public_key(),
        b"veylith.test.hedged.v1",
        b"msg-one",
        &r1,
        &s1,
    ));
    assert!(verify_transparent_sig(
        &tkp.public_key(),
        b"veylith.test.hedged.v1",
        b"msg-two",
        &r2,
        &s2,
    ));

    let okp = crate::onion::OnionKeypair::generate(&mut key_rng);
    let mut rng_c = DeterministicRng::from_seed(77);
    let mut rng_d = DeterministicRng::from_seed(77);
    let (or1, os1) = okp.sign_schnorr(&mut rng_c, b"veylith.onion.hedged.v1", b"ticket-a");
    let (or2, os2) = okp.sign_schnorr(&mut rng_d, b"veylith.onion.hedged.v1", b"ticket-b");
    assert_ne!(
        or1, or2,
        "OnionKeypair must hedge Schnorr nonces against RNG reuse"
    );
    assert!(crate::onion::verify_schnorr(
        &okp.public(),
        b"veylith.onion.hedged.v1",
        b"ticket-a",
        &or1,
        &os1,
    ));
    assert!(crate::onion::verify_schnorr(
        &okp.public(),
        b"veylith.onion.hedged.v1",
        b"ticket-b",
        &or2,
        &os2,
    ));
}

#[test]
fn asset_pedersen_opening_and_checkpoint_sig_verify_and_reject_forgeries() {
    let mut rng = DeterministicRng::from_seed(9902);
    let asset_id = AssetId::derive(b"test-bridge-usdc");
    let amount = 1_250_000u64;
    let blinding = random_scalar(&mut rng);
    let commit = ValueCommitment::commit_asset(asset_id, amount, blinding);
    let binding = hash32(b"veylith.test.bridge_open.v1", &[&asset_id.0, &commit.0]);
    let proof =
        prove_asset_pedersen_opening(&mut rng, asset_id, &commit, amount, blinding, &binding);
    assert!(verify_asset_pedersen_opening(
        asset_id, &commit, amount, &binding, &proof,
    ));
    let legacy_excess_proof = prove_blinding_excess(&mut rng, blinding, &binding);
    assert!(
        !verify_asset_pedersen_opening(asset_id, &commit, amount, &binding, &legacy_excess_proof,),
        "prove_blinding_excess proof must not verify as an asset Pedersen opening"
    );
    assert!(!verify_asset_pedersen_opening(
        asset_id,
        &commit,
        amount + 1,
        &binding,
        &proof,
    ));
    assert!(!verify_asset_pedersen_opening(
        AssetId::NATIVE_VYLT,
        &commit,
        amount,
        &binding,
        &proof,
    ));
    assert!(!verify_asset_pedersen_opening(
        asset_id,
        &commit,
        amount,
        &[0xAA; 32],
        &proof,
    ));

    let v1 = TrapdoorValidatorKey::generate(&mut rng);
    let v2 = TrapdoorValidatorKey::generate(&mut rng);
    let digest = hash32(b"veylith.test.checkpoint.v1", &[b"state-root"]);
    let (r, s) = v1.sign_checkpoint(&mut rng, &digest);
    assert!(verify_checkpoint_sig(&v1.burn_commitment, &digest, &r, &s));
    assert!(!verify_checkpoint_sig(&v2.burn_commitment, &digest, &r, &s));
    assert!(!verify_checkpoint_sig(
        &v1.burn_commitment,
        &[0xFF; 32],
        &r,
        &s
    ));
    let mut bad_s = s;
    bad_s[0] ^= 1;
    assert!(!verify_checkpoint_sig(
        &v1.burn_commitment,
        &digest,
        &r,
        &bad_s,
    ));
}

#[test]
fn stealth_keypair_pq_kem_is_independent_of_view_sk_and_bounded_deserializers_reject_oversized() {
    let mut rng = DeterministicRng::from_seed(8801);
    let kp = StealthKeypair::generate(&mut rng);
    let kem_pk = kp
        .hybrid_kem_public_key()
        .expect("generated stealth keypair includes independent PQ KEM");
    let kem_seed = kp
        .kem_seed()
        .expect("generated stealth keypair has kem_seed");

    // Knowing view_sk and spend_sk alone must NOT reproduce the independent ML-KEM-768 key.
    let classical_only = StealthKeypair::from_secrets(kp.view_sk, kp.spend_sk);
    assert!(classical_only.hybrid_kem_keypair().is_none());
    assert!(classical_only.hybrid_kem_public_key().is_none());
    let mut legacy_h = blake3::Hasher::new_derive_key("veylith.stealth.hybrid_kem.v1");
    legacy_h.update(&kp.view_sk.to_bytes());
    let legacy_kem = HybridKemKeypair::from_seed_infallible(legacy_h.finalize().as_bytes());
    assert_ne!(kem_pk, legacy_kem.public_key());

    // Restoring with the independent kem_seed reproduces identical address and KEM public key,
    // while all-zero kem_seed is rejected.
    assert!(
        StealthKeypair::from_secrets_with_kem_seed(kp.view_sk, kp.spend_sk, [0u8; 32]).is_none()
    );
    let restored = StealthKeypair::from_secrets_with_kem_seed(kp.view_sk, kp.spend_sk, *kem_seed)
        .expect("restore with independent kem seed");
    assert_eq!(restored.address(), kp.address());
    assert_eq!(restored.hybrid_kem_public_key(), Some(kem_pk));
}

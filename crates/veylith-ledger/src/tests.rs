use super::*;
use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar};
use veylith_crypto::{
    decrypt_note_memo, derive_key_image_nullifier, derive_stealth_output, encrypt_asset_note_memo,
    encrypt_note_memo, generator_h, prove_asset_pedersen_opening, prove_blinding_excess,
    prove_spend_auth, random_scalar, DeterministicRng, OneTimeOutput, StealthKeypair,
};

fn build_valid_shield_and_spend(
    rng: &mut DeterministicRng,
) -> (
    LedgerState,
    StealthKeypair,
    StealthKeypair,
    ShieldedOutput,
    Scalar,
    VeyTx,
) {
    let mut ledger = LedgerState::bootstrap(100_000_000, [1u8; 32]).unwrap();
    let alice = StealthKeypair::generate(rng);
    let bob = StealthKeypair::generate(rng);

    let (out_a, shared_a) = derive_stealth_output(&alice.address(), random_scalar(rng), 0).unwrap();
    let blind_a = random_scalar(rng);
    let shield_motes = 1_000 * MOTES_PER_VYLT;
    let fee = 10_000u64;
    let (commit_a, range_a) = RangeProof64::prove(rng, shield_motes, blind_a);
    let memo_a = encrypt_note_memo(shared_a, &out_a, shield_motes, blind_a, "alice-shield");
    let shielded_note = ShieldedOutput::new(out_a, commit_a, range_a, memo_a);

    let anchor0 = ledger.accumulator.root();
    let mixed_binding = compute_tx_binding(
        1,
        anchor0,
        shield_motes + fee,
        0,
        fee,
        &[],
        &[shielded_note.commitment_hash],
    );
    let excess_proof = prove_blinding_excess(rng, blind_a, &mixed_binding);
    let mixed_tx = VeyTx::Mixed {
        anchor_root: anchor0,
        transparent_in_motes: shield_motes + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![shielded_note.clone()],
        fee_motes: fee,
        excess_proof,
    };
    ledger.apply_tx(&mixed_tx).expect("mixed shield must pass");

    let anchor = ledger.accumulator.root();
    let membership_proof = ledger.accumulator.prove(0).unwrap();
    let (alice_spend_sk, _) = alice.recover_output(&shielded_note.stealth).unwrap();

    let (out_b, shared_b) = derive_stealth_output(&bob.address(), random_scalar(rng), 0).unwrap();
    let blind_b = random_scalar(rng);
    let (commit_b, range_b) = RangeProof64::prove(rng, shield_motes - fee, blind_b);
    let memo_b = encrypt_note_memo(shared_b, &out_b, shield_motes - fee, blind_b, "bob-payment");
    let bob_note = ShieldedOutput::new(out_b, commit_b, range_b, memo_b);

    let nf = derive_key_image_nullifier(alice_spend_sk, &shielded_note.commitment_hash);
    let priv_binding = compute_tx_binding(
        0,
        anchor,
        0,
        0,
        fee,
        &[(shielded_note.commitment_hash, nf)],
        &[bob_note.commitment_hash],
    );
    let (nf2, spend_auth) = prove_spend_auth(
        rng,
        alice_spend_sk,
        &shielded_note.commitment_hash,
        &priv_binding,
    );
    assert_eq!(nf, nf2);
    let excess_priv = prove_blinding_excess(rng, blind_b - blind_a, &priv_binding);

    let priv_tx = VeyTx::Shielded {
        anchor_root: anchor,
        inputs: vec![ShieldedSpend {
            asset_id: shielded_note.asset_id,
            stealth: shielded_note.stealth,
            value_commit: shielded_note.value_commit,
            memo_digest: shielded_note.memo.digest(),
            nullifier: nf,
            membership_proof,
            spend_auth,
        }],
        outputs: vec![bob_note],
        fee_motes: fee,
        excess_proof: excess_priv,
    };

    (ledger, alice, bob, shielded_note, blind_a, priv_tx)
}

#[test]
fn genesis_split_and_merkle_restitution_claims_and_burn() {
    let mut tree = MerkleAccumulator::default();
    let amount_a = 10_000 * MOTES_PER_VYLT;
    let amount_b = 25_000 * MOTES_PER_VYLT;
    tree.append(RestitutionVault::victim_claim_leaf(b"0xVictimA", amount_a));
    tree.append(RestitutionVault::victim_claim_leaf(b"0xVictimB", amount_b));

    let mut ledger = LedgerState::bootstrap(100_000_000, tree.root()).unwrap();
    assert_eq!(
        ledger.genesis.victim_vault_motes,
        10_000_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        ledger.genesis.post_mainnet_bootstrap_motes,
        75_000_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        ledger.genesis.victim_vault_motes
            + ledger.genesis.post_mainnet_bootstrap_motes
            + ledger.genesis.dev_stream_motes
            + ledger.genesis.ecosystem_infra_motes
            + ledger.genesis.ops_gas_float_motes
            + ledger.genesis.security_audit_vault_motes,
        ledger.genesis.total_motes
    );

    let proof_a = tree.prove(0).unwrap();
    ledger
        .restitution
        .record_claim(10, b"0xVictimA", amount_a, &proof_a)
        .unwrap();

    assert_eq!(
        ledger
            .restitution
            .record_claim(11, b"0xVictimA", amount_a, &proof_a),
        Err(LedgerError::ClaimAlreadyProcessed)
    );
    assert_eq!(
        ledger
            .restitution
            .record_claim(11, b"0xVictimA", amount_a + 1, &proof_a),
        Err(LedgerError::InvalidClaimProof)
    );

    assert_eq!(ledger.restitution.finalize_unclaimed_burn(364), 0);
    let burned = ledger.restitution.finalize_unclaimed_burn(365);
    assert_eq!(burned, 9_990_000 * MOTES_PER_VYLT);
    let proof_b = tree.prove(1).unwrap();
    assert_eq!(
        ledger
            .restitution
            .record_claim(365, b"0xVictimB", amount_b, &proof_b),
        Err(LedgerError::ClaimWindowClosed)
    );
}

#[test]
fn mixed_and_shielded_tx_enforce_auth_range_memo_and_nullifiers() {
    let mut rng = DeterministicRng::from_seed(10);
    let (mut ledger, _, bob, _, _, priv_tx) = build_valid_shield_and_spend(&mut rng);
    ledger.apply_tx(&priv_tx).expect("shielded spend must pass");

    let bob_indexed = &ledger.committed_outputs[1];
    let (_, shared_b) = bob.recover_output(&bob_indexed.output.stealth).unwrap();
    let plain = decrypt_note_memo(
        shared_b,
        &bob_indexed.output.stealth,
        &bob_indexed.output.memo,
    )
    .expect("bob decrypts memo");
    assert_eq!(plain.note_text, "bob-payment");
    assert_eq!(plain.value_motes, 1_000 * MOTES_PER_VYLT - 10_000);
    assert_eq!(ledger.poseidon2_accumulator.len(), ledger.accumulator.len());

    assert_eq!(
        ledger.apply_tx(&priv_tx),
        Err(LedgerError::DuplicateNullifier),
        "replay must be rejected"
    );
}

#[test]
fn multi_asset_shielded_swap_conserves_each_asset_and_blocks_cross_asset_inflation() {
    let mut rng = DeterministicRng::from_seed(108);
    let mut ledger = LedgerState::bootstrap(100_000_000, [5u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);

    let btc = AssetId::derive(b"bridged:btc");
    let usd = AssetId::derive(b"bridged:usd");
    let fee = 10_000u64;

    // 1. Shield 100 VYLT to Alice for gas/fees.
    let (out_v, sh_v) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b_v = random_scalar(&mut rng);
    let vylt_amt = 100 * MOTES_PER_VYLT;
    let (c_v, r_v) = RangeProof64::prove(&mut rng, vylt_amt, b_v);
    let m_v = encrypt_note_memo(sh_v, &out_v, vylt_amt, b_v, "alice-vylt");
    let note_v = ShieldedOutput::new(out_v, c_v, r_v, m_v);
    let a0 = ledger.accumulator.root();
    let bnd0 = compute_tx_binding(
        1,
        a0,
        vylt_amt + fee,
        0,
        fee,
        &[],
        &[note_v.commitment_hash],
    );
    ledger
        .apply_tx(&VeyTx::Mixed {
            anchor_root: a0,
            transparent_in_motes: vylt_amt + fee,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![note_v.clone()],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, b_v, &bnd0),
        })
        .unwrap();

    // 2. Mint 10 vBTC to Alice and 500_000 vUSD to Bob into MASP.
    let (out_btc, sh_btc) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b_btc = random_scalar(&mut rng);
    let (c_btc, r_btc) = RangeProof64::prove_asset(&mut rng, btc, 10, b_btc);
    let m_btc = encrypt_asset_note_memo(sh_btc, &out_btc, btc, 10, b_btc, "alice-btc");
    let note_btc = ShieldedOutput::new_asset(btc, out_btc, c_btc, r_btc, m_btc);
    let bad_open_btc = prove_asset_pedersen_opening(
        &mut rng,
        btc,
        &note_btc.value_commit,
        999,
        b_btc,
        &LedgerState::compute_bridge_mint_binding(&note_btc, 999),
    );
    assert_eq!(
        ledger.mint_bridged_asset_note(note_btc.clone(), 999, &bad_open_btc),
        Err(LedgerError::InvalidBalanceProof),
        "forged bridge mint amount_units must fail Pedersen opening proof"
    );
    let open_btc = prove_asset_pedersen_opening(
        &mut rng,
        btc,
        &note_btc.value_commit,
        10,
        b_btc,
        &LedgerState::compute_bridge_mint_binding(&note_btc, 10),
    );
    ledger
        .mint_bridged_asset_note(note_btc.clone(), 10, &open_btc)
        .unwrap();

    let (out_usd, sh_usd) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let b_usd = random_scalar(&mut rng);
    let (c_usd, r_usd) = RangeProof64::prove_asset(&mut rng, usd, 500_000, b_usd);
    let m_usd = encrypt_asset_note_memo(sh_usd, &out_usd, usd, 500_000, b_usd, "bob-usd");
    let note_usd = ShieldedOutput::new_asset(usd, out_usd, c_usd, r_usd, m_usd);
    let open_usd = prove_asset_pedersen_opening(
        &mut rng,
        usd,
        &note_usd.value_commit,
        500_000,
        b_usd,
        &LedgerState::compute_bridge_mint_binding(&note_usd, 500_000),
    );
    ledger
        .mint_bridged_asset_note(note_usd.clone(), 500_000, &open_usd)
        .unwrap();

    // 3. Atomic multi-asset swap: Alice trades 2 vBTC to Bob for 100_000 vUSD + pays VYLT fee.
    let anchor = ledger.accumulator.root();
    let (sk_v, _) = alice.recover_output(&note_v.stealth).unwrap();
    let (sk_btc, _) = alice.recover_output(&note_btc.stealth).unwrap();
    let (sk_usd, _) = bob.recover_output(&note_usd.stealth).unwrap();

    let p_v = ledger.accumulator.prove(0).unwrap();
    let p_btc = ledger.accumulator.prove(1).unwrap();
    let p_usd = ledger.accumulator.prove(2).unwrap();

    let nf_v = derive_key_image_nullifier(sk_v, &note_v.commitment_hash);
    let nf_btc = derive_key_image_nullifier(sk_btc, &note_btc.commitment_hash);
    let nf_usd = derive_key_image_nullifier(sk_usd, &note_usd.commitment_hash);

    let b_out_v = random_scalar(&mut rng);
    let (ov, sv) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let (cv, rv) = RangeProof64::prove(&mut rng, vylt_amt - fee, b_out_v);
    let out_alice_vylt = ShieldedOutput::new(
        ov,
        cv,
        rv,
        encrypt_note_memo(sv, &ov, vylt_amt - fee, b_out_v, "vylt-change"),
    );

    let b_out_btc_bob = random_scalar(&mut rng);
    let (ob1, sb1) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 1).unwrap();
    let (cb1, rb1) = RangeProof64::prove_asset(&mut rng, btc, 2, b_out_btc_bob);
    let out_bob_btc = ShieldedOutput::new_asset(
        btc,
        ob1,
        cb1,
        rb1,
        encrypt_asset_note_memo(sb1, &ob1, btc, 2, b_out_btc_bob, "swap-btc"),
    );

    let b_out_btc_alice = random_scalar(&mut rng);
    let (ob2, sb2) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 2).unwrap();
    let (cb2, rb2) = RangeProof64::prove_asset(&mut rng, btc, 8, b_out_btc_alice);
    let out_alice_btc = ShieldedOutput::new_asset(
        btc,
        ob2,
        cb2,
        rb2,
        encrypt_asset_note_memo(sb2, &ob2, btc, 8, b_out_btc_alice, "btc-change"),
    );

    let b_out_usd_alice = random_scalar(&mut rng);
    let (ou1, su1) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 3).unwrap();
    let (cu1, ru1) = RangeProof64::prove_asset(&mut rng, usd, 100_000, b_out_usd_alice);
    let out_alice_usd = ShieldedOutput::new_asset(
        usd,
        ou1,
        cu1,
        ru1,
        encrypt_asset_note_memo(su1, &ou1, usd, 100_000, b_out_usd_alice, "swap-usd"),
    );

    let b_out_usd_bob = random_scalar(&mut rng);
    let (ou2, su2) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 4).unwrap();
    let (cu2, ru2) = RangeProof64::prove_asset(&mut rng, usd, 400_000, b_out_usd_bob);
    let out_bob_usd = ShieldedOutput::new_asset(
        usd,
        ou2,
        cu2,
        ru2,
        encrypt_asset_note_memo(su2, &ou2, usd, 400_000, b_out_usd_bob, "usd-change"),
    );

    let out_cms = [
        out_alice_vylt.commitment_hash,
        out_bob_btc.commitment_hash,
        out_alice_btc.commitment_hash,
        out_alice_usd.commitment_hash,
        out_bob_usd.commitment_hash,
    ];
    let spend_pairs = [
        (note_v.commitment_hash, nf_v),
        (note_btc.commitment_hash, nf_btc),
        (note_usd.commitment_hash, nf_usd),
    ];
    let swap_binding = compute_tx_binding(0, anchor, 0, 0, fee, &spend_pairs, &out_cms);

    let (_, auth_v) = prove_spend_auth(&mut rng, sk_v, &note_v.commitment_hash, &swap_binding);
    let (_, auth_btc) =
        prove_spend_auth(&mut rng, sk_btc, &note_btc.commitment_hash, &swap_binding);
    let (_, auth_usd) =
        prove_spend_auth(&mut rng, sk_usd, &note_usd.commitment_hash, &swap_binding);

    let excess_swap = prove_blinding_excess(
        &mut rng,
        (b_out_v + b_out_btc_bob + b_out_btc_alice + b_out_usd_alice + b_out_usd_bob)
            - (b_v + b_btc + b_usd),
        &swap_binding,
    );

    let swap_tx = VeyTx::Shielded {
        anchor_root: anchor,
        inputs: vec![
            ShieldedSpend {
                asset_id: note_v.asset_id,
                stealth: note_v.stealth,
                value_commit: note_v.value_commit,
                memo_digest: note_v.memo.digest(),
                nullifier: nf_v,
                membership_proof: p_v,
                spend_auth: auth_v,
            },
            ShieldedSpend {
                asset_id: note_btc.asset_id,
                stealth: note_btc.stealth,
                value_commit: note_btc.value_commit,
                memo_digest: note_btc.memo.digest(),
                nullifier: nf_btc,
                membership_proof: p_btc,
                spend_auth: auth_btc,
            },
            ShieldedSpend {
                asset_id: note_usd.asset_id,
                stealth: note_usd.stealth,
                value_commit: note_usd.value_commit,
                memo_digest: note_usd.memo.digest(),
                nullifier: nf_usd,
                membership_proof: p_usd,
                spend_auth: auth_usd,
            },
        ],
        outputs: vec![
            out_alice_vylt,
            out_bob_btc.clone(),
            out_alice_btc,
            out_alice_usd,
            out_bob_usd,
        ],
        fee_motes: fee,
        excess_proof: excess_swap,
    };

    ledger
        .apply_tx(&swap_tx)
        .expect("atomic multi-asset MASP swap passes");
    assert_eq!(ledger.accumulator.len(), 8);
    assert_eq!(ledger.poseidon2_accumulator.len(), 8);

    // 4. Cross-asset counterfeit attempt (inflating 1 unit from USD into BTC) must fail.
    let mut fake_ledger = LedgerState::bootstrap(100_000_000, [5u8; 32]).unwrap();
    let (f_out_in, f_sh_in) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let fb_in = random_scalar(&mut rng);
    let (fc_in, fr_in) = RangeProof64::prove_asset(&mut rng, usd, 100, fb_in);
    let f_note_in = ShieldedOutput::new_asset(
        usd,
        f_out_in,
        fc_in,
        fr_in,
        encrypt_asset_note_memo(f_sh_in, &f_out_in, usd, 100, fb_in, "usd"),
    );
    let f_open = prove_asset_pedersen_opening(
        &mut rng,
        usd,
        &f_note_in.value_commit,
        100,
        fb_in,
        &LedgerState::compute_bridge_mint_binding(&f_note_in, 100),
    );
    fake_ledger
        .mint_bridged_asset_note(f_note_in.clone(), 100, &f_open)
        .unwrap();

    let (f_out_bad, f_sh_bad) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 1).unwrap();
    let fb_bad = random_scalar(&mut rng);
    let (fc_bad, fr_bad) = RangeProof64::prove_asset(&mut rng, btc, 100, fb_bad);
    let f_note_bad = ShieldedOutput::new_asset(
        btc,
        f_out_bad,
        fc_bad,
        fr_bad,
        encrypt_asset_note_memo(f_sh_bad, &f_out_bad, btc, 100, fb_bad, "fake-btc"),
    );

    let f_anchor = fake_ledger.accumulator.root();
    let (f_sk, _) = bob.recover_output(&f_note_in.stealth).unwrap();
    let f_nf = derive_key_image_nullifier(f_sk, &f_note_in.commitment_hash);
    let f_bind = compute_tx_binding(
        0,
        f_anchor,
        0,
        0,
        0,
        &[(f_note_in.commitment_hash, f_nf)],
        &[f_note_bad.commitment_hash],
    );
    let (_, f_auth) = prove_spend_auth(&mut rng, f_sk, &f_note_in.commitment_hash, &f_bind);
    let fake_tx = VeyTx::Shielded {
        anchor_root: f_anchor,
        inputs: vec![ShieldedSpend {
            asset_id: usd,
            stealth: f_note_in.stealth,
            value_commit: f_note_in.value_commit,
            memo_digest: f_note_in.memo.digest(),
            nullifier: f_nf,
            membership_proof: fake_ledger.accumulator.prove(0).unwrap(),
            spend_auth: f_auth,
        }],
        outputs: vec![f_note_bad],
        fee_motes: 0,
        excess_proof: prove_blinding_excess(&mut rng, fb_bad - fb_in, &f_bind),
    };
    assert_eq!(
        fake_ledger.apply_tx(&fake_tx),
        Err(LedgerError::InvalidBalanceProof)
    );
}

#[test]
fn rejects_tampered_note_memo() {
    let mut rng = DeterministicRng::from_seed(109);
    let mut ledger = LedgerState::bootstrap(100_000_000, [1u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let (out_a, shared_a) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let blind_a = random_scalar(&mut rng);
    let (commit_a, range_a) = RangeProof64::prove(&mut rng, 500 * MOTES_PER_VYLT, blind_a);
    let memo_a = encrypt_note_memo(shared_a, &out_a, 500 * MOTES_PER_VYLT, blind_a, "ok");
    let mut note = ShieldedOutput::new(out_a, commit_a, range_a, memo_a);
    note.memo.ciphertext[0] ^= 0x01;

    assert_eq!(
        ledger.insert_shielded_note(note),
        Err(LedgerError::InvalidNoteCommitment)
    );
}

#[test]
fn rejects_forged_nullifier_double_spend() {
    let mut rng = DeterministicRng::from_seed(11);
    let (mut ledger, _, _, _, _, mut priv_tx) = build_valid_shield_and_spend(&mut rng);
    ledger.apply_tx(&priv_tx).expect("initial spend passes");

    if let VeyTx::Shielded { inputs, .. } = &mut priv_tx {
        inputs[0].nullifier = [0x99; 32];
    }
    assert_eq!(
        ledger.apply_tx(&priv_tx),
        Err(LedgerError::InvalidSpendAuthorization)
    );
}

#[test]
fn rejects_unauthorized_theft_spend() {
    let mut rng = DeterministicRng::from_seed(12);
    let (mut ledger, _, _, note_a, blind_a, _) = build_valid_shield_and_spend(&mut rng);
    let mallory = StealthKeypair::generate(&mut rng);

    let anchor = ledger.accumulator.root();
    let membership_proof = ledger.accumulator.prove(0).unwrap();
    let (out_m, shared_m) =
        derive_stealth_output(&mallory.address(), random_scalar(&mut rng), 0).unwrap();
    let blind_m = random_scalar(&mut rng);
    let fee = 10_000u64;
    let (commit_m, range_m) = RangeProof64::prove(&mut rng, 1_000 * MOTES_PER_VYLT - fee, blind_m);
    let memo_m = encrypt_note_memo(
        shared_m,
        &out_m,
        1_000 * MOTES_PER_VYLT - fee,
        blind_m,
        "stolen",
    );
    let mallory_note = ShieldedOutput::new(out_m, commit_m, range_m, memo_m);

    let fake_nf = derive_key_image_nullifier(mallory.spend_sk, &note_a.commitment_hash);
    let binding = compute_tx_binding(
        0,
        anchor,
        0,
        0,
        fee,
        &[(note_a.commitment_hash, fake_nf)],
        &[mallory_note.commitment_hash],
    );
    let (_, fake_auth) = prove_spend_auth(
        &mut rng,
        mallory.spend_sk,
        &note_a.commitment_hash,
        &binding,
    );
    let excess_proof = prove_blinding_excess(&mut rng, blind_m - blind_a, &binding);

    let theft_tx = VeyTx::Shielded {
        anchor_root: anchor,
        inputs: vec![ShieldedSpend {
            asset_id: note_a.asset_id,
            stealth: note_a.stealth,
            value_commit: note_a.value_commit,
            memo_digest: note_a.memo.digest(),
            nullifier: fake_nf,
            membership_proof,
            spend_auth: fake_auth,
        }],
        outputs: vec![mallory_note],
        fee_motes: fee,
        excess_proof,
    };
    assert_eq!(
        ledger.apply_tx(&theft_tx),
        Err(LedgerError::InvalidSpendAuthorization)
    );
}

#[test]
fn rejects_swapped_value_commitment_inflation() {
    let mut rng = DeterministicRng::from_seed(13);
    let (mut ledger, alice, _, note_a, _, _) = build_valid_shield_and_spend(&mut rng);
    let (alice_sk, _) = alice.recover_output(&note_a.stealth).unwrap();

    let anchor = ledger.accumulator.root();
    let membership_proof = ledger.accumulator.prove(0).unwrap();

    let fake_blind = random_scalar(&mut rng);
    let inflated_commit = ValueCommitment::commit(1_000_000 * MOTES_PER_VYLT, fake_blind);
    let memo_digest = note_a.memo.digest();
    let forged_cm = ShieldedOutput::compute_commitment_from_digest(
        note_a.asset_id,
        &note_a.stealth,
        &inflated_commit,
        &memo_digest,
    );

    let (out_b, shared_b) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 1).unwrap();
    let blind_out = random_scalar(&mut rng);
    let fee = 10_000u64;
    let (commit_out, range_out) =
        RangeProof64::prove(&mut rng, 1_000_000 * MOTES_PER_VYLT - fee, blind_out);
    let memo_out = encrypt_note_memo(
        shared_b,
        &out_b,
        1_000_000 * MOTES_PER_VYLT - fee,
        blind_out,
        "inflated",
    );
    let out_note = ShieldedOutput::new(out_b, commit_out, range_out, memo_out);

    let nf = derive_key_image_nullifier(alice_sk, &forged_cm);
    let binding = compute_tx_binding(
        0,
        anchor,
        0,
        0,
        fee,
        &[(forged_cm, nf)],
        &[out_note.commitment_hash],
    );
    let (_, spend_auth) = prove_spend_auth(&mut rng, alice_sk, &forged_cm, &binding);
    let excess_proof = prove_blinding_excess(&mut rng, blind_out - fake_blind, &binding);

    let inflation_tx = VeyTx::Shielded {
        anchor_root: anchor,
        inputs: vec![ShieldedSpend {
            asset_id: note_a.asset_id,
            stealth: note_a.stealth,
            value_commit: inflated_commit,
            memo_digest,
            nullifier: nf,
            membership_proof,
            spend_auth,
        }],
        outputs: vec![out_note],
        fee_motes: fee,
        excess_proof,
    };
    assert_eq!(
        ledger.apply_tx(&inflation_tx),
        Err(LedgerError::InvalidMembershipProof)
    );
}

#[test]
fn rejects_negative_pedersen_output_range_attack() {
    let mut rng = DeterministicRng::from_seed(14);
    let (mut ledger, alice, _, note_a, blind_a, _) = build_valid_shield_and_spend(&mut rng);
    let (alice_sk, _) = alice.recover_output(&note_a.stealth).unwrap();

    let anchor = ledger.accumulator.root();
    let membership_proof = ledger.accumulator.prove(0).unwrap();
    let fee = 10_000u64;

    let (out1, shared1) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let (out2, shared2) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 1).unwrap();
    let b1 = random_scalar(&mut rng);
    let b2 = random_scalar(&mut rng);
    let neg_pt = RistrettoPoint::mul_base(&b1) - Scalar::from(500 * MOTES_PER_VYLT) * generator_h();
    let neg_commit = ValueCommitment(neg_pt.compress().to_bytes());
    let (_, dummy_range) = RangeProof64::prove(&mut rng, 1, b1);
    let dummy_memo = encrypt_note_memo(shared1, &out1, 1, b1, "neg");
    let bad_note1 = ShieldedOutput::new(out1, neg_commit, dummy_range, dummy_memo);

    let (commit2, range2) = RangeProof64::prove(&mut rng, 1_500 * MOTES_PER_VYLT - fee, b2);
    let memo2 = encrypt_note_memo(shared2, &out2, 1_500 * MOTES_PER_VYLT - fee, b2, "pos");
    let note2 = ShieldedOutput::new(out2, commit2, range2, memo2);

    let nf = derive_key_image_nullifier(alice_sk, &note_a.commitment_hash);
    let binding = compute_tx_binding(
        0,
        anchor,
        0,
        0,
        fee,
        &[(note_a.commitment_hash, nf)],
        &[bad_note1.commitment_hash, note2.commitment_hash],
    );
    let (_, spend_auth) = prove_spend_auth(&mut rng, alice_sk, &note_a.commitment_hash, &binding);
    let excess_proof = prove_blinding_excess(&mut rng, (b1 + b2) - blind_a, &binding);

    let bad_tx = VeyTx::Shielded {
        anchor_root: anchor,
        inputs: vec![ShieldedSpend {
            asset_id: note_a.asset_id,
            stealth: note_a.stealth,
            value_commit: note_a.value_commit,
            memo_digest: note_a.memo.digest(),
            nullifier: nf,
            membership_proof,
            spend_auth,
        }],
        outputs: vec![bad_note1, note2],
        fee_motes: fee,
        excess_proof,
    };
    assert_eq!(
        ledger.apply_tx(&bad_tx),
        Err(LedgerError::InvalidRangeProof)
    );
}

#[test]
fn rejects_mixed_tx_overflow() {
    let mut rng = DeterministicRng::from_seed(15);
    let mut ledger = LedgerState::bootstrap(100_000_000, [2u8; 32]).unwrap();
    let anchor0 = ledger.accumulator.root();
    let binding = compute_tx_binding(1, anchor0, 0, u64::MAX, 0, &[], &[]);
    let excess_proof = prove_blinding_excess(&mut rng, Scalar::ZERO, &binding);
    let overflow_tx = VeyTx::Mixed {
        anchor_root: anchor0,
        transparent_in_motes: 0,
        transparent_out_motes: u64::MAX,
        shielded_inputs: vec![],
        shielded_outputs: vec![],
        fee_motes: 0,
        excess_proof,
    };
    assert_eq!(
        ledger.apply_tx(&overflow_tx),
        Err(LedgerError::ArithmeticOverflow)
    );
}

#[test]
fn turnstile_blocks_shielded_pool_underflow_and_mixed_passthrough() {
    let mut rng = DeterministicRng::from_seed(16);
    let (mut ledger, _, bob, _, _, priv_tx) = build_valid_shield_and_spend(&mut rng);

    let anchor0 = ledger.accumulator.root();
    let passthrough_binding = compute_tx_binding(1, anchor0, 100, 50, 50, &[], &[]);
    let passthrough_tx = VeyTx::Mixed {
        anchor_root: anchor0,
        transparent_in_motes: 100,
        transparent_out_motes: 50,
        shielded_inputs: vec![],
        shielded_outputs: vec![],
        fee_motes: 50,
        excess_proof: prove_blinding_excess(&mut rng, Scalar::ZERO, &passthrough_binding),
    };
    assert_eq!(
        ledger.apply_tx(&passthrough_tx),
        Err(LedgerError::MixedPassthroughForbidden)
    );

    ledger.apply_tx(&priv_tx).unwrap();
    assert_eq!(
        ledger.transparent_pool_motes + ledger.shielded_pool_motes + ledger.burned_fees_motes,
        ledger.genesis.ops_gas_float_motes
    );

    let bob_indexed = ledger.committed_outputs[1].clone();
    let (bob_sk, shared_b) = bob.recover_output(&bob_indexed.output.stealth).unwrap();
    let bob_plain = decrypt_note_memo(
        shared_b,
        &bob_indexed.output.stealth,
        &bob_indexed.output.memo,
    )
    .unwrap();
    let anchor2 = ledger.accumulator.root();
    let bob_proof = ledger.accumulator.prove(bob_indexed.leaf_index).unwrap();
    let nf_bob = derive_key_image_nullifier(bob_sk, &bob_indexed.output.commitment_hash);
    let over_drain = ledger.shielded_pool_motes + 1;
    let fee = 10_000u64;
    let underflow_binding = compute_tx_binding(
        1,
        anchor2,
        0,
        over_drain,
        fee,
        &[(bob_indexed.output.commitment_hash, nf_bob)],
        &[],
    );
    let (_, bob_auth) = prove_spend_auth(
        &mut rng,
        bob_sk,
        &bob_indexed.output.commitment_hash,
        &underflow_binding,
    );
    let underflow_tx = VeyTx::Mixed {
        anchor_root: anchor2,
        transparent_in_motes: 0,
        transparent_out_motes: over_drain,
        shielded_inputs: vec![ShieldedSpend {
            asset_id: bob_indexed.output.asset_id,
            stealth: bob_indexed.output.stealth,
            value_commit: bob_indexed.output.value_commit,
            memo_digest: bob_indexed.output.memo.digest(),
            nullifier: nf_bob,
            membership_proof: bob_proof.clone(),
            spend_auth: bob_auth,
        }],
        shielded_outputs: vec![],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, -bob_plain.blinding, &underflow_binding),
    };
    assert_eq!(
        ledger.apply_tx(&underflow_tx),
        Err(LedgerError::ShieldedPoolUnderflow)
    );

    let unshield_motes = bob_plain.value_motes - fee;
    let ok_binding = compute_tx_binding(
        1,
        anchor2,
        0,
        unshield_motes,
        fee,
        &[(bob_indexed.output.commitment_hash, nf_bob)],
        &[],
    );
    let (_, bob_ok_auth) = prove_spend_auth(
        &mut rng,
        bob_sk,
        &bob_indexed.output.commitment_hash,
        &ok_binding,
    );
    let ok_unshield = VeyTx::Mixed {
        anchor_root: anchor2,
        transparent_in_motes: 0,
        transparent_out_motes: unshield_motes,
        shielded_inputs: vec![ShieldedSpend {
            asset_id: bob_indexed.output.asset_id,
            stealth: bob_indexed.output.stealth,
            value_commit: bob_indexed.output.value_commit,
            memo_digest: bob_indexed.output.memo.digest(),
            nullifier: nf_bob,
            membership_proof: bob_proof,
            spend_auth: bob_ok_auth,
        }],
        shielded_outputs: vec![],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, -bob_plain.blinding, &ok_binding),
    };
    ledger
        .apply_tx(&ok_unshield)
        .expect("valid unshield passes");
    assert_eq!(ledger.shielded_pool_motes, 0);
    assert_eq!(
        ledger.transparent_pool_motes + ledger.shielded_pool_motes + ledger.burned_fees_motes,
        ledger.genesis.ops_gas_float_motes
    );
}

#[test]
fn rejects_identity_stealth_output_zero_op_mixed_and_corrupt_snapshots() {
    let mut rng = DeterministicRng::from_seed(17);
    let mut ledger = LedgerState::bootstrap(100_000_000, [3u8; 32]).unwrap();
    let zero_pt = RistrettoPoint::default().compress().to_bytes();

    // Identity stealth output_pubkey rejected at integrity gate.
    let blind = random_scalar(&mut rng);
    let (commit, range) = RangeProof64::prove(&mut rng, 100, blind);
    let bad_stealth = OneTimeOutput {
        tx_pubkey: RistrettoPoint::mul_base(&Scalar::ONE).compress().to_bytes(),
        output_pubkey: zero_pt,
        output_index: 0,
    };
    let memo = encrypt_note_memo(Scalar::ONE, &bad_stealth, 100, blind, "bad");
    let bad_note = ShieldedOutput::new(bad_stealth, commit, range, memo);
    assert_eq!(
        ledger.insert_shielded_note(bad_note),
        Err(LedgerError::InvalidStealthKeys)
    );

    // Identity validator burn_commitment rejected on stake registration.
    assert_eq!(
        ledger.register_stake(1, 8, zero_pt, [1u8; 32], 1_000),
        Err(LedgerError::InvalidBurnCommitment)
    );

    // Zero-op Mixed tx rejected with EmptyInputs.
    let anchor = ledger.accumulator.root();
    let bind = compute_tx_binding(1, anchor, 0, 0, 0, &[], &[]);
    let zero_mixed = VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: 0,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![],
        fee_motes: 0,
        excess_proof: prove_blinding_excess(&mut rng, Scalar::ZERO, &bind),
    };
    assert_eq!(ledger.apply_tx(&zero_mixed), Err(LedgerError::EmptyInputs));

    // Corrupt snapshot failing restitution conservation is rejected.
    let mut corrupt = ledger.to_snapshot();
    corrupt.restitution.burned_motes = 999;
    assert!(matches!(
        LedgerState::from_snapshot(corrupt),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // Corrupt snapshot exceeding total supply is rejected.
    let mut inflated = ledger.to_snapshot();
    inflated.shielded_pool_motes = inflated.genesis.total_motes;
    assert!(matches!(
        LedgerState::from_snapshot(inflated),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn restitution_replay_reports_already_processed_even_when_vault_exhausted() {
    let mut tree = MerkleAccumulator::default();
    let genesis = GenesisAllocation::from_total_vylt(100).unwrap();
    let amt = genesis.victim_vault_motes;
    tree.append(RestitutionVault::victim_claim_leaf(b"0xSoleVictim", amt));

    let mut ledger = LedgerState::bootstrap(100, tree.root()).unwrap();
    let proof = tree.prove(0).unwrap();
    ledger
        .restitution
        .record_claim(0, b"0xSoleVictim", amt, &proof)
        .unwrap();
    assert_eq!(ledger.restitution.remaining_motes, 0);
    assert_eq!(
        ledger
            .restitution
            .record_claim(1, b"0xSoleVictim", amt, &proof),
        Err(LedgerError::ClaimAlreadyProcessed)
    );
}

#[test]
fn randomized_state_machine_preserves_supply_and_dual_accumulators() {
    let mut rng = DeterministicRng::from_seed(919);
    let mut ledger = LedgerState::bootstrap(100_000_000, [7u8; 32]).unwrap();
    let wallets: Vec<StealthKeypair> = (0..3).map(|_| StealthKeypair::generate(&mut rng)).collect();
    let mut unspent_notes: Vec<(usize, usize, ShieldedOutput, Scalar, u64)> = Vec::new();
    let fee = 10_000u64;

    for step in 0..42u64 {
        let mode = rng.gen_u32() % 4;
        if unspent_notes.is_empty() || mode == 0 {
            // Valid transparent -> shielded deposit from OpsGasFloat.
            let owner_idx = (rng.gen_u32() as usize) % wallets.len();
            let amount_motes = (10 + u64::from(rng.gen_u32() % 90)) * MOTES_PER_VYLT;
            if amount_motes + fee > ledger.transparent_pool_motes {
                continue;
            }
            let (stealth, shared) =
                derive_stealth_output(&wallets[owner_idx].address(), random_scalar(&mut rng), 0)
                    .unwrap();
            let blind = random_scalar(&mut rng);
            let (commit, range) = RangeProof64::prove(&mut rng, amount_motes, blind);
            let memo = encrypt_note_memo(shared, &stealth, amount_motes, blind, "fuzz-shield");
            let out = ShieldedOutput::new(stealth, commit, range, memo);
            let anchor = ledger.accumulator.root();
            let bind = compute_tx_binding(
                1,
                anchor,
                amount_motes + fee,
                0,
                fee,
                &[],
                &[out.commitment_hash],
            );
            let tx = VeyTx::Mixed {
                anchor_root: anchor,
                transparent_in_motes: amount_motes + fee,
                transparent_out_motes: 0,
                shielded_inputs: vec![],
                shielded_outputs: vec![out.clone()],
                fee_motes: fee,
                excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
            };
            ledger.apply_tx(&tx).unwrap();
            let leaf_idx = ledger.committed_outputs.len() - 1;
            unspent_notes.push((leaf_idx, owner_idx, out, blind, amount_motes));
        } else if mode == 1 || mode == 2 {
            // Valid shielded transfer consuming one random owned note.
            let pick = (rng.gen_u32() as usize) % unspent_notes.len();
            let (leaf_idx, owner_idx, in_note, in_blind, in_val) = unspent_notes.remove(pick);
            if in_val <= fee {
                continue;
            }
            let recv_idx = (rng.gen_u32() as usize) % wallets.len();
            let out_val = in_val - fee;
            let (out_stealth, shared) =
                derive_stealth_output(&wallets[recv_idx].address(), random_scalar(&mut rng), 0)
                    .unwrap();
            let out_blind = random_scalar(&mut rng);
            let (commit, range) = RangeProof64::prove(&mut rng, out_val, out_blind);
            let memo = encrypt_note_memo(shared, &out_stealth, out_val, out_blind, "fuzz-hop");
            let out_note = ShieldedOutput::new(out_stealth, commit, range, memo);

            let (sk, _) = wallets[owner_idx].recover_output(&in_note.stealth).unwrap();
            let anchor = ledger.accumulator.root();
            let mem_proof = ledger.accumulator.prove(leaf_idx).unwrap();
            let nf = derive_key_image_nullifier(sk, &in_note.commitment_hash);
            let bind = compute_tx_binding(
                0,
                anchor,
                0,
                0,
                fee,
                &[(in_note.commitment_hash, nf)],
                &[out_note.commitment_hash],
            );
            let (_, auth) = prove_spend_auth(&mut rng, sk, &in_note.commitment_hash, &bind);
            let tx = VeyTx::Shielded {
                anchor_root: anchor,
                inputs: vec![ShieldedSpend {
                    asset_id: in_note.asset_id,
                    stealth: in_note.stealth,
                    value_commit: in_note.value_commit,
                    memo_digest: in_note.memo.digest(),
                    nullifier: nf,
                    membership_proof: mem_proof,
                    spend_auth: auth,
                }],
                outputs: vec![out_note.clone()],
                fee_motes: fee,
                excess_proof: prove_blinding_excess(&mut rng, out_blind - in_blind, &bind),
            };
            ledger.apply_tx(&tx).unwrap();
            let new_leaf = ledger.committed_outputs.len() - 1;
            unspent_notes.push((new_leaf, recv_idx, out_note, out_blind, out_val));
        } else {
            // Adversarial fault injection must fail atomically without altering pools or length.
            let pre_len = ledger.committed_outputs.len();
            let pre_pool = ledger.shielded_pool_motes;
            let pick = (rng.gen_u32() as usize) % unspent_notes.len();
            let (leaf_idx, owner_idx, in_note, in_blind, _) = &unspent_notes[pick];
            let wrong_owner = (owner_idx + 1) % wallets.len();
            let fake_sk = wallets[wrong_owner].spend_sk;
            let anchor = ledger.accumulator.root();
            let nf = derive_key_image_nullifier(fake_sk, &in_note.commitment_hash);
            let bind =
                compute_tx_binding(0, anchor, 0, 0, fee, &[(in_note.commitment_hash, nf)], &[]);
            let (_, fake_auth) =
                prove_spend_auth(&mut rng, fake_sk, &in_note.commitment_hash, &bind);
            let bad_tx = VeyTx::Shielded {
                anchor_root: anchor,
                inputs: vec![ShieldedSpend {
                    asset_id: in_note.asset_id,
                    stealth: in_note.stealth,
                    value_commit: in_note.value_commit,
                    memo_digest: in_note.memo.digest(),
                    nullifier: nf,
                    membership_proof: ledger.accumulator.prove(*leaf_idx).unwrap(),
                    spend_auth: fake_auth,
                }],
                outputs: vec![],
                fee_motes: fee,
                excess_proof: prove_blinding_excess(&mut rng, -*in_blind, &bind),
            };
            assert!(ledger.apply_tx(&bad_tx).is_err());
            assert_eq!(ledger.committed_outputs.len(), pre_len);
            assert_eq!(ledger.shielded_pool_motes, pre_pool);
        }

        if step == 20 || step == 41 {
            let rebuilt = LedgerState::from_snapshot(ledger.to_snapshot()).unwrap();
            assert_eq!(rebuilt.accumulator.root(), ledger.accumulator.root());
            assert_eq!(
                rebuilt.poseidon2_accumulator.root(),
                ledger.poseidon2_accumulator.root()
            );
        }

        assert_eq!(
            ledger.transparent_pool_motes + ledger.shielded_pool_motes + ledger.burned_fees_motes,
            ledger.genesis.ops_gas_float_motes
        );
        assert_eq!(ledger.accumulator.len(), ledger.committed_outputs.len());
        assert_eq!(
            ledger.poseidon2_accumulator.len(),
            ledger.committed_outputs.len()
        );
    }
}

#[test]
fn rejects_duplicate_note_replay_and_corrupted_slashed_snapshot() {
    let mut rng = DeterministicRng::from_seed(920);
    let mut ledger = LedgerState::bootstrap(100_000_000, [8u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let (out_a, shared_a) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let blind_a = random_scalar(&mut rng);
    let amt = 50 * MOTES_PER_VYLT;
    let fee = 10_000u64;
    let (c_a, r_a) = RangeProof64::prove(&mut rng, amt, blind_a);
    let note = ShieldedOutput::new(
        out_a,
        c_a,
        r_a,
        encrypt_note_memo(shared_a, &out_a, amt, blind_a, "replay-check"),
    );

    let a0 = ledger.accumulator.root();
    let b0 = compute_tx_binding(1, a0, amt + fee, 0, fee, &[], &[note.commitment_hash]);
    let tx = VeyTx::Mixed {
        anchor_root: a0,
        transparent_in_motes: amt + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, blind_a, &b0),
    };
    ledger.apply_tx(&tx).expect("initial deposit succeeds");
    assert_eq!(
        ledger.apply_tx(&tx),
        Err(LedgerError::DuplicateNoteOutput),
        "replayed output note must never duplicate commitment or stealth key"
    );

    let mut bad_snap = ledger.to_snapshot();
    bad_snap.total_slashed_motes = 123_456;
    assert!(matches!(
        LedgerState::from_snapshot(bad_snap),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn binary_tx_codec_and_parallel_verified_crypto_tx_enforce_bounds_and_order() {
    let mut rng = DeterministicRng::from_seed(921);
    let mut ledger = LedgerState::bootstrap(100_000_000, [9u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let fee = 10_000u64;

    // Mint 4 independent shielded notes so 4 shielded sends can run in a single batch.
    let mut txs = Vec::with_capacity(4);
    let mut notes = Vec::with_capacity(4);
    let mut blinds = Vec::with_capacity(4);
    for i in 0..4u32 {
        let (out, shared) =
            derive_stealth_output(&alice.address(), random_scalar(&mut rng), i).unwrap();
        let blind = random_scalar(&mut rng);
        let amt = 50 * MOTES_PER_VYLT;
        let (c, r) = RangeProof64::prove(&mut rng, amt, blind);
        let note = ShieldedOutput::new(
            out,
            c,
            r,
            encrypt_note_memo(shared, &out, amt, blind, "seed"),
        );
        let anchor = ledger.accumulator.root();
        let bind = compute_tx_binding(1, anchor, amt + fee, 0, fee, &[], &[note.commitment_hash]);
        let mint_tx = VeyTx::Mixed {
            anchor_root: anchor,
            transparent_in_motes: amt + fee,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![note.clone()],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
        };
        let decoded_mint = VeyTx::decode_binary(&mint_tx.encode_binary()).unwrap();
        assert_eq!(decoded_mint, mint_tx);
        ledger.apply_tx(&decoded_mint).unwrap();
        notes.push((ledger.committed_outputs.len() - 1, note, amt));
        blinds.push(blind);
    }

    let batch_anchor = ledger.accumulator.root();
    for i in 0..4usize {
        let (leaf_idx, note_in, amt) = &notes[i];
        let in_blind = blinds[i];
        let send_amt = 20 * MOTES_PER_VYLT;
        let chg_amt = amt - fee - send_amt;
        let (out1, sh1) =
            derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
        let b1 = random_scalar(&mut rng);
        let (c1, r1) = RangeProof64::prove(&mut rng, send_amt, b1);
        let n1 = ShieldedOutput::new(
            out1,
            c1,
            r1,
            encrypt_note_memo(sh1, &out1, send_amt, b1, "pay"),
        );

        let (out2, sh2) =
            derive_stealth_output(&alice.address(), random_scalar(&mut rng), 1).unwrap();
        let b2 = random_scalar(&mut rng);
        let (c2, r2) = RangeProof64::prove(&mut rng, chg_amt, b2);
        let n2 = ShieldedOutput::new(
            out2,
            c2,
            r2,
            encrypt_note_memo(sh2, &out2, chg_amt, b2, "chg"),
        );

        let (sk, _) = alice.recover_output(&note_in.stealth).unwrap();
        let nf = derive_key_image_nullifier(sk, &note_in.commitment_hash);
        let proof = ledger.accumulator.prove(*leaf_idx).unwrap();
        let bind = compute_tx_binding(
            0,
            batch_anchor,
            0,
            0,
            fee,
            &[(note_in.commitment_hash, nf)],
            &[n1.commitment_hash, n2.commitment_hash],
        );
        let (_, auth) = prove_spend_auth(&mut rng, sk, &note_in.commitment_hash, &bind);
        let tx = VeyTx::Shielded {
            anchor_root: batch_anchor,
            inputs: vec![ShieldedSpend {
                asset_id: note_in.asset_id,
                stealth: note_in.stealth,
                value_commit: note_in.value_commit,
                memo_digest: note_in.memo.digest(),
                nullifier: nf,
                membership_proof: proof,
                spend_auth: auth,
            }],
            outputs: vec![n1, n2],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, (b1 + b2) - in_blind, &bind),
        };
        let encoded = tx.encode_binary();
        assert!(
            encoded.len() < 26_000,
            "canonical 2-output binary tx {} exceeds 26,000 bytes",
            encoded.len()
        );
        assert_eq!(VeyTx::decode_binary(&encoded).unwrap(), tx);
        assert!(VeyTx::decode_binary(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0x99);
        assert!(VeyTx::decode_binary(&trailing).is_err());
        assert!(VeyTx::decode_binary(&[250u8]).is_err());
        txs.push(tx);
    }

    // Batch binary encode/decode roundtrip.
    let batch_bytes = VeyTx::encode_batch_binary(&txs).unwrap();
    assert_eq!(VeyTx::decode_batch_binary(&batch_bytes, 8).unwrap(), txs);
    assert!(matches!(
        VeyTx::decode_batch_binary(&batch_bytes, 3),
        Err(LedgerError::TxBatchTooLarge)
    ));

    // Corrupt tx #2 in parallel batch verify and confirm order-preserving results.
    let mut mixed_batch = txs.clone();
    if let VeyTx::Shielded { outputs, .. } = &mut mixed_batch[2] {
        outputs[0].range_proof.a_commit[0] ^= 0xFF;
    }
    let par = VerifiedCryptoTx::verify_batch_parallel(mixed_batch);
    assert_eq!(par.len(), 4);
    assert!(par[0].is_ok());
    assert!(par[1].is_ok());
    assert_eq!(
        par[2].as_ref().unwrap_err(),
        &LedgerError::InvalidRangeProof
    );
    assert!(par[3].is_ok());

    // Compare LedgerState applying via apply_verified_tx vs apply_tx.
    let mut seq_ledger = ledger.clone();
    let mut par_ledger = ledger;
    for tx in &txs {
        seq_ledger.apply_tx(tx).unwrap();
    }
    let verified = VerifiedCryptoTx::verify_batch_parallel(txs);
    for res in verified {
        par_ledger.apply_verified_tx(&res.unwrap()).unwrap();
    }
    assert_eq!(seq_ledger.accumulator.root(), par_ledger.accumulator.root());
    assert_eq!(
        seq_ledger.poseidon2_accumulator.root(),
        par_ledger.poseidon2_accumulator.root()
    );
    assert_eq!(
        seq_ledger.shielded_pool_motes,
        par_ledger.shielded_pool_motes
    );
    assert_eq!(seq_ledger.burned_fees_motes, par_ledger.burned_fees_motes);
}

#[test]
fn ring_shielded_hides_leaf_index_preserves_masp_and_blocks_cross_mode_double_spend() {
    let mut rng = DeterministicRng::from_seed(4242);
    let btc = AssetId::derive(b"bridged:btc");
    let mut ledger = LedgerState::bootstrap(100_000_000, [7u8; 32]).unwrap();

    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);

    // Populate 64 outputs on-chain with Alice owning native output at index 17
    // and MASP bridged BTC output at index 51.
    let mut alice_vylt_note = None;
    let mut alice_vylt_blind = Scalar::ZERO;
    let mut alice_btc_note = None;
    let mut alice_btc_blind = Scalar::ZERO;

    let _decoy_anchor = ledger.accumulator.root();
    let mut seed_txs = Vec::new();
    for i in 0..64usize {
        let owner = if i == 17 || i == 51 {
            alice.address()
        } else {
            StealthKeypair::generate(&mut rng).address()
        };
        let (st, sh) = derive_stealth_output(&owner, random_scalar(&mut rng), 0).unwrap();
        let blind = random_scalar(&mut rng);
        if i == 51 {
            let (cm_pt, rp) = RangeProof64::prove_asset(&mut rng, btc, 500_000, blind);
            let memo = encrypt_asset_note_memo(sh, &st, btc, 500_000, blind, "alice-btc");
            let note = ShieldedOutput::new_asset(btc, st, cm_pt, rp, memo);
            let open = prove_asset_pedersen_opening(
                &mut rng,
                btc,
                &note.value_commit,
                500_000,
                blind,
                &LedgerState::compute_bridge_mint_binding(&note, 500_000),
            );
            ledger
                .mint_bridged_asset_note(note.clone(), 500_000, &open)
                .unwrap();
            alice_btc_note = Some(note);
            alice_btc_blind = blind;
        } else {
            let val = 20 * MOTES_PER_VYLT;
            let (cm_pt, rp) = RangeProof64::prove(&mut rng, val, blind);
            let memo = encrypt_note_memo(sh, &st, val, blind, "seed-vylt");
            let note = ShieldedOutput::new(st, cm_pt, rp, memo);
            let cur_anchor = ledger.accumulator.root();
            let bind = compute_tx_binding(1, cur_anchor, val, 0, 0, &[], &[note.commitment_hash]);
            let excess = prove_blinding_excess(&mut rng, blind, &bind);
            let tx = VeyTx::Mixed {
                anchor_root: cur_anchor,
                transparent_in_motes: val,
                transparent_out_motes: 0,
                shielded_inputs: vec![],
                shielded_outputs: vec![note.clone()],
                fee_motes: 0,
                excess_proof: excess,
            };
            if i == 17 {
                alice_vylt_note = Some(note);
                alice_vylt_blind = blind;
            }
            ledger.apply_tx(&tx).unwrap();
            seed_txs.push(tx);
        }
    }
    let _ = seed_txs;

    // Snapshot + batch-MSM reload check across all 64 RangeProof64 outputs.
    let reloaded = LedgerState::from_snapshot(ledger.to_snapshot())
        .expect("from_snapshot batch MSM must verify 64 outputs");
    assert_eq!(reloaded.committed_outputs.len(), 64);

    // Corrupt one output RangeProof inside snapshot and confirm from_snapshot rejects.
    let mut corrupt_snap = ledger.to_snapshot();
    corrupt_snap.committed_outputs[51].output.range_proof.tau_x[0] ^= 1;
    assert_eq!(
        LedgerState::from_snapshot(corrupt_snap).unwrap_err(),
        LedgerError::InvalidRangeProof
    );

    let anchor = ledger.accumulator.root();
    let fee = 10_000u64;
    let in_vylt = alice_vylt_note.unwrap();
    let in_btc = alice_btc_note.unwrap();
    let (sk_vylt, _) = alice.recover_output(&in_vylt.stealth).unwrap();
    let (sk_btc, _) = alice.recover_output(&in_btc.stealth).unwrap();

    let ring_indices: Vec<u64> = (0..64u64).collect();
    let ring: Vec<RingMember> = ring_indices
        .iter()
        .map(|&idx| {
            let o = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: o.stealth.output_pubkey,
                value_commit: o.value_commit,
            }
        })
        .collect();

    // Build 1-in-2-out RingShielded native transfer.
    let (out_recv_s, out_recv_sh) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let out_recv_b = random_scalar(&mut rng);
    let send_amt = 15 * MOTES_PER_VYLT;
    let (out_recv_c, out_recv_r) = RangeProof64::prove(&mut rng, send_amt, out_recv_b);
    let out_recv = ShieldedOutput::new(
        out_recv_s,
        out_recv_c,
        out_recv_r,
        encrypt_note_memo(out_recv_sh, &out_recv_s, send_amt, out_recv_b, "ring-pay"),
    );

    let chg_amt = 20 * MOTES_PER_VYLT - send_amt - fee;
    let (out_chg_s, out_chg_sh) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 1).unwrap();
    let out_chg_b = random_scalar(&mut rng);
    let (out_chg_c, out_chg_r) = RangeProof64::prove(&mut rng, chg_amt, out_chg_b);
    let out_chg = ShieldedOutput::new(
        out_chg_s,
        out_chg_c,
        out_chg_r,
        encrypt_note_memo(out_chg_sh, &out_chg_s, chg_amt, out_chg_b, "ring-chg"),
    );

    let pseudo_b_vylt = random_scalar(&mut rng);
    let out_cms = [out_recv.commitment_hash, out_chg.commitment_hash];
    let mut dummy_ring_spend = RingSpend {
        ring_indices: ring_indices.clone(),
        nullifier: derive_key_image_nullifier(sk_vylt, &in_vylt.commitment_hash),
        pseudo_commit: ValueCommitment::commit(20 * MOTES_PER_VYLT, pseudo_b_vylt),
        proof: RingSpendProof {
            m: 6,
            a_commit: [0; 32],
            b_commit: [0; 32],
            c_commit: [0; 32],
            d_commit: [0; 32],
            x_commits: vec![[0; 32]; 6],
            y_commits: vec![[0; 32]; 6],
            z_commits: vec![[0; 32]; 6],
            f_scalars: vec![[0; 32]; 6],
            z1: [0; 32],
            z2: [0; 32],
            z_a: [0; 32],
            z_b: [0; 32],
        },
    };
    let binding = compute_ring_tx_binding(anchor, fee, &[dummy_ring_spend.clone()], &out_cms);
    let (ki_vylt, pc_vylt, ring_proof) = RingSpendProof::prove(
        &mut rng,
        &ring,
        17,
        sk_vylt,
        alice_vylt_blind,
        pseudo_b_vylt,
        &binding,
    )
    .unwrap();
    dummy_ring_spend.nullifier = ki_vylt;
    dummy_ring_spend.pseudo_commit = pc_vylt;
    dummy_ring_spend.proof = ring_proof;

    let excess_proof =
        prove_blinding_excess(&mut rng, (out_recv_b + out_chg_b) - pseudo_b_vylt, &binding);
    let ring_tx = VeyTx::RingShielded {
        anchor_root: anchor,
        inputs: vec![dummy_ring_spend.clone()],
        outputs: vec![out_recv, out_chg],
        fee_motes: fee,
        excess_proof,
    };

    // Check compact binary roundtrip + size expectations (< 3,500 B for 1-of-64 1-in-2-out).
    let encoded = ring_tx.encode_binary();
    assert!(
        encoded.len() < 3_500,
        "1-of-64 1-in-2-out RingShielded encoded size {} exceeds 3,500 B",
        encoded.len()
    );
    assert_eq!(VeyTx::decode_binary(&encoded).unwrap(), ring_tx);
    assert!(VeyTx::decode_binary(&encoded[..encoded.len() - 1]).is_err());

    // Reject unsorted/duplicate ring indices before state mutation.
    let mut dup_tx = ring_tx.clone();
    if let VeyTx::RingShielded { inputs, .. } = &mut dup_tx {
        inputs[0].ring_indices[1] = inputs[0].ring_indices[0];
    }
    assert_eq!(
        ledger.apply_tx(&dup_tx),
        Err(LedgerError::InvalidMembershipProof)
    );

    // Apply valid RingShielded tx via parallel verified path too.
    let vtx = VerifiedCryptoTx::verify(ring_tx.clone()).unwrap();
    let mut ledger_clone = ledger.clone();
    ledger_clone.apply_verified_tx(&vtx).unwrap();
    ledger.apply_tx(&ring_tx).unwrap();
    assert_eq!(ledger.accumulator.root(), ledger_clone.accumulator.root());

    // Cross-mode double spend #1: spending the already RingShielded note via VeyTx::Shielded must fail.
    let mem_vylt = ledger.accumulator.prove(17).unwrap();
    let (out_ds, sh_ds) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b_ds = random_scalar(&mut rng);
    let (c_ds, r_ds) = RangeProof64::prove(&mut rng, 20 * MOTES_PER_VYLT - fee, b_ds);
    let n_ds = ShieldedOutput::new(
        out_ds,
        c_ds,
        r_ds,
        encrypt_note_memo(sh_ds, &out_ds, 20 * MOTES_PER_VYLT - fee, b_ds, "ds"),
    );
    let nf_legacy = derive_key_image_nullifier(sk_vylt, &in_vylt.commitment_hash);
    let bind_ds = compute_tx_binding(
        0,
        anchor,
        0,
        0,
        fee,
        &[(in_vylt.commitment_hash, nf_legacy)],
        &[n_ds.commitment_hash],
    );
    let (_, auth_ds) = prove_spend_auth(&mut rng, sk_vylt, &in_vylt.commitment_hash, &bind_ds);
    let ds_shielded_tx = VeyTx::Shielded {
        anchor_root: anchor,
        inputs: vec![ShieldedSpend {
            asset_id: in_vylt.asset_id,
            stealth: in_vylt.stealth,
            value_commit: in_vylt.value_commit,
            memo_digest: in_vylt.memo.digest(),
            nullifier: nf_legacy,
            membership_proof: mem_vylt,
            spend_auth: auth_ds,
        }],
        outputs: vec![n_ds],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b_ds - alice_vylt_blind, &bind_ds),
    };
    assert_eq!(
        ledger.apply_tx(&ds_shielded_tx),
        Err(LedgerError::DuplicateNullifier)
    );

    // Cross-mode double spend #2: spend BTC note via VeyTx::Shielded, then reject RingShielded replay.
    let (btc_out_s, btc_out_sh) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let btc_out_b = random_scalar(&mut rng);
    let (btc_out_c, btc_out_r) = RangeProof64::prove_asset(&mut rng, btc, 500_000, btc_out_b);
    let btc_out = ShieldedOutput::new_asset(
        btc,
        btc_out_s,
        btc_out_c,
        btc_out_r,
        encrypt_asset_note_memo(btc_out_sh, &btc_out_s, btc, 500_000, btc_out_b, "btc-1"),
    );
    let anchor_after_ring = ledger.accumulator.root();
    let nf_btc = derive_key_image_nullifier(sk_btc, &in_btc.commitment_hash);
    let mem_btc = ledger.accumulator.prove(51).unwrap();
    let bind_btc = compute_tx_binding(
        0,
        anchor_after_ring,
        0,
        0,
        0,
        &[(in_btc.commitment_hash, nf_btc)],
        &[btc_out.commitment_hash],
    );
    let (_, auth_btc) = prove_spend_auth(&mut rng, sk_btc, &in_btc.commitment_hash, &bind_btc);
    let spend_btc_shielded = VeyTx::Shielded {
        anchor_root: anchor_after_ring,
        inputs: vec![ShieldedSpend {
            asset_id: in_btc.asset_id,
            stealth: in_btc.stealth,
            value_commit: in_btc.value_commit,
            memo_digest: in_btc.memo.digest(),
            nullifier: nf_btc,
            membership_proof: mem_btc,
            spend_auth: auth_btc,
        }],
        outputs: vec![btc_out],
        fee_motes: 0,
        excess_proof: prove_blinding_excess(&mut rng, btc_out_b - alice_btc_blind, &bind_btc),
    };
    ledger.apply_tx(&spend_btc_shielded).unwrap();

    let (btc_ds_s, btc_ds_sh) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let btc_ds_b = random_scalar(&mut rng);
    let (btc_ds_c, btc_ds_r) = RangeProof64::prove_asset(&mut rng, btc, 500_000, btc_ds_b);
    let btc_ds_out = ShieldedOutput::new_asset(
        btc,
        btc_ds_s,
        btc_ds_c,
        btc_ds_r,
        encrypt_asset_note_memo(btc_ds_sh, &btc_ds_s, btc, 500_000, btc_ds_b, "btc-ds"),
    );
    let pb_btc = random_scalar(&mut rng);
    let mut btc_ring_spend = RingSpend {
        ring_indices: ring_indices.clone(),
        nullifier: nf_btc,
        pseudo_commit: ValueCommitment::commit_asset(btc, 500_000, pb_btc),
        proof: ring_tx.encode_binary()[..1]
            .first()
            .map(|_| dummy_ring_spend.proof.clone())
            .unwrap(),
    };
    let bind_btc_ring = compute_ring_tx_binding(
        anchor,
        0,
        &[btc_ring_spend.clone()],
        &[btc_ds_out.commitment_hash],
    );
    let (ki2, pc2, p2) = RingSpendProof::prove(
        &mut rng,
        &ring,
        51,
        sk_btc,
        alice_btc_blind,
        pb_btc,
        &bind_btc_ring,
    )
    .unwrap();
    btc_ring_spend.nullifier = ki2;
    btc_ring_spend.pseudo_commit = pc2;
    btc_ring_spend.proof = p2;
    let ds_ring_tx = VeyTx::RingShielded {
        anchor_root: anchor,
        inputs: vec![btc_ring_spend],
        outputs: vec![btc_ds_out],
        fee_motes: 0,
        excess_proof: prove_blinding_excess(&mut rng, btc_ds_b - pb_btc, &bind_btc_ring),
    };
    assert_eq!(
        ledger.apply_tx(&ds_ring_tx),
        Err(LedgerError::DuplicateNullifier)
    );
}

#[test]
fn emission_schedule_matches_decay_and_flat_tail() {
    assert_eq!(
        EpochEmissionSchedule::annual_emission_motes(0),
        4_000_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        EpochEmissionSchedule::annual_emission_motes(1),
        3_000_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        EpochEmissionSchedule::annual_emission_motes(2),
        2_250_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        EpochEmissionSchedule::annual_emission_motes(3),
        1_500_000 * MOTES_PER_VYLT
    );
    for yr in 4..12 {
        assert_eq!(
            EpochEmissionSchedule::annual_emission_motes(yr),
            1_000_000 * MOTES_PER_VYLT
        );
    }
    assert_eq!(
        EpochEmissionSchedule::epoch_emission_motes(0),
        (4_000_000 * MOTES_PER_VYLT) / EPOCHS_PER_YEAR
    );
    assert_eq!(
        EpochEmissionSchedule::epoch_emission_motes(EPOCHS_PER_YEAR * 4),
        (1_000_000 * MOTES_PER_VYLT) / EPOCHS_PER_YEAR
    );
}

#[test]
fn epoch_rewards_gate_on_liveness_and_prevent_double_settlement() {
    let mut ledger = LedgerState::bootstrap(100_000_000, [1u8; 32]).unwrap();
    let val_a = RistrettoPoint::mul_base(&Scalar::from(11u64))
        .compress()
        .to_bytes();
    let val_b = RistrettoPoint::mul_base(&Scalar::from(22u64))
        .compress()
        .to_bytes();
    let val_c = RistrettoPoint::mul_base(&Scalar::from(33u64))
        .compress()
        .to_bytes();

    // Validator stakes: A = 50k (90% live), B = 50k (80% live -> exact pass), C = 100k (79% live -> forfeit).
    ledger
        .register_stake(0, 100, val_a, [1u8; 32], 50_000 * MOTES_PER_VYLT)
        .unwrap();
    ledger
        .register_stake(0, 100, val_b, [2u8; 32], 50_000 * MOTES_PER_VYLT)
        .unwrap();
    ledger
        .register_stake(0, 100, val_c, [3u8; 32], 100_000 * MOTES_PER_VYLT)
        .unwrap();
    ledger.validator_tips_motes = 2_000;

    let bad_part = [
        ValidatorEpochParticipation {
            burn_commitment: val_a,
            participated_rounds: 90,
        },
        ValidatorEpochParticipation {
            burn_commitment: val_a,
            participated_rounds: 90,
        },
    ];
    assert_eq!(
        ledger.settle_epoch_rewards(0, &bad_part),
        Err(LedgerError::DuplicateParticipationEntry)
    );

    let too_high = [ValidatorEpochParticipation {
        burn_commitment: val_a,
        participated_rounds: 101,
    }];
    assert_eq!(
        ledger.settle_epoch_rewards(0, &too_high),
        Err(LedgerError::InvalidParticipationRounds)
    );

    let participation = [
        ValidatorEpochParticipation {
            burn_commitment: val_a,
            participated_rounds: 90,
        },
        ValidatorEpochParticipation {
            burn_commitment: val_b,
            participated_rounds: 80,
        },
        ValidatorEpochParticipation {
            burn_commitment: val_c,
            participated_rounds: 79,
        },
    ];
    let summary = ledger.settle_epoch_rewards(0, &participation).unwrap();
    assert_eq!(summary.payouts.len(), 2);

    let scheduled = EpochEmissionSchedule::epoch_emission_motes(0);
    // Active total stake = 200k; A and B each hold 25% of total stake -> each gets 25% of scheduled emission.
    let expected_each_emission = (u128::from(scheduled) * u128::from(50_000 * MOTES_PER_VYLT)
        / u128::from(200_000 * MOTES_PER_VYLT)) as u64;
    assert_eq!(summary.payouts[0].emission_motes, expected_each_emission);
    assert_eq!(summary.payouts[1].emission_motes, expected_each_emission);
    assert_eq!(summary.payouts[0].tip_motes, 1_000);
    assert_eq!(summary.payouts[1].tip_motes, 1_000);
    assert_eq!(summary.minted_emission_motes, expected_each_emission * 2);
    assert_eq!(
        summary.forfeited_emission_motes,
        scheduled - summary.minted_emission_motes
    );
    assert_eq!(summary.distributed_tips_motes, 2_000);
    assert_eq!(ledger.validator_tips_motes, 0);
    assert_eq!(
        ledger.total_minted_rewards_motes,
        expected_each_emission * 2
    );
    assert_eq!(
        ledger.validator_rewards_pool_motes,
        expected_each_emission * 2 + 2_000
    );
    assert!(!ledger.validator_rewards_motes.contains_key(&val_c));

    assert_eq!(
        ledger.settle_epoch_rewards(0, &participation),
        Err(LedgerError::EpochAlreadySettled)
    );
}

#[test]
fn eip1559_fee_market_scales_with_congestion_and_splits_tips() {
    let mut fm = FeeMarketState::default();
    assert_eq!(fm.base_fee_motes, DEFAULT_MIN_BASE_FEE_MOTES);
    assert_eq!(fm.split_fee(15_000), (10_000, 5_000));

    // 256 tx (200% of 128 target) rises by exact +12.5% per wave.
    assert_eq!(fm.update_after_block(256), 11_250);
    // Exact target leaves base fee unchanged.
    assert_eq!(fm.update_after_block(128), 11_250);
    // Second full wave rises +12.5% again: 11_250 + 1_406 = 12_656.
    assert_eq!(fm.update_after_block(256), 12_656);
    // 0 tx decays by exact -12.5%: 12_656 - (12_656 / 8) = 11_074.
    assert_eq!(fm.update_after_block(0), 12_656 - (12_656 / 8));
    // Second 0-tx wave decays below 10_000 and clamps at min_base_fee_motes.
    assert_eq!(fm.update_after_block(0), DEFAULT_MIN_BASE_FEE_MOTES);
    assert_eq!(fm.update_after_block(0), DEFAULT_MIN_BASE_FEE_MOTES);

    // Apply tx paying tip above base fee and check base/tip ledger split + underpay check.
    let mut rng = DeterministicRng::from_seed(303);
    let mut ledger = LedgerState::bootstrap(100_000_000, [4u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let (out, shared) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let blind = random_scalar(&mut rng);
    let amt = 50 * MOTES_PER_VYLT;
    let fee = 17_500u64;
    let (cm, rp) = RangeProof64::prove(&mut rng, amt, blind);
    let memo = encrypt_note_memo(shared, &out, amt, blind, "tip-test");
    let note = ShieldedOutput::new(out, cm, rp, memo);
    let anchor = ledger.accumulator.root();

    // Check fee validation rejects underpaid txs.
    let low_bind = compute_tx_binding(
        1,
        anchor,
        amt + 9_999,
        0,
        9_999,
        &[],
        &[note.commitment_hash],
    );
    let low_tx = VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: amt + 9_999,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note.clone()],
        fee_motes: 9_999,
        excess_proof: prove_blinding_excess(&mut rng, blind, &low_bind),
    };
    assert_eq!(
        ledger.validate_tx_fee(&low_tx),
        Err(LedgerError::FeeBelowBaseFee {
            paid_motes: 9_999,
            required_base_fee_motes: DEFAULT_MIN_BASE_FEE_MOTES
        })
    );

    let bind = compute_tx_binding(1, anchor, amt + fee, 0, fee, &[], &[note.commitment_hash]);
    let tx = VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: amt + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
    };
    ledger.validate_tx_fee(&tx).unwrap();
    ledger.apply_tx(&tx).unwrap();
    assert_eq!(ledger.burned_fees_motes, 10_000);
    assert_eq!(ledger.validator_tips_motes, 7_500);
}

#[test]
fn slash_splits_90_percent_burn_and_10_percent_bounty() {
    use veylith_crypto::TrapdoorValidatorKey;

    let mut rng = DeterministicRng::from_seed(404);
    let mut ledger = LedgerState::bootstrap(100_000_000, [5u8; 32]).unwrap();
    let val = TrapdoorValidatorKey::generate(&mut rng);
    let sched = val.prepare_epoch(1, 8).unwrap();
    let stake_motes = 50_000 * MOTES_PER_VYLT;
    ledger
        .register_stake(
            1,
            8,
            val.burn_commitment,
            sched.epoch_slope_root,
            stake_motes,
        )
        .unwrap();

    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let sig1 = val.sign_round_header(&sched, 2, d1).unwrap();
    let sig2 = val.sign_round_header(&sched, 2, d2).unwrap();
    let slash_tx = VeyTx::Slash {
        burn_commitment: val.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(sig1),
        digest_b: d2,
        sig_b: Box::new(sig2),
    };
    ledger.validate_tx_fee(&slash_tx).unwrap();
    ledger.apply_tx(&slash_tx).unwrap();

    assert_eq!(ledger.total_slashed_motes, 50_000 * MOTES_PER_VYLT);
    assert_eq!(ledger.slash_burned_motes, 45_000 * MOTES_PER_VYLT);
    assert_eq!(ledger.slash_bounty_motes, 5_000 * MOTES_PER_VYLT);
}

#[test]
fn restitution_claim_enforces_10_90_linear_vesting_and_full_stakeability() {
    let mut tree = MerkleAccumulator::default();
    let amt = 10_000 * MOTES_PER_VYLT;
    let leaf = RestitutionVault::victim_claim_leaf(b"0xVictimVest", amt);
    tree.append(leaf);

    let mut ledger = LedgerState::bootstrap(100_000_000, tree.root()).unwrap();
    let proof = tree.prove(0).unwrap();
    ledger
        .restitution
        .record_claim(10, b"0xVictimVest", amt, &proof)
        .unwrap();

    let vc = ledger.restitution.vesting_claim(&leaf).unwrap();
    assert_eq!(vc.immediate_liquid_motes, 1_000 * MOTES_PER_VYLT);
    assert_eq!(vc.vesting_motes, 9_000 * MOTES_PER_VYLT);
    assert_eq!(vc.stakeable_motes(), amt);
    assert_eq!(vc.unlocked_motes_at(10), 1_000 * MOTES_PER_VYLT);
    assert_eq!(vc.locked_motes_at(10), 9_000 * MOTES_PER_VYLT);
    // Halfway through 540-day vesting window (day 10 + 270 = 280): 10% + 45% = 55%.
    assert_eq!(vc.unlocked_motes_at(280), 5_500 * MOTES_PER_VYLT);
    assert_eq!(vc.locked_motes_at(280), 4_500 * MOTES_PER_VYLT);
    // Full unlock at day 10 + 540 = 550.
    assert_eq!(vc.unlocked_motes_at(550), amt);
    assert_eq!(vc.locked_motes_at(550), 0);
    assert_eq!(
        ledger.restitution.total_unlocked_motes_at(280),
        5_500 * MOTES_PER_VYLT
    );
}

#[test]
fn snapshot_roundtrip_and_tamper_checks_monetary_state() {
    let mut tree = MerkleAccumulator::default();
    let claim_amt = 10_000 * MOTES_PER_VYLT;
    tree.append(RestitutionVault::victim_claim_leaf(
        b"0xVictimSnap",
        claim_amt,
    ));
    let mut ledger = LedgerState::bootstrap(100_000_000, tree.root()).unwrap();
    let proof = tree.prove(0).unwrap();
    ledger
        .restitution
        .record_claim(5, b"0xVictimSnap", claim_amt, &proof)
        .unwrap();

    let val = RistrettoPoint::mul_base(&Scalar::from(77u64))
        .compress()
        .to_bytes();
    ledger
        .register_stake(0, 10, val, [9u8; 32], 50_000 * MOTES_PER_VYLT)
        .unwrap();
    ledger.fee_market.update_after_block(256);
    ledger.validator_tips_motes = 500;
    ledger
        .settle_epoch_rewards(
            0,
            &[ValidatorEpochParticipation {
                burn_commitment: val,
                participated_rounds: 10,
            }],
        )
        .unwrap();

    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap.clone()).expect("valid monetary snapshot");
    assert_eq!(restored.fee_market, ledger.fee_market);
    assert_eq!(
        restored.total_minted_rewards_motes,
        ledger.total_minted_rewards_motes
    );
    assert_eq!(
        restored.validator_rewards_pool_motes,
        ledger.validator_rewards_pool_motes
    );

    let mut bad_slash = snap.clone();
    bad_slash.slash_burned_motes = 1;
    assert!(matches!(
        LedgerState::from_snapshot(bad_slash),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    let mut bad_rewards = snap.clone();
    bad_rewards.validator_rewards_pool_motes += 1;
    assert!(matches!(
        LedgerState::from_snapshot(bad_rewards),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    let mut bad_fee = snap;
    bad_fee.fee_market.base_fee_motes = 1;
    assert!(matches!(
        LedgerState::from_snapshot(bad_fee),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn transparent_exchange_unshield_transfer_and_reshield_enforce_nonces_sigs_and_conservation() {
    use veylith_crypto::TransparentKeypair;

    let mut rng = DeterministicRng::from_seed(2026);
    let (mut ledger, _, bob, _, _, priv_tx) = build_valid_shield_and_spend(&mut rng);
    ledger.apply_tx(&priv_tx).unwrap();

    // Bob now holds note #1 (1_000 VYLT - fee = 999_999_990_000 motes).
    let bob_indexed = &ledger.committed_outputs[1];
    let (bob_spend_sk, shared_b) = bob.recover_output(&bob_indexed.output.stealth).unwrap();
    let plain_b = decrypt_note_memo(
        shared_b,
        &bob_indexed.output.stealth,
        &bob_indexed.output.memo,
    )
    .unwrap();
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;

    let bob_t = TransparentKeypair::derive_from_spend_key(&bob.spend_sk);
    let exchange_hot = TransparentKeypair::generate(&mut rng);
    let unshield_amt = 600 * MOTES_PER_VYLT;
    let change_amt = plain_b.value_motes - unshield_amt - fee;

    // 1. Bob unshields 600 VYLT to his vylt_t... address with deposit tag 99123, keeping shielded change.
    let (chg_st, chg_sh) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let chg_blind = random_scalar(&mut rng);
    let (chg_cm, chg_rp) = RangeProof64::prove(&mut rng, change_amt, chg_blind);
    let chg_out = ShieldedOutput::new(
        chg_st,
        chg_cm,
        chg_rp,
        encrypt_note_memo(chg_sh, &chg_st, change_amt, chg_blind, "unshield-chg"),
    );

    let anchor1 = ledger.accumulator.root();
    let ring_indices = vec![0u64, 1u64];
    let ring: Vec<RingMember> = ring_indices
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let pseudo_blind = random_scalar(&mut rng);
    let nf1 = veylith_crypto::derive_key_image(bob_spend_sk);
    let pc_expected = ValueCommitment::commit(plain_b.value_motes, pseudo_blind);
    let t_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: unshield_amt,
        memo_tag: Some(99_123),
    };
    let u_bind = compute_unshield_inputs_binding(
        anchor1,
        &[(ring_indices.as_slice(), nf1, pc_expected)],
        &[chg_out.commitment_hash],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (ki1, pc1, ring_proof1) = RingSpendProof::prove(
        &mut rng,
        &ring,
        1,
        bob_spend_sk,
        plain_b.blinding,
        pseudo_blind,
        &u_bind,
    )
    .expect("valid ring unshield proof");
    let unshield_tx = VeyTx::Unshield {
        anchor_root: anchor1,
        inputs: vec![RingSpend {
            ring_indices,
            nullifier: ki1,
            pseudo_commit: pc1,
            proof: ring_proof1,
        }],
        shielded_change: vec![chg_out],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, chg_blind - pseudo_blind, &u_bind),
    };

    let bin_unshield = unshield_tx.encode_binary();
    assert_eq!(VeyTx::decode_binary(&bin_unshield).unwrap(), unshield_tx);
    ledger.apply_tx(&unshield_tx).expect("unshield must pass");
    assert_eq!(
        ledger.transparent_accounts[&bob_t.public_key()],
        TransparentAccount {
            balance_motes: unshield_amt,
            nonce: 0
        }
    );

    // 2. Transparent transfer from Bob's public address -> Exchange hot wallet with memo_tag.
    let send_t_amt = 250 * MOTES_PER_VYLT;
    let dep_out = TransparentOutput {
        to_pubkey: exchange_hot.public_key(),
        amount_motes: send_t_amt,
        memo_tag: Some(777_888),
    };
    let t_bind = compute_transparent_tx_binding(&bob_t.public_key(), 0, &[dep_out], fee);
    let (tr_r, tr_s) = bob_t.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &t_bind);
    let mut t_tx = VeyTx::Transparent {
        from_pubkey: bob_t.public_key(),
        nonce: 0,
        outputs: vec![dep_out],
        fee_motes: fee,
        sig_r: tr_r,
        sig_s: tr_s,
    };
    assert_eq!(VeyTx::decode_binary(&t_tx.encode_binary()).unwrap(), t_tx);

    // Tampered memo_tag breaks Schnorr signature.
    if let VeyTx::Transparent { outputs, .. } = &mut t_tx {
        outputs[0].memo_tag = Some(777_889);
    }
    assert_eq!(
        ledger.apply_tx(&t_tx),
        Err(LedgerError::InvalidTransparentSignature)
    );
    if let VeyTx::Transparent { outputs, .. } = &mut t_tx {
        outputs[0].memo_tag = Some(777_888);
    }

    ledger.apply_tx(&t_tx).expect("transparent send passes");
    // Replay with nonce 0 must fail.
    assert_eq!(
        ledger.apply_tx(&t_tx),
        Err(LedgerError::InvalidTransparentNonce {
            expected: 1,
            got: 0
        })
    );
    assert_eq!(
        ledger.transparent_accounts[&exchange_hot.public_key()].balance_motes,
        send_t_amt
    );
    assert_eq!(
        ledger.transparent_accounts[&bob_t.public_key()],
        TransparentAccount {
            balance_motes: unshield_amt - send_t_amt - fee,
            nonce: 1
        }
    );

    // 3. Exchange/Bob re-shields remaining 100 VYLT back into a randomized-blinding shielded note.
    let reshield_gross = 100 * MOTES_PER_VYLT;
    let reshield_net = reshield_gross - fee;
    let (rs_st, rs_sh) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let rs_blind = random_scalar(&mut rng);
    let (rs_cm, rs_rp) = RangeProof64::prove(&mut rng, reshield_net, rs_blind);
    let rs_out = ShieldedOutput::new(
        rs_st,
        rs_cm,
        rs_rp,
        encrypt_note_memo(rs_sh, &rs_st, reshield_net, rs_blind, "re-shield"),
    );
    let anchor2 = ledger.accumulator.root();
    let s_bind = compute_shield_tx_binding(
        anchor2,
        &bob_t.public_key(),
        1,
        reshield_gross,
        &[rs_out.commitment_hash],
        fee,
    );
    let (sr, ss) = bob_t.sign(&mut rng, SHIELD_TX_SIG_DOMAIN, &s_bind);
    let shield_tx = VeyTx::Shield {
        anchor_root: anchor2,
        from_pubkey: bob_t.public_key(),
        nonce: 1,
        transparent_in_motes: reshield_gross,
        outputs: vec![rs_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, rs_blind, &s_bind),
        sig_r: sr,
        sig_s: ss,
    };
    assert_eq!(
        VeyTx::decode_binary(&shield_tx.encode_binary()).unwrap(),
        shield_tx
    );
    ledger.apply_tx(&shield_tx).expect("reshield must pass");

    // Snapshot roundtrip & inflation tamper detection across transparent_accounts.
    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap.clone()).unwrap();
    assert_eq!(
        restored.transparent_accounts_total_motes(),
        ledger.transparent_accounts_total_motes()
    );
    let mut tampered = snap;
    tampered.transparent_accounts[0].1.balance_motes = tampered.genesis.total_motes;
    assert!(matches!(
        LedgerState::from_snapshot(tampered),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn sliding_valid_roots_window_evicts_oldest_and_preserves_chronological_order() {
    use veylith_crypto::TransparentKeypair;

    let mut rng = DeterministicRng::from_seed(512_001);
    let (mut ledger, _, bob, _, _, priv_tx) = build_valid_shield_and_spend(&mut rng);
    ledger.apply_tx(&priv_tx).unwrap();

    let fee = DEFAULT_MIN_BASE_FEE_MOTES;
    let bob_indexed = &ledger.committed_outputs[1];
    let (bob_spend_sk, shared_b) = bob.recover_output(&bob_indexed.output.stealth).unwrap();
    let plain_b = decrypt_note_memo(
        shared_b,
        &bob_indexed.output.stealth,
        &bob_indexed.output.memo,
    )
    .unwrap();

    let bob_t = TransparentKeypair::derive_from_spend_key(&bob.spend_sk);
    let unshield_amt = 600 * MOTES_PER_VYLT;
    let change_amt = plain_b.value_motes - unshield_amt - fee;
    let (chg_st, chg_sh) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let chg_blind = random_scalar(&mut rng);
    let (chg_cm, chg_rp) = RangeProof64::prove(&mut rng, change_amt, chg_blind);
    let chg_out = ShieldedOutput::new(
        chg_st,
        chg_cm,
        chg_rp,
        encrypt_note_memo(chg_sh, &chg_st, change_amt, chg_blind, "window-chg"),
    );
    let anchor1 = ledger.accumulator.root();
    let ring_indices = vec![0u64, 1u64];
    let ring: Vec<RingMember> = ring_indices
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let pseudo_blind = random_scalar(&mut rng);
    let nf1 = veylith_crypto::derive_key_image(bob_spend_sk);
    let pc_expected = ValueCommitment::commit(plain_b.value_motes, pseudo_blind);
    let t_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: unshield_amt,
        memo_tag: None,
    };
    let u_bind = compute_unshield_inputs_binding(
        anchor1,
        &[(ring_indices.as_slice(), nf1, pc_expected)],
        &[chg_out.commitment_hash],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (ki1, pc1, ring_proof1) = RingSpendProof::prove(
        &mut rng,
        &ring,
        1,
        bob_spend_sk,
        plain_b.blinding,
        pseudo_blind,
        &u_bind,
    )
    .expect("valid ring unshield proof");
    let unshield_tx = VeyTx::Unshield {
        anchor_root: anchor1,
        inputs: vec![RingSpend {
            ring_indices,
            nullifier: ki1,
            pseudo_commit: pc1,
            proof: ring_proof1,
        }],
        shielded_change: vec![chg_out],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, chg_blind - pseudo_blind, &u_bind),
    };
    ledger.apply_tx(&unshield_tx).unwrap();

    let mut history = ledger.valid_roots_ordered();
    let evicted_anchor = history[3];
    let mut surviving_note: Option<(usize, ShieldedOutput, Scalar, u64, [u8; 32])> = None;

    for nonce in 0..515u64 {
        let amt = 20_000u64;
        let gross = amt + fee;
        let (st, sh) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
        let blind = random_scalar(&mut rng);
        let (cm, rp) = RangeProof64::prove(&mut rng, amt, blind);
        let out = ShieldedOutput::new(
            st,
            cm,
            rp,
            encrypt_note_memo(sh, &st, amt, blind, "window-step"),
        );
        let cur_anchor = ledger.accumulator.root();
        let bind = compute_shield_tx_binding(
            cur_anchor,
            &bob_t.public_key(),
            nonce,
            gross,
            &[out.commitment_hash],
            fee,
        );
        let (sr, ss) = bob_t.sign(&mut rng, SHIELD_TX_SIG_DOMAIN, &bind);
        let shield_tx = VeyTx::Shield {
            anchor_root: cur_anchor,
            from_pubkey: bob_t.public_key(),
            nonce,
            transparent_in_motes: gross,
            outputs: vec![out.clone()],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
            sig_r: sr,
            sig_s: ss,
        };
        ledger.apply_tx(&shield_tx).unwrap();
        let root_after = ledger.accumulator.root();
        history.push(root_after);
        if nonce == 20 {
            let leaf_index = ledger.committed_outputs.len() - 1;
            surviving_note = Some((leaf_index, out, blind, amt, root_after));
        }
    }

    assert_eq!(ledger.valid_roots.len(), MAX_VALID_ROOTS);
    assert_eq!(
        ledger.valid_roots_ordered(),
        history[history.len() - MAX_VALID_ROOTS..].to_vec()
    );
    assert!(!ledger.valid_roots.contains(&evicted_anchor));

    // Spending against an evicted historical anchor must be rejected even if the note is unspent.
    let (ev_st, ev_sh) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let ev_blind = random_scalar(&mut rng);
    let (ev_cm, ev_rp) = RangeProof64::prove(&mut rng, 10_000, ev_blind);
    let ev_out = ShieldedOutput::new(
        ev_st,
        ev_cm,
        ev_rp,
        encrypt_note_memo(ev_sh, &ev_st, 10_000, ev_blind, "evicted"),
    );
    let ev_bind = compute_shield_tx_binding(
        evicted_anchor,
        &bob_t.public_key(),
        515,
        10_000 + fee,
        &[ev_out.commitment_hash],
        fee,
    );
    let (ev_sr, ev_ss) = bob_t.sign(&mut rng, SHIELD_TX_SIG_DOMAIN, &ev_bind);
    let evicted_tx = VeyTx::Shield {
        anchor_root: evicted_anchor,
        from_pubkey: bob_t.public_key(),
        nonce: 515,
        transparent_in_motes: 10_000 + fee,
        outputs: vec![ev_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, ev_blind, &ev_bind),
        sig_r: ev_sr,
        sig_s: ev_ss,
    };
    let evicted_vtx = VerifiedCryptoTx::verify(evicted_tx.clone()).unwrap();
    assert_eq!(
        ledger.check_verified_tx_admissible(&evicted_vtx),
        Err(LedgerError::UnknownAnchorRoot)
    );
    assert_eq!(
        ledger.apply_tx(&evicted_tx),
        Err(LedgerError::UnknownAnchorRoot)
    );

    // A non-latest historical anchor inside the 512-root window remains admissible and spendable.
    let (surv_idx, surv_out, surv_blind, surv_amt, surv_anchor) = surv_note_parts(surviving_note);
    assert!(ledger.valid_roots.contains(&surv_anchor));
    assert_ne!(surv_anchor, ledger.accumulator.root());
    let (surv_sk, _) = bob.recover_output(&surv_out.stealth).unwrap();
    let surv_ring_indices = vec![0u64, surv_idx as u64];
    let surv_ring: Vec<RingMember> = surv_ring_indices
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let surv_pseudo_b = random_scalar(&mut rng);
    let surv_nf = veylith_crypto::derive_key_image(surv_sk);
    let surv_pc_expected = ValueCommitment::commit(surv_amt, surv_pseudo_b);
    let surv_out_amt = surv_amt - fee;
    let surv_t_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: surv_out_amt,
        memo_tag: None,
    };
    let surv_bind = compute_unshield_inputs_binding(
        surv_anchor,
        &[(surv_ring_indices.as_slice(), surv_nf, surv_pc_expected)],
        &[],
        std::slice::from_ref(&surv_t_out),
        fee,
    );
    let (surv_ki, surv_pc, surv_ring_proof) = RingSpendProof::prove(
        &mut rng,
        &surv_ring,
        1,
        surv_sk,
        surv_blind,
        surv_pseudo_b,
        &surv_bind,
    )
    .expect("historical window ring unshield proof");
    let surviving_tx = VeyTx::Unshield {
        anchor_root: surv_anchor,
        inputs: vec![RingSpend {
            ring_indices: surv_ring_indices,
            nullifier: surv_ki,
            pseudo_commit: surv_pc,
            proof: surv_ring_proof,
        }],
        shielded_change: vec![],
        transparent_outputs: vec![surv_t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, -surv_pseudo_b, &surv_bind),
    };
    let surviving_vtx = VerifiedCryptoTx::verify(surviving_tx).unwrap();
    let nf_len_before = ledger.spent_nullifiers.len();
    ledger
        .check_verified_tx_admissible(&surviving_vtx)
        .expect("read-only admissibility check must succeed");
    assert_eq!(ledger.spent_nullifiers.len(), nf_len_before);
    ledger
        .apply_verified_tx(&surviving_vtx)
        .expect("historical window root must remain spendable");
    assert_eq!(
        ledger.check_verified_tx_admissible(&surviving_vtx),
        Err(LedgerError::DuplicateNullifier)
    );

    let restored = LedgerState::from_snapshot(ledger.to_snapshot()).unwrap();
    assert_eq!(restored.valid_roots_ordered(), ledger.valid_roots_ordered());

    let mut oversized = ledger.to_snapshot();
    oversized.valid_roots.push([0xAA; 32]);
    assert!(matches!(
        LedgerState::from_snapshot(oversized),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

fn surv_note_parts(
    opt: Option<(usize, ShieldedOutput, Scalar, u64, [u8; 32])>,
) -> (usize, ShieldedOutput, Scalar, u64, [u8; 32]) {
    opt.expect("surviving note captured")
}

#[test]
fn ring_unshield_enforces_cross_mode_nullifiers_binding_masp_isolation_and_turnstile() {
    use veylith_crypto::{derive_key_image, TransparentKeypair};

    let mut rng = DeterministicRng::from_seed(7711);
    let (mut ledger, _, bob, _, _, priv_tx) = build_valid_shield_and_spend(&mut rng);
    ledger.apply_tx(&priv_tx).unwrap();

    // Seed an extra note so Bob owns note #1 and Alice also has another note #2 for RingShielded test.
    let alice2 = StealthKeypair::generate(&mut rng);
    let (a2_st, a2_sh) =
        derive_stealth_output(&alice2.address(), random_scalar(&mut rng), 0).unwrap();
    let a2_amt = 200 * MOTES_PER_VYLT;
    let a2_b = random_scalar(&mut rng);
    let (a2_cm, a2_rp) = RangeProof64::prove(&mut rng, a2_amt, a2_b);
    let a2_out = ShieldedOutput::new(
        a2_st,
        a2_cm,
        a2_rp,
        encrypt_note_memo(a2_sh, &a2_st, a2_amt, a2_b, "alice2"),
    );
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;
    let a0 = ledger.accumulator.root();
    let b0 = compute_tx_binding(1, a0, a2_amt + fee, 0, fee, &[], &[a2_out.commitment_hash]);
    ledger
        .apply_tx(&VeyTx::Mixed {
            anchor_root: a0,
            transparent_in_motes: a2_amt + fee,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![a2_out.clone()],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, a2_b, &b0),
        })
        .unwrap();

    // Also mint a bridged BTC MASP note at leaf #3 (must never be unshieldable as native VYLT).
    let btc = AssetId::derive(b"bridged:btc");
    let btc_owner = StealthKeypair::generate(&mut rng);
    let (btc_st, btc_sh) =
        derive_stealth_output(&btc_owner.address(), random_scalar(&mut rng), 0).unwrap();
    let btc_amt = 500_000_000u64;
    let btc_b = random_scalar(&mut rng);
    let (btc_cm, btc_rp) = RangeProof64::prove_asset(&mut rng, btc, btc_amt, btc_b);
    let btc_note = ShieldedOutput::new_asset(
        btc,
        btc_st,
        btc_cm,
        btc_rp,
        encrypt_asset_note_memo(btc_sh, &btc_st, btc, btc_amt, btc_b, "btc-masp"),
    );
    let btc_open = prove_asset_pedersen_opening(
        &mut rng,
        btc,
        &btc_note.value_commit,
        btc_amt,
        btc_b,
        &LedgerState::compute_bridge_mint_binding(&btc_note, btc_amt),
    );
    ledger
        .mint_bridged_asset_note(btc_note.clone(), btc_amt, &btc_open)
        .unwrap();

    // 1. Bob constructs a valid hidden-index Unshield spending leaf #1 and verifies tamper rejection.
    let bob_indexed = ledger.committed_outputs[1].clone();
    let (bob_sk, bob_sh) = bob.recover_output(&bob_indexed.output.stealth).unwrap();
    let bob_plain = decrypt_note_memo(
        bob_sh,
        &bob_indexed.output.stealth,
        &bob_indexed.output.memo,
    )
    .unwrap();
    let bob_t = TransparentKeypair::derive_from_spend_key(&bob.spend_sk);
    let unshield_amt = 250 * MOTES_PER_VYLT;
    let chg_amt = bob_plain.value_motes - unshield_amt - fee;
    let (chg_st, chg_sh) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let chg_b = random_scalar(&mut rng);
    let (chg_cm, chg_rp) = RangeProof64::prove(&mut rng, chg_amt, chg_b);
    let chg_out = ShieldedOutput::new(
        chg_st,
        chg_cm,
        chg_rp,
        encrypt_note_memo(chg_sh, &chg_st, chg_amt, chg_b, "chg"),
    );
    let anchor = ledger.accumulator.root();
    let ring_indices = vec![0u64, 1u64];
    let ring: Vec<RingMember> = ring_indices
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let pb = random_scalar(&mut rng);
    let nf = derive_key_image(bob_sk);
    let pc = ValueCommitment::commit(bob_plain.value_motes, pb);
    let t_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: unshield_amt,
        memo_tag: Some(12345),
    };
    let u_bind = compute_unshield_inputs_binding(
        anchor,
        &[(ring_indices.as_slice(), nf, pc)],
        &[chg_out.commitment_hash],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (ki, pc_out, r_proof) =
        RingSpendProof::prove(&mut rng, &ring, 1, bob_sk, bob_plain.blinding, pb, &u_bind).unwrap();
    let valid_unshield = VeyTx::Unshield {
        anchor_root: anchor,
        inputs: vec![RingSpend {
            ring_indices: ring_indices.clone(),
            nullifier: ki,
            pseudo_commit: pc_out,
            proof: r_proof,
        }],
        shielded_change: vec![chg_out],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, chg_b - pb, &u_bind),
    };

    // Tampering memo_tag, to_pubkey, or amount_motes after proving fails.
    for tamper in 0..3u8 {
        let mut tampered = valid_unshield.clone();
        if let VeyTx::Unshield {
            transparent_outputs,
            ..
        } = &mut tampered
        {
            match tamper {
                0 => transparent_outputs[0].memo_tag = Some(99999),
                1 => {
                    transparent_outputs[0].to_pubkey =
                        TransparentKeypair::generate(&mut rng).public_key()
                }
                _ => transparent_outputs[0].amount_motes -= 1,
            }
        }
        assert!(
            ledger.apply_tx(&tampered).is_err(),
            "tamper case {tamper} must fail"
        );
    }

    // Apply valid Unshield, then attempt cross-mode double-spend of note #1 via VeyTx::Shielded -> DuplicateNullifier.
    ledger
        .apply_tx(&valid_unshield)
        .expect("valid ring unshield succeeds");
    let ds_anchor = ledger.accumulator.root();
    let ds_mem = ledger.accumulator.prove(1).unwrap();
    let (ds_st, ds_sh) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let ds_b = random_scalar(&mut rng);
    let ds_amt = bob_plain.value_motes - fee;
    let (ds_cm, ds_rp) = RangeProof64::prove(&mut rng, ds_amt, ds_b);
    let ds_out = ShieldedOutput::new(
        ds_st,
        ds_cm,
        ds_rp,
        encrypt_note_memo(ds_sh, &ds_st, ds_amt, ds_b, "cross-ds"),
    );
    let ds_bind = compute_tx_binding(
        0,
        ds_anchor,
        0,
        0,
        fee,
        &[(bob_indexed.output.commitment_hash, nf)],
        &[ds_out.commitment_hash],
    );
    let (_, ds_auth) = prove_spend_auth(
        &mut rng,
        bob_sk,
        &bob_indexed.output.commitment_hash,
        &ds_bind,
    );
    let ds_tx = VeyTx::Shielded {
        anchor_root: ds_anchor,
        inputs: vec![ShieldedSpend {
            asset_id: bob_indexed.output.asset_id,
            stealth: bob_indexed.output.stealth,
            value_commit: bob_indexed.output.value_commit,
            memo_digest: bob_indexed.output.memo.digest(),
            nullifier: nf,
            membership_proof: ds_mem,
            spend_auth: ds_auth,
        }],
        outputs: vec![ds_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, ds_b - bob_plain.blinding, &ds_bind),
    };
    assert_eq!(
        ledger.apply_tx(&ds_tx),
        Err(LedgerError::DuplicateNullifier)
    );

    // 2. Reverse cross-mode: spend leaf #2 via RingShielded, then try RingSpend Unshield -> DuplicateNullifier.
    let (a2_sk, _) = alice2.recover_output(&a2_out.stealth).unwrap();
    let a2_nf = derive_key_image(a2_sk);
    let a2_ring_idx = vec![0u64, 2u64];
    let a2_ring: Vec<RingMember> = a2_ring_idx
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let a2_pb = random_scalar(&mut rng);
    let a2_pc = ValueCommitment::commit(a2_amt, a2_pb);
    let (r_st, r_sh) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let r_b = random_scalar(&mut rng);
    let r_amt = a2_amt - fee;
    let (r_cm, r_rp) = RangeProof64::prove(&mut rng, r_amt, r_b);
    let r_out = ShieldedOutput::new(
        r_st,
        r_cm,
        r_rp,
        encrypt_note_memo(r_sh, &r_st, r_amt, r_b, "ring"),
    );
    let rs_bind = compute_ring_inputs_binding(
        ds_anchor,
        fee,
        &[(a2_ring_idx.as_slice(), a2_nf, a2_pc)],
        &[r_out.commitment_hash],
    );
    let (_, _, rs_proof) =
        RingSpendProof::prove(&mut rng, &a2_ring, 1, a2_sk, a2_b, a2_pb, &rs_bind).unwrap();
    ledger
        .apply_tx(&VeyTx::RingShielded {
            anchor_root: ds_anchor,
            inputs: vec![RingSpend {
                ring_indices: a2_ring_idx.clone(),
                nullifier: a2_nf,
                pseudo_commit: a2_pc,
                proof: rs_proof,
            }],
            outputs: vec![r_out],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, r_b - a2_pb, &rs_bind),
        })
        .unwrap();

    let a2_u_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: r_amt,
        memo_tag: None,
    };
    let a2_u_pb = random_scalar(&mut rng);
    let a2_u_pc = ValueCommitment::commit(a2_amt, a2_u_pb);
    let a2_u_bind = compute_unshield_inputs_binding(
        ds_anchor,
        &[(a2_ring_idx.as_slice(), a2_nf, a2_u_pc)],
        &[],
        std::slice::from_ref(&a2_u_out),
        fee,
    );
    let (_, _, a2_u_proof) =
        RingSpendProof::prove(&mut rng, &a2_ring, 1, a2_sk, a2_b, a2_u_pb, &a2_u_bind).unwrap();
    assert_eq!(
        ledger.apply_tx(&VeyTx::Unshield {
            anchor_root: ds_anchor,
            inputs: vec![RingSpend {
                ring_indices: a2_ring_idx,
                nullifier: a2_nf,
                pseudo_commit: a2_u_pc,
                proof: a2_u_proof,
            }],
            shielded_change: vec![],
            transparent_outputs: vec![a2_u_out],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, -a2_u_pb, &a2_u_bind),
        }),
        Err(LedgerError::DuplicateNullifier)
    );

    // 3. Attempting to unshield a non-VYLT MASP asset (bridged:btc) into transparent VYLT fails with InvalidBalanceProof.
    let (btc_sk, _) = btc_owner.recover_output(&btc_note.stealth).unwrap();
    let btc_ring_idx = vec![0u64, 3u64];
    let btc_ring: Vec<RingMember> = btc_ring_idx
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let btc_pb = random_scalar(&mut rng);
    let btc_nf = derive_key_image(btc_sk);
    let btc_pc = ValueCommitment::commit_asset(btc, btc_amt, btc_pb);
    let btc_t_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: btc_amt - fee,
        memo_tag: None,
    };
    let btc_anchor = ledger.accumulator.root();
    let btc_bind = compute_unshield_inputs_binding(
        btc_anchor,
        &[(btc_ring_idx.as_slice(), btc_nf, btc_pc)],
        &[],
        std::slice::from_ref(&btc_t_out),
        fee,
    );
    let (_, _, btc_proof) =
        RingSpendProof::prove(&mut rng, &btc_ring, 1, btc_sk, btc_b, btc_pb, &btc_bind).unwrap();
    let btc_unshield = VeyTx::Unshield {
        anchor_root: btc_anchor,
        inputs: vec![RingSpend {
            ring_indices: btc_ring_idx,
            nullifier: btc_nf,
            pseudo_commit: btc_pc,
            proof: btc_proof,
        }],
        shielded_change: vec![],
        transparent_outputs: vec![btc_t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, -btc_pb, &btc_bind),
    };
    assert_eq!(
        ledger.apply_tx(&btc_unshield),
        Err(LedgerError::InvalidBalanceProof)
    );

    // 4. Turnstile circuit-breaker rejects Unshield exceeding shielded_pool_motes with ShieldedPoolUnderflow.
    let mut low_pool = ledger.clone();
    low_pool.shielded_pool_motes = fee;
    let (a2_u2_pb, a2_u2_nf) = (
        random_scalar(&mut rng),
        derive_key_image(random_scalar(&mut rng)),
    );
    let a2_u2_pc = ValueCommitment::commit(100, a2_u2_pb);
    let over_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: 100,
        memo_tag: None,
    };
    let over_bind = compute_unshield_inputs_binding(
        btc_anchor,
        &[([0u64, 1u64].as_slice(), a2_u2_nf, a2_u2_pc)],
        &[],
        std::slice::from_ref(&over_out),
        fee,
    );
    let (_, _, dummy_rp) =
        RingSpendProof::prove(&mut rng, &btc_ring, 1, btc_sk, btc_b, a2_u2_pb, &over_bind).unwrap();
    let over_tx = VeyTx::Unshield {
        anchor_root: btc_anchor,
        inputs: vec![RingSpend {
            ring_indices: vec![0, 1],
            nullifier: a2_u2_nf,
            pseudo_commit: a2_u2_pc,
            proof: dummy_rp,
        }],
        shielded_change: vec![],
        transparent_outputs: vec![over_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, -a2_u2_pb, &over_bind),
    };
    assert_eq!(
        low_pool.apply_tx(&over_tx),
        Err(LedgerError::ShieldedPoolUnderflow)
    );
}

#[test]
fn veil_stake_bond_delegation_cap_and_unbonding_delay() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9_001);
    let mut ledger = LedgerState::bootstrap(100_000_000, [1u8; 32]).unwrap();
    let ops = TransparentKeypair::generate(&mut rng);
    let val = TransparentKeypair::generate(&mut rng);
    let del1 = TransparentKeypair::generate(&mut rng);
    let del2 = TransparentKeypair::generate(&mut rng);
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;

    ledger
        .assign_ops_gas_float_to_account(ops.public_key())
        .unwrap();
    let fund_outs = vec![
        TransparentOutput {
            to_pubkey: val.public_key(),
            amount_motes: 20_000 * MOTES_PER_VYLT,
            memo_tag: None,
        },
        TransparentOutput {
            to_pubkey: del1.public_key(),
            amount_motes: 60_000 * MOTES_PER_VYLT,
            memo_tag: None,
        },
        TransparentOutput {
            to_pubkey: del2.public_key(),
            amount_motes: 60_000 * MOTES_PER_VYLT,
            memo_tag: None,
        },
    ];
    let bind = compute_transparent_tx_binding(&ops.public_key(), 0, &fund_outs, fee);
    let (sr, ss) = ops.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &bind);
    ledger
        .apply_tx(&VeyTx::Transparent {
            from_pubkey: ops.public_key(),
            nonce: 0,
            outputs: fund_outs,
            fee_motes: fee,
            sig_r: sr,
            sig_s: ss,
        })
        .unwrap();

    // Self-bond below MIN_VALIDATOR_SELF_BOND_VYLT is rejected.
    assert_eq!(
        ledger.register_validator_bond(
            val.public_key(),
            trap.burn_commitment,
            (MIN_VALIDATOR_SELF_BOND_VYLT - 1) * MOTES_PER_VYLT
        ),
        Err(LedgerError::InsufficientValidatorSelfBond)
    );
    assert_eq!(
        ledger.register_validator_bond(
            [0u8; 32],
            trap.burn_commitment,
            MIN_VALIDATOR_SELF_BOND_MOTES
        ),
        Err(LedgerError::InvalidTransparentAddress)
    );
    assert_eq!(
        ledger.register_validator_bond(val.public_key(), [0u8; 32], MIN_VALIDATOR_SELF_BOND_MOTES),
        Err(LedgerError::InvalidBurnCommitment)
    );

    let self_bond = MIN_VALIDATOR_SELF_BOND_VYLT * MOTES_PER_VYLT;
    ledger
        .register_validator_bond(val.public_key(), trap.burn_commitment, self_bond)
        .unwrap();
    assert_eq!(
        ledger.transparent_accounts[&val.public_key()].balance_motes,
        10_000 * MOTES_PER_VYLT
    );

    // Delegation up to exactly 10x self-bond succeeds; 1 mote above fails without mutating balances.
    let cap = self_bond * MAX_DELEGATION_MULTIPLE;
    assert_eq!(cap, 100_000 * MOTES_PER_VYLT);
    ledger
        .delegate_to_validator(del1.public_key(), val.public_key(), 60_000 * MOTES_PER_VYLT)
        .unwrap();
    ledger
        .delegate_to_validator(del2.public_key(), val.public_key(), 40_000 * MOTES_PER_VYLT)
        .unwrap();
    assert_eq!(
        ledger.validator_bonds[&val.public_key()].delegated_motes,
        cap
    );
    assert_eq!(
        ledger.delegate_to_validator(del2.public_key(), val.public_key(), 1),
        Err(LedgerError::DelegationCapExceeded)
    );
    assert_eq!(
        ledger.transparent_accounts[&del2.public_key()].balance_motes,
        20_000 * MOTES_PER_VYLT
    );

    // Request unbond at epoch 10 -> locked until epoch 24 (UNBONDING_EPOCHS = 14).
    let unlock_epoch = ledger
        .request_validator_unbond(val.public_key(), 10)
        .unwrap();
    assert_eq!(unlock_epoch, 10 + UNBONDING_EPOCHS);
    assert_eq!(
        ledger.delegate_to_validator(del2.public_key(), val.public_key(), 10),
        Err(LedgerError::ValidatorUnbonding)
    );
    assert_eq!(
        ledger.finalize_validator_unbond(val.public_key(), 23),
        Err(LedgerError::UnbondingPeriodNotElapsed {
            unlock_epoch: 24,
            current_epoch: 23,
        })
    );

    let outcome = ledger
        .finalize_validator_unbond(val.public_key(), 24)
        .unwrap();
    assert_eq!(outcome.self_bond_returned_motes, self_bond);
    assert_eq!(outcome.delegated_returned_motes, cap);
    assert_eq!(
        ledger.transparent_accounts[&val.public_key()].balance_motes,
        20_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        ledger.transparent_accounts[&del1.public_key()].balance_motes,
        60_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        ledger.transparent_accounts[&del2.public_key()].balance_motes,
        60_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        ledger.finalize_validator_unbond(val.public_key(), 24),
        Err(LedgerError::UnknownValidatorBond)
    );

    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap).unwrap();
    assert!(restored.validator_bonds.is_empty());
}

#[test]
fn veil_stake_slashed_bond_blocks_unbond_and_splits_90_10() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9_002);
    let mut ledger = LedgerState::bootstrap(100_000_000, [2u8; 32]).unwrap();
    let ops = TransparentKeypair::generate(&mut rng);
    let val = TransparentKeypair::generate(&mut rng);
    let del = TransparentKeypair::generate(&mut rng);
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;

    ledger
        .assign_ops_gas_float_to_account(ops.public_key())
        .unwrap();
    let outs = vec![
        TransparentOutput {
            to_pubkey: val.public_key(),
            amount_motes: 20_000 * MOTES_PER_VYLT,
            memo_tag: None,
        },
        TransparentOutput {
            to_pubkey: del.public_key(),
            amount_motes: 40_000 * MOTES_PER_VYLT,
            memo_tag: None,
        },
    ];
    let bind = compute_transparent_tx_binding(&ops.public_key(), 0, &outs, fee);
    let (sr, ss) = ops.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &bind);
    ledger
        .apply_tx(&VeyTx::Transparent {
            from_pubkey: ops.public_key(),
            nonce: 0,
            outputs: outs,
            fee_motes: fee,
            sig_r: sr,
            sig_s: ss,
        })
        .unwrap();

    ledger
        .register_validator_bond(
            val.public_key(),
            trap.burn_commitment,
            20_000 * MOTES_PER_VYLT,
        )
        .unwrap();
    ledger
        .delegate_to_validator(del.public_key(), val.public_key(), 40_000 * MOTES_PER_VYLT)
        .unwrap();
    let sched = trap.prepare_epoch(1, 8).unwrap();
    ledger
        .register_validator_epoch_stake(1, 8, &val.public_key(), sched.epoch_slope_root)
        .unwrap();

    // Unbond initiated at epoch 1 (unlocks epoch 15), but equivocation evidence arrives in epoch 1.
    let unlock = ledger
        .request_validator_unbond(val.public_key(), 1)
        .unwrap();
    assert_eq!(unlock, 15);

    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let sig1 = trap.sign_round_header(&sched, 0, d1).unwrap();
    let sig2 = trap.sign_round_header(&sched, 0, d2).unwrap();
    let slash_tx = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(sig1),
        digest_b: d2,
        sig_b: Box::new(sig2),
    };
    ledger.apply_tx(&slash_tx).unwrap();

    assert_eq!(ledger.total_slashed_motes, 60_000 * MOTES_PER_VYLT);
    assert_eq!(ledger.slash_burned_motes, 54_000 * MOTES_PER_VYLT);
    assert_eq!(ledger.slash_bounty_motes, 6_000 * MOTES_PER_VYLT);
    assert_eq!(
        ledger.finalize_validator_unbond(val.public_key(), 100),
        Err(LedgerError::StakeAlreadySlashed)
    );
    assert_eq!(
        ledger.apply_tx(&slash_tx),
        Err(LedgerError::StakeAlreadySlashed)
    );

    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap.clone()).unwrap();
    assert!(restored.validator_bonds[&val.public_key()].slashed);

    let mut tampered = snap;
    tampered.validator_bonds[0].slashed = false;
    assert!(matches!(
        LedgerState::from_snapshot(tampered),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn ecosystem_grant_bond_zero_inflation_liveness_vesting_and_slashing() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9_003);
    let mut ledger = LedgerState::bootstrap(100_000_000, [3u8; 32]).unwrap();
    assert_eq!(
        ledger.ecosystem_infra_remaining_motes,
        ledger.genesis.ecosystem_infra_motes
    );
    assert_eq!(
        ledger.ecosystem_infra_remaining_motes,
        4_000_000 * MOTES_PER_VYLT
    );

    let val_a = TransparentKeypair::generate(&mut rng);
    let val_b = TransparentKeypair::generate(&mut rng);
    let trap_a = TrapdoorValidatorKey::generate(&mut rng);
    let trap_b = TrapdoorValidatorKey::generate(&mut rng);

    // Granting more than ecosystem_infra_remaining_motes fails with ExceedsEcosystemInfraVault.
    assert_eq!(
        ledger.grant_ecosystem_validator_bond(
            val_a.public_key(),
            trap_a.burn_commitment,
            4_000_000 * MOTES_PER_VYLT + 1
        ),
        Err(LedgerError::ExceedsEcosystemInfraVault)
    );

    // Grant 18,000 VYLT to A and 10,000 VYLT to B strictly from ecosystem_infra_remaining_motes (zero inflation).
    let grant_a = 18_000 * MOTES_PER_VYLT;
    let grant_b = 10_000 * MOTES_PER_VYLT;
    ledger
        .grant_ecosystem_validator_bond(val_a.public_key(), trap_a.burn_commitment, grant_a)
        .unwrap();
    ledger
        .grant_ecosystem_validator_bond(val_b.public_key(), trap_b.burn_commitment, grant_b)
        .unwrap();
    assert_eq!(ledger.total_minted_rewards_motes, 0);
    assert_eq!(
        ledger.ecosystem_infra_remaining_motes,
        4_000_000 * MOTES_PER_VYLT - grant_a - grant_b
    );

    // Epoch 0: A has 79% liveness (< 80%) -> zero vesting progress; B has 80% -> 1 live epoch vested.
    ledger
        .register_validator_epoch_stake(0, 100, &val_a.public_key(), [0x11; 32])
        .unwrap();
    ledger
        .register_validator_epoch_stake(0, 100, &val_b.public_key(), [0x22; 32])
        .unwrap();
    ledger
        .settle_epoch_rewards(
            0,
            &[
                ValidatorEpochParticipation {
                    burn_commitment: trap_a.burn_commitment,
                    participated_rounds: 79,
                },
                ValidatorEpochParticipation {
                    burn_commitment: trap_b.burn_commitment,
                    participated_rounds: 80,
                },
            ],
        )
        .unwrap();
    assert_eq!(
        ledger.validator_bonds[&val_a.public_key()].vested_ecosystem_motes,
        0
    );
    assert_eq!(
        ledger.validator_bonds[&val_a.public_key()].ecosystem_live_epochs,
        0
    );
    assert_eq!(
        ledger.validator_bonds[&val_b.public_key()].ecosystem_live_epochs,
        1
    );

    // Epochs 1..=10: A sustains >= 80% liveness for 10 epochs -> vests 10/180 of 18,000 = 1,000 VYLT.
    for ep in 1..=10u64 {
        ledger
            .register_validator_epoch_stake(ep, 100, &val_a.public_key(), [0x11; 32])
            .unwrap();
        ledger
            .settle_epoch_rewards(
                ep,
                &[ValidatorEpochParticipation {
                    burn_commitment: trap_a.burn_commitment,
                    participated_rounds: 85,
                }],
            )
            .unwrap();
    }
    assert_eq!(
        ledger.validator_bonds[&val_a.public_key()].ecosystem_live_epochs,
        10
    );
    assert_eq!(
        ledger.validator_bonds[&val_a.public_key()].vested_ecosystem_motes,
        1_000 * MOTES_PER_VYLT
    );

    // A unbonds after vesting: receives only vested 1,000 VYLT; unvested 17,000 VYLT returns to ecosystem vault.
    let unlock_a = ledger
        .request_validator_unbond(val_a.public_key(), 11)
        .unwrap();
    let out_a = ledger
        .finalize_validator_unbond(val_a.public_key(), unlock_a)
        .unwrap();
    assert_eq!(out_a.self_bond_returned_motes, 0);
    assert_eq!(
        out_a.vested_ecosystem_released_motes,
        1_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        out_a.unvested_ecosystem_returned_motes,
        17_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        ledger.transparent_accounts[&val_a.public_key()].balance_motes,
        1_000 * MOTES_PER_VYLT
    );
    assert_eq!(
        ledger.ecosystem_infra_remaining_motes,
        4_000_000 * MOTES_PER_VYLT - grant_b - 1_000 * MOTES_PER_VYLT
    );

    // B is slashed directly: 90% burned, 10% bounty; slashed grant never returns to ecosystem_infra_remaining_motes.
    let eco_before_slash = ledger.ecosystem_infra_remaining_motes;
    let slashed_b = ledger.slash_validator_bond(&val_b.public_key()).unwrap();
    assert_eq!(slashed_b, grant_b);
    assert_eq!(ledger.slash_burned_motes, 9_000 * MOTES_PER_VYLT);
    assert_eq!(ledger.slash_bounty_motes, 1_000 * MOTES_PER_VYLT);
    assert_eq!(ledger.ecosystem_infra_remaining_motes, eco_before_slash);
    assert_eq!(
        ledger.finalize_validator_unbond(val_b.public_key(), 100),
        Err(LedgerError::StakeAlreadySlashed)
    );

    // Snapshot roundtrip & ecosystem inflation tamper check.
    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap.clone()).unwrap();
    assert_eq!(
        restored.ecosystem_infra_remaining_motes,
        ledger.ecosystem_infra_remaining_motes
    );

    let mut inflated_eco = snap.clone();
    inflated_eco.ecosystem_infra_remaining_motes += 1;
    assert!(matches!(
        LedgerState::from_snapshot(inflated_eco),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    let mut bad_delegation = snap;
    bad_delegation.validator_bonds[0].delegated_motes = (grant_b * MAX_DELEGATION_MULTIPLE) + 1;
    assert!(matches!(
        LedgerState::from_snapshot(bad_delegation),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn tx_crypto_suite_validation_and_versioned_codec() {
    let mut rng = DeterministicRng::from_seed(9_004);
    let (_, _, _, _, _, priv_tx) = build_valid_shield_and_spend(&mut rng);

    assert_eq!(priv_tx.tx_suite_version(), TX_CRYPTO_SUITE_V1);
    assert!(priv_tx.validate_suite().is_ok());
    assert!(validate_tx_suite(TX_CRYPTO_SUITE_V1).is_ok());
    assert!(validate_tx_suite(TX_CRYPTO_SUITE_V2_PQ).is_ok());
    assert_eq!(
        validate_tx_suite(0x03),
        Err(LedgerError::UnsupportedCryptoSuite(0x03))
    );

    let versioned = priv_tx.encode_versioned_binary();
    assert_eq!(versioned[0], TX_CRYPTO_SUITE_V1);
    assert_eq!(VeyTx::decode_versioned_binary(&versioned).unwrap(), priv_tx);

    let mut bad_suite = versioned;
    bad_suite[0] = 0x7F;
    assert_eq!(
        VeyTx::decode_versioned_binary(&bad_suite),
        Err(LedgerError::UnsupportedCryptoSuite(0x7F))
    );
}

#[test]
fn pool_freeze_and_pq_recovery_bounds() {
    use veylith_crypto::{derive_key_image, TransparentKeypair};

    let mut rng = DeterministicRng::from_seed(9_005);
    let (mut ledger, _, bob, _, _, priv_tx) = build_valid_shield_and_spend(&mut rng);
    ledger.apply_tx(&priv_tx).unwrap();

    // Seed an extra decoy note so RingShielded / Unshield transactions can be built.
    let decoy = StealthKeypair::generate(&mut rng);
    let (d_st, d_sh) = derive_stealth_output(&decoy.address(), random_scalar(&mut rng), 0).unwrap();
    let d_blind = random_scalar(&mut rng);
    let d_amt = 100 * MOTES_PER_VYLT;
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;
    let (d_cm, d_rp) = RangeProof64::prove(&mut rng, d_amt, d_blind);
    let d_out = ShieldedOutput::new(
        d_st,
        d_cm,
        d_rp,
        encrypt_note_memo(d_sh, &d_st, d_amt, d_blind, "decoy"),
    );
    let a0 = ledger.accumulator.root();
    let b0 = compute_tx_binding(1, a0, d_amt + fee, 0, fee, &[], &[d_out.commitment_hash]);
    let mixed_tx = VeyTx::Mixed {
        anchor_root: a0,
        transparent_in_motes: d_amt + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![d_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, d_blind, &b0),
    };
    ledger.apply_tx(&mixed_tx).unwrap();

    // Unshield a small amount to `ops` pre-freeze so post-freeze Transparent txs can be tested.
    let ops = TransparentKeypair::generate(&mut rng);
    let alice_t = TransparentKeypair::generate(&mut rng);
    let bob_t = TransparentKeypair::derive_from_spend_key(&bob.spend_sk);
    let (decoy_sk, _) = decoy
        .recover_output(&ledger.committed_outputs[2].output.stealth)
        .unwrap();
    let d_anchor = ledger.accumulator.root();
    let d_ring_indices = vec![1u64, 2u64];
    let d_ring: Vec<RingMember> = d_ring_indices
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let d_pb = random_scalar(&mut rng);
    let d_nf = derive_key_image(decoy_sk);
    let d_pc = ValueCommitment::commit(d_amt, d_pb);
    let (d_chg_st, d_chg_sh) =
        derive_stealth_output(&decoy.address(), random_scalar(&mut rng), 0).unwrap();
    let d_chg_b = random_scalar(&mut rng);
    let d_out_amt = 10 * MOTES_PER_VYLT;
    let d_chg_amt = d_amt - d_out_amt - fee;
    let (d_chg_cm, d_chg_rp) = RangeProof64::prove(&mut rng, d_chg_amt, d_chg_b);
    let d_chg_out = ShieldedOutput::new(
        d_chg_st,
        d_chg_cm,
        d_chg_rp,
        encrypt_note_memo(d_chg_sh, &d_chg_st, d_chg_amt, d_chg_b, "ops-chg"),
    );
    let ops_t_out = TransparentOutput {
        to_pubkey: ops.public_key(),
        amount_motes: d_out_amt,
        memo_tag: None,
    };
    let ops_u_bind = compute_unshield_inputs_binding(
        d_anchor,
        &[(d_ring_indices.as_slice(), d_nf, d_pc)],
        &[d_chg_out.commitment_hash],
        std::slice::from_ref(&ops_t_out),
        fee,
    );
    let (_, _, ops_u_proof) =
        RingSpendProof::prove(&mut rng, &d_ring, 1, decoy_sk, d_blind, d_pb, &ops_u_bind).unwrap();
    ledger
        .apply_tx(&VeyTx::Unshield {
            anchor_root: d_anchor,
            inputs: vec![RingSpend {
                ring_indices: d_ring_indices,
                nullifier: d_nf,
                pseudo_commit: d_pc,
                proof: ops_u_proof,
            }],
            shielded_change: vec![d_chg_out],
            transparent_outputs: vec![ops_t_out],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, d_chg_b - d_pb, &ops_u_bind),
        })
        .unwrap();

    let total_shielded = ledger.shielded_pool_motes;
    // Unspent notes are index 1 (Bob's note) and index 3 (Decoy's unshield change note).
    let bob_indexed = ledger.committed_outputs[1].clone();
    let (bob_sk, bob_sh) = bob.recover_output(&bob_indexed.output.stealth).unwrap();
    let bob_plain = decrypt_note_memo(
        bob_sh,
        &bob_indexed.output.stealth,
        &bob_indexed.output.memo,
    )
    .unwrap();
    let chg_indexed = ledger.committed_outputs[3].clone();
    let (chg_sk, chg_sh) = decoy.recover_output(&chg_indexed.output.stealth).unwrap();
    let chg_plain = decrypt_note_memo(
        chg_sh,
        &chg_indexed.output.stealth,
        &chg_indexed.output.memo,
    )
    .unwrap();
    let alice_seed = [0xAAu8; 32];
    let bob_seed = [0xBBu8; 32];
    let alice_amt = bob_plain.value_motes;
    let bob_amt = chg_plain.value_motes;
    assert_eq!(alice_amt + bob_amt, total_shielded);
    let alice_cm = compute_pq_recovery_commitment(&alice_seed, &alice_t.public_key(), alice_amt);
    let bob_cm = compute_pq_recovery_commitment(&bob_seed, &bob_t.public_key(), bob_amt);

    let reg_anchor = ledger.accumulator.root();
    let alice_proof = PqRecoveryRegistrationProof::prove(
        &mut rng,
        reg_anchor,
        1,
        &bob_indexed.output,
        bob_sk,
        bob_plain.blinding,
        ledger.accumulator.prove(1).unwrap(),
        alice_cm,
        alice_amt,
    );
    let bob_proof = PqRecoveryRegistrationProof::prove(
        &mut rng,
        reg_anchor,
        3,
        &chg_indexed.output,
        chg_sk,
        chg_plain.blinding,
        ledger.accumulator.prove(3).unwrap(),
        bob_cm,
        bob_amt,
    );

    // Pre-freeze: recovery fails; invalid / inflated / wrong-owner / duplicate registrations fail.
    assert_eq!(
        ledger.recover_frozen_shielded_note(&alice_seed, alice_t.public_key(), alice_amt),
        Err(LedgerError::ShieldedPoolNotFrozen)
    );
    assert_eq!(
        ledger.register_pq_recovery_commitment([0u8; 32], alice_amt, &alice_proof),
        Err(LedgerError::InvalidRecoveryCommitment)
    );
    assert_eq!(
        ledger.register_pq_recovery_commitment(alice_cm, 0, &alice_proof),
        Err(LedgerError::ZeroAmount)
    );
    // Inflated amount fails value opening proof!
    let inflated_proof = PqRecoveryRegistrationProof::prove(
        &mut rng,
        reg_anchor,
        1,
        &bob_indexed.output,
        bob_sk,
        bob_plain.blinding,
        ledger.accumulator.prove(1).unwrap(),
        alice_cm,
        alice_amt + 1,
    );
    assert_eq!(
        ledger.register_pq_recovery_commitment(alice_cm, alice_amt + 1, &inflated_proof),
        Err(LedgerError::InvalidBalanceProof)
    );
    // Forged ownership with wrong spend key fails spend authorization!
    let wrong_owner_proof = PqRecoveryRegistrationProof::prove(
        &mut rng,
        reg_anchor,
        1,
        &bob_indexed.output,
        chg_sk,
        bob_plain.blinding,
        ledger.accumulator.prove(1).unwrap(),
        alice_cm,
        alice_amt,
    );
    assert_eq!(
        ledger.register_pq_recovery_commitment(alice_cm, alice_amt, &wrong_owner_proof),
        Err(LedgerError::InvalidSpendAuthorization)
    );

    ledger
        .register_pq_recovery_commitment(alice_cm, alice_amt, &alice_proof)
        .unwrap();
    assert_eq!(
        ledger.register_pq_recovery_commitment(alice_cm, alice_amt, &alice_proof),
        Err(LedgerError::DuplicateRecoveryCommitment)
    );
    ledger
        .register_pq_recovery_commitment(bob_cm, bob_amt, &bob_proof)
        .unwrap();

    // Build pre-freeze RingShielded and Unshield txs over Bob's note (index 1) to test post-freeze rejection.
    let anchor = ledger.accumulator.root();
    let ring_indices = vec![1u64, 2u64];
    let ring: Vec<RingMember> = ring_indices
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let pb = random_scalar(&mut rng);
    let nf = derive_key_image(bob_sk);
    let pc = ValueCommitment::commit(bob_plain.value_motes, pb);
    let (rs_st, rs_sh) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let rs_b = random_scalar(&mut rng);
    let rs_amt = bob_plain.value_motes - fee;
    let (rs_cm, rs_rp) = RangeProof64::prove(&mut rng, rs_amt, rs_b);
    let rs_out = ShieldedOutput::new(
        rs_st,
        rs_cm,
        rs_rp,
        encrypt_note_memo(rs_sh, &rs_st, rs_amt, rs_b, "frozen-ring"),
    );
    let r_bind = compute_ring_inputs_binding(
        anchor,
        fee,
        &[(ring_indices.as_slice(), nf, pc)],
        &[rs_out.commitment_hash],
    );
    let (_, _, r_proof) =
        RingSpendProof::prove(&mut rng, &ring, 0, bob_sk, bob_plain.blinding, pb, &r_bind).unwrap();
    let ring_tx = VeyTx::RingShielded {
        anchor_root: anchor,
        inputs: vec![RingSpend {
            ring_indices: ring_indices.clone(),
            nullifier: nf,
            pseudo_commit: pc,
            proof: r_proof,
        }],
        outputs: vec![rs_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, rs_b - pb, &r_bind),
    };

    let t_out = TransparentOutput {
        to_pubkey: bob_t.public_key(),
        amount_motes: rs_amt,
        memo_tag: None,
    };
    let u_bind = compute_unshield_inputs_binding(
        anchor,
        &[(ring_indices.as_slice(), nf, pc)],
        &[],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (_, _, u_proof) =
        RingSpendProof::prove(&mut rng, &ring, 0, bob_sk, bob_plain.blinding, pb, &u_bind).unwrap();
    let unshield_tx = VeyTx::Unshield {
        anchor_root: anchor,
        inputs: vec![RingSpend {
            ring_indices,
            nullifier: nf,
            pseudo_commit: pc,
            proof: u_proof,
        }],
        shielded_change: vec![],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, -pb, &u_bind),
    };

    let (_, _, _, _, _, fresh_shielded_tx) = build_valid_shield_and_spend(&mut rng);

    // Activate freeze at epoch 5.
    ledger.freeze_shielded_pool(5).unwrap();
    assert!(ledger.pool_freeze.frozen);
    assert_eq!(ledger.pool_freeze.frozen_epoch, Some(5));
    assert_eq!(ledger.pool_freeze.frozen_pool_cap_motes, total_shielded);
    assert_eq!(
        ledger.freeze_shielded_pool(6),
        Err(LedgerError::ShieldedPoolFrozen)
    );
    assert_eq!(
        ledger.register_pq_recovery_commitment([0xCC; 32], 1, &alice_proof),
        Err(LedgerError::ShieldedPoolFrozen)
    );

    // Shielded / RingShielded / Unshield spends fail with ShieldedPoolFrozen.
    assert_eq!(
        ledger.apply_tx(&fresh_shielded_tx),
        Err(LedgerError::ShieldedPoolFrozen)
    );
    assert_eq!(
        ledger.apply_tx(&ring_tx),
        Err(LedgerError::ShieldedPoolFrozen)
    );
    assert_eq!(
        ledger.apply_tx(&unshield_tx),
        Err(LedgerError::ShieldedPoolFrozen)
    );
    let ring_vtx = VerifiedCryptoTx::verify(ring_tx).unwrap();
    assert_eq!(
        ledger.check_verified_tx_admissible(&ring_vtx),
        Err(LedgerError::ShieldedPoolFrozen)
    );

    // Transparent lane remains operational while shielded pool is frozen.
    let t_x_out = TransparentOutput {
        to_pubkey: alice_t.public_key(),
        amount_motes: 1_000,
        memo_tag: Some(42),
    };
    let t_bind = compute_transparent_tx_binding(&ops.public_key(), 0, &[t_x_out], fee);
    let (tr, ts) = ops.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &t_bind);
    ledger
        .apply_tx(&VeyTx::Transparent {
            from_pubkey: ops.public_key(),
            nonce: 0,
            outputs: vec![t_x_out],
            fee_motes: fee,
            sig_r: tr,
            sig_s: ts,
        })
        .unwrap();

    // Wrong preimage, recipient, or amount rejected.
    assert_eq!(
        ledger.recover_frozen_shielded_note(&[0x01; 32], alice_t.public_key(), alice_amt),
        Err(LedgerError::UnknownRecoveryCommitment)
    );
    assert_eq!(
        ledger.recover_frozen_shielded_note(&alice_seed, bob_t.public_key(), alice_amt),
        Err(LedgerError::UnknownRecoveryCommitment)
    );
    assert_eq!(
        ledger.recover_frozen_shielded_note(&alice_seed, alice_t.public_key(), alice_amt - 1),
        Err(LedgerError::UnknownRecoveryCommitment)
    );

    // Valid recovery credits TransparentAccount and decrements both shielded_pool_motes and frozen_pool_cap_motes.
    ledger
        .recover_frozen_shielded_note(&alice_seed, alice_t.public_key(), alice_amt)
        .unwrap();
    assert_eq!(
        ledger.transparent_accounts[&alice_t.public_key()].balance_motes,
        1_000 + alice_amt
    );
    assert_eq!(ledger.shielded_pool_motes, bob_amt);
    assert_eq!(ledger.pool_freeze.frozen_pool_cap_motes, bob_amt);

    // Single-claim enforcement rejects replay.
    assert_eq!(
        ledger.recover_frozen_shielded_note(&alice_seed, alice_t.public_key(), alice_amt),
        Err(LedgerError::RecoveryCommitmentAlreadyClaimed)
    );

    // Snapshot roundtrip preserves PoolFreezeState and rejects tampered frozen_pool_cap_motes.
    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap.clone()).unwrap();
    assert_eq!(restored.pool_freeze, ledger.pool_freeze);

    let mut bad_cap = snap;
    bad_cap.pool_freeze.frozen_pool_cap_motes += 1;
    assert!(matches!(
        LedgerState::from_snapshot(bad_cap),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // Draining beyond remaining frozen_pool_cap_motes fails with ShieldedPoolUnderflow.
    let mut cap_ledger = LedgerState::bootstrap(100_000_000, [8u8; 32]).unwrap();
    let cap_alice = StealthKeypair::generate(&mut rng);
    let cap_bob = StealthKeypair::generate(&mut rng);
    let (ca_st1, ca_sh1) =
        derive_stealth_output(&cap_alice.address(), random_scalar(&mut rng), 0).unwrap();
    let ca_b1 = random_scalar(&mut rng);
    let ca_amt1 = 60 * MOTES_PER_VYLT;
    let (ca_cm1, ca_rp1) = RangeProof64::prove(&mut rng, ca_amt1, ca_b1);
    let ca_note1 = ShieldedOutput::new(
        ca_st1,
        ca_cm1,
        ca_rp1,
        encrypt_note_memo(ca_sh1, &ca_st1, ca_amt1, ca_b1, "cap-1"),
    );
    let (ca_st2, ca_sh2) =
        derive_stealth_output(&cap_bob.address(), random_scalar(&mut rng), 1).unwrap();
    let ca_b2 = random_scalar(&mut rng);
    let ca_amt2 = 40 * MOTES_PER_VYLT;
    let (ca_cm2, ca_rp2) = RangeProof64::prove(&mut rng, ca_amt2, ca_b2);
    let ca_note2 = ShieldedOutput::new(
        ca_st2,
        ca_cm2,
        ca_rp2,
        encrypt_note_memo(ca_sh2, &ca_st2, ca_amt2, ca_b2, "cap-2"),
    );
    let ca_a = cap_ledger.accumulator.root();
    let ca_bind = compute_tx_binding(
        1,
        ca_a,
        ca_amt1 + ca_amt2 + fee,
        0,
        fee,
        &[],
        &[ca_note1.commitment_hash, ca_note2.commitment_hash],
    );
    cap_ledger
        .apply_tx(&VeyTx::Mixed {
            anchor_root: ca_a,
            transparent_in_motes: ca_amt1 + ca_amt2 + fee,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![ca_note1.clone(), ca_note2.clone()],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, ca_b1 + ca_b2, &ca_bind),
        })
        .unwrap();
    let seed1 = [0x12u8; 32];
    let seed2 = [0x34u8; 32];
    let cm1 = compute_pq_recovery_commitment(&seed1, &alice_t.public_key(), ca_amt1);
    let cm2 = compute_pq_recovery_commitment(&seed2, &bob_t.public_key(), ca_amt2);
    let (cap_sk1, _) = cap_alice.recover_output(&ca_note1.stealth).unwrap();
    let (cap_sk2, _) = cap_bob.recover_output(&ca_note2.stealth).unwrap();
    let cap_anchor = cap_ledger.accumulator.root();
    let cap_proof1 = PqRecoveryRegistrationProof::prove(
        &mut rng,
        cap_anchor,
        0,
        &ca_note1,
        cap_sk1,
        ca_b1,
        cap_ledger.accumulator.prove(0).unwrap(),
        cm1,
        ca_amt1,
    );
    let cap_proof2 = PqRecoveryRegistrationProof::prove(
        &mut rng,
        cap_anchor,
        1,
        &ca_note2,
        cap_sk2,
        ca_b2,
        cap_ledger.accumulator.prove(1).unwrap(),
        cm2,
        ca_amt2,
    );
    cap_ledger
        .register_pq_recovery_commitment(cm1, ca_amt1, &cap_proof1)
        .unwrap();
    cap_ledger
        .register_pq_recovery_commitment(cm2, ca_amt2, &cap_proof2)
        .unwrap();
    // Pre-freeze unshielding below registered total_committed_recovery_motes fails with ShieldedPoolUnderflow.
    assert_eq!(
        cap_ledger.apply_tx(&VeyTx::Mixed {
            anchor_root: cap_ledger.accumulator.root(),
            transparent_in_motes: 0,
            transparent_out_motes: 1,
            shielded_inputs: vec![],
            shielded_outputs: vec![],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(
                &mut rng,
                Scalar::ZERO,
                &compute_tx_binding(1, cap_ledger.accumulator.root(), 0, 1, fee, &[], &[]),
            ),
        }),
        Err(LedgerError::ShieldedPoolUnderflow)
    );
    cap_ledger.freeze_shielded_pool(9).unwrap();
    cap_ledger.pool_freeze.frozen_pool_cap_motes = 50 * MOTES_PER_VYLT;
    assert_eq!(
        cap_ledger.recover_frozen_shielded_note(&seed1, alice_t.public_key(), 60 * MOTES_PER_VYLT),
        Err(LedgerError::ShieldedPoolUnderflow)
    );
}

#[test]
fn verified_crypto_tx_statelessly_verifies_and_rejects_forged_slash() {
    use veylith_crypto::TrapdoorValidatorKey;

    let mut rng = DeterministicRng::from_seed(9_006);
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    let sched = trap.prepare_epoch(1, 8).unwrap();
    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let s1 = trap.sign_round_header(&sched, 0, d1).unwrap();
    let s2 = trap.sign_round_header(&sched, 0, d2).unwrap();

    let valid_slash = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(s1.clone()),
        digest_b: d2,
        sig_b: Box::new(s2.clone()),
    };
    assert!(VerifiedCryptoTx::verify(valid_slash).is_ok());

    let same_digest_slash = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(s1.clone()),
        digest_b: d1,
        sig_b: Box::new(s1),
    };
    assert_eq!(
        VerifiedCryptoTx::verify(same_digest_slash).unwrap_err(),
        LedgerError::InvalidSlashProof
    );

    let mut forged_sig = s2;
    forged_sig.response[0] ^= 0x01;
    let forged_slash = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(trap.sign_round_header(&sched, 0, d1).unwrap()),
        digest_b: d2,
        sig_b: Box::new(forged_sig),
    };
    assert_eq!(
        VerifiedCryptoTx::verify(forged_slash).unwrap_err(),
        LedgerError::InvalidSlashProof
    );
}

#[test]
fn register_stake_blocks_slashed_burn_commitment_and_batch_decode_bounds_alloc() {
    use veylith_crypto::TrapdoorValidatorKey;

    let mut rng = DeterministicRng::from_seed(9_007);
    let mut ledger = LedgerState::bootstrap(100_000_000, [4u8; 32]).unwrap();
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    let sched = trap.prepare_epoch(1, 8).unwrap();
    ledger
        .register_stake(
            1,
            8,
            trap.burn_commitment,
            sched.epoch_slope_root,
            50_000 * MOTES_PER_VYLT,
        )
        .unwrap();

    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let slash_tx = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(trap.sign_round_header(&sched, 0, d1).unwrap()),
        digest_b: d2,
        sig_b: Box::new(trap.sign_round_header(&sched, 0, d2).unwrap()),
    };
    ledger.apply_tx(&slash_tx).unwrap();

    let sched2 = trap.prepare_epoch(2, 8).unwrap();
    assert_eq!(
        ledger.register_stake(
            2,
            8,
            trap.burn_commitment,
            sched2.epoch_slope_root,
            50_000 * MOTES_PER_VYLT,
        ),
        Err(LedgerError::StakeAlreadySlashed)
    );

    // Crafted 4-byte batch header claiming 10M txs must fail fast without allocating.
    let crafted = 10_000_000u32.to_be_bytes();
    assert_eq!(
        VeyTx::decode_batch_binary(&crafted, usize::MAX),
        Err(LedgerError::CorruptSnapshot("truncated binary tx batch"))
    );
}

#[test]
fn hardens_cross_epoch_slash_canonical_order_fee_cap_shield_asset_and_snapshot_bounds() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9_008);
    let mut ledger = LedgerState::bootstrap(100_000_000, [6u8; 32]).unwrap();
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    let sched1 = trap.prepare_epoch(1, 8).unwrap();
    let sched2 = trap.prepare_epoch(2, 8).unwrap();
    ledger
        .register_stake(
            1,
            8,
            trap.burn_commitment,
            sched1.epoch_slope_root,
            50_000 * MOTES_PER_VYLT,
        )
        .unwrap();
    ledger
        .register_stake(
            2,
            8,
            trap.burn_commitment,
            sched2.epoch_slope_root,
            50_000 * MOTES_PER_VYLT,
        )
        .unwrap();

    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let s1 = trap.sign_round_header(&sched1, 0, d1).unwrap();
    let s2 = trap.sign_round_header(&sched1, 0, d2).unwrap();

    // Non-canonical digest order (digest_a > digest_b) must be rejected statelessly and statefully.
    let swapped_slash = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d2,
        sig_a: Box::new(s2.clone()),
        digest_b: d1,
        sig_b: Box::new(s1.clone()),
    };
    assert_eq!(
        VerifiedCryptoTx::verify(swapped_slash.clone()).unwrap_err(),
        LedgerError::InvalidSlashProof
    );
    assert_eq!(
        ledger.apply_tx(&swapped_slash),
        Err(LedgerError::InvalidSlashProof)
    );

    // Canonical slash marks ALL epochs for that burn_commitment slashed and blocks epoch-2 slash.
    let canon_slash = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(s1),
        digest_b: d2,
        sig_b: Box::new(s2),
    };
    ledger.apply_tx(&canon_slash).unwrap();
    assert!(ledger.stakes.iter().all(|s| s.slashed));
    let e2_slash = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(trap.sign_round_header(&sched2, 0, d1).unwrap()),
        digest_b: d2,
        sig_b: Box::new(trap.sign_round_header(&sched2, 0, d2).unwrap()),
    };
    assert_eq!(
        ledger.apply_tx(&e2_slash),
        Err(LedgerError::StakeAlreadySlashed)
    );
    let restored = LedgerState::from_snapshot(ledger.to_snapshot()).unwrap();
    assert_eq!(restored.total_slashed_motes, 50_000 * MOTES_PER_VYLT);

    // Fee >= 2^40 (MAX_BASE_FEE_MOTES + 1) is rejected statelessly and by validate_tx_fee.
    let sender = TransparentKeypair::generate(&mut rng);
    let recv = TransparentKeypair::generate(&mut rng);
    let over_fee_tx = VeyTx::Transparent {
        from_pubkey: sender.public_key(),
        nonce: 0,
        outputs: vec![TransparentOutput {
            to_pubkey: recv.public_key(),
            amount_motes: 1_000,
            memo_tag: None,
        }],
        fee_motes: MAX_BASE_FEE_MOTES + 1,
        sig_r: [0u8; 32],
        sig_s: [0u8; 32],
    };
    assert_eq!(
        VerifiedCryptoTx::verify(over_fee_tx.clone()).unwrap_err(),
        LedgerError::ArithmeticOverflow
    );
    assert_eq!(
        ledger.validate_tx_fee(&over_fee_tx),
        Err(LedgerError::ArithmeticOverflow)
    );

    // VeyTx::Shield rejects non-native AssetId.
    let btc = AssetId::derive(b"bridged:btc");
    let stealth = StealthKeypair::generate(&mut rng);
    let (st, sh) = derive_stealth_output(&stealth.address(), random_scalar(&mut rng), 0).unwrap();
    let blind = random_scalar(&mut rng);
    let (cm, rp) = RangeProof64::prove_asset(&mut rng, btc, 100, blind);
    let bad_shield = VeyTx::Shield {
        anchor_root: ledger.accumulator.root(),
        from_pubkey: sender.public_key(),
        nonce: 0,
        transparent_in_motes: DEFAULT_MIN_BASE_FEE_MOTES + 100,
        outputs: vec![ShieldedOutput::new_asset(
            btc,
            st,
            cm,
            rp,
            encrypt_asset_note_memo(sh, &st, btc, 100, blind, "bad-asset"),
        )],
        fee_motes: DEFAULT_MIN_BASE_FEE_MOTES,
        excess_proof: prove_blinding_excess(&mut rng, blind, &[0u8; 32]),
        sig_r: [0u8; 32],
        sig_s: [0u8; 32],
    };
    assert_eq!(
        VerifiedCryptoTx::verify(bad_shield).unwrap_err(),
        LedgerError::InvalidAssetId
    );

    // Snapshot rejects smuggled valid_roots and inflated total_minted_rewards_motes.
    let mut smuggled_root_snap = ledger.to_snapshot();
    smuggled_root_snap.valid_roots.insert(0, [0x99; 32]);
    assert!(matches!(
        LedgerState::from_snapshot(smuggled_root_snap),
        Err(LedgerError::CorruptSnapshot(_))
    ));
    let mut inflated_mint_snap = ledger.to_snapshot();
    inflated_mint_snap.total_minted_rewards_motes = 1;
    inflated_mint_snap.validator_rewards_pool_motes = 1;
    assert!(matches!(
        LedgerState::from_snapshot(inflated_mint_snap),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // PoolFreezeState::insert_commitment rejects zero amount and frozen state.
    let mut pf = PoolFreezeState::default();
    assert_eq!(
        pf.insert_commitment([0x11; 32], [0x22; 32], 0),
        Err(LedgerError::ZeroAmount)
    );
    pf.frozen = true;
    assert_eq!(
        pf.insert_commitment([0x11; 32], [0x22; 32], 100),
        Err(LedgerError::ShieldedPoolFrozen)
    );
}

#[test]
fn ring_spend_binds_indices_to_anchor_and_apply_tx_enforces_fee_cap_and_mixed_anchor() {
    let mut rng = DeterministicRng::from_seed(919);
    let mut ledger = LedgerState::bootstrap(100_000_000, [5u8; 32]).unwrap();
    let genesis_root = ledger.accumulator.root();

    // Mixed tx with empty shielded_inputs must still reject unknown anchor_root and oversized fee.
    let alice = StealthKeypair::generate(&mut rng);
    let (st0, sh0) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b0 = random_scalar(&mut rng);
    let amt = 10 * MOTES_PER_VYLT;
    let (cm0, rp0) = RangeProof64::prove(&mut rng, amt, b0);
    let note0 = ShieldedOutput::new(st0, cm0, rp0, encrypt_note_memo(sh0, &st0, amt, b0, "seed"));
    let bad_root = [0xAB; 32];
    let bad_mixed_bind = compute_tx_binding(1, bad_root, amt, 0, 0, &[], &[note0.commitment_hash]);
    let bad_mixed = VeyTx::Mixed {
        anchor_root: bad_root,
        transparent_in_motes: amt,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note0.clone()],
        fee_motes: 0,
        excess_proof: prove_blinding_excess(&mut rng, b0, &bad_mixed_bind),
    };
    assert_eq!(
        ledger.apply_tx(&bad_mixed),
        Err(LedgerError::UnknownAnchorRoot)
    );

    let over_fee = MAX_BASE_FEE_MOTES + 1;
    let over_fee_bind = compute_tx_binding(
        1,
        genesis_root,
        amt + over_fee,
        0,
        over_fee,
        &[],
        &[note0.commitment_hash],
    );
    let over_fee_tx = VeyTx::Mixed {
        anchor_root: genesis_root,
        transparent_in_motes: amt + over_fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note0.clone()],
        fee_motes: over_fee,
        excess_proof: prove_blinding_excess(&mut rng, b0, &over_fee_bind),
    };
    assert_eq!(
        ledger.apply_tx(&over_fee_tx),
        Err(LedgerError::ArithmeticOverflow)
    );

    // Seed 2 notes after genesis_root so outputs 0 and 1 did NOT exist at genesis_root.
    let mut seeded = Vec::new();
    for i in 0..2u8 {
        let (st, sh) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
        let b = random_scalar(&mut rng);
        let (cm, rp) = RangeProof64::prove(&mut rng, amt, b);
        let out = ShieldedOutput::new(
            st,
            cm,
            rp,
            encrypt_note_memo(sh, &st, amt, b, &format!("n{i}")),
        );
        let root = ledger.accumulator.root();
        let bind = compute_tx_binding(1, root, amt, 0, 0, &[], &[out.commitment_hash]);
        ledger
            .apply_tx(&VeyTx::Mixed {
                anchor_root: root,
                transparent_in_motes: amt,
                transparent_out_motes: 0,
                shielded_inputs: vec![],
                shielded_outputs: vec![out.clone()],
                fee_motes: 0,
                excess_proof: prove_blinding_excess(&mut rng, b, &bind),
            })
            .expect("seed note");
        seeded.push((out, b));
    }

    // Attempt RingShielded spend of notes 0..2 while claiming stale `genesis_root` (0 outputs).
    let (sk, _) = alice.recover_output(&seeded[0].0.stealth).unwrap();
    let ring: Vec<RingMember> = ledger
        .committed_outputs
        .iter()
        .map(|item| RingMember {
            output_pubkey: item.output.stealth.output_pubkey,
            value_commit: item.output.value_commit,
        })
        .collect();
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;
    let (st_out, sh_out) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b_out = random_scalar(&mut rng);
    let (cm_out, rp_out) = RangeProof64::prove(&mut rng, amt - fee, b_out);
    let out = ShieldedOutput::new(
        st_out,
        cm_out,
        rp_out,
        encrypt_note_memo(sh_out, &st_out, amt - fee, b_out, "stale-anchor"),
    );
    let pseudo_b = random_scalar(&mut rng);
    let ki = veylith_crypto::derive_key_image(sk);
    let pc = ValueCommitment::commit(amt, pseudo_b);
    let ring_indices = vec![0u64, 1u64];
    let stale_bind = compute_ring_inputs_binding(
        genesis_root,
        fee,
        &[(ring_indices.as_slice(), ki, pc)],
        &[out.commitment_hash],
    );
    let (_, _, proof) =
        RingSpendProof::prove(&mut rng, &ring, 0, sk, seeded[0].1, pseudo_b, &stale_bind).unwrap();
    let stale_ring_tx = VeyTx::RingShielded {
        anchor_root: genesis_root,
        inputs: vec![RingSpend {
            ring_indices,
            nullifier: ki,
            pseudo_commit: pc,
            proof,
        }],
        outputs: vec![out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b_out - pseudo_b, &stale_bind),
    };
    assert_eq!(
        ledger.apply_tx(&stale_ring_tx),
        Err(LedgerError::InvalidMembershipProof)
    );
}

#[test]
fn pq_recovery_nullifier_revocation_blocks_double_spend_and_deadlock() {
    use veylith_crypto::TransparentKeypair;

    let mut rng = DeterministicRng::from_seed(9101);
    let mut ledger = LedgerState::bootstrap(100_000_000, [0x71; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let alice_t = TransparentKeypair::generate(&mut rng);
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;

    // Seed two shielded notes so ring spend has >= 2 outputs.
    let mut seeded = Vec::new();
    for (idx, owner) in [(&alice, 100 * MOTES_PER_VYLT), (&bob, 50 * MOTES_PER_VYLT)]
        .into_iter()
        .enumerate()
    {
        let (st, sh) =
            derive_stealth_output(&owner.0.address(), random_scalar(&mut rng), idx as u32).unwrap();
        let blind = random_scalar(&mut rng);
        let (cm, rp) = RangeProof64::prove(&mut rng, owner.1, blind);
        let out = ShieldedOutput::new(st, cm, rp, encrypt_note_memo(sh, &st, owner.1, blind, "pq"));
        let anchor = ledger.accumulator.root();
        let bind = compute_tx_binding(
            1,
            anchor,
            owner.1 + fee,
            0,
            fee,
            &[],
            &[out.commitment_hash],
        );
        ledger
            .apply_tx(&VeyTx::Mixed {
                anchor_root: anchor,
                transparent_in_motes: owner.1 + fee,
                transparent_out_motes: 0,
                shielded_inputs: vec![],
                shielded_outputs: vec![out],
                fee_motes: fee,
                excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
            })
            .unwrap();
        seeded.push((owner.1, blind));
    }

    // Bind Alice's PQ recovery commitment to her note's canonical nullifier with ownership + opening proof.
    let (alice_sk, _) = alice
        .recover_output(&ledger.committed_outputs[0].output.stealth)
        .unwrap();
    let alice_nf = veylith_crypto::derive_key_image(alice_sk);
    let alice_seed = [0xAA; 32];
    let alice_amt = seeded[0].0;
    let alice_cm = compute_pq_recovery_commitment(&alice_seed, &alice_t.public_key(), alice_amt);
    let reg_anchor = ledger.accumulator.root();
    let alice_reg_proof = PqRecoveryRegistrationProof::prove(
        &mut rng,
        reg_anchor,
        0,
        &ledger.committed_outputs[0].output,
        alice_sk,
        seeded[0].1,
        ledger.accumulator.prove(0).unwrap(),
        alice_cm,
        alice_amt,
    );
    ledger
        .register_pq_recovery_commitment(alice_cm, alice_amt, &alice_reg_proof)
        .unwrap();

    // Also register Bob's PQ recovery commitment so 100% of the shielded pool is committed.
    let (bob_sk, _) = bob
        .recover_output(&ledger.committed_outputs[1].output.stealth)
        .unwrap();
    let bob_seed = [0xBB; 32];
    let bob_amt = seeded[1].0;
    let bob_cm = compute_pq_recovery_commitment(&bob_seed, &alice_t.public_key(), bob_amt);
    let bob_reg_proof = PqRecoveryRegistrationProof::prove(
        &mut rng,
        reg_anchor,
        1,
        &ledger.committed_outputs[1].output,
        bob_sk,
        seeded[1].1,
        ledger.accumulator.prove(1).unwrap(),
        bob_cm,
        bob_amt,
    );
    ledger
        .register_pq_recovery_commitment(bob_cm, bob_amt, &bob_reg_proof)
        .unwrap();

    // Spending Alice's note pre-freeze via Unshield must succeed (no deadlock) and revoke alice_cm.
    let ring_indices = vec![0u64, 1u64];
    let ring: Vec<RingMember> = ring_indices
        .iter()
        .map(|&idx| {
            let item = &ledger.committed_outputs[idx as usize].output;
            RingMember {
                output_pubkey: item.stealth.output_pubkey,
                value_commit: item.value_commit,
            }
        })
        .collect();
    let anchor = ledger.accumulator.root();
    let pb = random_scalar(&mut rng);
    let pc = ValueCommitment::commit(alice_amt, pb);
    let t_out = TransparentOutput {
        to_pubkey: alice_t.public_key(),
        amount_motes: alice_amt - fee,
        memo_tag: None,
    };
    let u_bind = compute_unshield_inputs_binding(
        anchor,
        &[(ring_indices.as_slice(), alice_nf, pc)],
        &[],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (_, _, proof) =
        RingSpendProof::prove(&mut rng, &ring, 0, alice_sk, seeded[0].1, pb, &u_bind).unwrap();
    ledger
        .apply_tx(&VeyTx::Unshield {
            anchor_root: anchor,
            inputs: vec![RingSpend {
                ring_indices,
                nullifier: alice_nf,
                pseudo_commit: pc,
                proof,
            }],
            shielded_change: vec![],
            transparent_outputs: vec![t_out],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, -pb, &u_bind),
        })
        .unwrap();
    assert_eq!(ledger.pool_freeze.total_committed_recovery_motes, bob_amt);
    assert_eq!(ledger.pool_freeze.recovery_commitments.len(), 1);

    // After freeze, Alice's revoked commitment cannot be recovered, while Bob's still works.
    ledger.freeze_shielded_pool(2).unwrap();
    assert_eq!(
        ledger.recover_frozen_shielded_note(&alice_seed, alice_t.public_key(), alice_amt),
        Err(LedgerError::UnknownRecoveryCommitment)
    );
    ledger
        .recover_frozen_shielded_note(&bob_seed, alice_t.public_key(), bob_amt)
        .unwrap();
}

#[test]
fn unbonded_burn_commitment_cannot_be_slashed_or_reused() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9102);
    let mut ledger = LedgerState::bootstrap(100_000_000, [0x72; 32]).unwrap();
    let val_kp = TransparentKeypair::generate(&mut rng);
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    let bond_amt = 10_000 * MOTES_PER_VYLT;
    ledger
        .grant_ecosystem_validator_bond(val_kp.public_key(), trap.burn_commitment, bond_amt)
        .unwrap();
    let sched = trap.prepare_epoch(0, 8).unwrap();
    ledger
        .register_validator_epoch_stake(0, 8, &val_kp.public_key(), sched.epoch_slope_root)
        .unwrap();

    // Unbond and finalize.
    let unlock = ledger
        .request_validator_unbond(val_kp.public_key(), 1)
        .unwrap();
    ledger
        .finalize_validator_unbond(val_kp.public_key(), unlock)
        .unwrap();
    assert!(ledger
        .retired_burn_commitments
        .contains(&trap.burn_commitment));

    // Reusing retired burn_commitment for a new validator bond or stake must be rejected.
    let val_kp2 = TransparentKeypair::generate(&mut rng);
    assert_eq!(
        ledger.grant_ecosystem_validator_bond(val_kp2.public_key(), trap.burn_commitment, bond_amt),
        Err(LedgerError::ValidatorAlreadyRegistered)
    );
    assert_eq!(
        ledger.register_stake(2, 8, trap.burn_commitment, sched.epoch_slope_root, bond_amt),
        Err(LedgerError::ValidatorAlreadyRegistered)
    );

    // Post-unbond equivocation slash against the retired burn_commitment must be rejected.
    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let sig1 = trap.sign_round_header(&sched, 0, d1).unwrap();
    let sig2 = trap.sign_round_header(&sched, 0, d2).unwrap();
    let slash_tx = VeyTx::Slash {
        burn_commitment: trap.burn_commitment,
        digest_a: d1,
        sig_a: Box::new(sig1),
        digest_b: d2,
        sig_b: Box::new(sig2),
    };
    assert_eq!(ledger.apply_tx(&slash_tx), Err(LedgerError::UnknownStake));
}

#[test]
fn from_snapshot_rejects_tampered_restitution_vesting_roots_and_bounty() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9103);
    let mut ledger = LedgerState::bootstrap(100_000_000, [0x73; 32]).unwrap();
    let val_kp = TransparentKeypair::generate(&mut rng);
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    ledger
        .grant_ecosystem_validator_bond(
            val_kp.public_key(),
            trap.burn_commitment,
            18_000 * MOTES_PER_VYLT,
        )
        .unwrap();
    let snap = ledger.to_snapshot();

    // 1. claimed_motes > 0 with empty claimed_leaves.
    let mut s1 = snap.clone();
    s1.restitution.claimed_motes = 1;
    s1.restitution.remaining_motes -= 1;
    assert!(matches!(
        LedgerState::from_snapshot(s1),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // 2. Tampered vested_ecosystem_motes.
    let mut s2 = snap.clone();
    s2.validator_bonds[0].vested_ecosystem_motes = 1_000 * MOTES_PER_VYLT;
    assert!(matches!(
        LedgerState::from_snapshot(s2),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // 3. Non-increasing valid_roots output_count.
    let mut s3 = snap.clone();
    let first = s3.valid_roots[0];
    s3.valid_roots.push(first);
    assert!(matches!(
        LedgerState::from_snapshot(s3),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // 4. slash_bounty_motes exceeding SLASH_BOUNTY_BPS cap.
    let mut s4 = snap;
    s4.slash_bounty_motes = 1;
    assert!(matches!(
        LedgerState::from_snapshot(s4),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn from_snapshot_validates_vesting_claim_nullifiers_ecosystem_epochs_and_retired_stakes() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};

    let mut rng = DeterministicRng::from_seed(9104);
    let mut tree = MerkleAccumulator::default();
    let claim_amt = 10_000 * MOTES_PER_VYLT;
    let leaf = RestitutionVault::victim_claim_leaf(b"0xVictimP6", claim_amt);
    tree.append(leaf);

    let mut ledger = LedgerState::bootstrap(100_000_000, tree.root()).unwrap();
    let proof = tree.prove(0).unwrap();
    ledger
        .restitution
        .record_claim(5, b"0xVictimP6", claim_amt, &proof)
        .unwrap();

    let val_kp = TransparentKeypair::generate(&mut rng);
    let trap = TrapdoorValidatorKey::generate(&mut rng);
    let bond_amt = 10_000 * MOTES_PER_VYLT;
    ledger
        .grant_ecosystem_validator_bond(val_kp.public_key(), trap.burn_commitment, bond_amt)
        .unwrap();
    let sched = trap.prepare_epoch(0, 8).unwrap();
    ledger
        .register_validator_epoch_stake(0, 8, &val_kp.public_key(), sched.epoch_slope_root)
        .unwrap();

    let snap = ledger.to_snapshot();
    LedgerState::from_snapshot(snap.clone()).expect("baseline snapshot valid");

    // 1. Tampered VestingClaim immediate_liquid_motes (100% instant unlock bypass).
    let mut bad_vc = snap.clone();
    let vc_mut = bad_vc.restitution.vesting_claims.get_mut(&leaf).unwrap();
    vc_mut.immediate_liquid_motes = claim_amt;
    vc_mut.vesting_motes = 0;
    assert!(matches!(
        LedgerState::from_snapshot(bad_vc),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // 2. VestingClaim with claim_day >= CLAIM_WINDOW_DAYS.
    let mut bad_day = snap.clone();
    bad_day
        .restitution
        .vesting_claims
        .get_mut(&leaf)
        .unwrap()
        .claim_day = CLAIM_WINDOW_DAYS;
    assert!(matches!(
        LedgerState::from_snapshot(bad_day),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // 3. Zero/identity or duplicate spent_nullifiers.
    let mut bad_nf_zero = snap.clone();
    bad_nf_zero.spent_nullifiers.push([0u8; 32]);
    assert!(matches!(
        LedgerState::from_snapshot(bad_nf_zero),
        Err(LedgerError::CorruptSnapshot(_))
    ));
    let valid_nf = RistrettoPoint::mul_base(&Scalar::from(999u64))
        .compress()
        .to_bytes();
    let mut bad_nf_dup = snap.clone();
    bad_nf_dup.spent_nullifiers.push(valid_nf);
    bad_nf_dup.spent_nullifiers.push(valid_nf);
    assert!(matches!(
        LedgerState::from_snapshot(bad_nf_dup),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // 4. ecosystem_grant_bond_motes == 0 with ecosystem_live_epochs > 0.
    let mut bad_eco = snap.clone();
    bad_eco.validator_bonds[0].ecosystem_grant_bond_motes = 0;
    bad_eco.validator_bonds[0].ecosystem_live_epochs = 5;
    bad_eco.ecosystem_infra_remaining_motes += bond_amt;
    assert!(matches!(
        LedgerState::from_snapshot(bad_eco),
        Err(LedgerError::CorruptSnapshot(_))
    ));

    // 5. stake.retired out of sync with retired_burn_commitments.
    let mut bad_ret = snap;
    bad_ret.stakes[0].retired = true;
    assert!(matches!(
        LedgerState::from_snapshot(bad_ret),
        Err(LedgerError::CorruptSnapshot(_))
    ));
}

#[test]
fn pq_hybrid_output_recovery_registration_and_legacy_binary_compat_decode() {
    let mut rng = DeterministicRng::from_seed(8803);
    let alice = StealthKeypair::generate(&mut rng);
    let alice_t = veylith_crypto::TransparentKeypair::generate(&mut rng);
    let alice_kem_pk = alice.hybrid_kem_public_key().expect("alice pq kem");
    let mut ledger = LedgerState::bootstrap(1_000_000, [1u8; 32]).unwrap();

    // Create a hybrid PQ shielded output via Mixed genesis shield.
    let val = 10 * MOTES_PER_VYLT;
    let fee = 10_000u64;
    let tx_sk = veylith_crypto::random_nonzero_scalar(&mut rng);
    let derived = veylith_crypto::derive_hybrid_stealth_secret(
        &mut rng,
        &alice.address(),
        &alice_kem_pk,
        tx_sk,
        0,
    )
    .expect("hybrid stealth");
    let blind = veylith_crypto::random_nonzero_scalar(&mut rng);
    let (vc, rp) = RangeProof64::prove(&mut rng, val, blind);
    let memo = encrypt_note_memo(
        derived.shared_scalar(),
        &derived.output,
        val,
        blind,
        "pq-rec",
    );
    let out =
        ShieldedOutput::new_hybrid(derived.output, vc, rp, memo, derived.kem_ciphertext.clone());
    let anchor0 = ledger.accumulator.root();
    let bind = compute_tx_binding(1, anchor0, val + fee, 0, fee, &[], &[out.commitment_hash]);
    let tx = VeyTx::Mixed {
        anchor_root: anchor0,
        shielded_inputs: vec![],
        shielded_outputs: vec![out.clone()],
        transparent_in_motes: val + fee,
        transparent_out_motes: 0,
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
    };
    ledger.apply_tx(&tx).expect("apply hybrid pq output");

    // Register PQ recovery commitment using PqRecoveryRegistrationProof::prove (must use effective_memo_digest).
    let rec = veylith_crypto::recover_hybrid_stealth_secret(
        &alice,
        alice.hybrid_kem_keypair().expect("alice kem"),
        &out.stealth,
        out.pq_kem_ct.as_ref().expect("ct"),
    )
    .expect("recover hybrid");
    let leaf_index = 0usize;
    let mem_proof = ledger.accumulator.prove(leaf_index).expect("merkle proof");
    let anchor1 = ledger.accumulator.root();
    let dest_pk = alice_t.public_key();
    let salt = [0x55u8; 32];
    let recovery_cm = compute_pq_recovery_commitment(&salt, &dest_pk, val);
    let reg_proof = PqRecoveryRegistrationProof::prove(
        &mut rng,
        anchor1,
        leaf_index,
        &out,
        rec.one_time_spend_sk(),
        blind,
        mem_proof,
        recovery_cm,
        val,
    );
    assert_eq!(reg_proof.spend.memo_digest, out.effective_memo_digest());
    assert_eq!(reg_proof.spend.commitment_hash(), out.commitment_hash);
    ledger
        .register_pq_recovery_commitment(recovery_cm, val, &reg_proof)
        .expect("register pq recovery for hybrid PQ output");

    // Freeze shielded pool and redeem the registered hybrid PQ note.
    ledger.freeze_shielded_pool(1).expect("freeze pool");
    ledger
        .recover_frozen_shielded_note(&salt, dest_pk, val)
        .expect("recover frozen hybrid pq note");
    assert_eq!(ledger.transparent_accounts[&dest_pk].balance_motes, val);

    // Verify ShieldedOutput::decode_binary_compat decodes legacy pre-PQ (32B tail) bytes unambiguously.
    let (cl_st, cl_sh) = derive_stealth_output(
        &alice.address(),
        veylith_crypto::random_nonzero_scalar(&mut rng),
        0,
    )
    .expect("classical stealth");
    let cl_blind = veylith_crypto::random_nonzero_scalar(&mut rng);
    let (cl_vc, cl_rp) = RangeProof64::prove(&mut rng, val, cl_blind);
    let cl_memo = encrypt_note_memo(cl_sh, &cl_st, val, cl_blind, "legacy-bin");
    let cl_out = ShieldedOutput::new(cl_st, cl_vc, cl_rp, cl_memo);
    let full_v2 = cl_out.encode_binary();
    // Strip the single `has_pq_kem = 0u8` byte immediately before the 32-byte commitment_hash.
    let mut legacy_v1 = Vec::with_capacity(full_v2.len() - 1);
    legacy_v1.extend_from_slice(&full_v2[..full_v2.len() - 33]);
    legacy_v1.extend_from_slice(&full_v2[full_v2.len() - 32..]);
    assert!(ShieldedOutput::decode_binary(&legacy_v1).is_err());
    assert_eq!(
        ShieldedOutput::decode_binary_compat(&legacy_v1).expect("legacy compat decode"),
        cl_out
    );
    assert_eq!(
        ShieldedOutput::decode_binary_compat(&full_v2).expect("v2 classical compat decode"),
        cl_out
    );
    assert_eq!(
        ShieldedOutput::decode_binary_compat(&out.encode_binary())
            .expect("v2 hybrid compat decode"),
        out
    );
}

#[test]
fn pq_phase2_3_4_full_lifecycle_slash_sunset_and_snapshot_roundtrip() {
    use veylith_crypto::{
        decrypt_pq_note_memo, encrypt_pq_note_memo, HybridKemKeypair, MlDsa65Keypair,
        TransparentKeypair,
    };
    use veylith_prover::{
        bytes32_to_fcmp_digest, compute_note_commitment, derive_owner_pk, prove_note_v2_transfer,
        FcmpSpendWitness, NoteV2OutputWitness,
    };

    let mut rng = DeterministicRng::from_seed(9090);
    let mut ledger = LedgerState::bootstrap(100_000_000, [0x44u8; 32]).expect("bootstrap");

    let alice_pq = MlDsa65Keypair::generate(&mut rng);
    let bob_pq = MlDsa65Keypair::generate(&mut rng);
    let alice_id = alice_pq.account_id();
    let bob_id = bob_pq.account_id();
    let alice_kem = HybridKemKeypair::generate(&mut rng).expect("alice kem");
    let bob_kem = HybridKemKeypair::generate(&mut rng).expect("bob kem");

    // 1. Fund Alice PQ account directly from genesis OpsGasFloat.
    ledger
        .assign_ops_gas_float_to_account(alice_id)
        .expect("assign ops gas float to pq account");
    let start_bal = ledger.transparent_accounts[&alice_id].balance_motes;

    // Cross-suite theft check: classical v1 Transparent tx cannot spend from a PQ bit-255 account.
    let classical_fake = VeyTx::Transparent {
        from_pubkey: alice_id,
        nonce: 0,
        outputs: vec![TransparentOutput {
            to_pubkey: bob_id,
            amount_motes: 1_000,
            memo_tag: None,
        }],
        fee_motes: 10_000,
        sig_r: [1u8; 32],
        sig_s: [2u8; 32],
    };
    assert_eq!(
        VerifiedCryptoTx::verify(classical_fake.clone()).unwrap_err(),
        LedgerError::InvalidTransparentAddress
    );
    assert_eq!(
        ledger.apply_tx(&classical_fake),
        Err(LedgerError::InvalidTransparentAddress)
    );

    // 2. PqTransparent transfer (Alice -> Bob).
    let pq_outs = vec![TransparentOutput {
        to_pubkey: bob_id,
        amount_motes: 5_000_000,
        memo_tag: Some(777),
    }];
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;
    let t_bind = compute_pq_transparent_tx_binding(&alice_id, 0, &pq_outs, fee);
    let pq_t_tx = VeyTx::PqTransparent {
        from_pubkey: Box::new(alice_pq.public_key()),
        nonce: 0,
        outputs: pq_outs,
        fee_motes: fee,
        signature: Box::new(
            alice_pq
                .sign(&mut rng, MLDSA65_TRANSPARENT_TX_DOMAIN, &t_bind)
                .expect("sign PqTransparent"),
        ),
    };
    let pq_t_bin = pq_t_tx.encode_versioned_binary();
    assert_eq!(
        VeyTx::decode_versioned_binary(&pq_t_bin).expect("decode PqTransparent"),
        pq_t_tx
    );
    let v_pq_t = VerifiedCryptoTx::verify(pq_t_tx).expect("verify PqTransparent");
    ledger
        .check_verified_tx_admissible(&v_pq_t)
        .expect("admissible PqTransparent");
    ledger
        .apply_verified_tx(&v_pq_t)
        .expect("apply PqTransparent");
    assert_eq!(
        ledger.transparent_accounts[&bob_id].balance_motes,
        5_000_000
    );
    assert_eq!(
        ledger.transparent_accounts[&alice_id].balance_motes,
        start_bal - 5_000_000 - fee
    );

    // 3. PqShield (Bob t -> Alice VeyNote v2 shielded note).
    let alice_spend_sk = [111u64, 222, 333, 444];
    let alice_owner_pk = derive_owner_pk(alice_spend_sk);
    let note1_val = 2_000_000u64;
    let note1_rho = 9001u64;
    let note1_rcm = 9002u64;
    let note1_cm = compute_note_commitment(alice_owner_pk, note1_val, 0, note1_rho, note1_rcm);
    let (kem_ct1, memo1) = encrypt_pq_note_memo(
        &mut rng,
        &alice_kem.public_key(),
        &note1_cm,
        note1_val,
        [note1_rho, note1_rcm, 0, 0],
        "pq-shield",
    )
    .expect("encrypt pq memo1");
    let shield_out = PqShieldedOutput {
        note_commitment: note1_cm,
        kem_ct: kem_ct1,
        memo: memo1,
    };
    let anchor0 = ledger.pq_note_tree.root();
    let shield_in = note1_val + fee;
    let shield_bind = compute_pq_shield_tx_binding(
        &anchor0,
        &bob_id,
        0,
        shield_in,
        std::slice::from_ref(&shield_out),
        fee,
    );
    let shield_proof = prove_note_v2_transfer(
        &[],
        &[NoteV2OutputWitness {
            owner_pk: alice_owner_pk,
            value: note1_val,
            rho: note1_rho,
            rcm: note1_rcm,
        }],
        anchor0,
        shield_in,
        0,
        fee,
        bytes32_to_fcmp_digest(&shield_bind),
    )
    .expect("prove PqShield");
    let pq_shield_tx = VeyTx::PqShield {
        anchor_root: anchor0,
        from_pubkey: Box::new(bob_pq.public_key()),
        nonce: 0,
        transparent_in_motes: shield_in,
        outputs: vec![shield_out.clone()],
        fee_motes: fee,
        proof: Box::new(shield_proof),
        signature: Box::new(
            bob_pq
                .sign(&mut rng, MLDSA65_SHIELD_TX_DOMAIN, &shield_bind)
                .expect("sign PqShield"),
        ),
    };
    assert_eq!(
        VeyTx::decode_binary(&pq_shield_tx.encode_binary()).expect("decode PqShield"),
        pq_shield_tx
    );
    let v_shield = VerifiedCryptoTx::verify(pq_shield_tx).expect("verify PqShield");
    ledger.apply_verified_tx(&v_shield).expect("apply PqShield");
    assert_eq!(ledger.pq_shielded_pool_motes, note1_val);
    assert_eq!(ledger.shielded_pool_motes, 0);

    // Recipient decrypts PQ note memo and verifies commitment preimage.
    let opened1 = decrypt_pq_note_memo(
        &alice_kem,
        &shield_out.note_commitment,
        &shield_out.kem_ct,
        &shield_out.memo,
    )
    .expect("decrypt pq memo1");
    assert_eq!(opened1.value_motes, note1_val);
    assert_eq!(opened1.blinding[0], note1_rho);
    assert_eq!(opened1.blinding[1], note1_rcm);

    // 4. PqShielded private transfer (Alice -> Bob shielded note).
    let bob_spend_sk = [555u64, 666, 777, 888];
    let bob_owner_pk = derive_owner_pk(bob_spend_sk);
    let note2_val = note1_val - fee;
    let note2_rho = 9003u64;
    let note2_rcm = 9004u64;
    let note2_cm = compute_note_commitment(bob_owner_pk, note2_val, 0, note2_rho, note2_rcm);
    let (kem_ct2, memo2) = encrypt_pq_note_memo(
        &mut rng,
        &bob_kem.public_key(),
        &note2_cm,
        note2_val,
        [note2_rho, note2_rcm, 0, 0],
        "pq-private",
    )
    .expect("encrypt pq memo2");
    let shielded_out2 = PqShieldedOutput {
        note_commitment: note2_cm,
        kem_ct: kem_ct2,
        memo: memo2,
    };
    let anchor1 = ledger.pq_note_tree.root();
    let path1 = ledger.pq_note_tree.prove(0).expect("prove leaf 0");
    let spend1 = FcmpSpendWitness {
        spend_sk: alice_spend_sk,
        value: note1_val,
        asset_tag: 0,
        rho: note1_rho,
        rcm: note1_rcm,
        path: path1,
    };
    let priv_bind =
        compute_pq_shielded_tx_binding(&anchor1, std::slice::from_ref(&shielded_out2), fee);
    let priv_proof = prove_note_v2_transfer(
        &[spend1],
        &[NoteV2OutputWitness {
            owner_pk: bob_owner_pk,
            value: note2_val,
            rho: note2_rho,
            rcm: note2_rcm,
        }],
        anchor1,
        0,
        0,
        fee,
        bytes32_to_fcmp_digest(&priv_bind),
    )
    .expect("prove PqShielded");
    let pq_priv_tx = VeyTx::PqShielded {
        anchor_root: anchor1,
        outputs: vec![shielded_out2],
        fee_motes: fee,
        proof: Box::new(priv_proof),
    };
    let v_priv = VerifiedCryptoTx::verify(pq_priv_tx.clone()).expect("verify PqShielded");
    ledger.apply_verified_tx(&v_priv).expect("apply PqShielded");
    assert_eq!(ledger.pq_shielded_pool_motes, note2_val);
    // Double-spend replay must fail.
    assert_eq!(
        ledger.apply_verified_tx(&v_priv),
        Err(LedgerError::DuplicateNullifier)
    );

    // 5. PqUnshield (Bob z_pq -> Alice public VYLTP account).
    let unshield_amt = note2_val - fee;
    let anchor2 = ledger.pq_note_tree.root();
    let path2 = ledger.pq_note_tree.prove(1).expect("prove leaf 1");
    let spend2 = FcmpSpendWitness {
        spend_sk: bob_spend_sk,
        value: note2_val,
        asset_tag: 0,
        rho: note2_rho,
        rcm: note2_rcm,
        path: path2,
    };
    let unshield_t_outs = vec![TransparentOutput {
        to_pubkey: alice_id,
        amount_motes: unshield_amt,
        memo_tag: Some(999),
    }];
    let unshield_bind = compute_pq_unshield_tx_binding(&anchor2, &[], &unshield_t_outs, fee);
    let unshield_proof = prove_note_v2_transfer(
        &[spend2],
        &[],
        anchor2,
        0,
        unshield_amt,
        fee,
        bytes32_to_fcmp_digest(&unshield_bind),
    )
    .expect("prove PqUnshield");
    let pq_unshield_tx = VeyTx::PqUnshield {
        anchor_root: anchor2,
        shielded_change: vec![],
        transparent_outputs: unshield_t_outs,
        fee_motes: fee,
        proof: Box::new(unshield_proof),
    };
    assert_eq!(
        VeyTx::decode_binary(&pq_unshield_tx.encode_binary()).expect("decode PqUnshield"),
        pq_unshield_tx
    );
    // Mutating PqUnshield recipient without or with recomputed tx_binding_digest must fail
    // (enforced by explicit C_TX_BIND AIR constraints in VeyNoteV2Air as well as Fiat-Shamir).
    let mut hijacked_raw = pq_unshield_tx.clone();
    if let VeyTx::PqUnshield {
        ref mut transparent_outputs,
        ..
    } = hijacked_raw
    {
        transparent_outputs[0].to_pubkey = bob_id;
    }
    assert!(
        VerifiedCryptoTx::verify(hijacked_raw.clone()).is_err(),
        "mutated PqUnshield recipient must fail binding check"
    );
    if let VeyTx::PqUnshield {
        anchor_root,
        ref shielded_change,
        ref transparent_outputs,
        fee_motes,
        ref mut proof,
    } = hijacked_raw
    {
        let recomputed = compute_pq_unshield_tx_binding(
            &anchor_root,
            shielded_change,
            transparent_outputs,
            fee_motes,
        );
        proof.public_inputs.tx_binding_digest = bytes32_to_fcmp_digest(&recomputed);
    }
    assert!(
        VerifiedCryptoTx::verify(hijacked_raw).is_err(),
        "mutated PqUnshield recipient with recomputed tx_binding_digest must fail AIR verification"
    );
    let v_unshield = VerifiedCryptoTx::verify(pq_unshield_tx).expect("verify PqUnshield");
    ledger
        .apply_verified_tx(&v_unshield)
        .expect("apply PqUnshield");
    assert_eq!(ledger.pq_shielded_pool_motes, 0);

    // 6. PqSlash direct ML-DSA-65 equivocation proof.
    let val_pq = MlDsa65Keypair::generate(&mut rng);
    let val_id = val_pq.validator_id();
    let val_pk = val_pq.public_key();
    ledger
        .register_stake(1, 16, val_id, val_pk.pk_commitment(), 50_000_000)
        .expect("register pq validator stake");
    let digest_a = [0x11u8; 32];
    let digest_b = [0x22u8; 32];
    let sig_a = val_pq
        .sign(
            &mut rng,
            MLDSA65_DAG_HEADER_DOMAIN,
            &dag_header_mldsa_sign_payload(1, 3, &digest_a),
        )
        .expect("sign header a");
    let sig_b = val_pq
        .sign(
            &mut rng,
            MLDSA65_DAG_HEADER_DOMAIN,
            &dag_header_mldsa_sign_payload(1, 3, &digest_b),
        )
        .expect("sign header b");
    let pq_slash_tx = VeyTx::PqSlash {
        validator_id: val_id,
        pq_pubkey: Box::new(val_pk),
        epoch: 1,
        round: 3,
        digest_a,
        sig_a: Box::new(sig_a),
        digest_b,
        sig_b: Box::new(sig_b),
    };
    assert_eq!(
        VeyTx::decode_binary(&pq_slash_tx.encode_binary()).expect("decode PqSlash"),
        pq_slash_tx
    );
    let v_slash = VerifiedCryptoTx::verify(pq_slash_tx).expect("verify PqSlash");
    ledger.apply_verified_tx(&v_slash).expect("apply PqSlash");
    assert_eq!(ledger.total_slashed_motes, 50_000_000);
    assert!(ledger
        .stakes
        .iter()
        .any(|s| s.burn_commitment == val_id && s.slashed));

    // 7. pq_only_mode sunset rejects classical v1 txs.
    ledger.enable_pq_only_mode();
    let cl_kp = TransparentKeypair::generate(&mut rng);
    let cl_outs = vec![TransparentOutput {
        to_pubkey: alice_id,
        amount_motes: 1_000,
        memo_tag: None,
    }];
    let cl_bind = compute_transparent_tx_binding(&cl_kp.public_key(), 0, &cl_outs, fee);
    let (cl_r, cl_s) = cl_kp.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &cl_bind);
    let cl_tx = VeyTx::Transparent {
        from_pubkey: cl_kp.public_key(),
        nonce: 0,
        outputs: cl_outs,
        fee_motes: fee,
        sig_r: cl_r,
        sig_s: cl_s,
    };
    let v_cl = VerifiedCryptoTx::verify(cl_tx).expect("classical tx statelessly valid");
    assert_eq!(
        ledger.check_verified_tx_admissible(&v_cl),
        Err(LedgerError::ClassicalSuiteSunset)
    );
    assert_eq!(
        ledger.apply_verified_tx(&v_cl),
        Err(LedgerError::ClassicalSuiteSunset)
    );

    // 8. Snapshot roundtrip preserves all PQ-Phase 2/3/4 state.
    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap).expect("restore PQ snapshot");
    assert_eq!(restored.pq_note_tree.root(), ledger.pq_note_tree.root());
    assert_eq!(restored.pq_committed_outputs.len(), 2);
    assert_eq!(restored.spent_pq_nullifiers.len(), 2);
    assert_eq!(restored.pq_shielded_pool_motes, 0);
    assert!(restored.pq_only_mode);
}

#[test]
fn pass10_decode_versioned_binary_with_policy_blocks_classical_and_mismatched_tags_pre_parse() {
    // 1. pq_only=true rejects classical suite prefix (1) at byte 0 with zero body bytes.
    assert_eq!(
        VeyTx::decode_versioned_binary_with_policy(&[TX_CRYPTO_SUITE_V1], true),
        Err(LedgerError::ClassicalSuiteSunset)
    );
    // 2. Suite v2 prefix + classical tag (0..=6) + garbage bytes rejects at byte 1 BEFORE parsing body
    //    even when pq_only=false.
    for tag in 0u8..=6u8 {
        assert_eq!(
            VeyTx::decode_versioned_binary_with_policy(&[TX_CRYPTO_SUITE_V2_PQ, tag, 0xFF], false),
            Err(LedgerError::ClassicalSuiteSunset)
        );
    }
}

#[test]
fn register_pq_address_lifecycle_binary_codec_snapshot_and_duplicate_rejection() {
    use veylith_crypto::pq_kem::HybridKemKeypair;
    use veylith_crypto::pq_sig::{MlDsa65Keypair, MLDSA65_REGISTER_PQ_ADDR_DOMAIN};
    use veylith_crypto::{compute_pq_shielded_address_id, DeterministicRng};
    use veylith_prover::derive_owner_pk;

    let mut rng = DeterministicRng::from_seed(11_001);
    let mut ledger = LedgerState::bootstrap(100_000_000, [9u8; 32]).expect("bootstrap");
    ledger.enable_pq_only_mode();
    let alice = MlDsa65Keypair::generate(&mut rng);
    let alice_id = alice.account_id();
    ledger
        .assign_ops_gas_float_to_account(alice_id)
        .expect("fund alice");

    let kem = HybridKemKeypair::generate(&mut rng).expect("kem");
    let owner_pk = derive_owner_pk([11, 22, 33, 44]);
    let fee = PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES;
    let binding =
        compute_register_pq_address_binding(&alice_id, 0, &owner_pk, &kem.public_key(), fee);
    let sig = alice
        .sign(&mut rng, MLDSA65_REGISTER_PQ_ADDR_DOMAIN, &binding)
        .expect("sign");
    let tx = VeyTx::RegisterPqAddress {
        from_pubkey: Box::new(alice.public_key()),
        nonce: 0,
        owner_pk,
        kem_pubkey: Box::new(kem.public_key()),
        fee_motes: fee,
        signature: Box::new(sig),
    };

    // Binary codec roundtrips under pq_only=true.
    let encoded = tx.encode_binary();
    assert_eq!(encoded[0], 12);
    let decoded = VeyTx::decode_binary_with_policy(&encoded, true).expect("decode tag 12");
    assert_eq!(decoded, tx);

    let vtx = VerifiedCryptoTx::verify(tx).expect("verify RegisterPqAddress");
    ledger
        .check_verified_tx_admissible(&vtx)
        .expect("admissible");
    ledger.apply_verified_tx(&vtx).expect("apply");

    let expected_id = compute_pq_shielded_address_id(
        &owner_pk_to_bytes(&owner_pk),
        &kem.public_key().to_byte_array(),
    );
    let rec = ledger
        .lookup_pq_address(&expected_id)
        .expect("registered in directory");
    assert_eq!(rec.index, 0);
    assert_eq!(rec.owner_pk, owner_pk);
    assert_eq!(rec.kem_pubkey, kem.public_key());

    // Duplicate registration of same bundle with next nonce must be rejected.
    let dup_bind =
        compute_register_pq_address_binding(&alice_id, 1, &owner_pk, &kem.public_key(), fee);
    let dup_sig = alice
        .sign(&mut rng, MLDSA65_REGISTER_PQ_ADDR_DOMAIN, &dup_bind)
        .expect("sign dup");
    let dup_tx = VeyTx::RegisterPqAddress {
        from_pubkey: Box::new(alice.public_key()),
        nonce: 1,
        owner_pk,
        kem_pubkey: Box::new(kem.public_key()),
        fee_motes: fee,
        signature: Box::new(dup_sig),
    };
    let v_dup = VerifiedCryptoTx::verify(dup_tx).expect("stateless valid");
    assert_eq!(
        ledger.check_verified_tx_admissible(&v_dup),
        Err(LedgerError::DuplicatePqAddress)
    );
    assert_eq!(
        ledger.apply_verified_tx(&v_dup),
        Err(LedgerError::DuplicatePqAddress)
    );

    // Snapshot roundtrips identically and rejects tampered address_id.
    let snap = ledger.to_snapshot();
    let restored = LedgerState::from_snapshot(snap.clone()).expect("restore snapshot");
    assert_eq!(restored.pq_address_directory, ledger.pq_address_directory);
    let mut bad_snap = snap;
    bad_snap.pq_address_directory[0].address_id[0] ^= 0xFF;
    assert!(LedgerState::from_snapshot(bad_snap).is_err());
}

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use crate::redb::{
    compute_redb_header_mac_v2, hash_sorted_hashes, GenesisAllocationV2, RedbHeaderBodyV2,
    RedbSignedHeaderV2, RestitutionVaultV2, REDB_HEADER_KEY, REDB_HEADER_VERSION_V2, REDB_META,
    REDB_NULLIFIERS, REDB_VALID_ROOTS,
};
use crate::*;
use ::redb::ReadableTable;
use veylith_crypto::{
    derive_stealth_output, encrypt_note_memo, prove_blinding_excess, random_scalar,
    DeterministicRng, RangeProof64, StealthKeypair,
};
use veylith_ledger::{
    compute_tx_binding, FeeMarketState, ShieldedOutput, TransparentAccount, VeyTx, MOTES_PER_VYLT,
};

fn temp_store_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("veylith_storage_test_{}_{tag}", std::process::id()))
}

#[test]
fn file_store_roundtrips_ledger_with_blake3_and_poseidon2_roots() {
    let dir = temp_store_dir("roundtrip");
    let _ = fs::remove_dir_all(&dir);
    let store = FileLedgerStore::new(&dir);

    assert!(store.load_ledger().unwrap().is_none());

    let mut rng = DeterministicRng::from_seed(88);
    let mut ledger = LedgerState::bootstrap(100_000_000, [4u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let (out, shared) =
        derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let blind = random_scalar(&mut rng);
    let amt = 250 * MOTES_PER_VYLT;
    let fee = 10_000u64;
    let (commit, range) = RangeProof64::prove(&mut rng, amt, blind);
    let note = ShieldedOutput::new(
        out,
        commit,
        range,
        encrypt_note_memo(shared, &out, amt, blind, "persist-test"),
    );

    let anchor = ledger.accumulator.root();
    let bind = compute_tx_binding(1, anchor, amt + fee, 0, fee, &[], &[note.commitment_hash]);
    ledger
        .apply_tx(&VeyTx::Mixed {
            anchor_root: anchor,
            transparent_in_motes: amt + fee,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![note],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
        })
        .unwrap();

    store.save_ledger(&ledger).expect("save ledger succeeds");
    let loaded = store
        .load_ledger()
        .expect("load ledger succeeds")
        .expect("snapshot exists");

    assert_eq!(loaded.accumulator.root(), ledger.accumulator.root());
    assert_eq!(
        loaded.poseidon2_accumulator.root(),
        ledger.poseidon2_accumulator.root()
    );
    assert_eq!(loaded.shielded_pool_motes, ledger.shielded_pool_motes);
    assert_eq!(loaded.burned_fees_motes, ledger.burned_fees_motes);
    assert_eq!(loaded.committed_outputs.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn file_store_rejects_corrupted_state_file() {
    let dir = temp_store_dir("corrupt");
    let _ = fs::remove_dir_all(&dir);
    let store = FileLedgerStore::new(&dir);

    let ledger = LedgerState::bootstrap(100_000_000, [9u8; 32]).unwrap();
    store.save_ledger(&ledger).unwrap();

    let path = store.state_file_path();
    let mut raw = fs::read_to_string(&path).unwrap();
    raw = raw.replacen("500000", "500001", 1);
    fs::write(&path, raw).unwrap();

    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn file_store_recovers_from_backup_after_mid_rename_crash() {
    let dir = temp_store_dir("bak_recovery");
    let _ = fs::remove_dir_all(&dir);
    let store = FileLedgerStore::new(&dir);

    let ledger = LedgerState::bootstrap(100_000_000, [11u8; 32]).unwrap();
    store.save_ledger(&ledger).unwrap();

    let final_path = store.state_file_path();
    let bak_path = store.backup_file_path();
    fs::rename(&final_path, &bak_path).unwrap();
    assert!(!final_path.exists());
    assert!(bak_path.exists());

    let recovered = store
        .load_ledger()
        .expect("backup recovery succeeds")
        .expect("recovered state exists");
    assert_eq!(recovered.accumulator.root(), ledger.accumulator.root());
    assert!(final_path.exists(), "primary file must be restored");
    assert!(!bak_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_append_reload_compaction_and_corruption_rejection() {
    let dir = temp_store_dir("wal_e2e");
    let _ = fs::remove_dir_all(&dir);
    let store = FileLedgerStore::with_checkpoint_interval(&dir, 4);

    let mut rng = DeterministicRng::from_seed(140);
    let mut ledger = LedgerState::bootstrap(100_000_000, [5u8; 32]).unwrap();
    store.save_ledger(&ledger).expect("initial checkpoint");
    assert!(!store.wal_file_path().exists());

    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let fee = 10_000u64;

    let mut make_mint =
        |recipient: &StealthKeypair, val_vylt: u64, memo: &str, l: &mut LedgerState| {
            let amt = val_vylt * MOTES_PER_VYLT;
            let (out, shared) =
                derive_stealth_output(&recipient.address(), random_scalar(&mut rng), 0).unwrap();
            let blind = random_scalar(&mut rng);
            let (commit, range) = RangeProof64::prove(&mut rng, amt, blind);
            let note = ShieldedOutput::new(
                out,
                commit,
                range,
                encrypt_note_memo(shared, &out, amt, blind, memo),
            );
            let anchor = l.accumulator.root();
            let bind =
                compute_tx_binding(1, anchor, amt + fee, 0, fee, &[], &[note.commitment_hash]);
            let tx = VeyTx::Mixed {
                anchor_root: anchor,
                transparent_in_motes: amt + fee,
                transparent_out_motes: 0,
                shielded_inputs: vec![],
                shielded_outputs: vec![note],
                fee_motes: fee,
                excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
            };
            l.apply_tx(&tx).unwrap();
            tx
        };

    // Append 3 transactions via two batches -> remains in WAL (< interval 4).
    let tx1 = make_mint(&alice, 100, "w1", &mut ledger);
    let tx2 = make_mint(&bob, 200, "w2", &mut ledger);
    store
        .persist_batch(&ledger, &[tx1, tx2])
        .expect("batch 1 WAL");
    let tx3 = make_mint(&alice, 50, "w3", &mut ledger);
    store.persist_batch(&ledger, &[tx3]).expect("batch 2 WAL");
    assert!(
        store.wal_file_path().exists(),
        "WAL file must exist before compaction"
    );

    // Reloading must replay both WAL batches and match exact roots/pools.
    let reloaded = store
        .load_ledger()
        .expect("WAL reload succeeds")
        .expect("ledger present");
    assert_eq!(reloaded.accumulator.root(), ledger.accumulator.root());
    assert_eq!(
        reloaded.poseidon2_accumulator.root(),
        ledger.poseidon2_accumulator.root()
    );
    assert_eq!(reloaded.shielded_pool_motes, ledger.shielded_pool_motes);
    assert_eq!(reloaded.committed_outputs.len(), 3);

    // 1-bit flip in WAL must trigger ChecksumMismatch.
    let mut wal_bytes = fs::read(store.wal_file_path()).unwrap();
    let last = wal_bytes.len() - 1;
    wal_bytes[last] ^= 0x01;
    fs::write(store.wal_file_path(), &wal_bytes).unwrap();
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));

    // Restore valid WAL, then append tx #4 -> triggers auto-compaction deleting WAL.
    wal_bytes[last] ^= 0x01;
    fs::write(store.wal_file_path(), &wal_bytes).unwrap();
    let tx4 = make_mint(&bob, 75, "w4", &mut ledger);
    store
        .persist_batch(&ledger, &[tx4])
        .expect("batch 3 compacts");
    assert!(
        !store.wal_file_path().exists(),
        "reaching checkpoint interval must compact and delete WAL"
    );
    let compacted = store.load_ledger().unwrap().unwrap();
    assert_eq!(compacted.accumulator.root(), ledger.accumulator.root());
    assert_eq!(compacted.committed_outputs.len(), 4);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_store_incremental_persist_batch_reload_and_tamper_rejection() {
    use veylith_crypto::{derive_key_image_nullifier, prove_spend_auth};
    use veylith_ledger::ShieldedSpend;

    let dir = temp_store_dir("redb_e2e");
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb store");
    assert!(store.load_ledger().unwrap().is_none());

    let mut rng = DeterministicRng::from_seed(512);
    let mut ledger = LedgerState::bootstrap(100_000_000, [7u8; 32]).unwrap();
    store.save_ledger(&ledger).expect("initial redb save");

    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);
    let fee = 10_000u64;

    // Batch 1: Mixed shield to Alice (1 output).
    let amt = 300 * MOTES_PER_VYLT;
    let (out1, sh1) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b1 = random_scalar(&mut rng);
    let (c1, r1) = RangeProof64::prove(&mut rng, amt, b1);
    let note1 = ShieldedOutput::new(
        out1,
        c1,
        r1,
        encrypt_note_memo(sh1, &out1, amt, b1, "redb-mint"),
    );
    let a0 = ledger.accumulator.root();
    let bind1 = compute_tx_binding(1, a0, amt + fee, 0, fee, &[], &[note1.commitment_hash]);
    let tx1 = VeyTx::Mixed {
        anchor_root: a0,
        transparent_in_motes: amt + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note1.clone()],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b1, &bind1),
    };
    ledger.apply_tx(&tx1).unwrap();
    store
        .persist_batch(&ledger, &[tx1])
        .expect("persist batch 1");

    // Batch 2: Private transfer Alice -> Bob (1 input spent, 2 new outputs).
    let a1 = ledger.accumulator.root();
    let (sk_alice, _) = alice.recover_output(&note1.stealth).unwrap();
    let nf = derive_key_image_nullifier(sk_alice, &note1.commitment_hash);
    let mem_proof = ledger.accumulator.prove(0).unwrap();
    let send_amt = 120 * MOTES_PER_VYLT;
    let chg_amt = amt - fee - send_amt;

    let (out2, sh2) = derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let b2 = random_scalar(&mut rng);
    let (c2, r2) = RangeProof64::prove(&mut rng, send_amt, b2);
    let note2 = ShieldedOutput::new(
        out2,
        c2,
        r2,
        encrypt_note_memo(sh2, &out2, send_amt, b2, "redb-pay"),
    );

    let (out3, sh3) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 1).unwrap();
    let b3 = random_scalar(&mut rng);
    let (c3, r3) = RangeProof64::prove(&mut rng, chg_amt, b3);
    let note3 = ShieldedOutput::new(
        out3,
        c3,
        r3,
        encrypt_note_memo(sh3, &out3, chg_amt, b3, "redb-chg"),
    );

    let bind2 = compute_tx_binding(
        0,
        a1,
        0,
        0,
        fee,
        &[(note1.commitment_hash, nf)],
        &[note2.commitment_hash, note3.commitment_hash],
    );
    let (_, auth) = prove_spend_auth(&mut rng, sk_alice, &note1.commitment_hash, &bind2);
    let tx2 = VeyTx::Shielded {
        anchor_root: a1,
        inputs: vec![ShieldedSpend {
            asset_id: note1.asset_id,
            stealth: note1.stealth,
            value_commit: note1.value_commit,
            memo_digest: note1.memo.digest(),
            nullifier: nf,
            membership_proof: mem_proof,
            spend_auth: auth,
        }],
        outputs: vec![note2, note3],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, (b2 + b3) - b1, &bind2),
    };
    ledger.apply_tx(&tx2).unwrap();
    store
        .persist_batch(&ledger, &[tx2])
        .expect("persist batch 2");

    // Reload and verify exact equality across accumulators, pools, nullifiers, and outputs.
    let reloaded = store
        .load_ledger()
        .expect("redb reload succeeds")
        .expect("ledger exists");
    assert_eq!(reloaded.accumulator.root(), ledger.accumulator.root());
    assert_eq!(
        reloaded.poseidon2_accumulator.root(),
        ledger.poseidon2_accumulator.root()
    );
    assert_eq!(reloaded.committed_outputs.len(), 3);
    assert_eq!(reloaded.spent_nullifiers, ledger.spent_nullifiers);
    assert_eq!(reloaded.valid_roots, ledger.valid_roots);
    assert_eq!(reloaded.shielded_pool_motes, ledger.shielded_pool_motes);
    assert_eq!(reloaded.burned_fees_motes, ledger.burned_fees_motes);

    // Tamper 1 byte of a nullifier key (preserving count!) -> must fail ChecksumMismatch.
    let orig_nf = *ledger.spent_nullifiers.iter().next().unwrap();
    let mut bad_nf = orig_nf;
    bad_nf[0] ^= 0x80;
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut nf_tbl = wtxn.open_table(REDB_NULLIFIERS).unwrap();
            nf_tbl.remove(orig_nf.as_slice()).unwrap();
            nf_tbl.insert(bad_nf.as_slice(), 1u8).unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));
    // Restore nullifier before testing root tamper.
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut nf_tbl = wtxn.open_table(REDB_NULLIFIERS).unwrap();
            nf_tbl.remove(bad_nf.as_slice()).unwrap();
            nf_tbl.insert(orig_nf.as_slice(), 1u8).unwrap();
        }
        wtxn.commit().unwrap();
    }

    // Tamper 1 byte of a valid_root key (preserving count!) -> must fail ChecksumMismatch.
    let orig_root = *ledger.valid_roots.iter().next().unwrap();
    let mut bad_root = orig_root;
    bad_root[0] ^= 0x40;
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut roots_tbl = wtxn.open_table(REDB_VALID_ROOTS).unwrap();
            roots_tbl.remove(orig_root.as_slice()).unwrap();
            roots_tbl.insert(bad_root.as_slice(), 1u8).unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));

    // Tamper 1 byte in REDB_META header -> MAC check must reject with ChecksumMismatch.
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            let mut bytes = meta.get(REDB_HEADER_KEY).unwrap().unwrap().value().to_vec();
            bytes[5] ^= 0x01;
            meta.insert(REDB_HEADER_KEY, bytes.as_slice()).unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch | StorageError::Serialization(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_persists_and_reloads_ring_shielded_transactions() {
    use veylith_crypto::{
        derive_key_image, derive_stealth_output, encrypt_note_memo, prove_blinding_excess,
        random_scalar, DeterministicRng, RangeProof64, RingMember, RingSpendProof, StealthKeypair,
        ValueCommitment,
    };
    use veylith_ledger::{
        compute_ring_inputs_binding, compute_tx_binding, RingSpend, MOTES_PER_VYLT,
    };

    let dir = std::env::temp_dir().join(format!("veylith_redb_ring_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb store");

    let mut rng = DeterministicRng::from_seed(5511);
    let mut ledger = LedgerState::bootstrap(100_000_000, [8u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let bob = StealthKeypair::generate(&mut rng);

    let mut alice_blind = random_scalar(&mut rng);
    let mut alice_note = None;
    for i in 0..8usize {
        let target = if i == 3 {
            alice.address()
        } else {
            bob.address()
        };
        let (st, sh) = derive_stealth_output(&target, random_scalar(&mut rng), 0).unwrap();
        let b = random_scalar(&mut rng);
        let amt = 50 * MOTES_PER_VYLT;
        let (cm_pt, rp) = RangeProof64::prove(&mut rng, amt, b);
        let memo = encrypt_note_memo(sh, &st, amt, b, "ring-seed");
        let out = ShieldedOutput::new(st, cm_pt, rp, memo);
        let anchor = ledger.accumulator.root();
        let bind = compute_tx_binding(1, anchor, amt, 0, 0, &[], &[out.commitment_hash]);
        let tx = VeyTx::Mixed {
            anchor_root: anchor,
            transparent_in_motes: amt,
            transparent_out_motes: 0,
            shielded_inputs: vec![],
            shielded_outputs: vec![out.clone()],
            fee_motes: 0,
            excess_proof: prove_blinding_excess(&mut rng, b, &bind),
        };
        ledger.apply_tx(&tx).unwrap();
        if i == 3 {
            alice_blind = b;
            alice_note = Some(out);
        }
    }
    store.save_ledger(&ledger).unwrap();

    let anchor = ledger.accumulator.root();
    let in_note = alice_note.unwrap();
    let (sk, _) = alice.recover_output(&in_note.stealth).unwrap();
    let ring_indices: Vec<u64> = (0..8u64).collect();
    let ring: Vec<RingMember> = ledger
        .committed_outputs
        .iter()
        .map(|o| RingMember {
            output_pubkey: o.output.stealth.output_pubkey,
            value_commit: o.output.value_commit,
        })
        .collect();
    let fee = 10_000u64;
    let (st_out, sh_out) =
        derive_stealth_output(&bob.address(), random_scalar(&mut rng), 0).unwrap();
    let b_out = random_scalar(&mut rng);
    let (c_out, r_out) = RangeProof64::prove(&mut rng, 50 * MOTES_PER_VYLT - fee, b_out);
    let out = ShieldedOutput::new(
        st_out,
        c_out,
        r_out,
        encrypt_note_memo(
            sh_out,
            &st_out,
            50 * MOTES_PER_VYLT - fee,
            b_out,
            "redb-ring",
        ),
    );
    let pseudo_b = random_scalar(&mut rng);
    let ki_expected = derive_key_image(sk);
    let pc_expected = ValueCommitment::commit(50 * MOTES_PER_VYLT, pseudo_b);
    let bind = compute_ring_inputs_binding(
        anchor,
        fee,
        &[(ring_indices.as_slice(), ki_expected, pc_expected)],
        &[out.commitment_hash],
    );
    let (ki, pc, proof) =
        RingSpendProof::prove(&mut rng, &ring, 3, sk, alice_blind, pseudo_b, &bind).unwrap();
    let ring_spend = RingSpend {
        ring_indices,
        nullifier: ki,
        pseudo_commit: pc,
        proof,
    };

    let ring_tx = VeyTx::RingShielded {
        anchor_root: anchor,
        inputs: vec![ring_spend],
        outputs: vec![out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b_out - pseudo_b, &bind),
    };
    ledger.apply_tx(&ring_tx).unwrap();
    store.persist_batch(&ledger, &[ring_tx]).unwrap();

    let reloaded = store.load_ledger().unwrap().unwrap();
    assert_eq!(reloaded.accumulator.root(), ledger.accumulator.root());
    assert_eq!(reloaded.spent_nullifiers, ledger.spent_nullifiers);
    assert_eq!(reloaded.committed_outputs.len(), 9);
    assert_eq!(reloaded.burned_fees_motes, fee);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_store_roundtrips_monetary_policy_state() {
    use veylith_crypto::TrapdoorValidatorKey;
    use veylith_ledger::ValidatorEpochParticipation;

    let dir = temp_store_dir("redb_monetary");
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb store");

    let mut rng = DeterministicRng::from_seed(772);
    let mut ledger = LedgerState::bootstrap(100_000_000, [9u8; 32]).unwrap();
    let val = TrapdoorValidatorKey::generate(&mut rng);
    let sched = val.prepare_epoch(0, 8).unwrap();
    ledger
        .register_stake(
            0,
            8,
            val.burn_commitment,
            sched.epoch_slope_root,
            50_000 * MOTES_PER_VYLT,
        )
        .unwrap();

    ledger.fee_market.update_after_block(256);
    let alice = StealthKeypair::generate(&mut rng);
    let (st, sh) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b = random_scalar(&mut rng);
    let amt = 10 * MOTES_PER_VYLT;
    let fee = 15_000u64;
    let (cm, rp) = RangeProof64::prove(&mut rng, amt, b);
    let note = ShieldedOutput::new(
        st,
        cm,
        rp,
        encrypt_note_memo(sh, &st, amt, b, "monetary-persist"),
    );
    let anchor = ledger.accumulator.root();
    let bind = compute_tx_binding(1, anchor, amt + fee, 0, fee, &[], &[note.commitment_hash]);
    let tx = VeyTx::Mixed {
        anchor_root: anchor,
        transparent_in_motes: amt + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b, &bind),
    };
    ledger.apply_tx(&tx).unwrap();
    ledger
        .settle_epoch_rewards(
            0,
            &[ValidatorEpochParticipation {
                burn_commitment: val.burn_commitment,
                participated_rounds: 8,
            }],
        )
        .unwrap();

    // Trigger slash on validator -> 90% burn / 10% bounty.
    let d1 = [0x01u8; 32];
    let d2 = [0x02u8; 32];
    let s1 = val.sign_round_header(&sched, 1, d1).unwrap();
    let s2 = val.sign_round_header(&sched, 1, d2).unwrap();
    ledger
        .apply_tx(&VeyTx::Slash {
            burn_commitment: val.burn_commitment,
            digest_a: d1,
            sig_a: Box::new(s1),
            digest_b: d2,
            sig_b: Box::new(s2),
        })
        .unwrap();

    store.save_ledger(&ledger).expect("save monetary state");
    let reloaded = store.load_ledger().unwrap().unwrap();
    assert_eq!(reloaded.fee_market, ledger.fee_market);
    assert_eq!(reloaded.burned_fees_motes, ledger.burned_fees_motes);
    assert_eq!(reloaded.validator_tips_motes, ledger.validator_tips_motes);
    assert_eq!(
        reloaded.total_minted_rewards_motes,
        ledger.total_minted_rewards_motes
    );
    assert_eq!(
        reloaded.validator_rewards_pool_motes,
        ledger.validator_rewards_pool_motes
    );
    assert_eq!(reloaded.settled_reward_epochs, ledger.settled_reward_epochs);
    assert_eq!(reloaded.slash_burned_motes, 45_000 * MOTES_PER_VYLT);
    assert_eq!(reloaded.slash_bounty_motes, 5_000 * MOTES_PER_VYLT);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_store_migrates_authenticated_v2_header_and_rejects_tampered_v2() {
    let dir = temp_store_dir("redb_v2_migrate");
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb store");

    let ledger = LedgerState::bootstrap(100_000_000, [3u8; 32]).unwrap();
    store.save_ledger(&ledger).expect("initial save");

    // Rewrite REDB_META header with an authentic v2 header (legacy 80/5/9.5/0.5/5 JSON layout).
    let total_v2 = ledger.genesis.total_motes;
    let victim_v2 = (total_v2 / 1_000) * 800;
    let v2_body = RedbHeaderBodyV2 {
        version: REDB_HEADER_VERSION_V2,
        genesis: GenesisAllocationV2 {
            total_motes: total_v2,
            victim_vault_motes: victim_v2,
            post_mainnet_bootstrap_motes: (total_v2 / 1_000) * 50,
            dev_stream_motes: (total_v2 / 1_000) * 95,
            ops_gas_float_motes: (total_v2 / 1_000) * 5,
            security_audit_vault_motes: (total_v2 / 1_000) * 50,
        },
        restitution: RestitutionVaultV2 {
            merkle_root: ledger.restitution.merkle_root,
            remaining_motes: victim_v2,
            claimed_motes: 0,
            burned_motes: 0,
            closed: false,
            claimed_leaves: HashSet::new(),
        },
        transparent_pool_motes: ledger.transparent_pool_motes,
        shielded_pool_motes: ledger.shielded_pool_motes,
        burned_fees_motes: ledger.burned_fees_motes,
        shielded_asset_pools: Vec::new(),
        stakes: Vec::new(),
        total_slashed_motes: 0,
        accumulator_root: ledger.accumulator.root(),
        poseidon2_root: ledger.poseidon2_accumulator.root(),
        output_count: 0,
        nullifier_count: 0,
        root_count: 1,
        nullifiers_hash: hash_sorted_hashes(
            b"veylith.storage.redb.nullifiers.v1",
            &ledger.spent_nullifiers,
        ),
        valid_roots_hash: hash_sorted_hashes(
            b"veylith.storage.redb.valid_roots.v1",
            &ledger.valid_roots,
        ),
    };
    let v2_mac = compute_redb_header_mac_v2(&v2_body).unwrap();
    let v2_bytes = serde_json::to_vec(&RedbSignedHeaderV2 {
        body: v2_body,
        mac: v2_mac,
    })
    .unwrap();
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            meta.insert(REDB_HEADER_KEY, v2_bytes.as_slice()).unwrap();
        }
        wtxn.commit().unwrap();
    }

    let migrated = store
        .load_ledger()
        .expect("v2 header must load")
        .expect("ledger exists");
    assert_eq!(migrated.accumulator.root(), ledger.accumulator.root());
    assert_eq!(migrated.fee_market, FeeMarketState::default());

    // Corrupting v2 MAC is rejected with ChecksumMismatch.
    let mut bad_v2: RedbSignedHeaderV2 = serde_json::from_slice(&v2_bytes).unwrap();
    bad_v2.mac[0] ^= 0x01;
    let bad_bytes = serde_json::to_vec(&bad_v2).unwrap();
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            meta.insert(REDB_HEADER_KEY, bad_bytes.as_slice()).unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_store_roundtrips_transparent_accounts_and_dual_lane_txs() {
    use veylith_crypto::{
        derive_key_image, RingMember, RingSpendProof, TransparentKeypair, ValueCommitment,
    };
    use veylith_ledger::{
        compute_shield_tx_binding, compute_transparent_tx_binding, compute_unshield_inputs_binding,
        RingSpend, TransparentOutput, SHIELD_TX_SIG_DOMAIN, TRANSPARENT_TX_SIG_DOMAIN,
    };

    let dir = temp_store_dir("redb_dual_lane");
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb store");

    let mut rng = DeterministicRng::from_seed(919);
    let mut ledger = LedgerState::bootstrap(100_000_000, [9u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let decoy = StealthKeypair::generate(&mut rng);
    let exch = TransparentKeypair::generate(&mut rng);
    let custody = TransparentKeypair::generate(&mut rng);

    // 1) Shield 200 VYLT to Alice + 10 VYLT decoy output so ring size >= 2.
    let fund_amt = 200 * MOTES_PER_VYLT;
    let decoy_amt = 10 * MOTES_PER_VYLT;
    let fee = 10_000u64;
    let (st0, sh0) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b0 = random_scalar(&mut rng);
    let (cm0, rp0) = RangeProof64::prove(&mut rng, fund_amt, b0);
    let note0 = ShieldedOutput::new(
        st0,
        cm0,
        rp0,
        encrypt_note_memo(sh0, &st0, fund_amt, b0, "seed"),
    );
    let (st_d, sh_d) = derive_stealth_output(&decoy.address(), random_scalar(&mut rng), 1).unwrap();
    let b_d = random_scalar(&mut rng);
    let (cm_d, rp_d) = RangeProof64::prove(&mut rng, decoy_amt, b_d);
    let decoy0 = ShieldedOutput::new(
        st_d,
        cm_d,
        rp_d,
        encrypt_note_memo(sh_d, &st_d, decoy_amt, b_d, "decoy"),
    );
    let anchor0 = ledger.accumulator.root();
    let bind0 = compute_tx_binding(
        1,
        anchor0,
        fund_amt + decoy_amt + fee,
        0,
        fee,
        &[],
        &[note0.commitment_hash, decoy0.commitment_hash],
    );
    let tx_fund = VeyTx::Mixed {
        anchor_root: anchor0,
        transparent_in_motes: fund_amt + decoy_amt + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note0.clone(), decoy0.clone()],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b0 + b_d, &bind0),
    };
    ledger.apply_tx(&tx_fund).unwrap();
    store.persist_batch(&ledger, &[tx_fund]).unwrap();

    // 2) Unshield 120 VYLT to exchange keypair + shielded change back to Alice.
    let unshield_amt = 120 * MOTES_PER_VYLT;
    let chg_amt = fund_amt - unshield_amt - fee;
    let (st1, sh1) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b1 = random_scalar(&mut rng);
    let (cm1, rp1) = RangeProof64::prove(&mut rng, chg_amt, b1);
    let chg_out = ShieldedOutput::new(
        st1,
        cm1,
        rp1,
        encrypt_note_memo(sh1, &st1, chg_amt, b1, "change"),
    );
    let t_out = TransparentOutput {
        to_pubkey: exch.public_key(),
        amount_motes: unshield_amt,
        memo_tag: Some(777),
    };
    let anchor1 = ledger.accumulator.root();
    let (spend_sk0, _) = alice.recover_output(&note0.stealth).unwrap();
    let ring_indices = vec![0u64, 1u64];
    let ring = vec![
        RingMember {
            output_pubkey: note0.stealth.output_pubkey,
            value_commit: note0.value_commit,
        },
        RingMember {
            output_pubkey: decoy0.stealth.output_pubkey,
            value_commit: decoy0.value_commit,
        },
    ];
    let pseudo_b = random_scalar(&mut rng);
    let provisional_nf = derive_key_image(spend_sk0);
    let pseudo_c = ValueCommitment::commit(fund_amt, pseudo_b);
    let bind_unshield = compute_unshield_inputs_binding(
        anchor1,
        &[(ring_indices.as_slice(), provisional_nf, pseudo_c)],
        &[chg_out.commitment_hash],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (nf0, pc0, rp_u0) =
        RingSpendProof::prove(&mut rng, &ring, 0, spend_sk0, b0, pseudo_b, &bind_unshield).unwrap();
    let tx_unshield = VeyTx::Unshield {
        anchor_root: anchor1,
        inputs: vec![RingSpend {
            ring_indices,
            nullifier: nf0,
            pseudo_commit: pc0,
            proof: rp_u0,
        }],
        shielded_change: vec![chg_out],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b1 - pseudo_b, &bind_unshield),
    };
    ledger.apply_tx(&tx_unshield).unwrap();
    store.persist_batch(&ledger, &[tx_unshield]).unwrap();

    // 3) Transparent transfer: exchange -> custody (50 VYLT + fee).
    let xfer_amt = 50 * MOTES_PER_VYLT;
    let xfer_outs = vec![TransparentOutput {
        to_pubkey: custody.public_key(),
        amount_motes: xfer_amt,
        memo_tag: Some(888),
    }];
    let bind_t = compute_transparent_tx_binding(&exch.public_key(), 0, &xfer_outs, fee);
    let (sig_r_t, sig_s_t) = exch.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &bind_t);
    let tx_transparent = VeyTx::Transparent {
        from_pubkey: exch.public_key(),
        nonce: 0,
        outputs: xfer_outs,
        fee_motes: fee,
        sig_r: sig_r_t,
        sig_s: sig_s_t,
    };
    ledger.apply_tx(&tx_transparent).unwrap();
    store.persist_batch(&ledger, &[tx_transparent]).unwrap();

    // 4) Reshield 25 VYLT from custody -> Alice stealth note.
    let reshield_amt = 25 * MOTES_PER_VYLT;
    let (st2, sh2) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b2 = random_scalar(&mut rng);
    let (cm2, rp2) = RangeProof64::prove(&mut rng, reshield_amt, b2);
    let note2 = ShieldedOutput::new(
        st2,
        cm2,
        rp2,
        encrypt_note_memo(sh2, &st2, reshield_amt, b2, "reshield"),
    );
    let anchor2 = ledger.accumulator.root();
    let bind_shield = compute_shield_tx_binding(
        anchor2,
        &custody.public_key(),
        0,
        reshield_amt + fee,
        &[note2.commitment_hash],
        fee,
    );
    let (sig_r_s, sig_s_s) = custody.sign(&mut rng, SHIELD_TX_SIG_DOMAIN, &bind_shield);
    let tx_shield = VeyTx::Shield {
        anchor_root: anchor2,
        from_pubkey: custody.public_key(),
        nonce: 0,
        transparent_in_motes: reshield_amt + fee,
        outputs: vec![note2],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b2, &bind_shield),
        sig_r: sig_r_s,
        sig_s: sig_s_s,
    };
    ledger.apply_tx(&tx_shield).unwrap();
    store.persist_batch(&ledger, &[tx_shield]).unwrap();
    drop(store);

    let reopened = RedbLedgerStore::open(&dir).expect("reopen redb store");
    let loaded = reopened
        .load_ledger()
        .expect("load ledger")
        .expect("ledger present");
    assert_eq!(loaded.transparent_accounts, ledger.transparent_accounts);
    assert_eq!(loaded.spent_nullifiers, ledger.spent_nullifiers);
    assert_eq!(loaded.accumulator.root(), ledger.accumulator.root());
    assert_eq!(
        loaded.poseidon2_accumulator.root(),
        ledger.poseidon2_accumulator.root()
    );
    assert_eq!(
        loaded.transparent_accounts[&exch.public_key()],
        TransparentAccount {
            balance_motes: unshield_amt - xfer_amt - fee,
            nonce: 1,
        }
    );
    assert_eq!(
        loaded.transparent_accounts[&custody.public_key()],
        TransparentAccount {
            balance_motes: xfer_amt - reshield_amt - fee,
            nonce: 1,
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_preserves_valid_roots_fifo_order_and_rejects_tampered_order() {
    use veylith_crypto::{prove_blinding_excess, TransparentKeypair};
    use veylith_ledger::{compute_shield_tx_binding, SHIELD_TX_SIG_DOMAIN};

    let dir = temp_store_dir("redb_roots_fifo");
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb store");

    let mut rng = DeterministicRng::from_seed(909);
    let mut ledger = LedgerState::bootstrap(100_000_000, [6u8; 32]).unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let alice_t = TransparentKeypair::derive_from_spend_key(&alice.spend_sk);
    let fee = veylith_ledger::DEFAULT_MIN_BASE_FEE_MOTES;

    // Seed initial shielded notes + unshield to alice_t so subsequent Shield batches grow valid_roots.
    let decoy = StealthKeypair::generate(&mut rng);
    let seed_amt = 100 * MOTES_PER_VYLT;
    let decoy_amt = 10 * MOTES_PER_VYLT;
    let (out0, sh0) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let b0 = random_scalar(&mut rng);
    let (c0, r0) = RangeProof64::prove(&mut rng, seed_amt, b0);
    let note0 = ShieldedOutput::new(
        out0,
        c0,
        r0,
        encrypt_note_memo(sh0, &out0, seed_amt, b0, "fifo-seed"),
    );
    let (out_d, sh_d) =
        derive_stealth_output(&decoy.address(), random_scalar(&mut rng), 1).unwrap();
    let b_d = random_scalar(&mut rng);
    let (c_d, r_d) = RangeProof64::prove(&mut rng, decoy_amt, b_d);
    let decoy0 = ShieldedOutput::new(
        out_d,
        c_d,
        r_d,
        encrypt_note_memo(sh_d, &out_d, decoy_amt, b_d, "fifo-decoy"),
    );
    let a0 = ledger.accumulator.root();
    let bind0 = compute_tx_binding(
        1,
        a0,
        seed_amt + decoy_amt + fee,
        0,
        fee,
        &[],
        &[note0.commitment_hash, decoy0.commitment_hash],
    );
    let tx0 = VeyTx::Mixed {
        anchor_root: a0,
        transparent_in_motes: seed_amt + decoy_amt + fee,
        transparent_out_motes: 0,
        shielded_inputs: vec![],
        shielded_outputs: vec![note0, decoy0],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, b0 + b_d, &bind0),
    };
    ledger.apply_tx(&tx0).unwrap();
    store.save_ledger(&ledger).unwrap();

    let indexed0 = ledger.committed_outputs[0].clone();
    let indexed1 = ledger.committed_outputs[1].clone();
    let (sk0, _) = alice.recover_output(&indexed0.output.stealth).unwrap();
    let ring_indices = vec![0u64, 1u64];
    let ring = vec![
        veylith_crypto::RingMember {
            output_pubkey: indexed0.output.stealth.output_pubkey,
            value_commit: indexed0.output.value_commit,
        },
        veylith_crypto::RingMember {
            output_pubkey: indexed1.output.stealth.output_pubkey,
            value_commit: indexed1.output.value_commit,
        },
    ];
    let pb0 = random_scalar(&mut rng);
    let nf0 = veylith_crypto::derive_key_image(sk0);
    let pc0 = veylith_crypto::ValueCommitment::commit(seed_amt, pb0);
    let a1 = ledger.accumulator.root();
    let t_out = veylith_ledger::TransparentOutput {
        to_pubkey: alice_t.public_key(),
        amount_motes: seed_amt - fee,
        memo_tag: None,
    };
    let bind1 = veylith_ledger::compute_unshield_inputs_binding(
        a1,
        &[(ring_indices.as_slice(), nf0, pc0)],
        &[],
        std::slice::from_ref(&t_out),
        fee,
    );
    let (ki0, pc_out0, rp0) =
        veylith_crypto::RingSpendProof::prove(&mut rng, &ring, 0, sk0, b0, pb0, &bind1).unwrap();
    let tx1 = VeyTx::Unshield {
        anchor_root: a1,
        inputs: vec![veylith_ledger::RingSpend {
            ring_indices,
            nullifier: ki0,
            pseudo_commit: pc_out0,
            proof: rp0,
        }],
        shielded_change: vec![],
        transparent_outputs: vec![t_out],
        fee_motes: fee,
        excess_proof: prove_blinding_excess(&mut rng, -pb0, &bind1),
    };
    ledger.apply_tx(&tx1).unwrap();
    store.persist_batch(&ledger, &[tx1]).unwrap();

    for nonce in 0..8u64 {
        let amt = 10_000u64;
        let gross = amt + fee;
        let (st, sh) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
        let blind = random_scalar(&mut rng);
        let (cm, rp) = RangeProof64::prove(&mut rng, amt, blind);
        let note = ShieldedOutput::new(
            st,
            cm,
            rp,
            encrypt_note_memo(sh, &st, amt, blind, "fifo-step"),
        );
        let anchor = ledger.accumulator.root();
        let bind = compute_shield_tx_binding(
            anchor,
            &alice_t.public_key(),
            nonce,
            gross,
            &[note.commitment_hash],
            fee,
        );
        let (sr, ss) = alice_t.sign(&mut rng, SHIELD_TX_SIG_DOMAIN, &bind);
        let s_tx = VeyTx::Shield {
            anchor_root: anchor,
            from_pubkey: alice_t.public_key(),
            nonce,
            transparent_in_motes: gross,
            outputs: vec![note],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
            sig_r: sr,
            sig_s: ss,
        };
        ledger.apply_tx(&s_tx).unwrap();
        store.persist_batch(&ledger, &[s_tx]).unwrap();
    }

    let expected_order = ledger.valid_roots_ordered();
    let loaded = store.load_ledger().unwrap().unwrap();
    assert_eq!(loaded.valid_roots_ordered(), expected_order);

    // Tampering valid_roots_order in meta must be detected via ChecksumMismatch.
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            let mut bytes = meta
                .get(crate::redb::REDB_VALID_ROOTS_ORDER_KEY)
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            bytes[0] ^= 0xFF;
            meta.insert(crate::redb::REDB_VALID_ROOTS_ORDER_KEY, bytes.as_slice())
                .unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));

    // Removing valid_roots_order when header commits to it must also fail closed.
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            meta.remove(crate::redb::REDB_VALID_ROOTS_ORDER_KEY)
                .unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_and_file_stores_enforce_anti_equivocation_wal_and_authenticate_consensus_state() {
    let dir_redb = temp_store_dir("redb_consensus_wal");
    let dir_file = temp_store_dir("file_consensus_wal");
    let _ = fs::remove_dir_all(&dir_redb);
    let _ = fs::remove_dir_all(&dir_file);

    let redb_store = RedbLedgerStore::open(&dir_redb).expect("open redb");
    let file_store = FileLedgerStore::new(&dir_file);

    let author = [0x21u8; 32];
    let digest_a = [0xAAu8; 32];
    let digest_b = [0xBBu8; 32];
    let payload = b"{\"epoch\":1,\"next_round\":4}";

    for store in [
        &redb_store as &dyn LedgerStore,
        &file_store as &dyn LedgerStore,
    ] {
        assert!(store.load_consensus_state().unwrap().is_none());
        assert!(store.load_signed_rounds(1).unwrap().is_empty());

        store.record_signed_round(1, 0, author, digest_a).unwrap();
        // Idempotent re-recording of identical digest must pass.
        store.record_signed_round(1, 0, author, digest_a).unwrap();
        // Conflicting digest for same (epoch, round, author) must be blocked.
        let blocked = store.record_signed_round(1, 0, author, digest_b);
        assert_eq!(
            blocked,
            Err(StorageError::EquivocationBlocked { epoch: 1, round: 0 })
        );

        let rounds = store.load_signed_rounds(1).unwrap();
        assert_eq!(rounds, vec![(0, author, digest_a)]);
        assert!(store.load_signed_rounds(2).unwrap().is_empty());

        store.save_consensus_state(payload).unwrap();
        assert_eq!(
            store.load_consensus_state().unwrap().as_deref(),
            Some(payload.as_slice())
        );
    }

    // Tampering consensus bytes in redb triggers ChecksumMismatch.
    {
        let wtxn = redb_store.db.begin_write().unwrap();
        {
            let mut tbl = wtxn.open_table(crate::redb::REDB_CONSENSUS_META).unwrap();
            tbl.insert("state", b"{\"epoch\":99}".as_slice()).unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        redb_store.load_consensus_state(),
        Err(StorageError::ChecksumMismatch)
    ));

    // Tampering consensus_state.bin in file store triggers ChecksumMismatch.
    let bin_path = dir_file.join("consensus_state.bin");
    let mut raw = fs::read(&bin_path).unwrap();
    raw[33] ^= 0xFF;
    fs::write(&bin_path, &raw).unwrap();
    assert!(matches!(
        file_store.load_consensus_state(),
        Err(StorageError::ChecksumMismatch)
    ));

    // Reject consensus state payloads exceeding MAX_CONSENSUS_STATE_BYTES.
    assert!(
        crate::redb::validate_consensus_state_len(crate::redb::MAX_CONSENSUS_STATE_BYTES).is_ok()
    );
    assert!(matches!(
        crate::redb::validate_consensus_state_len(crate::redb::MAX_CONSENSUS_STATE_BYTES + 1),
        Err(StorageError::InvalidSnapshot(_))
    ));

    let _ = fs::remove_dir_all(&dir_redb);
    let _ = fs::remove_dir_all(&dir_file);
}

#[test]
fn redb_and_file_stores_roundtrip_and_authenticate_bonds_ecosystem_and_pool_freeze() {
    use veylith_crypto::{TransparentKeypair, TrapdoorValidatorKey};
    use veylith_ledger::{
        compute_pq_recovery_commitment, compute_shield_tx_binding, compute_transparent_tx_binding,
        TransparentOutput, ValidatorEpochParticipation, DEFAULT_MIN_BASE_FEE_MOTES,
        MIN_VALIDATOR_SELF_BOND_MOTES, SHIELD_TX_SIG_DOMAIN, TRANSPARENT_TX_SIG_DOMAIN,
    };

    let dir_redb = temp_store_dir("redb_veilstake_freeze");
    let dir_file = temp_store_dir("file_veilstake_freeze");
    let _ = fs::remove_dir_all(&dir_redb);
    let _ = fs::remove_dir_all(&dir_file);

    let redb_store = RedbLedgerStore::open(&dir_redb).expect("open redb");
    let file_store = FileLedgerStore::new(&dir_file);

    let mut rng = DeterministicRng::from_seed(9_090);
    let mut ledger = LedgerState::bootstrap(100_000_000, [5u8; 32]).unwrap();
    let ops = TransparentKeypair::generate(&mut rng);
    let val_self = TransparentKeypair::generate(&mut rng);
    let del = TransparentKeypair::generate(&mut rng);
    let val_eco = TransparentKeypair::generate(&mut rng);
    let trap_self = TrapdoorValidatorKey::generate(&mut rng);
    let trap_eco = TrapdoorValidatorKey::generate(&mut rng);
    let fee = DEFAULT_MIN_BASE_FEE_MOTES;

    // Assign OpsGasFloat to `ops` first, then shield 200 VYLT via VeyTx::Shield and fund validators.
    ledger
        .assign_ops_gas_float_to_account(ops.public_key())
        .unwrap();
    let alice = StealthKeypair::generate(&mut rng);
    let (st, sh) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
    let blind = random_scalar(&mut rng);
    let shield_amt = 200 * MOTES_PER_VYLT;
    let (cm, rp) = RangeProof64::prove(&mut rng, shield_amt, blind);
    let note = ShieldedOutput::new(
        st,
        cm,
        rp,
        encrypt_note_memo(sh, &st, shield_amt, blind, "freeze-seed"),
    );
    let a0 = ledger.accumulator.root();
    let s_bind = compute_shield_tx_binding(
        a0,
        &ops.public_key(),
        0,
        shield_amt + fee,
        &[note.commitment_hash],
        fee,
    );
    let (sr, ss) = ops.sign(&mut rng, SHIELD_TX_SIG_DOMAIN, &s_bind);
    ledger
        .apply_tx(&VeyTx::Shield {
            anchor_root: a0,
            from_pubkey: ops.public_key(),
            nonce: 0,
            transparent_in_motes: shield_amt + fee,
            outputs: vec![note],
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, blind, &s_bind),
            sig_r: sr,
            sig_s: ss,
        })
        .unwrap();

    let outs = vec![
        TransparentOutput {
            to_pubkey: val_self.public_key(),
            amount_motes: 25_000 * MOTES_PER_VYLT,
            memo_tag: None,
        },
        TransparentOutput {
            to_pubkey: del.public_key(),
            amount_motes: 50_000 * MOTES_PER_VYLT,
            memo_tag: None,
        },
    ];
    let t_bind = compute_transparent_tx_binding(&ops.public_key(), 1, &outs, fee);
    let (tr, ts) = ops.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &t_bind);
    ledger
        .apply_tx(&VeyTx::Transparent {
            from_pubkey: ops.public_key(),
            nonce: 1,
            outputs: outs,
            fee_motes: fee,
            sig_r: tr,
            sig_s: ts,
        })
        .unwrap();

    ledger
        .register_validator_bond(
            val_self.public_key(),
            trap_self.burn_commitment,
            MIN_VALIDATOR_SELF_BOND_MOTES,
        )
        .unwrap();
    ledger
        .delegate_to_validator(
            del.public_key(),
            val_self.public_key(),
            20_000 * MOTES_PER_VYLT,
        )
        .unwrap();

    let eco_grant = 18_000 * MOTES_PER_VYLT;
    ledger
        .grant_ecosystem_validator_bond(val_eco.public_key(), trap_eco.burn_commitment, eco_grant)
        .unwrap();
    ledger
        .register_validator_epoch_stake(0, 100, &val_eco.public_key(), [0x44; 32])
        .unwrap();
    ledger
        .settle_epoch_rewards(
            0,
            &[ValidatorEpochParticipation {
                burn_commitment: trap_eco.burn_commitment,
                participated_rounds: 90,
            }],
        )
        .unwrap();

    // Pre-freeze PQ recovery registration, freeze, and post-freeze recovery.
    let pq_seed = [0x99u8; 32];
    let rec_amt = shield_amt;
    let rec_cm = compute_pq_recovery_commitment(&pq_seed, &ops.public_key(), rec_amt);
    let (alice_sk, _) = alice
        .recover_output(&ledger.committed_outputs[0].output.stealth)
        .unwrap();
    let pq_proof = veylith_ledger::PqRecoveryRegistrationProof::prove(
        &mut rng,
        ledger.accumulator.root(),
        0,
        &ledger.committed_outputs[0].output,
        alice_sk,
        blind,
        ledger.accumulator.prove(0).unwrap(),
        rec_cm,
        rec_amt,
    );
    ledger
        .register_pq_recovery_commitment(rec_cm, rec_amt, &pq_proof)
        .unwrap();
    ledger.freeze_shielded_pool(1).unwrap();
    ledger
        .recover_frozen_shielded_note(&pq_seed, ops.public_key(), rec_amt)
        .unwrap();

    for store in [
        &redb_store as &dyn LedgerStore,
        &file_store as &dyn LedgerStore,
    ] {
        store.save_ledger(&ledger).expect("save ledger succeeds");
        let loaded = store
            .load_ledger()
            .expect("load succeeds")
            .expect("present");
        assert_eq!(loaded.validator_bonds, ledger.validator_bonds);
        assert_eq!(
            loaded.ecosystem_infra_remaining_motes,
            ledger.ecosystem_infra_remaining_motes
        );
        assert_eq!(
            loaded.ecosystem_infra_vested_released_motes,
            ledger.ecosystem_infra_vested_released_motes
        );
        assert_eq!(loaded.pool_freeze, ledger.pool_freeze);
        assert_eq!(loaded.shielded_pool_motes, ledger.shielded_pool_motes);
        assert_eq!(loaded.transparent_accounts, ledger.transparent_accounts);
    }

    // Tamper 1 byte of the persisted JSON envelope in FileLedgerStore -> ChecksumMismatch.
    let file_path = file_store.state_file_path();
    let mut raw_json = fs::read_to_string(&file_path).unwrap();
    let needle = format!(
        "\\\"frozen_pool_cap_motes\\\":{}",
        ledger.pool_freeze.frozen_pool_cap_motes
    );
    let replacement = format!(
        "\\\"frozen_pool_cap_motes\\\":{}",
        ledger.pool_freeze.frozen_pool_cap_motes + 1
    );
    assert!(raw_json.contains(&needle));
    raw_json = raw_json.replacen(&needle, &replacement, 1);
    fs::write(&file_path, raw_json).unwrap();
    assert!(matches!(
        file_store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));

    // Tamper REDB_META header bytes in RedbLedgerStore -> ChecksumMismatch or Serialization error.
    {
        let wtxn = redb_store.db.begin_write().unwrap();
        {
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            let mut bytes = meta.get(REDB_HEADER_KEY).unwrap().unwrap().value().to_vec();
            let idx = bytes.len() / 2;
            bytes[idx] ^= 0x01;
            meta.insert(REDB_HEADER_KEY, bytes.as_slice()).unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        redb_store.load_ledger(),
        Err(StorageError::ChecksumMismatch | StorageError::Serialization(_))
    ));

    let _ = fs::remove_dir_all(&dir_redb);
    let _ = fs::remove_dir_all(&dir_file);
}

#[test]
fn file_store_recovers_signed_rounds_from_backup_after_mid_rename_crash() {
    let dir = temp_store_dir("signed-rounds-bak-recovery");
    let _ = fs::remove_dir_all(&dir);
    let store = FileLedgerStore::new(&dir);
    let author = [0x22u8; 32];
    let digest_a = [0xAAu8; 32];
    let digest_b = [0xBBu8; 32];

    store.record_signed_round(1, 3, author, digest_a).unwrap();
    let final_path = dir.join("signed_rounds.json");
    let bak_path = store.signed_rounds_backup_file_path();
    fs::rename(&final_path, &bak_path).expect("simulate mid-rename crash");
    assert!(!final_path.exists());
    assert!(bak_path.exists());

    let loaded = store.load_signed_rounds(1).expect("recover from .bak");
    assert_eq!(loaded, vec![(3, author, digest_a)]);
    assert!(final_path.exists());
    assert_eq!(
        store.record_signed_round(1, 3, author, digest_b),
        Err(StorageError::EquivocationBlocked { epoch: 1, round: 3 })
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn file_wal_updates_fee_market_tolerates_torn_tail_and_avoids_double_replay_while_redb_authenticates_anti_equivocation(
) {
    use veylith_crypto::TransparentKeypair;
    use veylith_ledger::{
        compute_transparent_tx_binding, TransparentOutput, TRANSPARENT_TX_SIG_DOMAIN,
    };

    let dir_file = temp_store_dir("wal_torn_and_fee_market");
    let dir_redb = temp_store_dir("redb_anti_eq_mac");
    let _ = fs::remove_dir_all(&dir_file);
    let _ = fs::remove_dir_all(&dir_redb);

    let file_store = FileLedgerStore::with_checkpoint_interval(&dir_file, 100);
    let mut rng = DeterministicRng::from_seed(9_100);
    let mut ledger = LedgerState::bootstrap(100_000_000, [7u8; 32]).unwrap();
    let alice = TransparentKeypair::generate(&mut rng);
    let bob = TransparentKeypair::generate(&mut rng);
    ledger
        .assign_ops_gas_float_to_account(alice.public_key())
        .unwrap();
    file_store.save_ledger(&ledger).unwrap();

    let fee = ledger.fee_market.base_fee_motes;
    let outs = vec![TransparentOutput {
        to_pubkey: bob.public_key(),
        amount_motes: 1_000 * MOTES_PER_VYLT,
        memo_tag: None,
    }];
    let bind = compute_transparent_tx_binding(&alice.public_key(), 0, &outs, fee);
    let (sr, ss) = alice.sign(&mut rng, TRANSPARENT_TX_SIG_DOMAIN, &bind);
    let tx = VeyTx::Transparent {
        from_pubkey: alice.public_key(),
        nonce: 0,
        outputs: outs,
        fee_motes: fee,
        sig_r: sr,
        sig_s: ss,
    };
    ledger.apply_tx(&tx).unwrap();
    ledger.fee_market.update_after_block(1);
    file_store.persist_batch(&ledger, &[tx]).unwrap();

    // Simulate a torn trailing WAL record appended after a valid batch.
    let mut wal_bytes = fs::read(file_store.wal_file_path()).unwrap();
    let valid_len = wal_bytes.len();
    wal_bytes.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0xAB, 0xCD]);
    fs::write(file_store.wal_file_path(), &wal_bytes).unwrap();

    let reloaded = file_store.load_ledger().unwrap().unwrap();
    assert_eq!(reloaded.fee_market, ledger.fee_market);
    assert_eq!(reloaded.transparent_accounts, ledger.transparent_accounts);
    assert_eq!(
        fs::read(file_store.wal_file_path()).unwrap().len(),
        valid_len
    );

    // Simulate crash inside save_ledger after writing ledger_state.json but before unlinking ledger.wal.
    let stale_wal = fs::read(file_store.wal_file_path()).unwrap();
    file_store.save_ledger(&ledger).unwrap();
    fs::write(file_store.wal_file_path(), &stale_wal).unwrap();
    let post_crash = file_store.load_ledger().unwrap().unwrap();
    assert_eq!(post_crash.transparent_accounts, ledger.transparent_accounts);
    assert!(!file_store.wal_file_path().exists());

    // RedbLedgerStore detects tampering of REDB_ANTI_EQUIVOCATION via its MAC.
    let redb_store = RedbLedgerStore::open(&dir_redb).unwrap();
    let author = [0x44u8; 32];
    let digest = [0x55u8; 32];
    redb_store
        .record_signed_round(1, 0, author, digest)
        .unwrap();
    assert_eq!(
        redb_store.load_signed_rounds(1).unwrap(),
        vec![(0, author, digest)]
    );
    {
        let mut fake_key = [0u8; 48];
        fake_key[..8].copy_from_slice(&1u64.to_be_bytes());
        fake_key[8..16].copy_from_slice(&9u64.to_be_bytes());
        fake_key[16..48].copy_from_slice(&[0x99u8; 32]);
        let wtxn = redb_store.db.begin_write().unwrap();
        {
            let mut tbl = wtxn
                .open_table(crate::redb::REDB_ANTI_EQUIVOCATION)
                .unwrap();
            tbl.insert(fake_key.as_slice(), [0x11u8; 32].as_slice())
                .unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        redb_store.load_signed_rounds(1),
        Err(StorageError::ChecksumMismatch)
    ));

    let _ = fs::remove_dir_all(&dir_file);
    let _ = fs::remove_dir_all(&dir_redb);
}

#[test]
fn redb_persist_batch_at_511_valid_roots_window_boundary_reloads_cleanly() {
    use veylith_crypto::{
        derive_stealth_output, encrypt_note_memo, prove_blinding_excess, random_scalar,
        DeterministicRng, RangeProof64, StealthKeypair,
    };
    use veylith_ledger::{compute_tx_binding, ShieldedOutput, VeyTx, MAX_VALID_ROOTS};

    let dir = std::env::temp_dir().join(format!(
        "veylith_redb_root511_boundary_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb");

    let mut rng = DeterministicRng::from_seed(3301);
    let alice = StealthKeypair::generate(&mut rng);
    let mut ledger = LedgerState::bootstrap(100_000_000, [0x11; 32]).unwrap();

    // Populate valid_roots to MAX_VALID_ROOTS - 1 (511) entries and persist baseline.
    let fill_count = MAX_VALID_ROOTS - ledger.valid_roots.len() - 1;
    for i in 0..fill_count {
        let (st, sh) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), 0).unwrap();
        let blind = random_scalar(&mut rng);
        let (cm, rp) = RangeProof64::prove(&mut rng, 1000, blind);
        let memo = encrypt_note_memo(sh, &st, 1000, blind, &format!("seed-{i}"));
        let out = ShieldedOutput::new(st, cm, rp, memo);
        ledger.insert_shielded_note(out).unwrap();
    }
    assert_eq!(ledger.valid_roots.len(), MAX_VALID_ROOTS - 1);
    store.save_ledger(&ledger).expect("save 511-root baseline");

    // Apply a 2-tx batch that adds 2 roots and evicts 1 root, landing at exactly MAX_VALID_ROOTS (512).
    let mut batch = Vec::with_capacity(2);
    for j in 0..2u32 {
        let anchor = ledger.accumulator.root();
        let (st, sh) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), j).unwrap();
        let blind = random_scalar(&mut rng);
        let amt = 50_000u64;
        let fee = 10_000u64;
        let (cm, rp) = RangeProof64::prove(&mut rng, amt, blind);
        let memo = encrypt_note_memo(sh, &st, amt, blind, "boundary");
        let out = ShieldedOutput::new(st, cm, rp, memo);
        let binding = compute_tx_binding(1, anchor, amt + fee, 0, fee, &[], &[out.commitment_hash]);
        let excess = prove_blinding_excess(&mut rng, blind, &binding);
        let tx = VeyTx::Mixed {
            anchor_root: anchor,
            transparent_in_motes: amt + fee,
            transparent_out_motes: 0,
            shielded_inputs: Vec::new(),
            shielded_outputs: vec![out],
            fee_motes: fee,
            excess_proof: excess,
        };
        ledger.apply_tx(&tx).expect("apply boundary mixed tx");
        batch.push(tx);
    }
    assert_eq!(ledger.valid_roots.len(), MAX_VALID_ROOTS);
    store
        .persist_batch(&ledger, &batch)
        .expect("persist 2-tx boundary batch");

    let reloaded = store
        .load_ledger()
        .expect("reload after 511->512 boundary batch must not fail ChecksumMismatch")
        .expect("ledger present");
    assert_eq!(reloaded.accumulator.root(), ledger.accumulator.root());
    assert_eq!(reloaded.valid_roots_ordered(), ledger.valid_roots_ordered());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_missing_anti_equivocation_mac_is_rejected_and_empty_wave_fee_updates_persist() {
    let dir = std::env::temp_dir().join(format!(
        "veylith_anti_eq_mac_and_empty_wave_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let redb_dir = dir.join("redb");
    let file_dir = dir.join("file");
    let redb = RedbLedgerStore::open(&redb_dir).expect("open redb");
    let file = FileLedgerStore::with_checkpoint_interval(&file_dir, 64);

    // Record a signed round, then delete REDB_ANTI_EQUIVOCATION_MAC_KEY to simulate tamper.
    redb.record_signed_round(1, 0, [0xAA; 32], [0xBB; 32])
        .expect("record signed round");
    {
        let w = redb.db.begin_write().expect("begin write");
        {
            let mut meta = w
                .open_table(crate::redb::REDB_META)
                .expect("open meta table");
            meta.remove(crate::redb::REDB_ANTI_EQUIVOCATION_MAC_KEY)
                .expect("remove anti-equivocation mac");
        }
        w.commit().expect("commit tamper");
    }
    assert_eq!(
        redb.load_signed_rounds(1),
        Err(StorageError::ChecksumMismatch)
    );
    assert_eq!(
        redb.record_signed_round(1, 1, [0xAA; 32], [0xCC; 32]),
        Err(StorageError::ChecksumMismatch)
    );

    // Empty-wave fee_market decay must survive crash recovery in both RedbLedgerStore and FileLedgerStore.
    let mut ledger = LedgerState::bootstrap(100_000_000, [0x61; 32]).unwrap();
    ledger.fee_market.base_fee_motes = 20_000;
    redb.save_ledger(&ledger).expect("save baseline redb");
    file.save_ledger(&ledger).expect("save baseline file");

    ledger.fee_market.update_after_block(0);
    let expected_fee = ledger.fee_market.base_fee_motes;
    assert!(expected_fee < 20_000);
    redb.persist_batch(&ledger, &[])
        .expect("persist empty wave redb");
    file.persist_batch(&ledger, &[])
        .expect("persist empty wave file");

    let loaded_redb = redb.load_ledger().unwrap().unwrap();
    let loaded_file = file.load_ledger().unwrap().unwrap();
    assert_eq!(loaded_redb.fee_market.base_fee_motes, expected_fee);
    assert_eq!(loaded_file.fee_market.base_fee_motes, expected_fee);

    // Oversized WAL length prefix must be rejected as InvalidSnapshot (not silently truncated).
    fs::write(file.wal_file_path(), 0xFFFF_FFFFu32.to_be_bytes()).unwrap();
    assert!(matches!(
        file.load_ledger(),
        Err(StorageError::InvalidSnapshot(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_legacy_v2_reconstructs_chronological_valid_roots_and_file_promotes_consensus_bak() {
    let dir = temp_store_dir("redb_v2_roots_and_bak");
    let _ = fs::remove_dir_all(&dir);
    let redb_dir = dir.join("redb");
    let file_dir = dir.join("file");

    let redb = RedbLedgerStore::open(&redb_dir).expect("open redb");
    let mut rng = DeterministicRng::from_seed(7777);
    let alice = StealthKeypair::generate(&mut rng);
    let mut ledger = LedgerState::bootstrap(100_000_000, [0x42; 32]).unwrap();
    for i in 0..5u32 {
        let (st, sh) = derive_stealth_output(&alice.address(), random_scalar(&mut rng), i).unwrap();
        let blind = random_scalar(&mut rng);
        let (cm, rp) = RangeProof64::prove(&mut rng, 1_000, blind);
        let memo = encrypt_note_memo(sh, &st, 1_000, blind, "v2");
        ledger
            .insert_shielded_note(ShieldedOutput::new(st, cm, rp, memo))
            .unwrap();
    }
    let expected_order = ledger.valid_roots_ordered();
    assert_eq!(expected_order.len(), 6);
    redb.save_ledger(&ledger).expect("save baseline");

    // Simulate a legacy V2 redb store by removing valid_roots_order and clearing valid_roots_order_hash in header.
    {
        let wtxn = redb.db.begin_write().unwrap();
        {
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            let raw_hdr = meta.get(REDB_HEADER_KEY).unwrap().unwrap().value().to_vec();
            let mut signed: crate::redb::RedbSignedHeader =
                serde_json::from_slice(&raw_hdr).unwrap();
            signed.body.valid_roots_order_hash = None;
            signed.mac = crate::redb::compute_redb_header_mac(&signed.body).unwrap();
            let new_hdr_bytes = serde_json::to_vec(&signed).unwrap();
            meta.insert(REDB_HEADER_KEY, new_hdr_bytes.as_slice())
                .unwrap();
            meta.remove(crate::redb::REDB_VALID_ROOTS_ORDER_KEY)
                .unwrap();
        }
        wtxn.commit().unwrap();
    }

    let recovered = redb
        .load_ledger()
        .expect("legacy V2 redb with >= 6 roots must recover chronologically")
        .expect("ledger present");
    assert_eq!(recovered.valid_roots_ordered(), expected_order);

    // FileLedgerStore promotes consensus_state.bin.bak back to consensus_state.bin upon recovery.
    let file = FileLedgerStore::new(&file_dir);
    let payload = b"{\"epoch\":3,\"next_round\":9}";
    file.save_consensus_state(payload).unwrap();
    let final_path = file_dir.join("consensus_state.bin");
    let bak_path = file_dir.join("consensus_state.bin.bak");
    fs::rename(&final_path, &bak_path).unwrap();
    assert!(!final_path.exists());
    assert_eq!(
        file.load_consensus_state().unwrap().as_deref(),
        Some(payload.as_slice())
    );
    assert!(final_path.exists());
    assert!(!bak_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_compat_loads_pre_pq_outputs_and_legacy_v2_stakes_without_retired() {
    use veylith_crypto::{
        derive_stealth_output, encrypt_note_memo, prove_blinding_excess, random_nonzero_scalar,
        DeterministicRng, RangeProof64, StealthKeypair, TrapdoorValidatorKey,
    };
    use veylith_ledger::{compute_tx_binding, ShieldedOutput, VeyTx, MOTES_PER_VYLT};

    let dir = temp_store_dir("redb-pre-pq-and-v2-stakes");
    let redb = RedbLedgerStore::open(&dir).unwrap();
    let mut rng = DeterministicRng::from_seed(8804);
    let alice = StealthKeypair::generate(&mut rng);
    let val = TrapdoorValidatorKey::generate(&mut rng);
    let sched = val.prepare_epoch(1, 16).unwrap();

    let mut ledger = LedgerState::bootstrap(1_000_000, [2u8; 32]).unwrap();
    ledger
        .register_stake(
            1,
            16,
            val.burn_commitment,
            sched.epoch_slope_root,
            50 * MOTES_PER_VYLT,
        )
        .unwrap();
    let amt = 5 * MOTES_PER_VYLT;
    let fee = 10_000u64;
    let (st, sh) =
        derive_stealth_output(&alice.address(), random_nonzero_scalar(&mut rng), 0).unwrap();
    let blind = random_nonzero_scalar(&mut rng);
    let (vc, rp) = RangeProof64::prove(&mut rng, amt, blind);
    let out = ShieldedOutput::new(st, vc, rp, encrypt_note_memo(sh, &st, amt, blind, "pre-pq"));
    let anchor = ledger.accumulator.root();
    let bind = compute_tx_binding(1, anchor, amt + fee, 0, fee, &[], &[out.commitment_hash]);
    ledger
        .apply_tx(&VeyTx::Mixed {
            anchor_root: anchor,
            shielded_inputs: vec![],
            shielded_outputs: vec![out.clone()],
            transparent_in_motes: amt + fee,
            transparent_out_motes: 0,
            fee_motes: fee,
            excess_proof: prove_blinding_excess(&mut rng, blind, &bind),
        })
        .unwrap();
    redb.save_ledger(&ledger).unwrap();

    // Overwrite REDB_OUTPUTS[0] with raw pre-PQ binary layout (omitting `has_pq_kem` byte)
    // AND overwrite REDB_META with a signed V2 header carrying legacy stake JSON (no `retired` field).
    let v2_out_bytes = out.encode_binary();
    let mut pre_pq_out_bytes = Vec::with_capacity(v2_out_bytes.len() - 1);
    pre_pq_out_bytes.extend_from_slice(&v2_out_bytes[..v2_out_bytes.len() - 33]);
    pre_pq_out_bytes.extend_from_slice(&v2_out_bytes[v2_out_bytes.len() - 32..]);

    let v2_body = crate::redb::RedbHeaderBodyV2 {
        version: 2,
        genesis: crate::redb::GenesisAllocationV2 {
            total_motes: ledger.genesis.total_motes - ledger.genesis.ecosystem_infra_motes,
            victim_vault_motes: ledger.genesis.victim_vault_motes,
            post_mainnet_bootstrap_motes: ledger.genesis.post_mainnet_bootstrap_motes,
            dev_stream_motes: ledger.genesis.dev_stream_motes,
            ops_gas_float_motes: ledger.genesis.ops_gas_float_motes,
            security_audit_vault_motes: ledger.genesis.security_audit_vault_motes,
        },
        restitution: crate::redb::RestitutionVaultV2 {
            merkle_root: ledger.restitution.merkle_root,
            remaining_motes: ledger.restitution.remaining_motes,
            claimed_motes: ledger.restitution.claimed_motes,
            burned_motes: ledger.restitution.burned_motes,
            closed: ledger.restitution.closed,
            claimed_leaves: std::collections::HashSet::new(),
        },
        transparent_pool_motes: ledger.transparent_pool_motes,
        shielded_pool_motes: ledger.shielded_pool_motes,
        burned_fees_motes: ledger.burned_fees_motes,
        shielded_asset_pools: Vec::new(),
        stakes: vec![crate::redb::ConfidentialStakeV2 {
            epoch: 1,
            epoch_rounds: 16,
            burn_commitment: val.burn_commitment,
            epoch_slope_root: sched.epoch_slope_root,
            staked_motes: 50 * MOTES_PER_VYLT,
            slashed: false,
        }],
        total_slashed_motes: 0,
        accumulator_root: ledger.accumulator.root(),
        poseidon2_root: ledger.poseidon2_accumulator.root(),
        output_count: 1,
        nullifier_count: 0,
        root_count: ledger.valid_roots.len() as u64,
        nullifiers_hash: crate::redb::hash_sorted_hashes(
            b"veylith.storage.redb.nullifiers.v1",
            &ledger.spent_nullifiers,
        ),
        valid_roots_hash: crate::redb::hash_sorted_hashes(
            b"veylith.storage.redb.valid_roots.v1",
            &ledger.valid_roots,
        ),
    };
    let v2_mac = crate::redb::compute_redb_header_mac_v2(&v2_body).unwrap();
    let v2_signed = crate::redb::RedbSignedHeaderV2 {
        body: v2_body,
        mac: v2_mac,
    };
    let v2_hdr_bytes = serde_json::to_vec(&v2_signed).unwrap();
    assert!(!String::from_utf8_lossy(&v2_hdr_bytes).contains("\"retired\""));

    {
        let wtxn = redb.db.begin_write().unwrap();
        {
            let mut out_tbl = wtxn.open_table(crate::redb::REDB_OUTPUTS).unwrap();
            out_tbl.insert(0u64, pre_pq_out_bytes.as_slice()).unwrap();
            let mut meta = wtxn.open_table(REDB_META).unwrap();
            meta.insert(REDB_HEADER_KEY, v2_hdr_bytes.as_slice())
                .unwrap();
            meta.remove(crate::redb::REDB_VALID_ROOTS_ORDER_KEY)
                .unwrap();
        }
        wtxn.commit().unwrap();
    }

    let loaded = redb
        .load_ledger()
        .expect("pre-PQ outputs and legacy V2 stakes must load")
        .expect("ledger present");
    assert_eq!(loaded.committed_outputs.len(), 1);
    assert_eq!(loaded.committed_outputs[0].output, out);
    assert_eq!(loaded.stakes.len(), 1);
    assert!(!loaded.stakes[0].retired);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redb_persists_pq_address_directory_incrementally_and_detects_tamper() {
    use veylith_crypto::pq_kem::HybridKemKeypair;
    use veylith_crypto::pq_sig::{MlDsa65Keypair, MLDSA65_REGISTER_PQ_ADDR_DOMAIN};
    use veylith_ledger::{
        compute_register_pq_address_binding, LedgerState, VeyTx,
        PQ_ADDRESS_REGISTRATION_MIN_FEE_MOTES,
    };

    let dir = temp_store_dir("redb_pq_addr_dir");
    let _ = fs::remove_dir_all(&dir);
    let store = RedbLedgerStore::open(&dir).expect("open redb");

    let mut rng = DeterministicRng::from_seed(11_002);
    let mut ledger = LedgerState::bootstrap(100_000_000, [7u8; 32]).expect("bootstrap");
    ledger.enable_pq_only_mode();
    let alice = MlDsa65Keypair::generate(&mut rng);
    let alice_id = alice.account_id();
    ledger
        .assign_ops_gas_float_to_account(alice_id)
        .expect("fund alice");
    store.save_ledger(&ledger).expect("initial save");

    let kem = HybridKemKeypair::generate(&mut rng).expect("kem");
    let owner_pk = [101u64, 202, 303, 404];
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
    ledger.apply_tx(&tx).expect("apply register");
    store
        .persist_batch(&ledger, &[tx])
        .expect("persist incremental batch");

    let loaded = store
        .load_ledger()
        .expect("reload redb")
        .expect("ledger present");
    assert_eq!(loaded.pq_address_directory.len(), 1);
    assert_eq!(loaded.pq_address_directory, ledger.pq_address_directory);

    // Tampering a record in REDB_PQ_ADDR_DIR must fail MAC check with ChecksumMismatch.
    {
        let wtxn = store.db.begin_write().unwrap();
        {
            let mut tbl = wtxn.open_table(crate::redb::REDB_PQ_ADDR_DIR).unwrap();
            let mut raw = tbl.get(0u64).unwrap().unwrap().value().to_vec();
            raw[0] ^= 0xFF;
            tbl.insert(0u64, raw.as_slice()).unwrap();
        }
        wtxn.commit().unwrap();
    }
    assert!(matches!(
        store.load_ledger(),
        Err(StorageError::ChecksumMismatch)
    ));

    let _ = fs::remove_dir_all(&dir);
}

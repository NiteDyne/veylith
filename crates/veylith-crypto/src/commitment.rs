//! Multi-asset Pedersen commitments, balance conservation proofs, key images, spend auth, and payment disclosures.

use std::sync::OnceLock;

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};

use crate::{
    decompress_non_identity, hash32, hash_to_scalar, hash_wide, hedged_nonzero_scalar,
    stealth::{derive_stealth_output, OneTimeOutput, StealthAddress, StealthKeypair},
};

/// Canonical asset identifier inside the Multi-Asset Shielded Pool (MASP).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct AssetId(pub [u8; 32]);

impl AssetId {
    /// Native VYLT asset identifier (`0x00..00`).
    pub const NATIVE_VYLT: Self = Self([0u8; 32]);

    /// Derives a domain-separated MASP asset identifier from a canonical descriptor (e.g. `b"bridged:btc"`).
    pub fn derive(symbol_or_origin: &[u8]) -> Self {
        Self(hash32(b"veylith.asset.id.v1", &[symbol_or_origin]))
    }
}

/// Independent generator H for native VYLT with unknown discrete log relative to basepoint G.
pub fn generator_h() -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(&hash_wide(b"veylith.pedersen.H.v1", &[]))
}

/// Returns the independent Ristretto255 value generator `H_asset` for `asset_id`.
///
/// Using orthogonal prime-order generators per asset ensures one `ExcessSchnorrProof`
/// simultaneously enforces value conservation across every asset inside a single MASP tx.
pub fn generator_for_asset(asset_id: AssetId) -> RistrettoPoint {
    if asset_id == AssetId::NATIVE_VYLT {
        generator_h()
    } else {
        RistrettoPoint::from_uniform_bytes(&hash_wide(
            b"veylith.pedersen.asset_H.v1",
            &[&asset_id.0],
        ))
    }
}

/// Compressed Pedersen value commitment `blinding * G + value * H_asset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueCommitment(pub [u8; 32]);

impl ValueCommitment {
    /// Creates a hiding and binding commitment to `value` of `asset_id`.
    pub fn commit_asset(asset_id: AssetId, value: u64, blinding: Scalar) -> Self {
        let pt = RistrettoPoint::mul_base(&blinding)
            + Scalar::from(value) * generator_for_asset(asset_id);
        Self(pt.compress().to_bytes())
    }

    /// Creates a hiding and binding commitment to native VYLT `value` in motes.
    pub fn commit(value: u64, blinding: Scalar) -> Self {
        Self::commit_asset(AssetId::NATIVE_VYLT, value, blinding)
    }

    /// Decompresses the Ristretto255 commitment point.
    pub fn to_point(&self) -> Option<RistrettoPoint> {
        CompressedRistretto(self.0).decompress()
    }
}

/// Which party generated a scoped payment disclosure proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisclosureRole {
    Sender,
    Recipient,
}

/// Zero-knowledge proof revealing `(asset_id, recipient, amount_motes)` for a single on-chain output
/// to an auditor without disclosing `view_sk`, `spend_sk`, or unrelated wallet history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentDisclosureProof {
    pub role: DisclosureRole,
    pub asset_id: AssetId,
    pub recipient: StealthAddress,
    pub amount_motes: u64,
    pub shared_point: [u8; 32],
    pub dleq_challenge: [u8; 32],
    pub dleq_response: [u8; 32],
    pub value_r_point: [u8; 32],
    pub value_s_scalar: [u8; 32],
}

/// Verified claims extracted from a valid `PaymentDisclosureProof`.
///
/// Verifiers must inspect or bind the full `recipient` (`view_pk` and `spend_pk`) rather than
/// `view_pk` alone so sender-generated proofs cannot spoof `view_pk` with a rogue `spend_pk`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedPaymentDisclosure {
    pub role: DisclosureRole,
    pub asset_id: AssetId,
    pub recipient: StealthAddress,
    pub amount_motes: u64,
}

#[allow(clippy::too_many_arguments)]
fn prove_disclosure_value_opening(
    rng: &mut impl CryptoRngCore,
    asset_id: AssetId,
    recipient: &StealthAddress,
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    amount_motes: u64,
    blinding: Scalar,
    shared_point: &[u8; 32],
    auditor_context: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let k_v = hedged_nonzero_scalar(
        rng,
        b"veylith.disclosure.val.nonce.v1",
        &blinding,
        &[
            &asset_id.0,
            &recipient.view_pk,
            &recipient.spend_pk,
            &stealth.tx_pubkey,
            &stealth.output_pubkey,
            &stealth.output_index.to_le_bytes(),
            &value_commit.0,
            &amount_motes.to_le_bytes(),
            shared_point,
            auditor_context,
        ],
    );
    let r_v = RistrettoPoint::mul_base(&k_v).compress().to_bytes();
    let c_v = hash_to_scalar(
        b"veylith.disclosure.val.v3",
        &[
            &asset_id.0,
            &recipient.view_pk,
            &recipient.spend_pk,
            &stealth.tx_pubkey,
            &stealth.output_pubkey,
            &stealth.output_index.to_le_bytes(),
            &value_commit.0,
            &amount_motes.to_le_bytes(),
            &r_v,
            shared_point,
            auditor_context,
        ],
    );
    let s_v = *k_v + c_v * blinding;
    (r_v, s_v.to_bytes())
}

/// Generates a scoped MASP payment disclosure proof as the receiving stealth wallet.
#[allow(clippy::too_many_arguments)]
pub fn prove_asset_payment_disclosure_as_recipient(
    rng: &mut impl CryptoRngCore,
    recipient_keys: &StealthKeypair,
    asset_id: AssetId,
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    amount_motes: u64,
    blinding: Scalar,
    auditor_context: &[u8],
) -> Option<PaymentDisclosureProof> {
    if ValueCommitment::commit_asset(asset_id, amount_motes, blinding) != *value_commit {
        return None;
    }
    recipient_keys.recover_output(stealth)?;
    let recipient = recipient_keys.address();
    let _ = decompress_non_identity(&recipient.view_pk)?;
    let _ = decompress_non_identity(&recipient.spend_pk)?;
    let r_pt = decompress_non_identity(&stealth.tx_pubkey)?;
    let shared_point = (recipient_keys.view_sk * r_pt).compress().to_bytes();

    let k = hedged_nonzero_scalar(
        rng,
        b"veylith.disclosure.recipient.nonce.v1",
        &recipient_keys.view_sk,
        &[
            &recipient.view_pk,
            &recipient.spend_pk,
            &stealth.tx_pubkey,
            &stealth.output_pubkey,
            &shared_point,
            auditor_context,
        ],
    );
    let r1 = RistrettoPoint::mul_base(&k).compress().to_bytes();
    let r2 = (*k * r_pt).compress().to_bytes();
    let c = hash_to_scalar(
        b"veylith.disclosure.dleq.recipient.v3",
        &[
            &recipient.view_pk,
            &recipient.spend_pk,
            &stealth.tx_pubkey,
            &stealth.output_pubkey,
            &shared_point,
            &r1,
            &r2,
            &stealth.output_index.to_le_bytes(),
            &value_commit.0,
            &asset_id.0,
            &amount_motes.to_le_bytes(),
            auditor_context,
        ],
    );
    let s = *k + c * recipient_keys.view_sk;
    let (value_r_point, value_s_scalar) = prove_disclosure_value_opening(
        rng,
        asset_id,
        &recipient,
        stealth,
        value_commit,
        amount_motes,
        blinding,
        &shared_point,
        auditor_context,
    );

    Some(PaymentDisclosureProof {
        role: DisclosureRole::Recipient,
        asset_id,
        recipient,
        amount_motes,
        shared_point,
        dleq_challenge: c.to_bytes(),
        dleq_response: s.to_bytes(),
        value_r_point,
        value_s_scalar,
    })
}

/// Generates a scoped native VYLT payment disclosure proof as the receiving stealth wallet.
pub fn prove_payment_disclosure_as_recipient(
    rng: &mut impl CryptoRngCore,
    recipient_keys: &StealthKeypair,
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    amount_motes: u64,
    blinding: Scalar,
    auditor_context: &[u8],
) -> Option<PaymentDisclosureProof> {
    prove_asset_payment_disclosure_as_recipient(
        rng,
        recipient_keys,
        AssetId::NATIVE_VYLT,
        stealth,
        value_commit,
        amount_motes,
        blinding,
        auditor_context,
    )
}

/// Generates a scoped MASP payment disclosure proof as the sender using `tx_secret`.
#[allow(clippy::too_many_arguments)]
pub fn prove_asset_payment_disclosure_as_sender(
    rng: &mut impl CryptoRngCore,
    tx_secret: Scalar,
    recipient: &StealthAddress,
    asset_id: AssetId,
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    amount_motes: u64,
    blinding: Scalar,
    auditor_context: &[u8],
) -> Option<PaymentDisclosureProof> {
    if ValueCommitment::commit_asset(asset_id, amount_motes, blinding) != *value_commit {
        return None;
    }
    let (derived, _) = derive_stealth_output(recipient, tx_secret, stealth.output_index)?;
    if derived != *stealth {
        return None;
    }
    let v_pt = decompress_non_identity(&recipient.view_pk)?;
    let _ = decompress_non_identity(&recipient.spend_pk)?;
    let shared_point = (tx_secret * v_pt).compress().to_bytes();

    let k = hedged_nonzero_scalar(
        rng,
        b"veylith.disclosure.sender.nonce.v1",
        &tx_secret,
        &[
            &stealth.tx_pubkey,
            &stealth.output_pubkey,
            &recipient.view_pk,
            &recipient.spend_pk,
            &shared_point,
            auditor_context,
        ],
    );
    let r1 = RistrettoPoint::mul_base(&k).compress().to_bytes();
    let r2 = (*k * v_pt).compress().to_bytes();
    let c = hash_to_scalar(
        b"veylith.disclosure.dleq.sender.v3",
        &[
            &stealth.tx_pubkey,
            &stealth.output_pubkey,
            &recipient.view_pk,
            &recipient.spend_pk,
            &shared_point,
            &r1,
            &r2,
            &stealth.output_index.to_le_bytes(),
            &value_commit.0,
            &asset_id.0,
            &amount_motes.to_le_bytes(),
            auditor_context,
        ],
    );
    let s = *k + c * tx_secret;
    let (value_r_point, value_s_scalar) = prove_disclosure_value_opening(
        rng,
        asset_id,
        recipient,
        stealth,
        value_commit,
        amount_motes,
        blinding,
        &shared_point,
        auditor_context,
    );

    Some(PaymentDisclosureProof {
        role: DisclosureRole::Sender,
        asset_id,
        recipient: *recipient,
        amount_motes,
        shared_point,
        dleq_challenge: c.to_bytes(),
        dleq_response: s.to_bytes(),
        value_r_point,
        value_s_scalar,
    })
}

/// Generates a scoped native VYLT payment disclosure proof as the sender using `tx_secret`.
#[allow(clippy::too_many_arguments)]
pub fn prove_payment_disclosure_as_sender(
    rng: &mut impl CryptoRngCore,
    tx_secret: Scalar,
    recipient: &StealthAddress,
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    amount_motes: u64,
    blinding: Scalar,
    auditor_context: &[u8],
) -> Option<PaymentDisclosureProof> {
    prove_asset_payment_disclosure_as_sender(
        rng,
        tx_secret,
        recipient,
        AssetId::NATIVE_VYLT,
        stealth,
        value_commit,
        amount_motes,
        blinding,
        auditor_context,
    )
}

/// Verifies a scoped payment disclosure proof against public on-chain `(stealth, value_commit)`
/// and returns the verified claims including the full `recipient` (`view_pk` and `spend_pk`).
pub fn verify_payment_disclosure_details(
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    auditor_context: &[u8],
    proof: &PaymentDisclosureProof,
) -> Option<VerifiedPaymentDisclosure> {
    let r_pt = decompress_non_identity(&stealth.tx_pubkey)?;
    let _out_pt = decompress_non_identity(&stealth.output_pubkey)?;
    let v_pt = decompress_non_identity(&proof.recipient.view_pk)?;
    let s_pt = decompress_non_identity(&proof.recipient.spend_pk)?;
    let d_pt = decompress_non_identity(&proof.shared_point)?;
    let c_pt = value_commit.to_point()?;
    let rv_pt = decompress_non_identity(&proof.value_r_point)?;
    let c_dleq = Scalar::from_canonical_bytes(proof.dleq_challenge).into_option()?;
    let s_dleq = Scalar::from_canonical_bytes(proof.dleq_response).into_option()?;
    let s_v = Scalar::from_canonical_bytes(proof.value_s_scalar).into_option()?;

    let expected_c = match proof.role {
        DisclosureRole::Recipient => {
            let r1 =
                RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c_dleq), &v_pt, &s_dleq)
                    .compress()
                    .to_bytes();
            let r2 = (s_dleq * r_pt - c_dleq * d_pt).compress().to_bytes();
            hash_to_scalar(
                b"veylith.disclosure.dleq.recipient.v3",
                &[
                    &proof.recipient.view_pk,
                    &proof.recipient.spend_pk,
                    &stealth.tx_pubkey,
                    &stealth.output_pubkey,
                    &proof.shared_point,
                    &r1,
                    &r2,
                    &stealth.output_index.to_le_bytes(),
                    &value_commit.0,
                    &proof.asset_id.0,
                    &proof.amount_motes.to_le_bytes(),
                    auditor_context,
                ],
            )
        }
        DisclosureRole::Sender => {
            let r1 =
                RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c_dleq), &r_pt, &s_dleq)
                    .compress()
                    .to_bytes();
            let r2 = (s_dleq * v_pt - c_dleq * d_pt).compress().to_bytes();
            hash_to_scalar(
                b"veylith.disclosure.dleq.sender.v3",
                &[
                    &stealth.tx_pubkey,
                    &stealth.output_pubkey,
                    &proof.recipient.view_pk,
                    &proof.recipient.spend_pk,
                    &proof.shared_point,
                    &r1,
                    &r2,
                    &stealth.output_index.to_le_bytes(),
                    &value_commit.0,
                    &proof.asset_id.0,
                    &proof.amount_motes.to_le_bytes(),
                    auditor_context,
                ],
            )
        }
    };
    if expected_c != c_dleq {
        return None;
    }

    let shared_c = hash_to_scalar(
        b"veylith.dksap.shared.v1",
        &[&proof.shared_point, &stealth.output_index.to_le_bytes()],
    );
    let expected_output_pk = (RistrettoPoint::mul_base(&shared_c) + s_pt)
        .compress()
        .to_bytes();
    if expected_output_pk != stealth.output_pubkey {
        return None;
    }

    let c_v = hash_to_scalar(
        b"veylith.disclosure.val.v3",
        &[
            &proof.asset_id.0,
            &proof.recipient.view_pk,
            &proof.recipient.spend_pk,
            &stealth.tx_pubkey,
            &stealth.output_pubkey,
            &stealth.output_index.to_le_bytes(),
            &value_commit.0,
            &proof.amount_motes.to_le_bytes(),
            &proof.value_r_point,
            &proof.shared_point,
            auditor_context,
        ],
    );
    let h_asset = generator_for_asset(proof.asset_id);
    let excess_val_pt = c_pt - Scalar::from(proof.amount_motes) * h_asset;
    if RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c_v), &excess_val_pt, &s_v) != rv_pt {
        return None;
    }

    Some(VerifiedPaymentDisclosure {
        role: proof.role,
        asset_id: proof.asset_id,
        recipient: proof.recipient,
        amount_motes: proof.amount_motes,
    })
}

/// Verifies a scoped payment disclosure proof and enforces that the disclosed full recipient
/// (`view_pk` and `spend_pk`) matches `expected_recipient`.
///
/// Prevents rogue-`spend_pk` spoofing where a sender pairs a victim's `view_pk` with a
/// fabricated `spend_pk = output_pubkey - c * G`.
pub fn verify_payment_disclosure_for_recipient(
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    expected_recipient: &StealthAddress,
    auditor_context: &[u8],
    proof: &PaymentDisclosureProof,
) -> Option<VerifiedPaymentDisclosure> {
    let verified =
        verify_payment_disclosure_details(stealth, value_commit, auditor_context, proof)?;
    if verified.recipient == *expected_recipient {
        Some(verified)
    } else {
        None
    }
}

/// Verifies a scoped payment disclosure proof against public on-chain `(stealth, value_commit)`.
///
/// Callers asserting payment to a specific recipient must check the full `(view_pk, spend_pk)`
/// pair via `verify_payment_disclosure_for_recipient` or `verify_payment_disclosure_details`.
pub fn verify_payment_disclosure(
    stealth: &OneTimeOutput,
    value_commit: &ValueCommitment,
    auditor_context: &[u8],
    proof: &PaymentDisclosureProof,
) -> bool {
    verify_payment_disclosure_details(stealth, value_commit, auditor_context, proof).is_some()
}

static KEY_IMAGE_GENERATOR: OnceLock<RistrettoPoint> = OnceLock::new();

/// Cached note-independent Ristretto255 generator `U` for deterministic key-image nullifiers.
///
/// Unifying `I = spend_sk * U` across both `SpendAuthProof` (`VeyTx::Shielded` / `Mixed`) and
/// hidden-index `RingSpendProof` (`VeyTx::RingShielded`) guarantees a note cannot be spent twice
/// across different spend proof modes.
pub fn key_image_generator() -> RistrettoPoint {
    *KEY_IMAGE_GENERATOR.get_or_init(|| {
        RistrettoPoint::from_uniform_bytes(&hash_wide(b"veylith.nullifier.generator.U.v2", &[]))
    })
}

/// Returns the deterministic key-image nullifier base generator `U` for spend authorization proofs.
pub fn note_nullifier_base(_commitment_hash: &[u8; 32]) -> RistrettoPoint {
    key_image_generator()
}

/// Computes the deterministic key-image nullifier `t * U` from the one-time spend secret `t`.
pub fn derive_key_image(one_time_spend_sk: Scalar) -> [u8; 32] {
    (one_time_spend_sk * key_image_generator())
        .compress()
        .to_bytes()
}

/// Computes the deterministic key-image nullifier `t * U` for a note.
pub fn derive_key_image_nullifier(
    one_time_spend_sk: Scalar,
    _commitment_hash: &[u8; 32],
) -> [u8; 32] {
    derive_key_image(one_time_spend_sk)
}

/// Chaum-Pedersen DLEQ proof proving `output_pubkey = t * G` and `nullifier = t * U`
/// while binding `commitment_hash` and `tx_binding` in Fiat-Shamir.
///
/// Prevents unauthorized note theft and arbitrary-nullifier or cross-mode double-spending.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendAuthProof {
    pub challenge: [u8; 32],
    pub response: [u8; 32],
}

/// Generates a verifiable key-image nullifier and spend authorization proof bound to `tx_binding`.
pub fn prove_spend_auth(
    rng: &mut impl CryptoRngCore,
    one_time_spend_sk: Scalar,
    commitment_hash: &[u8; 32],
    tx_binding: &[u8],
) -> ([u8; 32], SpendAuthProof) {
    let pk = RistrettoPoint::mul_base(&one_time_spend_sk)
        .compress()
        .to_bytes();
    let u = key_image_generator();
    let nullifier = (one_time_spend_sk * u).compress().to_bytes();

    let k = hedged_nonzero_scalar(
        rng,
        b"veylith.spend_auth.nonce.v1",
        &one_time_spend_sk,
        &[&pk, &nullifier, commitment_hash, tx_binding],
    );
    let r_g = RistrettoPoint::mul_base(&k).compress().to_bytes();
    let r_h = (*k * u).compress().to_bytes();
    let c = hash_to_scalar(
        b"veylith.spend_auth.dleq.v2",
        &[&pk, &nullifier, commitment_hash, &r_g, &r_h, tx_binding],
    );
    let s = *k + c * one_time_spend_sk;
    (
        nullifier,
        SpendAuthProof {
            challenge: c.to_bytes(),
            response: s.to_bytes(),
        },
    )
}

/// Verifies spend ownership and deterministic key-image nullifier derivation.
pub fn verify_spend_auth(
    output_pubkey: &[u8; 32],
    commitment_hash: &[u8; 32],
    nullifier: &[u8; 32],
    tx_binding: &[u8],
    proof: &SpendAuthProof,
) -> bool {
    let Some(p_pt) = decompress_non_identity(output_pubkey) else {
        return false;
    };
    let Some(i_pt) = decompress_non_identity(nullifier) else {
        return false;
    };
    let Some(c) = Scalar::from_canonical_bytes(proof.challenge).into_option() else {
        return false;
    };
    let Some(s) = Scalar::from_canonical_bytes(proof.response).into_option() else {
        return false;
    };

    let u = key_image_generator();
    let r_g = RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c), &p_pt, &s)
        .compress()
        .to_bytes();
    let r_h = (s * u - c * i_pt).compress().to_bytes();
    let expected_c = hash_to_scalar(
        b"veylith.spend_auth.dleq.v2",
        &[
            output_pubkey,
            nullifier,
            commitment_hash,
            &r_g,
            &r_h,
            tx_binding,
        ],
    );
    expected_c == c
}

/// Verifies `sum(inputs) == sum(outputs) + fee * H` homomorphically without revealing amounts.
pub fn verify_pedersen_balance(
    inputs: &[ValueCommitment],
    outputs: &[ValueCommitment],
    public_fee_motes: u64,
) -> bool {
    let mut lhs = RistrettoPoint::default();
    for c in inputs {
        let Some(p) = c.to_point() else {
            return false;
        };
        lhs += p;
    }
    let mut rhs = Scalar::from(public_fee_motes) * generator_h();
    for c in outputs {
        let Some(p) = c.to_point() else {
            return false;
        };
        rhs += p;
    }
    lhs == rhs
}

/// Schnorr proof of knowledge of the Pedersen blinding-factor excess `k = sum(out_blind) - sum(in_blind)`.
///
/// Allows `VeyTx::Mixed` and `VeyTx::Shielded` outputs to use full fresh random blinding scalars
/// (zero `mask = 1` leakage) while proving value conservation across all MASP assets in zero knowledge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcessSchnorrProof {
    pub r_point: [u8; 32],
    pub s_scalar: [u8; 32],
}

/// Proves knowledge of `blinding_excess = sum(out_blindings) - sum(in_blindings)`.
pub fn prove_blinding_excess(
    rng: &mut impl CryptoRngCore,
    blinding_excess: Scalar,
    tx_binding: &[u8],
) -> ExcessSchnorrProof {
    let excess_pk = RistrettoPoint::mul_base(&blinding_excess)
        .compress()
        .to_bytes();
    let nonce = hedged_nonzero_scalar(
        rng,
        b"veylith.pedersen.excess.nonce.v1",
        &blinding_excess,
        &[&excess_pk, tx_binding],
    );
    let r_point = RistrettoPoint::mul_base(&nonce).compress().to_bytes();
    let c = hash_to_scalar(
        b"veylith.pedersen.excess.v1",
        &[&excess_pk, &r_point, tx_binding],
    );
    let s = *nonce + c * blinding_excess;
    ExcessSchnorrProof {
        r_point,
        s_scalar: s.to_bytes(),
    }
}

/// Verifies `VeyTx` value conservation with full randomized output blinding.
pub fn verify_mixed_pedersen_balance(
    transparent_in_motes: u64,
    transparent_out_motes: u64,
    shielded_inputs: &[ValueCommitment],
    shielded_outputs: &[ValueCommitment],
    public_fee_motes: u64,
    tx_binding: &[u8],
    proof: &ExcessSchnorrProof,
) -> bool {
    let Some(rhs_clear) = transparent_out_motes.checked_add(public_fee_motes) else {
        return false;
    };
    let h = generator_h();
    let mut rhs = Scalar::from(rhs_clear) * h;
    for c in shielded_outputs {
        let Some(p) = c.to_point() else {
            return false;
        };
        rhs += p;
    }
    let mut lhs = Scalar::from(transparent_in_motes) * h;
    for c in shielded_inputs {
        let Some(p) = c.to_point() else {
            return false;
        };
        lhs += p;
    }
    let excess_pt = rhs - lhs;
    let excess_pk = excess_pt.compress().to_bytes();
    let Some(r_pt) = decompress_non_identity(&proof.r_point) else {
        return false;
    };
    let Some(s) = Scalar::from_canonical_bytes(proof.s_scalar).into_option() else {
        return false;
    };
    let c = hash_to_scalar(
        b"veylith.pedersen.excess.v1",
        &[&excess_pk, &proof.r_point, tx_binding],
    );
    RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c), &excess_pt, &s) == r_pt
}

/// Proves knowledge of the blinding scalar opening `value_commit` to exact `(asset_id, amount_units)`.
///
/// Uses a dedicated domain and binds `(asset_id, value_commit, amount_units, excess_pk, r_point, binding)`
/// directly into the Fiat-Shamir challenge so proofs cannot collide with `prove_blinding_excess`.
pub fn prove_asset_pedersen_opening(
    rng: &mut impl CryptoRngCore,
    asset_id: AssetId,
    value_commit: &ValueCommitment,
    amount_units: u64,
    blinding: Scalar,
    binding: &[u8],
) -> ExcessSchnorrProof {
    let excess_pk = RistrettoPoint::mul_base(&blinding).compress().to_bytes();
    let amount_le = amount_units.to_le_bytes();
    let nonce = hedged_nonzero_scalar(
        rng,
        b"veylith.pedersen.asset_opening.nonce.v2",
        &blinding,
        &[
            &asset_id.0,
            &value_commit.0,
            &amount_le,
            &excess_pk,
            binding,
        ],
    );
    let r_point = RistrettoPoint::mul_base(&nonce).compress().to_bytes();
    let c = hash_to_scalar(
        b"veylith.pedersen.asset_opening.v2",
        &[
            &asset_id.0,
            &value_commit.0,
            &amount_le,
            &excess_pk,
            &r_point,
            binding,
        ],
    );
    let s = *nonce + c * blinding;
    ExcessSchnorrProof {
        r_point,
        s_scalar: s.to_bytes(),
    }
}

/// Verifies a Schnorr opening proof that `value_commit` commits to exact `amount_units` of `asset_id`.
pub fn verify_asset_pedersen_opening(
    asset_id: AssetId,
    value_commit: &ValueCommitment,
    amount_units: u64,
    binding: &[u8],
    proof: &ExcessSchnorrProof,
) -> bool {
    let Some(c_pt) = value_commit.to_point() else {
        return false;
    };
    let Some(r_pt) = decompress_non_identity(&proof.r_point) else {
        return false;
    };
    let Some(s) = Scalar::from_canonical_bytes(proof.s_scalar).into_option() else {
        return false;
    };
    let excess_pt = c_pt - Scalar::from(amount_units) * generator_for_asset(asset_id);
    let excess_pk = excess_pt.compress().to_bytes();
    let amount_le = amount_units.to_le_bytes();
    let c = hash_to_scalar(
        b"veylith.pedersen.asset_opening.v2",
        &[
            &asset_id.0,
            &value_commit.0,
            &amount_le,
            &excess_pk,
            &proof.r_point,
            binding,
        ],
    );
    RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c), &excess_pt, &s) == r_pt
}

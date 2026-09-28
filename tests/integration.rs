//! Public-API integration tests for veilproof, the from-scratch ZK toolkit.
//! Everything goes through the crate's public surface, the way a dependent
//! would use it: prove/verify per Sigma protocol, Fiat-Shamir serialization,
//! and the typed error paths. No internal helpers are touched.

use num_bigint::BigUint;
use veilproof::rng::DeterministicRng;
use veilproof::serialize::ProofBytes;
use veilproof::{
    bit_proof, chaum_pedersen, group, hexutil, opening, pedersen, range_proof, ring, schnorr,
    sha256, VeilproofError,
};

fn rng(tag: u8) -> DeterministicRng {
    DeterministicRng::from_seed([tag; 32])
}

fn scalar(n: u32) -> BigUint {
    BigUint::from(n)
}

// ---- SHA-256: authoritative NIST test vectors through the public fn --------

#[test]
fn sha256_matches_published_nist_vectors() {
    // FIPS 180-4 / RFC 6234 reference digests.
    assert_eq!(
        hexutil::encode(&sha256::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // Digest is always 32 bytes / 64 hex chars.
    assert_eq!(hexutil::encode(&sha256::sha256(b"")).len(), 64);
    assert_eq!(
        hexutil::encode(&sha256::sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

// ---- group parameters and input validation ---------------------------------

#[test]
fn group_self_check_passes_and_membership_is_enforced() {
    group::self_check().expect("hardcoded generator must be a valid Schnorr group");
    // 0 and p are not valid subgroup elements; q is not a valid scalar.
    assert!(matches!(
        group::check_element(&scalar(0)),
        Err(VeilproofError::InvalidElement(_))
    ));
    assert!(matches!(
        group::check_element(&group::p()),
        Err(VeilproofError::InvalidElement(_))
    ));
    assert!(matches!(
        group::check_scalar(&group::q()),
        Err(VeilproofError::InvalidScalar(_))
    ));
    // The generator itself is a valid element and a reduced scalar is valid.
    assert!(group::check_element(&group::g()).is_ok());
    assert!(group::check_scalar(&scalar(1)).is_ok());
}

// ---- Schnorr proof of knowledge of a discrete log --------------------------

#[test]
fn schnorr_round_trip_serialization_determinism_and_tamper() {
    let x = scalar(1234567);
    let (stmt, proof) = schnorr::prove(&x, &mut rng(1));
    assert!(schnorr::verify(&stmt, &proof).unwrap());

    // Deterministic RNG => identical proof from the same seed.
    let (stmt2, proof2) = schnorr::prove(&x, &mut rng(1));
    assert_eq!(stmt, stmt2);
    assert_eq!(proof, proof2);

    // Full byte and hex serialization round-trip through ProofBytes.
    let rt = schnorr::DlogProof::from_bytes(&proof.to_bytes()).unwrap();
    assert_eq!(rt, proof);
    let rt_hex = schnorr::DlogStatement::from_hex(&stmt.to_hex()).unwrap();
    assert_eq!(rt_hex, stmt);

    // Tamper the commitment t (kept in-subgroup so it fails the equation, not
    // the membership check): verification must reject.
    let mut bad = proof.clone();
    bad.t = (&bad.t * group::g()) % group::p();
    assert!(!schnorr::verify(&stmt, &bad).unwrap());

    // A proof against the wrong statement is rejected.
    let (other_stmt, _) = schnorr::prove(&scalar(999), &mut rng(2));
    assert!(!schnorr::verify(&other_stmt, &proof).unwrap());
}

#[test]
fn schnorr_from_bytes_rejects_garbage() {
    assert!(matches!(
        schnorr::DlogProof::from_bytes(&[0xff, 0x00, 0x01]),
        Err(VeilproofError::Deserialization(_))
    ));
    // Truncated valid proof also fails cleanly.
    let (_, proof) = schnorr::prove(&scalar(7), &mut rng(3));
    let mut bytes = proof.to_bytes();
    bytes.truncate(bytes.len() - 1);
    assert!(schnorr::DlogProof::from_bytes(&bytes).is_err());
}

// ---- Pedersen commitments: hiding + homomorphism ---------------------------

#[test]
fn pedersen_commitment_is_deterministic_and_additively_homomorphic() {
    let (m1, r1, m2, r2) = (scalar(11), scalar(23), scalar(42), scalar(58));
    let c1 = pedersen::commit(&m1, &r1);
    assert_eq!(c1, pedersen::commit(&m1, &r1)); // deterministic

    // commit(m1,r1) * commit(m2,r2) == commit(m1+m2, r1+r2) mod p.
    let c2 = pedersen::commit(&m2, &r2);
    let product = (&c1.0 * &c2.0) % group::p();
    let combined = pedersen::commit(&(&m1 + &m2), &(&r1 + &r2));
    assert_eq!(product, combined.0);

    // Every commitment is a valid group element.
    assert!(group::check_element(&c1.0).is_ok());
}

// ---- Pedersen opening proof ------------------------------------------------

#[test]
fn opening_proof_round_trip_and_tamper() {
    let (m, r) = (scalar(88), scalar(1717));
    let (stmt, proof) = opening::prove(&m, &r, &mut rng(4));
    assert!(opening::verify(&stmt, &proof).unwrap());

    let rt = opening::OpeningProof::from_bytes(&proof.to_bytes()).unwrap();
    assert_eq!(rt, proof);

    // Tampering either response breaks the equation.
    let mut bad = proof.clone();
    bad.z_m = (&bad.z_m + scalar(1)) % group::q();
    assert!(!opening::verify(&stmt, &bad).unwrap());
}

// ---- Chaum-Pedersen equality of discrete logs ------------------------------

#[test]
fn dleq_proves_shared_exponent_and_rejects_tamper() {
    let x = scalar(555);
    let (stmt, proof) = chaum_pedersen::prove(&x, &mut rng(5));
    assert!(chaum_pedersen::verify(&stmt, &proof).unwrap());
    assert_eq!(
        chaum_pedersen::DleqProof::from_bytes(&proof.to_bytes()).unwrap(),
        proof
    );

    // Break the second leg only: the AND of both equations must fail.
    let mut bad = proof.clone();
    bad.t2 = (&bad.t2 * group::g()) % group::p();
    assert!(!chaum_pedersen::verify(&stmt, &bad).unwrap());
}

// ---- OR-proof that a commitment holds a bit --------------------------------

#[test]
fn bit_proof_accepts_both_bits_and_rejects_tamper() {
    for b in [false, true] {
        let (stmt, proof) = bit_proof::prove(b, &scalar(31337), &mut rng(if b { 6 } else { 7 }));
        assert!(bit_proof::verify(&stmt, &proof).unwrap(), "bit {b} should verify");

        let rt = bit_proof::BitProof::from_bytes(&proof.to_bytes()).unwrap();
        assert_eq!(rt, proof);

        // Corrupting one challenge share breaks the c0 + c1 == c relation.
        let mut bad = proof.clone();
        bad.c0 = (&bad.c0 + scalar(1)) % group::q();
        assert!(!bit_proof::verify(&stmt, &bad).unwrap());
    }
}

// ---- Range proof: value in [0, 2^n) ----------------------------------------

#[test]
fn range_proof_verifies_in_range_and_reconstructs_the_commitment() {
    let (m, n) = (scalar(0xABCD), 20u32);
    let (stmt, proof, r_total) = range_proof::prove(&m, n, &mut rng(8)).unwrap();
    assert!(range_proof::verify(&stmt, &proof).unwrap());
    assert_eq!(proof.bit_commitments.len(), n as usize);

    // The statement commitment equals a Pedersen commitment to (m, r_total).
    assert_eq!(stmt.c, pedersen::commit(&m, &r_total).0);

    // Tampering a bit commitment must be caught (either equation or bit-proof).
    let mut bad = proof.clone();
    bad.bit_commitments[0] = (&bad.bit_commitments[0] * group::g()) % group::p();
    assert!(!range_proof::verify(&stmt, &bad).unwrap());
}

#[test]
fn range_proof_rejects_bad_width_and_out_of_range_witness() {
    // Value >= 2^n has no honest witness.
    assert!(matches!(
        range_proof::prove(&scalar(16), 4, &mut rng(9)), // 16 == 2^4
        Err(VeilproofError::InvalidWitness(_))
    ));
    // n out of the supported band.
    assert!(matches!(
        range_proof::prove(&scalar(1), 0, &mut rng(9)),
        Err(VeilproofError::RangeTooLarge(_))
    ));
    assert!(matches!(
        range_proof::prove(&scalar(1), range_proof::MAX_BITS + 1, &mut rng(9)),
        Err(VeilproofError::RangeTooLarge(_))
    ));
    // Minimum-width proof (n = 1, value 0) still works end to end.
    let (stmt, proof, _) = range_proof::prove(&scalar(0), 1, &mut rng(10)).unwrap();
    assert!(range_proof::verify(&stmt, &proof).unwrap());
}

// ---- 1-of-n ring proof -----------------------------------------------------

#[test]
fn ring_proof_verifies_for_the_real_signer_and_rejects_tamper() {
    // Build a ring of 4 public keys; we hold the secret for index 2.
    let secrets: Vec<BigUint> = (0..4).map(|i| scalar(1000 + i)).collect();
    let p = group::p();
    let ys: Vec<BigUint> = secrets.iter().map(|x| group::g().modpow(x, &p)).collect();

    let (stmt, proof) = ring::prove(&secrets[2], 2, &ys, &mut rng(11)).unwrap();
    assert!(ring::verify(&stmt, &proof).unwrap());
    assert_eq!(proof.ts.len(), 4);
    assert_eq!(
        ring::RingProof::from_bytes(&proof.to_bytes()).unwrap(),
        proof
    );

    // Corrupt one response: the per-branch Schnorr equation fails.
    let mut bad = proof.clone();
    bad.zs[0] = (&bad.zs[0] + scalar(1)) % group::q();
    assert!(!ring::verify(&stmt, &bad).unwrap());
}

#[test]
fn ring_proof_rejects_bad_witness_and_bad_ring_shape() {
    let ys: Vec<BigUint> = (0..3)
        .map(|i| group::g().modpow(&scalar(2000 + i), &group::p()))
        .collect();

    // Secret does not open ys[index].
    assert!(matches!(
        ring::prove(&scalar(999999), 1, &ys, &mut rng(12)),
        Err(VeilproofError::InvalidWitness(_))
    ));
    // Index outside the ring.
    assert!(matches!(
        ring::prove(&scalar(2000), 9, &ys, &mut rng(12)),
        Err(VeilproofError::InvalidWitness(_))
    ));
    // Empty ring.
    assert!(matches!(
        ring::prove(&scalar(1), 0, &[], &mut rng(12)),
        Err(VeilproofError::RangeTooLarge(_))
    ));
}

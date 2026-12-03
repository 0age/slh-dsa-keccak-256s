//! That the scheme leaves FIPS 205 where README.md says and nowhere else.
//!
//! Built with `--cfg fips205_check`, the crate puts three things back:
//! SHAKE256's padding byte, the standard's one-call H_msg, and the 0x00 ‖ 0x00
//! in front of the message. If those are the only differences, that build is
//! SLH-DSA-SHAKE-256s, and it has to make the public keys and signatures of an
//! independent implementation of the standard, byte for byte.
//!
//!   RUSTFLAGS='--cfg fips205_check' cargo test --release --test fips205 --target-dir target/fips205
//!
//! Without the flag this file is empty.

#![cfg(fips205_check)]

use slh_dsa::{Shake256s, Signature, SigningKey};
use slh_dsa_keccak::{verify, Hash, Signer, SIGNATURE_LENGTH};

/// SK.seed ‖ SK.prf ‖ PK.seed of one byte each.
fn seeds(secret_seed: u8, prf_key: u8, public_seed: u8) -> [u8; 96] {
    let mut seeds = [secret_seed; 96];
    seeds[32..64].fill(prf_key);
    seeds[64..].fill(public_seed);
    seeds
}

#[test]
fn with_shake256_and_the_message_wrapping_the_scheme_is_slh_dsa_shake_256s() {
    let mut signer = Signer::cpu();
    for seeds in [seeds(0x11, 0x22, 0x33), seeds(0xa1, 0xb2, 0xc3), seeds(0, 0xff, 0x5a)] {
        let reference = SigningKey::<Shake256s>::slh_keygen_internal(&seeds[..32], &seeds[32..64], &seeds[64..]);
        let reference_public = reference.as_ref().clone();
        let key = signer.key_from_seeds(&seeds).unwrap();
        let public = key.public();
        assert_eq!(
            reference_public.to_vec(),
            [public.seed, public.root].concat(),
            "PK.seed ‖ PK.root"
        );

        // opt_rand of PK.seed is the standard's deterministic variant.
        let messages: [Hash; 3] = [[0; 32], [0xa5; 32], core::array::from_fn(|i| i as u8)];
        for (message, opt_rand) in messages.iter().zip([public.seed, [0x44; 32], [0xd4; 32]]) {
            // slh_sign (Algorithm 22) with an empty context string.
            let expected = reference
                .try_sign_with_context(message, &[], Some(&opt_rand))
                .unwrap()
                .to_vec();
            assert_eq!(expected.len(), SIGNATURE_LENGTH);
            let signature = signer.sign_with(&key, message, &opt_rand).unwrap();
            assert!(signature == expected, "the signature differs from the reference's");

            // Each side's verifier on the other's signature, and on one near it.
            assert!(verify(&public.seed, &public.root, message, &expected));
            let parsed = Signature::<Shake256s>::try_from(signature.as_slice()).unwrap();
            reference_public.try_verify_with_context(message, &[], &parsed).unwrap();
            for position in [0, 32, 10_591, 10_592, SIGNATURE_LENGTH - 1] {
                let mut tampered = signature.clone();
                tampered[position] ^= 1;
                assert!(
                    !verify(&public.seed, &public.root, message, &tampered),
                    "byte {position}"
                );
                let parsed = Signature::<Shake256s>::try_from(tampered.as_slice()).unwrap();
                assert!(
                    reference_public.try_verify_with_context(message, &[], &parsed).is_err(),
                    "byte {position}"
                );
            }
        }
    }
}

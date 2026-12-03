//! The signer against a vector from an independent Go implementation of the
//! scheme (testdata/go_signer_vector.json), on the CPU and, built with the `opencl`
//! feature, on a device, and the two backends against each other on random
//! keys.
//!
//! The OpenCL tests fail, not skip, on a machine without a device, unless
//! SLH_DSA_KECCAK_NO_OPENCL is set.

#![cfg(not(fips205_check))]

use slh_dsa_keccak::keccak::keccak256;
#[cfg(feature = "opencl")]
use slh_dsa_keccak::opencl::{OpenCl, Split};
#[cfg(feature = "opencl")]
use slh_dsa_keccak::random_hash;
use slh_dsa_keccak::{hex, verify, Error, Hash, PrivateKey, Signer, SIGNATURE_LENGTH};

/// The Go vector: seeds of 0x11, 0x22 and 0x33 bytes, opt_rand of 0x44 bytes.
struct Vector {
    seeds: [u8; 96],
    opt_rand: Hash,
    public_seed: Hash,
    public_root: Hash,
    hash: Hash,
    signature: Vec<u8>,
}

fn go_vector() -> Vector {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/go_signer_vector.json");
    let fixture: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let field = |name: &str| hex::decode(name, fixture[name].as_str().unwrap()).unwrap();
    let mut seeds = [0x11u8; 96];
    seeds[32..64].fill(0x22);
    seeds[64..].fill(0x33);
    assert_eq!(keccak256(&[&field("data")]).to_vec(), field("hash"));
    Vector {
        seeds,
        opt_rand: [0x44; 32],
        public_seed: field("publicSeed").try_into().unwrap(),
        public_root: field("publicRoot").try_into().unwrap(),
        hash: field("hash").try_into().unwrap(),
        signature: field("signature"),
    }
}

#[cfg(feature = "opencl")]
fn opencl_is_tested() -> bool {
    let skipped = std::env::var_os("SLH_DSA_KECCAK_NO_OPENCL").is_some();
    if skipped {
        eprintln!("SLH_DSA_KECCAK_NO_OPENCL is set: not testing the OpenCL backend");
    }
    !skipped
}

#[cfg(feature = "opencl")]
fn opencl() -> Option<Signer> {
    opencl_is_tested().then(|| Signer::opencl(None).expect("an OpenCL device"))
}

fn reproduces_the_go_vector(mut signer: Signer) {
    let vector = go_vector();
    let key = signer.key_from_seeds(&vector.seeds).unwrap();
    assert_eq!(key.public().seed, vector.public_seed);
    assert_eq!(hex::encode(&key.public().root), hex::encode(&vector.public_root));
    signer.check_key(&key).unwrap();

    let signature = signer.sign_with(&key, &vector.hash, &vector.opt_rand).unwrap();
    assert_eq!(signature.len(), SIGNATURE_LENGTH);
    assert!(
        signature == vector.signature,
        "the signature differs from the Go signer's"
    );
}

#[test]
fn cpu_reproduces_the_go_vector() {
    reproduces_the_go_vector(Signer::cpu());
}

#[cfg(feature = "opencl")]
#[test]
fn opencl_reproduces_the_go_vector() {
    if let Some(signer) = opencl() {
        reproduces_the_go_vector(signer);
    }
}

/// Every way of dividing the work between the device and the CPU makes the
/// same signature: all on either side, each side's smallest share, and the
/// cuts in between.
#[cfg(feature = "opencl")]
#[test]
fn every_split_reproduces_the_go_vector() {
    if !opencl_is_tested() {
        return;
    }
    let splits = [
        (0, 0),
        (2048, 22),
        (2048, 0),
        (0, 22),
        (2, 1),
        (2046, 21),
        (254, 3),
        (256, 11),
        (258, 20),
        (1024, 7),
    ];
    for (xmss_leaves, fors_trees) in splits {
        let backend = OpenCl::new(
            None,
            Split::Fixed {
                xmss_leaves,
                fors_trees,
            },
        )
        .expect("an OpenCL device");
        reproduces_the_go_vector(Signer::new(Box::new(backend)));
    }
    assert!(OpenCl::new(
        None,
        Split::Fixed {
            xmss_leaves: 3,
            fors_trees: 0
        }
    )
    .is_err());
    assert!(OpenCl::new(
        None,
        Split::Fixed {
            xmss_leaves: 2050,
            fors_trees: 0
        }
    )
    .is_err());
    assert!(OpenCl::new(
        None,
        Split::Fixed {
            xmss_leaves: 0,
            fors_trees: 23
        }
    )
    .is_err());
}

/// The adaptive split moves as signatures are made; none of them may differ
/// from the CPU's.
#[cfg(feature = "opencl")]
#[test]
fn the_adaptive_split_keeps_agreeing_with_the_cpu() {
    let Some(mut device) = opencl() else { return };
    let mut cpu = Signer::cpu();
    let vector = go_vector();
    let key = cpu.key_from_seeds(&vector.seeds).unwrap();
    for round in 0..40u8 {
        let (hash, opt_rand) = ([round; 32], [round ^ 0xa5; 32]);
        let signature = device.sign_with(&key, &hash, &opt_rand).unwrap();
        assert!(
            signature == cpu.sign_with(&key, &hash, &opt_rand).unwrap(),
            "signature {round}"
        );
    }
}

#[test]
fn verify_accepts_the_go_signature_and_nothing_near_it() {
    let vector = go_vector();
    let (seed, root, hash) = (&vector.public_seed, &vector.public_root, &vector.hash);
    assert!(verify(seed, root, hash, &vector.signature));

    let mut other = *hash;
    other[31] ^= 1;
    assert!(!verify(seed, root, &other, &vector.signature));
    assert!(!verify(&other, root, hash, &vector.signature));
    assert!(!verify(seed, &other, hash, &vector.signature));
    assert!(!verify(seed, root, hash, &[]));
    assert!(!verify(seed, root, hash, &vector.signature[..SIGNATURE_LENGTH - 1]));
    let mut long = vector.signature.clone();
    long.push(0);
    assert!(!verify(seed, root, hash, &long));

    // One bit flipped in each of the 931 words.
    for word in 0..SIGNATURE_LENGTH / 32 {
        let mut tampered = vector.signature.clone();
        tampered[word * 32 + word % 32] ^= 1 << (word % 8);
        assert!(!verify(seed, root, hash, &tampered), "word {word}");
    }
}

#[cfg(feature = "opencl")]
#[test]
fn backends_agree_on_random_keys() {
    let Some(mut device) = opencl() else { return };
    let mut cpu = Signer::cpu();
    for _ in 0..3 {
        let mut seeds = [0u8; 96];
        for part in seeds.chunks_exact_mut(32) {
            part.copy_from_slice(&random_hash().unwrap());
        }
        let key = device.key_from_seeds(&seeds).unwrap();
        cpu.check_key(&key).unwrap();
        for _ in 0..2 {
            let (hash, opt_rand) = (random_hash().unwrap(), random_hash().unwrap());
            let signature = device.sign_with(&key, &hash, &opt_rand).unwrap();
            assert!(signature == cpu.sign_with(&key, &hash, &opt_rand).unwrap());
            assert!(verify(&key.public().seed, &key.public().root, &hash, &signature));
        }
    }
}

#[test]
fn a_key_with_a_wrong_root_is_refused() {
    let vector = go_vector();
    let mut signer = Signer::cpu();
    let good = signer.key_from_seeds(&vector.seeds).unwrap();
    let mut public = good.public();
    public.root[0] ^= 1;
    let (secret_seed, prf_key) = good.secrets();
    let bad = PrivateKey::from_parts(*secret_seed, *prf_key, public);
    assert!(matches!(signer.check_key(&bad), Err(Error::KeyCheck)));
    // Signing with it fails the self-check: nothing is returned.
    assert!(matches!(
        signer.sign_with(&bad, &vector.hash, &vector.opt_rand),
        Err(Error::SignatureCheck)
    ));
}

/// The signer that makes the contract's fixture: the OpenCL one when this
/// build has it and it is tested, else the CPU's. They make the same bytes.
#[cfg(feature = "opencl")]
fn fixture_signer() -> Signer {
    opencl().unwrap_or_else(Signer::cpu)
}

#[cfg(not(feature = "opencl"))]
fn fixture_signer() -> Signer {
    Signer::cpu()
}

/// testdata/rust_signer_vector.json, which the contract's tests read: a key
/// and signature of this signer's own, in the Go vector's format. It is made
/// from fixed seeds and fixed signing randomness, so this test both writes it
/// (with UPDATE_VECTORS set) and fails when the file is not what this signer
/// makes now.
#[test]
fn the_contract_fixture_is_what_this_signer_makes() {
    let mut signer = fixture_signer();
    let mut seeds = [0xa1u8; 96];
    seeds[32..64].fill(0xb2);
    seeds[64..].fill(0xc3);
    let key = signer.key_from_seeds(&seeds).unwrap();
    Signer::cpu().check_key(&key).unwrap();
    let data = b"an operation signed on a GPU";
    let hash = keccak256(&[data]);
    let signature = signer.sign_with(&key, &hash, &[0xd4; 32]).unwrap();

    let fixture = format!(
        "{{\n  \"publicSeed\": \"{}\",\n  \"publicRoot\": \"{}\",\n  \"data\": \"{}\",\n  \"hash\": \"{}\",\n  \"signature\": \"{}\"\n}}\n",
        hex::encode(&key.public().seed),
        hex::encode(&key.public().root),
        hex::encode(data),
        hex::encode(&hash),
        hex::encode(&signature)
    );
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/rust_signer_vector.json");
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(path, &fixture).unwrap();
    }
    let committed =
        std::fs::read_to_string(path).expect("testdata/rust_signer_vector.json; write it with UPDATE_VECTORS=1");
    assert!(
        committed == fixture,
        "testdata/rust_signer_vector.json is stale; rewrite it with UPDATE_VECTORS=1"
    );
}

//! Where one signature's time goes, for the adaptive split and for fixed
//! ones: the backend's bulk hashing, the CPU assembly of the signature, and
//! the CPU verification.
use std::time::Instant;

use slh_dsa_keccak::backend::{twin_material, Backend, Cpu};
use slh_dsa_keccak::opencl::{OpenCl, Split};
use slh_dsa_keccak::scheme::{assemble, message_digest, verify, Selection};

fn main() {
    let mut backends: Vec<(String, Box<dyn Backend>)> = vec![
        ("adaptive".into(), Box::new(OpenCl::new(None, Split::Adaptive).unwrap())),
        ("cpu".into(), Box::new(Cpu)),
    ];
    for (xmss_leaves, fors_trees) in [
        (2048, 22),
        (2048, 8),
        (2048, 4),
        (2048, 0),
        (1920, 0),
        (1792, 0),
        (1664, 0),
        (1536, 0),
        (1280, 0),
    ] {
        let split = Split::Fixed {
            xmss_leaves,
            fors_trees,
        };
        backends.push((
            format!("{xmss_leaves} leaves, {fors_trees} trees"),
            Box::new(OpenCl::new(None, split).unwrap()),
        ));
    }
    let (secret_seed, public_seed, root, hash, randomizer) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]);
    let selection = Selection::new(&message_digest(&randomizer, &public_seed, &root, &hash));
    for (label, backend) in &mut backends {
        let (mut leaves, mut material, mut assembly, mut verification) = (vec![], vec![], vec![], vec![]);
        for _ in 0..40 {
            let start = Instant::now();
            backend.xmss_leaves(&secret_seed, &public_seed, &[(7, 0)]).unwrap();
            leaves.push(start.elapsed());
            let start = Instant::now();
            let made = backend.material(&secret_seed, &public_seed, &selection).unwrap();
            material.push(start.elapsed());
            let twin = twin_material(&secret_seed, &public_seed, &selection);
            let start = Instant::now();
            let signature = assemble(&secret_seed, &public_seed, &randomizer, &selection, &made, &twin).unwrap();
            assembly.push(start.elapsed());
            let start = Instant::now();
            verify(&public_seed, &root, &hash, &signature);
            verification.push(start.elapsed());
        }
        for samples in [&mut leaves, &mut material, &mut assembly, &mut verification] {
            samples.sort();
        }
        println!(
            "{label:>22}: top-tree leaves {:>9.3?}, signature material {:>9.3?}, assembly {:>9.3?}, verification {:>9.3?}",
            leaves[20], material[20], assembly[20], verification[20]
        );
    }
}

//! A backend that returns one wrong hash, at each place a signature's bulk
//! hashing can go wrong: no signature made from it is returned.
//!
//! Verifying the finished signature catches only some of these. A wrong XMSS
//! leaf off the signing path, or a wrong FORS sibling, gives a wrong root with
//! an authentication path that agrees with it, so the signature verifies while
//! the WOTS+ key one layer up has signed a value it must never sign again.

#![cfg(not(fips205_check))]

use slh_dsa_keccak::backend::{Backend, Cpu};
use slh_dsa_keccak::scheme::{Material, Selection, FORS_HEIGHT, FORS_TREES, LAYERS, TREE_LEAVES};
use slh_dsa_keccak::{Error, Hash, PrivateKey, Signer};

/// Which hash of the material is wrong.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// The leaf of `layer`'s tree at the signing leaf's index xor `mask`.
    XmssLeaf { layer: usize, mask: usize },
    /// The sibling at `height` of FORS tree `tree`'s path.
    ForsSibling { tree: usize, height: usize },
}

/// The CPU backend with one bit of its material flipped.
struct Faulty(Fault);

impl Backend for Faulty {
    fn name(&self) -> String {
        format!("CPU with {:?}", self.0)
    }

    fn xmss_leaves(
        &mut self,
        secret_seed: &Hash,
        public_seed: &Hash,
        trees: &[(u32, u64)],
    ) -> Result<Vec<Hash>, Error> {
        Cpu.xmss_leaves(secret_seed, public_seed, trees)
    }

    fn material(&mut self, secret_seed: &Hash, public_seed: &Hash, selection: &Selection) -> Result<Material, Error> {
        let mut material = Cpu.material(secret_seed, public_seed, selection)?;
        match self.0 {
            Fault::XmssLeaf { layer, mask } => {
                let leaf = selection.path()[layer].2 as usize ^ mask;
                material.xmss_leaves[layer * TREE_LEAVES + leaf][0] ^= 1;
            }
            Fault::ForsSibling { tree, height } => material.fors_paths[tree * FORS_HEIGHT + height][0] ^= 1,
        }
        Ok(material)
    }
}

const HASH: Hash = [0x55; 32];
const OPT_RAND: Hash = [0x44; 32];

fn key() -> PrivateKey {
    let mut seeds = [0x11u8; 96];
    seeds[32..64].fill(0x22);
    seeds[64..].fill(0x33);
    Signer::cpu().key_from_seeds(&seeds).unwrap()
}

fn refuses(fault: Fault) {
    let result = Signer::new(Box::new(Faulty(fault))).sign_with(&key(), &HASH, &OPT_RAND);
    assert!(
        matches!(result, Err(Error::RootCheck | Error::SignatureCheck)),
        "a signature was returned after {fault:?}"
    );
}

#[test]
fn a_wrong_leaf_off_the_signing_path_is_refused() {
    for layer in 0..LAYERS {
        // The signing leaf's sibling, and a leaf in the other half of the tree.
        for mask in [1, TREE_LEAVES / 2] {
            refuses(Fault::XmssLeaf { layer, mask });
        }
    }
}

#[test]
fn a_wrong_signing_leaf_is_refused() {
    for layer in 0..LAYERS - 1 {
        refuses(Fault::XmssLeaf { layer, mask: 0 });
    }
}

/// The top tree's root is signed by nothing, and the signing leaf is in no
/// authentication path, so this one fault changes nothing that is released.
#[test]
fn a_wrong_signing_leaf_of_the_top_tree_changes_nothing() {
    let key = key();
    let fault = Fault::XmssLeaf {
        layer: LAYERS - 1,
        mask: 0,
    };
    let signature = Signer::new(Box::new(Faulty(fault)))
        .sign_with(&key, &HASH, &OPT_RAND)
        .unwrap();
    assert!(signature == Signer::cpu().sign_with(&key, &HASH, &OPT_RAND).unwrap());
}

#[test]
fn a_wrong_fors_sibling_is_refused() {
    for (tree, height) in [(0, 0), (7, 5), (FORS_TREES - 1, FORS_HEIGHT - 1)] {
        refuses(Fault::ForsSibling { tree, height });
    }
}

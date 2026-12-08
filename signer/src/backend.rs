//! Where the bulk tree hashing runs. Key generation needs the 256 leaves of
//! the top tree (about 275,000 hash calls); a signature needs the leaves of
//! the 8 trees on its path and 22 FORS trees (about 3.3 million). Nothing a
//! backend returns is trusted: `Signer` computes every value a WOTS+ key signs
//! a second time on the CPU (`twin_material`) and verifies every signature
//! there before returning it.

use std::ops::Range;
use std::sync::Arc;

use rayon::prelude::*;
use rayon::ThreadPool;

use crate::scheme::{
    fors_leaf_pair, fors_tree_address, merkle_level, wots_public_key, Hash, Material, Selection, Tweak, FORS_HEIGHT,
    FORS_TREES, TREE_LEAVES,
};
use crate::Error;

pub trait Backend {
    /// A name for the device, for the command line to print.
    fn name(&self) -> String;

    /// The 256 leaves (WOTS+ public keys) of each XMSS tree in `trees`, given
    /// as (layer, tree index).
    fn xmss_leaves(&mut self, secret_seed: &Hash, public_seed: &Hash, trees: &[(u32, u64)])
        -> Result<Vec<Hash>, Error>;

    /// The leaves of the 8 XMSS trees on `selection`'s path and the 22 FORS
    /// authentication paths.
    fn material(&mut self, secret_seed: &Hash, public_seed: &Hash, selection: &Selection) -> Result<Material, Error>;

    /// The threads this backend hashes on the CPU with, when they are not
    /// rayon's global ones. `Signer` runs the second computation on them
    /// while `material` runs, so the two share one set of threads.
    fn cpu_pool(&self) -> Option<Arc<ThreadPool>> {
        None
    }
}

/// Every core of the machine, through rayon.
pub struct Cpu;

impl Backend for Cpu {
    fn name(&self) -> String {
        format!("CPU, {} threads", rayon::current_num_threads())
    }

    fn xmss_leaves(
        &mut self,
        secret_seed: &Hash,
        public_seed: &Hash,
        trees: &[(u32, u64)],
    ) -> Result<Vec<Hash>, Error> {
        Ok(xmss_leaves(
            secret_seed,
            public_seed,
            trees,
            0..trees.len() * TREE_LEAVES,
        ))
    }

    fn material(&mut self, secret_seed: &Hash, public_seed: &Hash, selection: &Selection) -> Result<Material, Error> {
        let trees = selection.path().map(|(layer, tree, _)| (layer, tree));
        let (xmss_leaves, fors_paths) = rayon::join(
            || xmss_leaves(secret_seed, public_seed, &trees, 0..trees.len() * TREE_LEAVES),
            || fors_paths(secret_seed, public_seed, selection, 0..FORS_TREES),
        );
        Ok(Material {
            xmss_leaves,
            fors_paths,
        })
    }
}

/// A second computation, on the CPU whatever the backend, of the part of a
/// signature's material that decides what its WOTS+ keys sign: the 22 FORS
/// paths and the leaves of the 7 trees below the top one. The top tree's root
/// is signed by nothing and is checked against PK.root by verification.
pub fn twin_material(secret_seed: &Hash, public_seed: &Hash, selection: &Selection) -> Material {
    let trees = selection.path().map(|(layer, tree, _)| (layer, tree));
    let trees = &trees[..trees.len() - 1];
    let (xmss_leaves, fors_paths) = rayon::join(
        || xmss_leaves(secret_seed, public_seed, trees, 0..trees.len() * TREE_LEAVES),
        || fors_paths(secret_seed, public_seed, selection, 0..FORS_TREES),
    );
    Material {
        xmss_leaves,
        fors_paths,
    }
}

/// Leaves `leaves` of `trees`, counted across the trees: 256 in each.
pub(crate) fn xmss_leaves(
    secret_seed: &Hash,
    public_seed: &Hash,
    trees: &[(u32, u64)],
    leaves: Range<usize>,
) -> Vec<Hash> {
    let tweak = Tweak::new(public_seed);
    leaves
        .into_par_iter()
        .map(|index| {
            let (layer, tree) = trees[index / TREE_LEAVES];
            wots_public_key(&tweak, secret_seed, layer, tree, (index % TREE_LEAVES) as u32)
        })
        .collect()
}

/// The first leaves of `trees`, counted across the trees, from the ends of
/// their chains, 268 lanes per leaf and an even number of leaves: the last
/// hash call of each leaf, for a backend that ran only the chains.
#[cfg(feature = "opencl")]
pub(crate) fn xmss_leaves_from_ends(public_seed: &Hash, trees: &[(u32, u64)], ends: &[u64]) -> Vec<Hash> {
    const LEAF: usize = 4 * crate::scheme::WOTS_CHAINS;
    assert!(ends.len().is_multiple_of(2 * LEAF) && ends.len() <= trees.len() * TREE_LEAVES * LEAF);
    let tweak = Tweak::new(public_seed);
    // Two leaves at a time, both of one tree: a tree has an even number.
    ends.par_chunks_exact(2 * LEAF)
        .enumerate()
        .flat_map_iter(|(pair, ends)| {
            let (layer, tree) = trees[2 * pair / TREE_LEAVES];
            let key_pair = (2 * pair % TREE_LEAVES) as u32;
            crate::scheme::wots_public_keys_from_ends(
                &tweak,
                [&ends[..LEAF], &ends[LEAF..]],
                layer,
                tree,
                [key_pair, key_pair + 1],
            )
        })
        .collect()
}

/// The CPU builds a FORS tree as subtrees of this height, one task each, so
/// a task is long enough to be worth scheduling and its nodes stay in cache.
const SUBTREE_HEIGHT: usize = 8;
const SUBTREE_LEAVES: usize = 1 << SUBTREE_HEIGHT;

/// The root of the subtree whose first leaf is `first` (numbered across all
/// 22 trees), and, when the selected leaf is leaf `selected` of it, that
/// leaf's siblings inside the subtree, lowest first.
fn fors_subtree(
    tweak: &Tweak,
    secret_seed: &Hash,
    tree: u64,
    key_pair: u32,
    first: u32,
    selected: Option<usize>,
) -> (Hash, [Hash; SUBTREE_HEIGHT]) {
    let mut level = [[0u8; 32]; SUBTREE_LEAVES];
    for (pair, leaves) in level.chunks_exact_mut(2).enumerate() {
        leaves.copy_from_slice(&fors_leaf_pair(
            tweak,
            secret_seed,
            tree,
            key_pair,
            first + 2 * pair as u32,
        ));
    }
    let mut adrs = fors_tree_address(tree, key_pair);
    let mut path = [[0u8; 32]; SUBTREE_HEIGHT];
    for (height, sibling) in path.iter_mut().enumerate() {
        if let Some(selected) = selected {
            *sibling = level[(selected >> height) ^ 1];
        }
        adrs.word2 = height as u32 + 1;
        merkle_level(tweak, &mut level, SUBTREE_LEAVES >> height, adrs, first >> (height + 1));
    }
    (level[0], path)
}

/// The authentication paths of FORS trees `trees` (a range within 0..22): 14
/// siblings per tree, lowest first.
pub(crate) fn fors_paths(
    secret_seed: &Hash,
    public_seed: &Hash,
    selection: &Selection,
    trees: Range<usize>,
) -> Vec<Hash> {
    const SUBTREES: usize = 1 << (FORS_HEIGHT - SUBTREE_HEIGHT);
    let tweak = Tweak::new(public_seed);
    let (tree, key_pair) = (selection.tree, selection.leaf);
    let subtrees: Vec<(Hash, [Hash; SUBTREE_HEIGHT])> = (trees.start * SUBTREES..trees.end * SUBTREES)
        .into_par_iter()
        .map(|subtree| {
            let leaf = selection.fors_indices[subtree / SUBTREES] as usize;
            let selected = (leaf >> SUBTREE_HEIGHT == subtree % SUBTREES).then_some(leaf % SUBTREE_LEAVES);
            fors_subtree(
                &tweak,
                secret_seed,
                tree,
                key_pair,
                (subtree << SUBTREE_HEIGHT) as u32,
                selected,
            )
        })
        .collect();

    let mut adrs = fors_tree_address(tree, key_pair);
    let mut paths = Vec::with_capacity(trees.len() * FORS_HEIGHT);
    for (fors_tree, subtrees) in trees.zip(subtrees.chunks_exact(SUBTREES)) {
        let leaf = selection.fors_indices[fors_tree] as usize;
        paths.extend_from_slice(&subtrees[leaf >> SUBTREE_HEIGHT].1);
        // The few levels above the subtrees' roots.
        let mut level: Vec<Hash> = subtrees.iter().map(|(root, _)| *root).collect();
        for height in SUBTREE_HEIGHT..FORS_HEIGHT {
            paths.push(level[(leaf >> height) ^ 1]);
            adrs.word2 = height as u32 + 1;
            let first_parent = (fors_tree << (FORS_HEIGHT - height - 1)) as u32;
            merkle_level(
                &tweak,
                &mut level,
                SUBTREES >> (height - SUBTREE_HEIGHT),
                adrs,
                first_parent,
            );
        }
    }
    paths
}

//! The structure of SLH-DSA-SHAKE-256s (FIPS 205) with keccak256 for SHAKE256,
//! as SlhDsaKeccakSigner.sol verifies it. This file is the whole scheme on the
//! CPU: verification, and every part of signing that is not bulk tree hashing.
//! The bulk (XMSS leaves and FORS trees) comes from a `Backend`, see
//! `backend.rs`.
//!
//! Hash calls that do not depend on each other are made two at a time
//! (`Tweak::f_pair` and its siblings), which `keccak::permute_pair` runs in
//! about the time of one. What is paired with what depends only on public
//! values: positions in a tree, and the digits of a value being signed, which
//! its signature reveals.

use rayon::prelude::*;
use zeroize::Zeroize;

use crate::keccak;

/// n: bytes in every hash value.
pub const N: usize = 32;
/// d: XMSS layers.
pub const LAYERS: usize = 8;
/// h': height of one XMSS tree.
pub const TREE_HEIGHT: usize = 8;
/// Leaves of one XMSS tree.
pub const TREE_LEAVES: usize = 1 << TREE_HEIGHT;
/// k: FORS trees.
pub const FORS_TREES: usize = 22;
/// a: height of one FORS tree.
pub const FORS_HEIGHT: usize = 14;
/// len: WOTS+ chains, 64 message digits and 3 checksum digits.
pub const WOTS_CHAINS: usize = 67;
/// w - 1: the last position of a chain.
pub const WOTS_LAST_STEP: u32 = 15;
/// m: message digest bytes.
pub const DIGEST_LENGTH: usize = 47;
/// The digest bytes holding the 22 FORS indices.
pub const FORS_DIGEST_LENGTH: usize = 39;
pub const FORS_LENGTH: usize = FORS_TREES * (1 + FORS_HEIGHT) * N;
pub const XMSS_LENGTH: usize = (WOTS_CHAINS + TREE_HEIGHT) * N;
/// Every signature is R, the FORS signature and one XMSS signature per layer.
pub const SIGNATURE_LENGTH: usize = N + FORS_LENGTH + LAYERS * XMSS_LENGTH;

pub type Hash = [u8; N];

// The ADRS types of FIPS 205 Table 1.
pub const TYPE_WOTS_HASH: u32 = 0;
pub const TYPE_WOTS_PK: u32 = 1;
pub const TYPE_TREE: u32 = 2;
pub const TYPE_FORS_TREE: u32 = 3;
pub const TYPE_FORS_ROOTS: u32 = 4;
pub const TYPE_WOTS_PRF: u32 = 5;
pub const TYPE_FORS_PRF: u32 = 6;

/// The first padding byte of every hash call: keccak256's. A build with
/// `--cfg fips205_check` is not this scheme but SLH-DSA-SHAKE-256s, for
/// tests/fips205.rs alone: SHAKE256's byte here, its 47-byte H_msg, and the
/// standard's wrapping of the message.
const SUFFIX: u8 = if cfg!(fips205_check) { 0x1f } else { 0x01 };
/// What precedes the message in PRF_msg and H_msg. FIPS 205 Algorithm 22 with
/// an empty context string puts 0x00 and a zero length there.
const MESSAGE_PREFIX: &[u8] = if cfg!(fips205_check) { &[0, 0] } else { &[] };

const PAD_START: u64 = SUFFIX as u64;
const PAD_END: u64 = 0x80 << 56;

/// The ADRS of FIPS 205 §4.2. `word2` is the chain address or the tree height
/// and `word3` the hash address or the tree index, by type.
#[derive(Clone, Copy, Default)]
pub struct Address {
    pub layer: u32,
    pub tree: u64,
    pub kind: u32,
    pub key_pair: u32,
    pub word2: u32,
    pub word3: u32,
}

impl Address {
    /// The 32-byte encoding (layer 4 ‖ tree 12 ‖ type 4 ‖ three 4-byte words,
    /// each big-endian) as four little-endian keccak lanes.
    #[inline]
    pub fn lanes(&self) -> [u64; 4] {
        [
            self.layer.swap_bytes() as u64,
            self.tree.swap_bytes(),
            self.kind.swap_bytes() as u64 | (self.key_pair.swap_bytes() as u64) << 32,
            self.word2.swap_bytes() as u64 | (self.word3.swap_bytes() as u64) << 32,
        ]
    }

    fn with_word3(mut self, word3: u32) -> Self {
        self.word3 = word3;
        self
    }
}

/// The scheme's hash of the concatenation of `parts`: keccak256.
fn hash(parts: &[&[u8]]) -> Hash {
    keccak::bytes(&keccak::sponge(parts, SUFFIX)[..4])
}

/// The tweakable hash keccak256(PK.seed ‖ ADRS ‖ payload) under one PK.seed.
#[derive(Clone, Copy)]
pub struct Tweak {
    seed: [u64; 4],
}

impl Tweak {
    pub fn new(public_seed: &Hash) -> Self {
        Self {
            seed: keccak::lanes(public_seed),
        }
    }

    /// The one block of F: a 96-byte input.
    #[inline]
    fn f_block(&self, adrs: &Address, value: &Hash) -> [u64; 25] {
        let mut state = [0u64; 25];
        state[..4].copy_from_slice(&self.seed);
        state[4..8].copy_from_slice(&adrs.lanes());
        state[8..12].copy_from_slice(&keccak::lanes(value));
        state[12] = PAD_START;
        state[16] = PAD_END;
        state
    }

    /// The one block of H: a 128-byte input, the padding all in its last lane.
    #[inline]
    fn h_block(&self, adrs: &Address, left: &Hash, right: &Hash) -> [u64; 25] {
        let mut state = [0u64; 25];
        state[..4].copy_from_slice(&self.seed);
        state[4..8].copy_from_slice(&adrs.lanes());
        state[8..12].copy_from_slice(&keccak::lanes(left));
        state[12..16].copy_from_slice(&keccak::lanes(right));
        state[16] = PAD_START | PAD_END;
        state
    }

    /// F, and PRF when `value` is SK.seed.
    #[inline]
    pub fn f(&self, adrs: &Address, value: &Hash) -> Hash {
        let mut state = self.f_block(adrs, value);
        keccak::permute(&mut state);
        keccak::bytes(&state[..4])
    }

    /// Two independent calls of `f`.
    #[inline]
    pub fn f_pair(&self, adrs: [&Address; 2], values: [&Hash; 2]) -> [Hash; 2] {
        let (mut first, mut second) = (self.f_block(adrs[0], values[0]), self.f_block(adrs[1], values[1]));
        keccak::permute_pair(&mut first, &mut second);
        [keccak::bytes(&first[..4]), keccak::bytes(&second[..4])]
    }

    /// H.
    #[inline]
    pub fn h(&self, adrs: &Address, left: &Hash, right: &Hash) -> Hash {
        let mut state = self.h_block(adrs, left, right);
        keccak::permute(&mut state);
        keccak::bytes(&state[..4])
    }

    /// Two independent calls of `h`, each on its (left, right).
    #[inline]
    pub fn h_pair(&self, adrs: [&Address; 2], children: [(&Hash, &Hash); 2]) -> [Hash; 2] {
        let mut first = self.h_block(adrs[0], children[0].0, children[0].1);
        let mut second = self.h_block(adrs[1], children[1].0, children[1].1);
        keccak::permute_pair(&mut first, &mut second);
        [keccak::bytes(&first[..4]), keccak::bytes(&second[..4])]
    }

    /// T_l over any payload.
    pub fn t(&self, adrs: &Address, payload: &[u8]) -> Hash {
        hash(&[&keccak::bytes(&self.seed), &keccak::bytes(&adrs.lanes()), payload])
    }

    /// Two independent calls of T_l over payloads of one length, given as
    /// lanes: `keccak::lanes` of each of their values.
    pub fn t_lanes_pair(&self, adrs: [&Address; 2], payloads: [&[u64]; 2]) -> [Hash; 2] {
        assert_eq!(payloads[0].len(), payloads[1].len());
        let (first_adrs, second_adrs) = (adrs[0].lanes(), adrs[1].lanes());
        let first_input = self.seed.iter().chain(&first_adrs).chain(payloads[0]);
        let second_input = self.seed.iter().chain(&second_adrs).chain(payloads[1]);
        let (mut first, mut second) = ([0u64; 25], [0u64; 25]);
        let mut filled = 0;
        for (x, y) in first_input.zip(second_input) {
            first[filled] ^= x;
            second[filled] ^= y;
            filled += 1;
            if filled == keccak::RATE_LANES {
                keccak::permute_pair(&mut first, &mut second);
                filled = 0;
            }
        }
        for state in [&mut first, &mut second] {
            state[filled] ^= PAD_START;
            state[keccak::RATE_LANES - 1] ^= PAD_END;
        }
        keccak::permute_pair(&mut first, &mut second);
        [keccak::bytes(&first[..4]), keccak::bytes(&second[..4])]
    }
}

/// PRF_msg: the randomizer R.
pub fn message_randomizer(prf_key: &Hash, opt_rand: &Hash, message: &Hash) -> Hash {
    hash(&[prf_key, opt_rand, MESSAGE_PREFIX, message])
}

/// H_msg: 47 bytes from two keccak256 calls over the same input ending in
/// 0x00 and 0x01. This is the scheme's own construction.
pub fn message_digest(
    randomizer: &Hash,
    public_seed: &Hash,
    public_root: &Hash,
    message: &Hash,
) -> [u8; DIGEST_LENGTH] {
    let mut digest = [0u8; DIGEST_LENGTH];
    if cfg!(fips205_check) {
        // The standard's H_msg: the first 47 bytes of one SHAKE256 output.
        let state = keccak::sponge(&[randomizer, public_seed, public_root, MESSAGE_PREFIX, message], SUFFIX);
        for (bytes, lane) in digest.chunks_mut(8).zip(&state) {
            bytes.copy_from_slice(&lane.to_le_bytes()[..bytes.len()]);
        }
        return digest;
    }
    let high = hash(&[randomizer, public_seed, public_root, message, &[0]]);
    let low = hash(&[randomizer, public_seed, public_root, message, &[1]]);
    digest[..N].copy_from_slice(&high);
    digest[N..].copy_from_slice(&low[..DIGEST_LENGTH - N]);
    digest
}

/// What a digest selects (Algorithm 19 lines 6 to 10): one leaf in each FORS
/// tree, the lowest layer's tree, and the leaf of it.
#[derive(Clone, Copy)]
pub struct Selection {
    pub fors_indices: [u32; FORS_TREES],
    pub tree: u64,
    pub leaf: u32,
}

impl Selection {
    pub fn new(digest: &[u8; DIGEST_LENGTH]) -> Self {
        let mut tree_bytes = [0u8; 8];
        tree_bytes[1..].copy_from_slice(&digest[FORS_DIGEST_LENGTH..DIGEST_LENGTH - 1]);
        Self {
            fors_indices: fors_indices(&digest[..FORS_DIGEST_LENGTH]),
            tree: u64::from_be_bytes(tree_bytes),
            leaf: digest[DIGEST_LENGTH - 1] as u32,
        }
    }

    /// The (layer, tree, leaf) the signature uses at each layer, lowest first.
    pub fn path(&self) -> [(u32, u64, u32); LAYERS] {
        let mut path = [(0, 0, 0); LAYERS];
        let (mut tree, mut leaf) = (self.tree, self.leaf);
        for (layer, step) in path.iter_mut().enumerate() {
            *step = (layer as u32, tree, leaf);
            leaf = (tree & (TREE_LEAVES as u64 - 1)) as u32;
            tree >>= TREE_HEIGHT;
        }
        path
    }
}

/// base_2b (Algorithm 4) with b = 14, most significant bit first.
fn fors_indices(digest: &[u8]) -> [u32; FORS_TREES] {
    let mut indices = [0u32; FORS_TREES];
    let (mut position, mut bits, mut total) = (0, 0, 0u32);
    for index in &mut indices {
        while bits < FORS_HEIGHT {
            total = total << 8 | digest[position] as u32;
            position += 1;
            bits += 8;
        }
        bits -= FORS_HEIGHT;
        *index = total >> bits & ((1 << FORS_HEIGHT) - 1);
    }
    indices
}

/// Algorithm 7 lines 1 to 7: the message's 64 base-16 digits, then the 3
/// digits of the sum of (15 - digit).
pub fn wots_digits(message: &Hash) -> [u32; WOTS_CHAINS] {
    let mut digits = [0u32; WOTS_CHAINS];
    let mut checksum = 0;
    for (i, byte) in message.iter().enumerate() {
        digits[2 * i] = (byte >> 4) as u32;
        digits[2 * i + 1] = (byte & 0xf) as u32;
        checksum += 2 * WOTS_LAST_STEP - digits[2 * i] - digits[2 * i + 1];
    }
    digits[64] = checksum >> 8 & 0xf;
    digits[65] = checksum >> 4 & 0xf;
    digits[66] = checksum & 0xf;
    digits
}

/// One WOTS+ key pair: leaf `key_pair` of XMSS tree `tree` of `layer`.
#[derive(Clone, Copy)]
struct KeyPair {
    layer: u32,
    tree: u64,
    key_pair: u32,
}

impl KeyPair {
    fn address(&self, kind: u32, chain: u32) -> Address {
        Address {
            layer: self.layer,
            tree: self.tree,
            kind,
            key_pair: self.key_pair,
            word2: chain,
            word3: 0,
        }
    }
}

/// Algorithm 5 on all 67 chains of a key pair: chain i takes `steps[i]`
/// applications of F from position `starts[i]`, in place.
///
/// The chains run two at a time, the two closest in length together, and the
/// longer one finishes alone. `steps` is public wherever this is called: 15
/// everywhere, or the digits of a signed value.
fn run_chains(
    tweak: &Tweak,
    key: KeyPair,
    values: &mut [Hash; WOTS_CHAINS],
    starts: &[u32; WOTS_CHAINS],
    steps: &[u32; WOTS_CHAINS],
) {
    let mut order: [usize; WOTS_CHAINS] = std::array::from_fn(|chain| chain);
    order.sort_unstable_by_key(|chain| steps[*chain]);
    for pair in order.chunks(2) {
        let short = pair[0];
        let short_adrs = key.address(TYPE_WOTS_HASH, short as u32);
        let Some(&long) = pair.get(1) else {
            for position in starts[short]..starts[short] + steps[short] {
                values[short] = tweak.f(&short_adrs.with_word3(position), &values[short]);
            }
            continue;
        };
        let long_adrs = key.address(TYPE_WOTS_HASH, long as u32);
        for step in 0..steps[short] {
            let adrs = [
                &short_adrs.with_word3(starts[short] + step),
                &long_adrs.with_word3(starts[long] + step),
            ];
            let [x, y] = tweak.f_pair(adrs, [&values[short], &values[long]]);
            values[short] = x;
            values[long] = y;
        }
        for position in starts[long] + steps[short]..starts[long] + steps[long] {
            values[long] = tweak.f(&long_adrs.with_word3(position), &values[long]);
        }
    }
}

/// The secret starts of a key pair's 67 chains (Algorithm 6 lines 1 to 6).
fn wots_secrets(tweak: &Tweak, secret_seed: &Hash, key: KeyPair) -> [Hash; WOTS_CHAINS] {
    let mut secrets = [[0u8; N]; WOTS_CHAINS];
    for pair in secrets.chunks_mut(2).enumerate() {
        let (index, pair) = pair;
        let first = key.address(TYPE_WOTS_PRF, 2 * index as u32);
        if pair.len() == 2 {
            let second = key.address(TYPE_WOTS_PRF, 2 * index as u32 + 1);
            let [x, y] = tweak.f_pair([&first, &second], [secret_seed, secret_seed]);
            pair[0] = x;
            pair[1] = y;
        } else {
            pair[0] = tweak.f(&first, secret_seed);
        }
    }
    secrets
}

fn wots_compress(tweak: &Tweak, ends: &[Hash; WOTS_CHAINS], key: KeyPair) -> Hash {
    tweak.t(&key.address(TYPE_WOTS_PK, 0), ends.as_flattened())
}

/// Algorithm 6: an XMSS leaf.
pub fn wots_public_key(tweak: &Tweak, secret_seed: &Hash, layer: u32, tree: u64, key_pair: u32) -> Hash {
    let key = KeyPair { layer, tree, key_pair };
    // Every secret is overwritten by its chain's end.
    let mut values = wots_secrets(tweak, secret_seed, key);
    run_chains(
        tweak,
        key,
        &mut values,
        &[0; WOTS_CHAINS],
        &[WOTS_LAST_STEP; WOTS_CHAINS],
    );
    wots_compress(tweak, &values, key)
}

/// T_len over the chain ends of two leaves of one tree, each given as 268
/// lanes: two XMSS leaves from chains that were run elsewhere.
pub fn wots_public_keys_from_ends(
    tweak: &Tweak,
    ends: [&[u64]; 2],
    layer: u32,
    tree: u64,
    key_pairs: [u32; 2],
) -> [Hash; 2] {
    assert_eq!(ends[0].len(), 4 * WOTS_CHAINS);
    let adrs = key_pairs.map(|key_pair| KeyPair { layer, tree, key_pair }.address(TYPE_WOTS_PK, 0));
    tweak.t_lanes_pair([&adrs[0], &adrs[1]], ends)
}

/// Algorithm 7: the 67 chain values that sign `message`. A value at a digit
/// of 0 is the chain's secret itself, so the caller wipes what it does not
/// publish.
fn wots_sign(tweak: &Tweak, secret_seed: &Hash, message: &Hash, key: KeyPair) -> [Hash; WOTS_CHAINS] {
    let mut values = wots_secrets(tweak, secret_seed, key);
    run_chains(tweak, key, &mut values, &[0; WOTS_CHAINS], &wots_digits(message));
    values
}

/// Algorithm 8.
fn wots_public_key_from_signature(tweak: &Tweak, signature: &[u8], message: &Hash, key: KeyPair) -> Hash {
    let digits = wots_digits(message);
    let mut values: [Hash; WOTS_CHAINS] =
        std::array::from_fn(|chain| signature[chain * N..(chain + 1) * N].try_into().unwrap());
    run_chains(
        tweak,
        key,
        &mut values,
        &digits,
        &digits.map(|digit| WOTS_LAST_STEP - digit),
    );
    wots_compress(tweak, &values, key)
}

/// One level of a Merkle tree, in place: the first `count / 2` entries of
/// `level` become the parents of its first `count`. `adrs` carries the
/// parents' height in word2, and the leftmost parent's index is
/// `first_parent`.
pub fn merkle_level(tweak: &Tweak, level: &mut [Hash], count: usize, adrs: Address, first_parent: u32) {
    let parents = count / 2;
    let mut index = 0;
    while index + 1 < parents {
        let adrs = [
            &adrs.with_word3(first_parent + index as u32),
            &adrs.with_word3(first_parent + index as u32 + 1),
        ];
        let children = [
            (&level[2 * index], &level[2 * index + 1]),
            (&level[2 * index + 2], &level[2 * index + 3]),
        ];
        let [x, y] = tweak.h_pair(adrs, children);
        level[index] = x;
        level[index + 1] = y;
        index += 2;
    }
    if index < parents {
        level[index] = tweak.h(
            &adrs.with_word3(first_parent + index as u32),
            &level[2 * index],
            &level[2 * index + 1],
        );
    }
}

/// The loop Algorithms 11 and 17 share: the root reached from `node` at
/// `index` through its siblings, lowest first. `adrs` carries everything but
/// the height and index.
fn climb(tweak: &Tweak, mut node: Hash, index: u32, siblings: &[u8], mut adrs: Address) -> Hash {
    for (level, sibling) in siblings.chunks_exact(N).enumerate() {
        let sibling: &Hash = sibling.try_into().unwrap();
        adrs.word2 = level as u32 + 1;
        adrs.word3 = index >> (level + 1);
        node = if index >> level & 1 == 0 {
            tweak.h(&adrs, &node, sibling)
        } else {
            tweak.h(&adrs, sibling, &node)
        };
    }
    node
}

fn xmss_tree_address(layer: u32, tree: u64) -> Address {
    Address {
        layer,
        tree,
        kind: TYPE_TREE,
        ..Address::default()
    }
}

/// The root of an XMSS tree from its 256 leaves, and the 8 siblings of
/// `leaf`'s path, lowest first.
pub fn xmss_root_and_path(
    tweak: &Tweak,
    leaves: &[Hash],
    layer: u32,
    tree: u64,
    leaf: u32,
) -> (Hash, [Hash; TREE_HEIGHT]) {
    assert_eq!(leaves.len(), TREE_LEAVES);
    let mut adrs = xmss_tree_address(layer, tree);
    let mut level = leaves.to_vec();
    let mut path = [[0u8; N]; TREE_HEIGHT];
    for (height, sibling) in path.iter_mut().enumerate() {
        *sibling = level[(leaf as usize >> height) ^ 1];
        adrs.word2 = height as u32 + 1;
        merkle_level(tweak, &mut level, TREE_LEAVES >> height, adrs, 0);
    }
    (level[0], path)
}

/// Algorithm 11.
fn xmss_public_key_from_signature(
    tweak: &Tweak,
    signature: &[u8],
    message: &Hash,
    layer: u32,
    tree: u64,
    leaf: u32,
) -> Hash {
    let node = wots_public_key_from_signature(
        tweak,
        signature,
        message,
        KeyPair {
            layer,
            tree,
            key_pair: leaf,
        },
    );
    climb(
        tweak,
        node,
        leaf,
        &signature[WOTS_CHAINS * N..XMSS_LENGTH],
        xmss_tree_address(layer, tree),
    )
}

/// The address of a FORS key pair's tree nodes, less the height and index.
pub fn fors_tree_address(tree: u64, key_pair: u32) -> Address {
    Address {
        layer: 0,
        tree,
        kind: TYPE_FORS_TREE,
        key_pair,
        word2: 0,
        word3: 0,
    }
}

/// Algorithm 14. `index` counts leaves across all 22 trees.
pub fn fors_secret(tweak: &Tweak, secret_seed: &Hash, tree: u64, key_pair: u32, index: u32) -> Hash {
    tweak.f(
        &Address {
            layer: 0,
            tree,
            kind: TYPE_FORS_PRF,
            key_pair,
            word2: 0,
            word3: index,
        },
        secret_seed,
    )
}

/// FORS leaves `index` and `index + 1`: F of their secrets (Algorithm 15,
/// height 0).
pub fn fors_leaf_pair(tweak: &Tweak, secret_seed: &Hash, tree: u64, key_pair: u32, index: u32) -> [Hash; 2] {
    let prf = Address {
        layer: 0,
        tree,
        kind: TYPE_FORS_PRF,
        key_pair,
        word2: 0,
        word3: index,
    };
    let mut secrets = tweak.f_pair([&prf, &prf.with_word3(index + 1)], [secret_seed, secret_seed]);
    let adrs = fors_tree_address(tree, key_pair);
    let leaves = tweak.f_pair(
        [&adrs.with_word3(index), &adrs.with_word3(index + 1)],
        [&secrets[0], &secrets[1]],
    );
    secrets.zeroize();
    leaves
}

/// Algorithm 17. The 22 trees are climbed two at a time.
fn fors_public_key_from_signature(tweak: &Tweak, signature: &[u8], selection: &Selection) -> Hash {
    const PART: usize = (1 + FORS_HEIGHT) * N;
    let tree_address = fors_tree_address(selection.tree, selection.leaf);
    let mut roots = [[0u8; N]; FORS_TREES];
    for (pair, roots) in roots.chunks_exact_mut(2).enumerate() {
        let trees = [2 * pair, 2 * pair + 1];
        let parts = trees.map(|tree| &signature[tree * PART..(tree + 1) * PART]);
        let indices = trees.map(|tree| (tree as u32) << FORS_HEIGHT | selection.fors_indices[tree]);
        let hash = |part: &[u8], word: usize| -> Hash { part[word * N..(word + 1) * N].try_into().unwrap() };

        let leaf_adrs = indices.map(|index| tree_address.with_word3(index));
        let mut nodes = tweak.f_pair([&leaf_adrs[0], &leaf_adrs[1]], [&hash(parts[0], 0), &hash(parts[1], 0)]);
        for level in 0..FORS_HEIGHT {
            let siblings = [hash(parts[0], 1 + level), hash(parts[1], 1 + level)];
            let mut adrs = [tree_address; 2];
            let mut children = [(&nodes[0], &siblings[0]), (&nodes[1], &siblings[1])];
            for side in 0..2 {
                adrs[side].word2 = level as u32 + 1;
                adrs[side].word3 = indices[side] >> (level + 1);
                if indices[side] >> level & 1 == 1 {
                    children[side] = (&siblings[side], &nodes[side]);
                }
            }
            nodes = tweak.h_pair([&adrs[0], &adrs[1]], children);
        }
        roots.copy_from_slice(&nodes);
    }
    tweak.t(
        &Address {
            layer: 0,
            tree: selection.tree,
            kind: TYPE_FORS_ROOTS,
            key_pair: selection.leaf,
            word2: 0,
            word3: 0,
        },
        roots.as_flattened(),
    )
}

/// Algorithm 20, slh_verify_internal: whether `signature` is the key's
/// signature of `hash`, as the contract's isValidSignature(bytes32,bytes)
/// decides it.
pub fn verify(public_seed: &Hash, public_root: &Hash, hash: &Hash, signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_LENGTH {
        return false;
    }
    let tweak = Tweak::new(public_seed);
    let randomizer: &Hash = signature[..N].try_into().unwrap();
    let selection = Selection::new(&message_digest(randomizer, public_seed, public_root, hash));

    let mut node = fors_public_key_from_signature(&tweak, &signature[N..N + FORS_LENGTH], &selection);
    let hypertree = &signature[N + FORS_LENGTH..];
    for (layer, tree, leaf) in selection.path() {
        let part = &hypertree[layer as usize * XMSS_LENGTH..(layer as usize + 1) * XMSS_LENGTH];
        node = xmss_public_key_from_signature(&tweak, part, &node, layer, tree, leaf);
    }
    // Both values are public, so the comparison has nothing to leak by timing.
    node == *public_root
}

/// The bulk hashing of one signature, from a `Backend`, or its second
/// computation (`backend::twin_material`).
pub struct Material {
    /// The 256 leaves of each of the 8 XMSS trees on the path, lowest layer
    /// first. The second computation leaves out the top tree.
    pub xmss_leaves: Vec<Hash>,
    /// For each FORS tree, the 14 siblings of the selected leaf, lowest first.
    pub fors_paths: Vec<Hash>,
}

/// SIG_FORS (Algorithm 16) from the authentication paths: each tree's selected
/// secret and its 14 siblings.
fn fors_signature(tweak: &Tweak, secret_seed: &Hash, selection: &Selection, paths: &[Hash]) -> Vec<u8> {
    assert_eq!(paths.len(), FORS_TREES * FORS_HEIGHT);
    let mut signature = Vec::with_capacity(FORS_LENGTH);
    for (tree, path) in paths.chunks_exact(FORS_HEIGHT).enumerate() {
        let index = (tree as u32) << FORS_HEIGHT | selection.fors_indices[tree];
        signature.extend_from_slice(&fors_secret(tweak, secret_seed, selection.tree, selection.leaf, index));
        signature.extend_from_slice(path.as_flattened());
    }
    signature
}

/// The values the WOTS+ keys on the path sign, lowest layer first: the FORS
/// public key, then the root of each tree in `xmss_leaves` but the last layer's,
/// which nothing signs. `xmss_leaves` holds 7 or 8 trees.
fn signed_values(tweak: &Tweak, selection: &Selection, fors: &[u8], xmss_leaves: &[Hash]) -> Vec<Hash> {
    let steps = selection.path();
    let mut values = vec![fors_public_key_from_signature(tweak, fors, selection)];
    values.par_extend(
        steps[..LAYERS - 1]
            .par_iter()
            .zip(xmss_leaves.par_chunks_exact(TREE_LEAVES))
            .map(|((layer, tree, leaf), leaves)| xmss_root_and_path(tweak, leaves, *layer, *tree, *leaf).0),
    );
    values
}

/// Algorithm 19 from line 11, given the bulk hashing done twice: the signature
/// bytes, or None if the two disagree on a value a WOTS+ key would sign.
///
/// `material` makes the signature. `twin` is a second computation of the 22
/// FORS paths and of the leaves of the 7 trees below the top one, from which
/// each signed value is derived again before any WOTS+ key signs. A wrong
/// tree root can come with an authentication path that agrees with it, and
/// the signature then verifies, so verification cannot stand in for this.
/// The caller must still verify the result before releasing it: that is what
/// checks the top tree's root, the chains and the paths.
pub fn assemble(
    secret_seed: &Hash,
    public_seed: &Hash,
    randomizer: &Hash,
    selection: &Selection,
    material: &Material,
    twin: &Material,
) -> Option<Vec<u8>> {
    assert_eq!(material.xmss_leaves.len(), LAYERS * TREE_LEAVES);
    assert_eq!(twin.xmss_leaves.len(), (LAYERS - 1) * TREE_LEAVES);
    let tweak = Tweak::new(public_seed);

    let mut signature = Vec::with_capacity(SIGNATURE_LENGTH);
    signature.extend_from_slice(randomizer);
    signature.extend_from_slice(&fors_signature(&tweak, secret_seed, selection, &material.fors_paths));

    // The 8 trees are independent of what is signed, so their roots come
    // first, and then the 8 WOTS+ signatures are independent of each other.
    let steps = selection.path();
    let trees: Vec<(Hash, [Hash; TREE_HEIGHT])> = steps
        .par_iter()
        .zip(material.xmss_leaves.par_chunks_exact(TREE_LEAVES))
        .map(|((layer, tree, leaf), leaves)| xmss_root_and_path(&tweak, leaves, *layer, *tree, *leaf))
        .collect();
    // Each layer signs the root below it, starting from the FORS public key.
    let mut messages = vec![fors_public_key_from_signature(&tweak, &signature[N..], selection)];
    messages.extend(trees[..LAYERS - 1].iter().map(|(root, _)| *root));

    let mut twin_fors = fors_signature(&tweak, secret_seed, selection, &twin.fors_paths);
    let agree = messages == signed_values(&tweak, selection, &twin_fors, &twin.xmss_leaves);
    twin_fors.zeroize();
    if !agree {
        signature.zeroize();
        return None;
    }

    let mut chains: Vec<[Hash; WOTS_CHAINS]> = steps
        .par_iter()
        .zip(&messages)
        .map(|((layer, tree, leaf), message)| {
            wots_sign(
                &tweak,
                secret_seed,
                message,
                KeyPair {
                    layer: *layer,
                    tree: *tree,
                    key_pair: *leaf,
                },
            )
        })
        .collect();
    for (chains, (_, path)) in chains.iter_mut().zip(&trees) {
        signature.extend_from_slice(chains.as_flattened());
        signature.extend_from_slice(path.as_flattened());
        // All of these are in the signature now, which the caller wipes if it
        // does not verify.
        chains.zeroize();
    }
    Some(signature)
}

// These compare with keccak256, which a fips205_check build does not use.
#[cfg(all(test, not(fips205_check)))]
mod tests {
    use crate::keccak::keccak256;

    use super::*;

    fn encoded(adrs: &Address) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&adrs.layer.to_be_bytes());
        out[8..16].copy_from_slice(&adrs.tree.to_be_bytes());
        out[16..20].copy_from_slice(&adrs.kind.to_be_bytes());
        out[20..24].copy_from_slice(&adrs.key_pair.to_be_bytes());
        out[24..28].copy_from_slice(&adrs.word2.to_be_bytes());
        out[28..32].copy_from_slice(&adrs.word3.to_be_bytes());
        out
    }

    #[test]
    fn every_hash_form_matches_keccak256_of_its_bytes() {
        let seed = [7u8; 32];
        let tweak = Tweak::new(&seed);
        let first = Address {
            layer: 3,
            tree: 0x00aa_bbcc_ddee_ff11,
            kind: 2,
            key_pair: 200,
            word2: 66,
            word3: 0x4_5678,
        };
        let second = Address {
            layer: 7,
            tree: 1,
            kind: 6,
            key_pair: 255,
            word2: 14,
            word3: 360_447,
        };
        let (a, b, c, d) = ([1u8; 32], [2u8; 32], [3u8; 32], [0xffu8; 32]);

        let f = [
            keccak256(&[&seed, &encoded(&first), &a]),
            keccak256(&[&seed, &encoded(&second), &b]),
        ];
        assert_eq!(tweak.f(&first, &a), f[0]);
        assert_eq!(tweak.f_pair([&first, &second], [&a, &b]), f);
        assert_eq!(tweak.t(&first, &a), f[0]);

        let h = [
            keccak256(&[&seed, &encoded(&first), &a, &b]),
            keccak256(&[&seed, &encoded(&second), &c, &d]),
        ];
        assert_eq!(tweak.h(&first, &a, &b), h[0]);
        assert_eq!(tweak.h_pair([&first, &second], [(&a, &b), (&c, &d)]), h);

        // 67 values, as T_len takes them: 16 full blocks and a part. And
        // lengths that end exactly on a block and one lane into the next.
        for values in [WOTS_CHAINS, 1, 2, 9, 10, 26] {
            let payloads: [Vec<u8>; 2] = [3usize, 5].map(|step| (0..values * N).map(|i| (i * step) as u8).collect());
            let lanes = payloads.clone().map(|payload| -> Vec<u64> {
                payload
                    .chunks_exact(8)
                    .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
                    .collect()
            });
            let expected = [tweak.t(&first, &payloads[0]), tweak.t(&second, &payloads[1])];
            assert_eq!(expected[0], keccak256(&[&seed, &encoded(&first), &payloads[0]]));
            assert_eq!(
                tweak.t_lanes_pair([&first, &second], [&lanes[0], &lanes[1]]),
                expected,
                "{values} values"
            );
        }
    }

    #[test]
    fn chains_in_pairs_are_the_chains_one_by_one() {
        let tweak = Tweak::new(&[9u8; 32]);
        let key = KeyPair {
            layer: 2,
            tree: 77,
            key_pair: 5,
        };
        let start: [Hash; WOTS_CHAINS] = std::array::from_fn(|chain| [chain as u8; 32]);
        // Every digit, and so every pairing of lengths, several times over.
        let starts: [u32; WOTS_CHAINS] = std::array::from_fn(|chain| (chain as u32 * 7) % 16);
        let steps = starts.map(|start| WOTS_LAST_STEP - start);

        let mut paired = start;
        run_chains(&tweak, key, &mut paired, &starts, &steps);
        for chain in 0..WOTS_CHAINS {
            let mut value = start[chain];
            for position in starts[chain]..WOTS_LAST_STEP {
                value = tweak.f(&key.address(TYPE_WOTS_HASH, chain as u32).with_word3(position), &value);
            }
            assert_eq!(paired[chain], value, "chain {chain}");
        }
    }

    #[test]
    fn a_merkle_level_in_pairs_is_the_level_one_by_one() {
        let tweak = Tweak::new(&[4u8; 32]);
        let mut adrs = xmss_tree_address(1, 9);
        adrs.word2 = 3;
        for count in [2usize, 4, 6, 16, 22] {
            let children: Vec<Hash> = (0..count).map(|i| [i as u8 + 1; 32]).collect();
            let mut level = children.clone();
            merkle_level(&tweak, &mut level, count, adrs, 40);
            for parent in 0..count / 2 {
                let expected = tweak.h(
                    &adrs.with_word3(40 + parent as u32),
                    &children[2 * parent],
                    &children[2 * parent + 1],
                );
                assert_eq!(level[parent], expected, "{count} children, parent {parent}");
            }
        }
    }

    #[test]
    fn wots_digits_carry_the_checksum() {
        assert_eq!(&wots_digits(&[0u8; 32])[64..], &[0x3, 0xc, 0x0]); // 960
        assert_eq!(&wots_digits(&[0xffu8; 32])[64..], &[0, 0, 0]);
    }

    #[test]
    fn fors_indices_read_most_significant_bit_first() {
        let mut digest = [0u8; FORS_DIGEST_LENGTH];
        digest[0] = 0b1000_0000;
        digest[1] = 0b0000_0110;
        digest[38] = 0xff;
        let indices = fors_indices(&digest);
        assert_eq!(indices[0], 0b10_0000_0000_0001);
        assert_eq!(indices[1], 0b10_0000_0000_0000);
        // The last 4 bits of byte 38 are not used.
        assert_eq!(indices[21], 0b1111);
    }
}

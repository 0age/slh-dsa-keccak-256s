//! keccak256, the one hash the scheme uses, written out here so the signer's
//! CPU side has no hashing dependency. `tests` checks it against published
//! digests, and the scheme's tests check it against an independent implementation's vector.
//!
//! Nearly all of the scheme's hash calls come in independent pairs (two
//! chains, two leaves, two tree nodes), and `permute_pair` runs two
//! permutations in the time of about one on a CPU with the ARMv8.2 SHA3
//! instructions. Elsewhere it is two calls of `permute`.

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// The rate of keccak256 in 64-bit lanes: 136 bytes.
pub const RATE_LANES: usize = 17;
const RATE: usize = RATE_LANES * 8;

/// Keccak-f[1600]. Lane (x, y) of the state is `a[x + 5 * y]`.
#[inline]
pub fn permute(a: &mut [u64; 25]) {
    for constant in ROUND_CONSTANTS {
        // Theta.
        let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        // Rho and pi: b[y + 5 * ((2x + 3y) % 5)] = rotl(a[x + 5y] ^ d[x]).
        let b0 = a[0] ^ d0;
        let b10 = (a[1] ^ d1).rotate_left(1);
        let b20 = (a[2] ^ d2).rotate_left(62);
        let b5 = (a[3] ^ d3).rotate_left(28);
        let b15 = (a[4] ^ d4).rotate_left(27);
        let b16 = (a[5] ^ d0).rotate_left(36);
        let b1 = (a[6] ^ d1).rotate_left(44);
        let b11 = (a[7] ^ d2).rotate_left(6);
        let b21 = (a[8] ^ d3).rotate_left(55);
        let b6 = (a[9] ^ d4).rotate_left(20);
        let b7 = (a[10] ^ d0).rotate_left(3);
        let b17 = (a[11] ^ d1).rotate_left(10);
        let b2 = (a[12] ^ d2).rotate_left(43);
        let b12 = (a[13] ^ d3).rotate_left(25);
        let b22 = (a[14] ^ d4).rotate_left(39);
        let b23 = (a[15] ^ d0).rotate_left(41);
        let b8 = (a[16] ^ d1).rotate_left(45);
        let b18 = (a[17] ^ d2).rotate_left(15);
        let b3 = (a[18] ^ d3).rotate_left(21);
        let b13 = (a[19] ^ d4).rotate_left(8);
        let b14 = (a[20] ^ d0).rotate_left(18);
        let b24 = (a[21] ^ d1).rotate_left(2);
        let b9 = (a[22] ^ d2).rotate_left(61);
        let b19 = (a[23] ^ d3).rotate_left(56);
        let b4 = (a[24] ^ d4).rotate_left(14);

        // Chi, then iota on lane 0.
        a[0] = b0 ^ (!b1 & b2) ^ constant;
        a[1] = b1 ^ (!b2 & b3);
        a[2] = b2 ^ (!b3 & b4);
        a[3] = b3 ^ (!b4 & b0);
        a[4] = b4 ^ (!b0 & b1);
        a[5] = b5 ^ (!b6 & b7);
        a[6] = b6 ^ (!b7 & b8);
        a[7] = b7 ^ (!b8 & b9);
        a[8] = b8 ^ (!b9 & b5);
        a[9] = b9 ^ (!b5 & b6);
        a[10] = b10 ^ (!b11 & b12);
        a[11] = b11 ^ (!b12 & b13);
        a[12] = b12 ^ (!b13 & b14);
        a[13] = b13 ^ (!b14 & b10);
        a[14] = b14 ^ (!b10 & b11);
        a[15] = b15 ^ (!b16 & b17);
        a[16] = b16 ^ (!b17 & b18);
        a[17] = b17 ^ (!b18 & b19);
        a[18] = b18 ^ (!b19 & b15);
        a[19] = b19 ^ (!b15 & b16);
        a[20] = b20 ^ (!b21 & b22);
        a[21] = b21 ^ (!b22 & b23);
        a[22] = b22 ^ (!b23 & b24);
        a[23] = b23 ^ (!b24 & b20);
        a[24] = b24 ^ (!b20 & b21);
    }
}

/// Keccak-f[1600] on two states.
#[inline]
pub fn permute_pair(a: &mut [u64; 25], b: &mut [u64; 25]) {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("sha3") {
        // Safety: the CPU has the neon and sha3 features the function needs.
        unsafe { sha3::permute_pair(a, b) };
        return;
    }
    permute(a);
    permute(b);
}

#[cfg(target_arch = "aarch64")]
mod sha3 {
    use std::arch::aarch64::*;

    use super::ROUND_CONSTANTS;

    /// `super::permute` on two states, one in each half of 25 vectors, with
    /// EOR3 (three-way xor), RAX1 (xor with a rotation by 1), XAR (xor then
    /// rotate right) and BCAX (x ^ (y & !z)).
    #[target_feature(enable = "neon,sha3")]
    pub unsafe fn permute_pair(first: &mut [u64; 25], second: &mut [u64; 25]) {
        let mut a = [vdupq_n_u64(0); 25];
        for (lane, (x, y)) in a.iter_mut().zip(first.iter().zip(second.iter())) {
            *lane = vcombine_u64(vcreate_u64(*x), vcreate_u64(*y));
        }
        for constant in ROUND_CONSTANTS {
            let c0 = veor3q_u64(veor3q_u64(a[0], a[5], a[10]), a[15], a[20]);
            let c1 = veor3q_u64(veor3q_u64(a[1], a[6], a[11]), a[16], a[21]);
            let c2 = veor3q_u64(veor3q_u64(a[2], a[7], a[12]), a[17], a[22]);
            let c3 = veor3q_u64(veor3q_u64(a[3], a[8], a[13]), a[18], a[23]);
            let c4 = veor3q_u64(veor3q_u64(a[4], a[9], a[14]), a[19], a[24]);
            let d0 = vrax1q_u64(c4, c1);
            let d1 = vrax1q_u64(c0, c2);
            let d2 = vrax1q_u64(c1, c3);
            let d3 = vrax1q_u64(c2, c4);
            let d4 = vrax1q_u64(c3, c0);

            // XAR rotates right: a left rotation by r is a right one by 64 - r.
            let b0 = veorq_u64(a[0], d0);
            let b10 = vxarq_u64::<63>(a[1], d1);
            let b20 = vxarq_u64::<2>(a[2], d2);
            let b5 = vxarq_u64::<36>(a[3], d3);
            let b15 = vxarq_u64::<37>(a[4], d4);
            let b16 = vxarq_u64::<28>(a[5], d0);
            let b1 = vxarq_u64::<20>(a[6], d1);
            let b11 = vxarq_u64::<58>(a[7], d2);
            let b21 = vxarq_u64::<9>(a[8], d3);
            let b6 = vxarq_u64::<44>(a[9], d4);
            let b7 = vxarq_u64::<61>(a[10], d0);
            let b17 = vxarq_u64::<54>(a[11], d1);
            let b2 = vxarq_u64::<21>(a[12], d2);
            let b12 = vxarq_u64::<39>(a[13], d3);
            let b22 = vxarq_u64::<25>(a[14], d4);
            let b23 = vxarq_u64::<23>(a[15], d0);
            let b8 = vxarq_u64::<19>(a[16], d1);
            let b18 = vxarq_u64::<49>(a[17], d2);
            let b3 = vxarq_u64::<43>(a[18], d3);
            let b13 = vxarq_u64::<56>(a[19], d4);
            let b14 = vxarq_u64::<46>(a[20], d0);
            let b24 = vxarq_u64::<62>(a[21], d1);
            let b9 = vxarq_u64::<3>(a[22], d2);
            let b19 = vxarq_u64::<8>(a[23], d3);
            let b4 = vxarq_u64::<50>(a[24], d4);

            a[0] = veorq_u64(vbcaxq_u64(b0, b2, b1), vdupq_n_u64(constant));
            a[1] = vbcaxq_u64(b1, b3, b2);
            a[2] = vbcaxq_u64(b2, b4, b3);
            a[3] = vbcaxq_u64(b3, b0, b4);
            a[4] = vbcaxq_u64(b4, b1, b0);
            a[5] = vbcaxq_u64(b5, b7, b6);
            a[6] = vbcaxq_u64(b6, b8, b7);
            a[7] = vbcaxq_u64(b7, b9, b8);
            a[8] = vbcaxq_u64(b8, b5, b9);
            a[9] = vbcaxq_u64(b9, b6, b5);
            a[10] = vbcaxq_u64(b10, b12, b11);
            a[11] = vbcaxq_u64(b11, b13, b12);
            a[12] = vbcaxq_u64(b12, b14, b13);
            a[13] = vbcaxq_u64(b13, b10, b14);
            a[14] = vbcaxq_u64(b14, b11, b10);
            a[15] = vbcaxq_u64(b15, b17, b16);
            a[16] = vbcaxq_u64(b16, b18, b17);
            a[17] = vbcaxq_u64(b17, b19, b18);
            a[18] = vbcaxq_u64(b18, b15, b19);
            a[19] = vbcaxq_u64(b19, b16, b15);
            a[20] = vbcaxq_u64(b20, b22, b21);
            a[21] = vbcaxq_u64(b21, b23, b22);
            a[22] = vbcaxq_u64(b22, b24, b23);
            a[23] = vbcaxq_u64(b23, b20, b24);
            a[24] = vbcaxq_u64(b24, b21, b20);
        }
        for (lane, (x, y)) in a.iter().zip(first.iter_mut().zip(second.iter_mut())) {
            *x = vgetq_lane_u64::<0>(*lane);
            *y = vgetq_lane_u64::<1>(*lane);
        }
    }
}

/// The four little-endian lanes of a 32-byte value: its bytes, reinterpreted.
#[inline]
pub fn lanes(value: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (lane, bytes) in out.iter_mut().zip(value.chunks_exact(8)) {
        *lane = u64::from_le_bytes(bytes.try_into().unwrap());
    }
    out
}

/// The inverse of `lanes`.
#[inline]
pub fn bytes(lanes: &[u64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (bytes, lane) in out.chunks_exact_mut(8).zip(lanes) {
        bytes.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// keccak256 of the concatenation of `parts`.
pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    bytes(&sponge(parts, 0x01)[..4])
}

/// The sponge's state after absorbing the concatenation of `parts` and its
/// padding, which starts with `suffix`: 0x01 is Keccak's own padding, 0x1f
/// SHAKE's. The first 17 lanes are the first 136 bytes of output.
pub fn sponge(parts: &[&[u8]], suffix: u8) -> [u64; 25] {
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];
    let mut filled = 0;
    for part in parts {
        let mut rest = *part;
        while !rest.is_empty() {
            let take = rest.len().min(RATE - filled);
            block[filled..filled + take].copy_from_slice(&rest[..take]);
            filled += take;
            rest = &rest[take..];
            if filled == RATE {
                absorb(&mut state, &block);
                filled = 0;
            }
        }
    }
    // The padding: the suffix, zeros, and 0x80 in the block's last byte.
    block[filled..].fill(0);
    block[filled] ^= suffix;
    block[RATE - 1] ^= 0x80;
    absorb(&mut state, &block);
    state
}

#[inline]
fn absorb(state: &mut [u64; 25], block: &[u8; RATE]) {
    for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
        *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
    }
    permute(state);
}

#[cfg(test)]
mod tests {
    use super::{keccak256, permute, permute_pair};
    use crate::hex;

    #[test]
    fn the_paired_permutation_is_the_single_one_twice() {
        let mut first: [u64; 25] = std::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut second: [u64; 25] = std::array::from_fn(|i| !(i as u64).wrapping_mul(0xc2b2_ae3d_27d4_eb4f));
        for _ in 0..100 {
            let (mut x, mut y) = (first, second);
            permute(&mut x);
            permute(&mut y);
            permute_pair(&mut first, &mut second);
            assert_eq!((first, second), (x, y));
        }
        // All-zero and all-one states, and the two halves swapped.
        let (mut zeros, mut ones) = ([0u64; 25], [u64::MAX; 25]);
        let (mut x, mut y) = (zeros, ones);
        permute(&mut x);
        permute(&mut y);
        permute_pair(&mut ones, &mut zeros);
        assert_eq!((zeros, ones), (x, y));
    }

    #[test]
    fn matches_published_digests() {
        let cases: [(&[u8], &str); 3] = [
            (
                b"",
                "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            ),
            (
                b"abc",
                "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            ),
            (
                b"a safe operation",
                "0xea36ec4c2837f0baa3c18b67af0eec49553722f201d78b2775b2fff3855ae5be",
            ),
        ];
        for (input, digest) in cases {
            assert_eq!(hex::encode(&keccak256(&[input])), digest);
        }
    }

    #[test]
    fn handles_inputs_around_the_block_boundary() {
        // 135, 136 and 137 bytes: padding in the last byte, in a block of its
        // own, and after one carried byte. Split points must not matter.
        for length in [135usize, 136, 137, 272, 2208] {
            let input: Vec<u8> = (0..length).map(|i| i as u8).collect();
            let whole = keccak256(&[&input]);
            for split in [0, 1, 96, length / 2, length] {
                assert_eq!(keccak256(&[&input[..split], &input[split..]]), whole);
            }
        }
    }
}

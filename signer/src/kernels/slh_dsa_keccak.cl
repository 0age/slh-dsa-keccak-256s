// The bulk hashing of SLH-DSA-Keccak-256s: WOTS+ chains (16 of the 17 hash
// calls behind each chain end an XMSS leaf is compressed from) and FORS
// trees. Every kernel is one work item per output hash value, with no
// data-dependent branches or memory accesses: the work done never depends on
// SK.seed.
//
// A 32-byte value is four little-endian 64-bit lanes, which is its bytes as
// they are. `keys` is PK.seed in lanes 0..3 and SK.seed in lanes 4..7.
//
// The 32-byte ADRS is big-endian fields (layer 4, tree 12, type 4, key pair 4,
// word2 4, word3 4), so as lanes:
//   lane 0 = bswap32(layer)
//   lane 1 = bswap64(tree)
//   lane 2 = bswap32(type)  | bswap32(key pair) << 32
//   lane 3 = bswap32(word2) | bswap32(word3)    << 32
// and bswap32(x) is x << 24 for the fields below 256.

#define WOTS_CHAINS 67
#define TREE_LEAVES 256
#define FORS_TREES 22
#define FORS_HEIGHT 14
// Leaves of one FORS key pair, across its 22 trees.
#define FORS_LEAVES (FORS_TREES << FORS_HEIGHT)
// Where the nodes of height z start within one FORS key pair's nodes: the
// levels are stored one after another, leaves first.
#define FORS_LEVEL_START(z) ((ulong)FORS_TREES * (32768UL - (32768UL >> (z))))
// Nodes of one FORS key pair, heights 0 to 14.
#define FORS_NODES FORS_LEVEL_START(15)

#define TYPE_FORS_TREE (3UL << 24)
#define TYPE_WOTS_PRF (5UL << 24)
#define TYPE_FORS_PRF (6UL << 24)

#define PAD_START 0x0000000000000001UL
#define PAD_END 0x8000000000000000UL

#define ROL(x, n) rotate((x), (ulong)(n))

// The Keccak state as 25 scalars, and the round's temporaries.
#define DECLARE_STATE                                                          \
  ulong a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15,  \
      a16, a17, a18, a19, a20, a21, a22, a23, a24;                             \
  ulong b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,  \
      b16, b17, b18, b19, b20, b21, b22, b23, b24;                             \
  ulong c0, c1, c2, c3, c4, d0, d1, d2, d3, d4;

#define ROUND(constant)                                                        \
  c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;                                              \
  c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;                                              \
  c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;                                              \
  c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;                                              \
  c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;                                              \
  d0 = c4 ^ ROL(c1, 1);                                                        \
  d1 = c0 ^ ROL(c2, 1);                                                        \
  d2 = c1 ^ ROL(c3, 1);                                                        \
  d3 = c2 ^ ROL(c4, 1);                                                        \
  d4 = c3 ^ ROL(c0, 1);                                                        \
  b0 = a0 ^ d0;                                                                \
  b10 = ROL(a1 ^ d1, 1);                                                       \
  b20 = ROL(a2 ^ d2, 62);                                                      \
  b5 = ROL(a3 ^ d3, 28);                                                       \
  b15 = ROL(a4 ^ d4, 27);                                                      \
  b16 = ROL(a5 ^ d0, 36);                                                      \
  b1 = ROL(a6 ^ d1, 44);                                                       \
  b11 = ROL(a7 ^ d2, 6);                                                       \
  b21 = ROL(a8 ^ d3, 55);                                                      \
  b6 = ROL(a9 ^ d4, 20);                                                       \
  b7 = ROL(a10 ^ d0, 3);                                                       \
  b17 = ROL(a11 ^ d1, 10);                                                     \
  b2 = ROL(a12 ^ d2, 43);                                                      \
  b12 = ROL(a13 ^ d3, 25);                                                     \
  b22 = ROL(a14 ^ d4, 39);                                                     \
  b23 = ROL(a15 ^ d0, 41);                                                     \
  b8 = ROL(a16 ^ d1, 45);                                                      \
  b18 = ROL(a17 ^ d2, 15);                                                     \
  b3 = ROL(a18 ^ d3, 21);                                                      \
  b13 = ROL(a19 ^ d4, 8);                                                      \
  b14 = ROL(a20 ^ d0, 18);                                                     \
  b24 = ROL(a21 ^ d1, 2);                                                      \
  b9 = ROL(a22 ^ d2, 61);                                                      \
  b19 = ROL(a23 ^ d3, 56);                                                     \
  b4 = ROL(a24 ^ d4, 14);                                                      \
  a0 = b0 ^ (~b1 & b2) ^ (constant);                                           \
  a1 = b1 ^ (~b2 & b3);                                                        \
  a2 = b2 ^ (~b3 & b4);                                                        \
  a3 = b3 ^ (~b4 & b0);                                                        \
  a4 = b4 ^ (~b0 & b1);                                                        \
  a5 = b5 ^ (~b6 & b7);                                                        \
  a6 = b6 ^ (~b7 & b8);                                                        \
  a7 = b7 ^ (~b8 & b9);                                                        \
  a8 = b8 ^ (~b9 & b5);                                                        \
  a9 = b9 ^ (~b5 & b6);                                                        \
  a10 = b10 ^ (~b11 & b12);                                                    \
  a11 = b11 ^ (~b12 & b13);                                                    \
  a12 = b12 ^ (~b13 & b14);                                                    \
  a13 = b13 ^ (~b14 & b10);                                                    \
  a14 = b14 ^ (~b10 & b11);                                                    \
  a15 = b15 ^ (~b16 & b17);                                                    \
  a16 = b16 ^ (~b17 & b18);                                                    \
  a17 = b17 ^ (~b18 & b19);                                                    \
  a18 = b18 ^ (~b19 & b15);                                                    \
  a19 = b19 ^ (~b15 & b16);                                                    \
  a20 = b20 ^ (~b21 & b22);                                                    \
  a21 = b21 ^ (~b22 & b23);                                                    \
  a22 = b22 ^ (~b23 & b24);                                                    \
  a23 = b23 ^ (~b24 & b20);                                                    \
  a24 = b24 ^ (~b20 & b21);

// Keccak-f[1600] on a0..a24.
#define PERMUTE                                                                \
  ROUND(0x0000000000000001UL)                                                  \
  ROUND(0x0000000000008082UL)                                                  \
  ROUND(0x800000000000808aUL)                                                  \
  ROUND(0x8000000080008000UL)                                                  \
  ROUND(0x000000000000808bUL)                                                  \
  ROUND(0x0000000080000001UL)                                                  \
  ROUND(0x8000000080008081UL)                                                  \
  ROUND(0x8000000000008009UL)                                                  \
  ROUND(0x000000000000008aUL)                                                  \
  ROUND(0x0000000000000088UL)                                                  \
  ROUND(0x0000000080008009UL)                                                  \
  ROUND(0x000000008000000aUL)                                                  \
  ROUND(0x000000008000808bUL)                                                  \
  ROUND(0x800000000000008bUL)                                                  \
  ROUND(0x8000000000008089UL)                                                  \
  ROUND(0x8000000000008003UL)                                                  \
  ROUND(0x8000000000008002UL)                                                  \
  ROUND(0x8000000000000080UL)                                                  \
  ROUND(0x000000000000800aUL)                                                  \
  ROUND(0x800000008000000aUL)                                                  \
  ROUND(0x8000000080008081UL)                                                  \
  ROUND(0x8000000000008080UL)                                                  \
  ROUND(0x0000000080000001UL)                                                  \
  ROUND(0x8000000080008008UL)

// keccak256 of the 96 bytes PK.seed ‖ ADRS ‖ value, one block, left in
// a0..a3. The value is read first, so it may be the previous output a0..a3.
#define HASH_F(adrs0, adrs1, adrs2, adrs3, v0, v1, v2, v3)                     \
  a8 = (v0);                                                                   \
  a9 = (v1);                                                                   \
  a10 = (v2);                                                                  \
  a11 = (v3);                                                                  \
  a0 = seed0;                                                                  \
  a1 = seed1;                                                                  \
  a2 = seed2;                                                                  \
  a3 = seed3;                                                                  \
  a4 = (adrs0);                                                                \
  a5 = (adrs1);                                                                \
  a6 = (adrs2);                                                                \
  a7 = (adrs3);                                                                \
  a12 = PAD_START;                                                             \
  a13 = 0;                                                                     \
  a14 = 0;                                                                     \
  a15 = 0;                                                                     \
  a16 = PAD_END;                                                               \
  a17 = 0;                                                                     \
  a18 = 0;                                                                     \
  a19 = 0;                                                                     \
  a20 = 0;                                                                     \
  a21 = 0;                                                                     \
  a22 = 0;                                                                     \
  a23 = 0;                                                                     \
  a24 = 0;                                                                     \
  PERMUTE

#define LOAD_SEED                                                              \
  const ulong seed0 = keys[0];                                                 \
  const ulong seed1 = keys[1];                                                 \
  const ulong seed2 = keys[2];                                                 \
  const ulong seed3 = keys[3];

ulong bswap64(ulong x) {
  x = ((x & 0x00ff00ff00ff00ffUL) << 8) | ((x >> 8) & 0x00ff00ff00ff00ffUL);
  x = ((x & 0x0000ffff0000ffffUL) << 16) | ((x >> 16) & 0x0000ffff0000ffffUL);
  return (x << 32) | (x >> 32);
}

// bswap32(x) in the high half of a lane.
ulong bswap32_high(ulong x) { return bswap64(x) & 0xffffffff00000000UL; }

// One WOTS+ chain from its secret start to its public end (Algorithm 6 lines
// 4 to 8): PRF, then F at positions 0 to 14.
//
// Work item g is chain g % 67 of leaf (g / 67) % 256 of tree g / 67 / 256.
// trees[2t] is tree t's layer and trees[2t + 1] its index. ends gets 4 lanes
// per work item.
__kernel void wots_chains(__global const ulong *keys,
                          __global const ulong *trees, __global ulong *ends) {
  DECLARE_STATE
  LOAD_SEED
  const size_t g = get_global_id(0);
  const size_t leaf = g / WOTS_CHAINS;
  const size_t tree = leaf / TREE_LEAVES;
  const ulong adrs0 = trees[2 * tree] << 24;
  const ulong adrs1 = bswap64(trees[2 * tree + 1]);
  const ulong key_pair = (ulong)(leaf % TREE_LEAVES) << 56;
  const ulong chain = (ulong)(g % WOTS_CHAINS) << 24;

  HASH_F(adrs0, adrs1, TYPE_WOTS_PRF | key_pair, chain, keys[4], keys[5],
         keys[6], keys[7])
  for (ulong position = 0; position < 15; position++) {
    // TYPE_WOTS_HASH is 0.
    HASH_F(adrs0, adrs1, key_pair, chain | (position << 56), a0, a1, a2, a3)
  }

  ends[4 * g] = a0;
  ends[4 * g + 1] = a1;
  ends[4 * g + 2] = a2;
  ends[4 * g + 3] = a3;
}

// A FORS leaf: PRF for its secret, then F (Algorithms 14 and 15).
//
// Work item g is leaf g % FORS_LEAVES, counted across the 22 trees, of FORS
// key pair g / FORS_LEAVES. A global size of t << 14 computes trees 0 to
// t - 1 only, here and (shifted right by z) in fors_level. fors[2i] is key pair i's tree index and
// fors[2i + 1] its leaf index in that tree.
__kernel void fors_leaves(__global const ulong *keys,
                          __global const ulong *fors, __global ulong *nodes) {
  DECLARE_STATE
  LOAD_SEED
  const size_t g = get_global_id(0);
  const size_t instance = g / FORS_LEAVES;
  const ulong index = g % FORS_LEAVES;
  const ulong adrs1 = bswap64(fors[2 * instance]);
  const ulong key_pair = fors[2 * instance + 1] << 56;
  const ulong adrs3 = bswap32_high(index);

  HASH_F(0, adrs1, TYPE_FORS_PRF | key_pair, adrs3, keys[4], keys[5], keys[6],
         keys[7])
  HASH_F(0, adrs1, TYPE_FORS_TREE | key_pair, adrs3, a0, a1, a2, a3)

  __global ulong *out = nodes + 4 * (instance * FORS_NODES + index);
  out[0] = a0;
  out[1] = a1;
  out[2] = a2;
  out[3] = a3;
}

// One level of FORS nodes from the level below: H of two children, a
// 128-byte input, one block with both padding bits in its last lane.
//
// Work item g is node g % count of height z, counted across the 22 trees, of
// FORS key pair g / count, where count = 22 << (14 - z).
__kernel void fors_level(__global const ulong *keys,
                         __global const ulong *fors, __global ulong *nodes,
                         const uint z) {
  DECLARE_STATE
  LOAD_SEED
  const size_t g = get_global_id(0);
  const size_t count = (size_t)FORS_TREES << (FORS_HEIGHT - z);
  const size_t instance = g / count;
  const ulong index = g % count;
  __global const ulong *in =
      nodes + 4 * (instance * FORS_NODES + FORS_LEVEL_START(z - 1) + 2 * index);

  a0 = seed0;
  a1 = seed1;
  a2 = seed2;
  a3 = seed3;
  a4 = 0;
  a5 = bswap64(fors[2 * instance]);
  a6 = TYPE_FORS_TREE | (fors[2 * instance + 1] << 56);
  a7 = ((ulong)z << 24) | bswap32_high(index);
  a8 = in[0];
  a9 = in[1];
  a10 = in[2];
  a11 = in[3];
  a12 = in[4];
  a13 = in[5];
  a14 = in[6];
  a15 = in[7];
  a16 = PAD_START | PAD_END;
  a17 = 0;
  a18 = 0;
  a19 = 0;
  a20 = 0;
  a21 = 0;
  a22 = 0;
  a23 = 0;
  a24 = 0;
  PERMUTE

  __global ulong *out =
      nodes + 4 * (instance * FORS_NODES + FORS_LEVEL_START(z) + index);
  out[0] = a0;
  out[1] = a1;
  out[2] = a2;
  out[3] = a3;
}

// Copies the nodes named in `indices` out of `nodes`, so the host reads the
// authentication paths and not every tree.
__kernel void gather(__global const ulong *nodes, __global const uint *indices,
                     __global ulong *out) {
  const size_t g = get_global_id(0);
  __global const ulong *in = nodes + 4 * (size_t)indices[g];
  out[4 * g] = in[0];
  out[4 * g + 1] = in[1];
  out[4 * g + 2] = in[2];
  out[4 * g + 3] = in[3];
}

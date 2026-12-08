// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

/// @title SlhDsaKeccakSigner
/// @notice An EIP-1271 signer that accepts a hash-based signature under one public key, fixed at
/// deployment. The scheme is SLH-DSA-SHAKE-256s (FIPS 205) with every SHAKE256 call replaced by
/// keccak256, over a bare 32-byte hash. It leaves the standard's parameter set in three places,
/// listed in note 5 below. The signer in signer/ makes its keys and signatures.
/// @dev The parameters are those of the 256s sets: n = 32, h = 64, d = 8, h' = 8, a = 14, k = 22,
/// w = 16, len = 67. F, H, T and PRF are keccak256(PK.seed ‖ ADRS ‖ input) with the 32-byte ADRS of
/// FIPS 205 §4.2 (layer 4 ‖ tree 12 ‖ type 4 ‖ three 4-byte words). The 47-byte message digest is
/// keccak256(R ‖ PK.seed ‖ PK.root ‖ hash ‖ 0x00) followed by the first 15 bytes of the same hash
/// taken with a final 0x01. A signature is R ‖ 22 FORS trees (secret, 14 siblings) ‖ 8 layers
/// (67 chain values, 8 siblings), each element 32 bytes.
//
// ───────────────────────────────────────────────────────────────────────────────────────────────
// AUDIT NOTES. Everything from here to the contract keyword, and every `//` comment below, is
// commentary for a reviewer. Comments are not part of the bytecode (foundry.toml sets
// bytecode_hash = "none" and cbor_metadata = false), so they can be trimmed without moving the
// contract's address.
//
// 1. PARAMETERS (FIPS 205 Table 2, the row shared by SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s)
//
//      n   = 32   bytes in every hash value, secret value, tree node and public-key half
//      h   = 64   total height of the hypertree: 2^64 FORS key pairs under one public key
//      d   = 8    layers of XMSS trees in the hypertree
//      h'  = 8    height of each XMSS tree (h / d): 256 WOTS+ key pairs per tree
//      a   = 14   height of each FORS tree: 16,384 secret leaves per tree
//      k   = 22   FORS trees
//      w   = 16   Winternitz parameter: a chain has positions 0 to 15, a digit is 4 bits
//      len = 67   WOTS+ chains: len1 = 64 message digits (2n) plus len2 = 3 checksum digits
//      m   = 47   message digest bytes: ceil(k*a / 8) = 39 for FORS, ceil((h - h') / 8) = 7 for
//                 the tree index, ceil(h' / 8) = 1 for the leaf index
//
// 2. SIGNATURE LAYOUT (29,792 bytes; every element is one 32-byte word, so nothing is padded and
//    no encoding has more than one form)
//
//      [     0,    32)  R, the message randomizer
//      [    32, 10592)  FORS signature: 22 trees of 480 bytes each. Tree t is at 32 + 480 * t:
//                         [  0,  32)  the revealed secret leaf value
//                         [ 32, 480)  its 14 siblings, lowest level first
//      [ 10592, 29792)  hypertree signature: 8 layers of 2,400 bytes each. Layer L is at
//                       10592 + 2400 * L:
//                         [    0, 2144)  the 67 WOTS+ chain values, chain 0 first
//                         [ 2144, 2400)  the leaf's 8 siblings in its XMSS tree, lowest first
//
// 3. ADRS LAYOUT. FIPS 205 §4.2 defines a 32-byte address that makes every hash call's input
//    unique. This contract builds it as one uint256, so byte 0 of the address is the word's most
//    significant byte:
//
//      bits 224..255  bytes  0..3   layer address    0 (lowest) to 7 (top)
//      bits 128..223  bytes  4..15  tree address     index of the XMSS tree within its layer
//      bits  96..127  bytes 16..19  type             see the TYPE_ constants
//      bits  64..95   bytes 20..23  word 1           key pair address (zero for type TREE)
//      bits  32..63   bytes 24..27  word 2           chain address, or tree height
//      bits   0..31   bytes 28..31  word 3           hash address, or tree index
//
//    The fields are combined with `|`. That is only correct when each value fits its field, which
//    the comments at each use argue from the ranges of the values.
//
// 4. HASH CALLS. Each is keccak256 over a contiguous memory range. The input lengths differ by
//    kind, and the ADRS type differs between kinds that could share a length, so no input of one
//    kind is an input of another:
//
//      F        96 bytes   PK.seed ‖ ADRS ‖ one value          chain steps, FORS leaves
//      H       128 bytes   PK.seed ‖ ADRS ‖ left ‖ right       Merkle tree nodes
//      T_k     768 bytes   PK.seed ‖ ADRS ‖ 22 roots           FORS public key
//      T_len  2208 bytes   PK.seed ‖ ADRS ‖ 67 chain ends      WOTS+ public key
//      H_msg   129 bytes   R ‖ PK.seed ‖ PK.root ‖ hash ‖ c    message digest, c = 0x00 or 0x01
//
// 5. WHERE THIS LEAVES FIPS 205. The parameters, the ADRS layout, the WOTS+, XMSS, hypertree and
//    FORS structure, the order of every hash input and the signature and key encodings are those
//    of SLH-DSA-SHAKE-256s. Three things are not, so no FIPS 205 implementation makes or checks
//    these signatures and none of the standard's test vectors apply:
//
//      - The hash. F, H, T, PRF and PRF_msg are keccak256 where the standard has SHAKE256 with 32
//        bytes of output, over the same input. The two share a permutation, a rate (136 bytes)
//        and a capacity (512 bits) and differ in one padding byte: 0x01 here, 0x1f in SHAKE256.
//      - H_msg. The standard takes 47 bytes from one SHAKE256 call over R ‖ PK.seed ‖ PK.root ‖ M.
//        keccak256 gives 32, so this takes all of keccak256(R ‖ PK.seed ‖ PK.root ‖ M ‖ 0x00) and
//        then the first 15 bytes of keccak256(R ‖ PK.seed ‖ PK.root ‖ M ‖ 0x01).
//      - The message. The standard signs M = 0x00 ‖ len(ctx) ‖ ctx ‖ message, or a pre-hash form
//        with a hash OID. Here M is the 32-byte hash as it is, with no domain byte and no context
//        string: slh_verify_internal (Algorithm 20) run on the hash.
//
//    signer/tests/fips205.rs checks that the list is complete: with these three put back, the
//    signer makes the keys and signatures of an independent SLH-DSA-SHAKE-256s implementation.
//
// 6. WHAT A REVIEWER SHOULD CHECK THAT THIS FILE CANNOT SHOW
//      - H_msg is this contract's own construction (note 5). The claim is that two keccak256
//        calls over the same input with distinct final bytes behave as one 512-bit-output hash
//        truncated to 376 bits.
//      - The signed value is the bare 32-byte hash. Nothing binds it to this contract's address,
//        to a chain or to a caller: a valid (hash, signature) pair is valid for every caller and
//        on every deployment with the same key. Callers must pass a hash that already commits to
//        its context, as a Safe's transaction and message hashes do.
//      - The contract has no owner and no way to change its key.
// ───────────────────────────────────────────────────────────────────────────────────────────────
contract SlhDsaKeccakSigner {
    /// @dev EIP-1271's value for isValidSignature(bytes32,bytes).
    // bytes4(keccak256("isValidSignature(bytes32,bytes)")).
    bytes4 private constant MAGIC_VALUE = 0x1626ba7e;
    /// @dev The value for isValidSignature(bytes,bytes), the form Safe 1.4.1 calls on an owner.
    // bytes4(keccak256("isValidSignature(bytes,bytes)")).
    bytes4 private constant LEGACY_MAGIC_VALUE = 0x20c13b0b;
    // Returned for every rejection. Any value other than the magic value means "invalid" to a
    // caller; this is the one EIP-1271 implementations conventionally use.
    bytes4 private constant INVALID_SIGNATURE = 0xffffffff;

    // 32 + 22 * (1 + 14) * 32 + 8 * (67 + 8) * 32 = 32 + 10560 + 19200.
    uint256 private constant SIGNATURE_LENGTH = 29792;
    // k.
    uint256 private constant FORS_TREES = 22;
    // a.
    uint256 private constant FORS_HEIGHT = 14;
    // d.
    uint256 private constant LAYERS = 8;
    // h'.
    uint256 private constant TREE_HEIGHT = 8;
    // len * n = 2144: the bytes one layer's WOTS+ signature takes.
    uint256 private constant CHAINS_LENGTH = 67 * 32;

    /// @dev The ADRS type field (FIPS 205 Table 1) in its place, bits 96 to 127 of the word.
    // WOTS_HASH is type 0, so an address with a zero type field already is one and it has no
    // constant. WOTS_PRF (5) and FORS_PRF (6) address the secret values, which only a signer
    // computes, so they do not appear in a verifier.
    //
    // WOTS_PK: the address of T_len, compressing 67 chain ends into a WOTS+ public key.
    uint256 private constant TYPE_WOTS_PK = 1 << 96;
    // TREE: the address of H for a node of an XMSS tree.
    uint256 private constant TYPE_TREE = 2 << 96;
    // FORS_TREE: the address of F for a FORS leaf and of H for a FORS tree node.
    uint256 private constant TYPE_FORS_TREE = 3 << 96;
    // FORS_ROOTS: the address of T_k, compressing the 22 FORS roots into a FORS public key.
    uint256 private constant TYPE_FORS_ROOTS = 4 << 96;

    /// @notice PK.seed, the first half of the public key.
    // Public, random, and mixed into every hash call so that work against one key is no use
    // against another. Immutable: stored in the deployed code, not in storage.
    bytes32 public immutable publicSeed;
    /// @notice PK.root, the root of the top tree.
    // The root of the single XMSS tree at layer 7. Verification recomputes a candidate for this
    // value from the signature and accepts only on equality.
    bytes32 public immutable publicRoot;

    // No validation: any pair of words is a public key, and one that no signer derived simply has
    // no valid signatures (finding one is a preimage attack on keccak256). The deployer is
    // trusted to pass the pair that key generation produced (signer/, `slh-dsa-keccak keygen`).
    constructor(bytes32 publicSeed_, bytes32 publicRoot_) {
        publicSeed = publicSeed_;
        publicRoot = publicRoot_;
    }

    /// @notice EIP-1271: whether the key signed hash.
    // Never reverts on a malformed signature: _isSignedByKey returns false for a wrong length and
    // the hashing that follows cannot fail. Solidity's ABI decoder does revert if the calldata
    // itself is malformed (the bytes offset or length points outside the calldata).
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _isSignedByKey(hash, signature) ? MAGIC_VALUE : INVALID_SIGNATURE;
    }

    /// @notice The form Safe 1.4.1 calls: whether the key signed keccak256(data).
    // Safe 1.4.1 passes the EIP-712 pre-image of its transaction hash as data, so keccak256(data)
    // is the same hash the bytes32 form receives from Safe 1.5.0. The two functions differ only in
    // this hashing step and in the magic value returned.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        return _isSignedByKey(keccak256(data), signature) ? LEGACY_MAGIC_VALUE : INVALID_SIGNATURE;
    }

    /// @dev slh_verify_internal (FIPS 205 Algorithm 20) over the 32-byte hash.
    // Algorithm 20 in outline, and where each line is done here:
    //    1-3   reject a signature of the wrong length              the first statement
    //    4-6   R, SIG_FORS, SIG_HT = the three parts of SIG        by offset, never copied out
    //    7     digest = H_msg(R, PK.seed, PK.root, M)              _messageDigest
    //    8-12  md, idx_tree, idx_leaf = parts of digest            the shifts below
    //    13-15 ADRS = (tree idx_tree, type FORS_TREE, key pair idx_leaf)
    //    16    PK_FORS = fors_pkFromSig(SIG_FORS, md, ...)         _forsPublicKey
    //    17    return ht_verify(PK_FORS, SIG_HT, ...)              the loop and the comparison
    //
    // `view`, not `pure`, only because reading an immutable is a read of the contract's code.
    function _isSignedByKey(bytes32 hash, bytes calldata signature) internal view returns (bool) {
        // Algorithm 20 lines 1-3. After this check every calldataload below reads inside the
        // signature: the highest offset read is 29792 - 32. (A calldataload past the end of
        // calldata would return zeros, not revert, so this check is what rules that out.)
        if (signature.length != SIGNATURE_LENGTH) return false;
        // Copy the immutables to the stack once; the helpers take them as arguments.
        bytes32 seed = publicSeed;
        bytes32 root = publicRoot;

        // Algorithm 20 line 7. The 47 digest bytes come back as two words:
        //   digestHigh = digest bytes  0..31 (all 32 bytes of the first hash)
        //   digestLow  = digest bytes 32..46 in its 15 most significant bytes; its low 17 bytes
        //                are the unused remainder of the second hash and are never read.
        (uint256 digestHigh, uint256 digestLow) = _messageDigest(seed, root, hash, signature);
        // Digest bytes 39 to 45 are the tree index (56 bits) and byte 46 the leaf index (8 bits).
        //
        // Algorithm 20 lines 9-12. Digest byte 32 is digestLow's byte 0, so digest byte 39 is
        // digestLow's byte 7 and digest byte 46 is its byte 14.
        //
        // Tree index: digestLow bytes 7..13. Shifting right by (32 - 14) * 8 = 144 bits drops bytes
        // 14..31, leaving byte 13 as the low byte. The mask keeps 7 bytes = 56 bits = h - h'.
        // FIPS 205 takes the 7 bytes as a big-endian integer mod 2^56, which is the identity.
        uint256 treeIndex = (digestLow >> 144) & 0xffffffffffffff;
        // Leaf index: digestLow byte 14. Shifting right by (32 - 15) * 8 = 136 bits leaves it as
        // the low byte. The mask keeps 8 bits = h'; mod 2^8 is again the identity.
        uint256 leafIndex = (digestLow >> 136) & 0xff;

        // Calldata position of the next unread signature element. It starts after R (32 bytes),
        // which _messageDigest read directly. `signature.offset` is only available in assembly.
        uint256 offset;
        assembly ("memory-safe") {
            offset := add(signature.offset, 0x20)
        }
        // Algorithm 20 lines 13-16. The fourth argument is the ADRS common to every FORS hash of
        // this signature, with a zero type for the callee to fill in:
        //   layer   = 0                (FORS key pairs hang off the lowest layer)
        //   tree    = treeIndex        (< 2^56, so it fits the 96-bit field at bit 128)
        //   word 1  = leafIndex        (< 2^8, the key pair address, at bit 64)
        // The result is PK_FORS, the 32-byte FORS public key the signature implies. It is the
        // message the lowest layer's WOTS+ key signed.
        bytes32 node = _forsPublicKey(seed, digestHigh, digestLow, (treeIndex << 128) | (leafIndex << 64), offset);
        // Step over SIG_FORS: 22 * 15 * 32 = 10,560 bytes. Checked arithmetic; cannot overflow.
        offset += FORS_TREES * (1 + FORS_HEIGHT) * 32;

        // ht_verify (Algorithm 13): each layer's tree signs the root of the one below.
        //
        // Algorithm 13 runs xmss_pkFromSig (Algorithm 11) once per layer. Algorithm 11 is two
        // steps, done here by two calls: wots_pkFromSig turns the layer's 67 chain values into a
        // WOTS+ public key (a leaf of the XMSS tree), then the 8 siblings take that leaf to the
        // tree's root. On entry to iteration `layer`:
        //   node      = the value this layer signs: PK_FORS for layer 0, else the root of the
        //               tree verified at layer - 1
        //   treeIndex = which XMSS tree of this layer
        //   leafIndex = which of that tree's 256 WOTS+ key pairs
        for (uint256 layer = 0; layer < LAYERS; layer++) {
            // ADRS with the layer (< 8, at bit 224) and tree set, everything else zero.
            uint256 treeAddress = (layer << 224) | (treeIndex << 128);
            // Algorithm 11 lines 1-5. Second argument: the ADRS with the key pair address set
            // and type 0 = WOTS_HASH. `node` goes in as the 32-byte message and comes back as the
            // WOTS+ public key.
            node = _wotsPublicKey(seed, treeAddress | (leafIndex << 64), node, offset);
            // Step over the 67 chain values.
            offset += CHAINS_LENGTH;
            // Algorithm 11 lines 6-18. Second argument: the ADRS with type TREE and a zero key
            // pair word, as setTypeAndClear leaves it. leafIndex is the leaf's position, whose
            // bits choose left or right at each of the 8 levels.
            node = _climb(seed, treeAddress | TYPE_TREE, leafIndex, node, offset, TREE_HEIGHT);
            // Step over the 8 siblings.
            offset += TREE_HEIGHT * 32;
            // Algorithm 13 lines 5-6: the tree just verified is a leaf of a tree one layer up.
            // Its position there is the low h' = 8 bits of its index, and that tree's own index
            // is the remaining bits. After 7 iterations treeIndex is 0: layer 7 has one tree.
            leafIndex = treeIndex & 0xff;
            treeIndex >>= 8;
        }
        // Algorithm 13 line 13. `node` is now the candidate root of the top tree. Every one of
        // the signature's 931 words was an input to a hash on the path to it, and R and the hash
        // fixed which leaves and digits were used, so changing any signature bit changes `node`
        // unless a keccak256 collision or second preimage is found.
        return node == root;
    }

    /// @dev The 47-byte message digest as its first 32 bytes and a word whose top 15 bytes are the
    /// rest. R is the signature's first 32 bytes.
    //
    // H_msg, this contract's replacement for SHAKE256(R ‖ PK.seed ‖ PK.root ‖ M, 47 bytes):
    //   digestHigh = keccak256(R ‖ PK.seed ‖ PK.root ‖ hash ‖ 0x00)
    //   digestLow  = keccak256(R ‖ PK.seed ‖ PK.root ‖ hash ‖ 0x01)
    // R is chosen by the signer and makes the digest unpredictable before signing. PK.seed and
    // PK.root bind the digest to this key, so a digest computed for one key is useless for another.
    function _messageDigest(bytes32 seed, bytes32 root, bytes32 hash, bytes calldata signature)
        internal
        pure
        returns (uint256 digestHigh, uint256 digestLow)
    {
        // Memory-safe: it writes only at and after the free memory pointer, which it leaves
        // unchanged, so the 129 bytes are scratch that later code may overwrite. Every byte of
        // [buffer, buffer + 0x81) is written before hashing, so dirty scratch memory cannot affect
        // either digest word.
        assembly ("memory-safe") {
            // The free memory pointer: the first byte Solidity has not allocated.
            let buffer := mload(0x40)
            // buffer[0x00, 0x20) = R, the first 32 bytes of the signature. The caller checked
            // the signature's length, so these bytes exist.
            mstore(buffer, calldataload(signature.offset))
            // buffer[0x20, 0x40) = PK.seed.
            mstore(add(buffer, 0x20), seed)
            // buffer[0x40, 0x60) = PK.root.
            mstore(add(buffer, 0x40), root)
            // buffer[0x60, 0x80) = the 32-byte hash being verified.
            mstore(add(buffer, 0x60), hash)
            // buffer[0x80] = 0x00, the counter byte. mstore8 writes exactly one byte; bytes at
            // 0x81..0x9f are outside the 0x81-byte keccak256 range below.
            mstore8(add(buffer, 0x80), 0)
            // First hash over all 0x81 = 129 bytes.
            digestHigh := keccak256(buffer, 0x81)
            // Change only the counter byte to 0x01; the other 128 bytes are as written above.
            mstore8(add(buffer, 0x80), 1)
            // Second hash over the same 129-byte range.
            digestLow := keccak256(buffer, 0x81)
        }
    }

    /// @dev fors_pkFromSig (Algorithm 17). keyPairAddress is the ADRS with the tree and key pair
    /// set and a zero type; offset is where the FORS part of the signature starts in calldata.
    //
    // FORS is the few-time signature that signs the message digest. It has 22 Merkle trees of
    // 2^14 secret leaves each. The digest picks one leaf per tree; the signature reveals that
    // leaf's secret and its 14 siblings. This function hashes each revealed secret into its leaf,
    // climbs to that tree's root, and compresses the 22 roots into the FORS public key.
    function _forsPublicKey(bytes32 seed, uint256 digestHigh, uint256 digestLow, uint256 keyPairAddress, uint256 offset)
        internal
        pure
        returns (bytes32 publicKey)
    {
        // Memory-safe: allocates 0x300 bytes at the free memory pointer for T_k while _climb uses
        // memory past it as scratch, then restores the free memory pointer before returning so
        // subsequent calls reuse the same low memory region without expanding memory.
        //
        // T_k input layout, 32 + 32 + 22 * 32 = 768 = 0x300 bytes:
        //   rootsBuffer[0x000, 0x020)  PK.seed            written once below
        //   rootsBuffer[0x020, 0x040)  ADRS (FORS_ROOTS)  written once below
        //   rootsBuffer[0x040, 0x300)  root of tree 0..21 written one per iteration
        uint256 rootsBuffer;
        assembly ("memory-safe") {
            // Reserve 0x300 bytes at the free memory pointer so _climb writes past rootsBuffer.
            rootsBuffer := mload(0x40)
            mstore(0x40, add(rootsBuffer, 0x300))
            // rootsBuffer[0x000, 0x020) = PK.seed.
            mstore(rootsBuffer, seed)
            // Algorithm 17 lines 21-24: ADRS for T_k is type FORS_ROOTS with the same tree and
            // key pair, and zero in words 2 and 3. keyPairAddress has a zero type field, so OR
            // sets it cleanly.
            mstore(add(rootsBuffer, 0x20), or(keyPairAddress, TYPE_FORS_ROOTS))
        }
        // The ADRS for every F and H call inside the FORS trees: type FORS_TREE, with the tree
        // and key pair from the caller. Words 2 and 3 (height and index) are zero here and are
        // filled per call.
        uint256 treeAddress = keyPairAddress | TYPE_FORS_TREE;
        // Write cursor for the 22 recovered tree roots inside rootsBuffer[0x040, 0x300).
        uint256 rootTarget;
        assembly ("memory-safe") {
            rootTarget := add(rootsBuffer, 0x40)
        }
        // Algorithm 17 lines 3-20, once per FORS tree. `digestHigh` (256 bits) and `digestLow`
        // (top 52 bits) are shifted left in place as each 14-bit leaf index is consumed from the
        // most significant bits.
        for (uint256 tree = 0; tree < FORS_TREES;) {
            // base_2b (Algorithm 4): stream 14-bit leaf indices MSB-first from digest bytes 0..38
            // (308 bits total across 22 trees; bits 308..311 of digest byte 38 are unused).
            uint256 leaf;
            assembly ("memory-safe") {
                switch lt(tree, 18)
                case 1 {
                    // Trees 0..17: all 14 bits sit in the top 14 bits of digestHigh
                    // (18 * 14 = 252 bits consumed from digestHigh, leaving 4 bits at the top).
                    leaf := shr(242, digestHigh)
                    // Shift left by 14 bits to advance to the next tree's index.
                    digestHigh := shl(14, digestHigh)
                }
                default {
                    switch eq(tree, 18)
                    case 1 {
                        // Tree 18 straddles the 256-bit word boundary: its top 4 bits are the last
                        // 4 unconsumed bits at the MSB of digestHigh (shifted down to bits
                        // 13..10), and its low 10 bits are the top 10 bits of digestLow.
                        leaf := or(shl(10, shr(252, digestHigh)), shr(246, digestLow))
                        // Shift digestLow left by the 10 consumed bits so tree 19 starts at MSB.
                        digestLow := shl(10, digestLow)
                    }
                    default {
                        // Trees 19..21: all 14 bits sit in the top 14 bits of digestLow
                        // (10 + 3 * 14 = 52 bits consumed from digestLow).
                        leaf := shr(242, digestLow)
                        // Shift left by 14 bits to advance to the next tree's index.
                        digestLow := shl(14, digestLow)
                    }
                }
            }
            // Global FORS leaf index = tree * 2^14 + leaf (Algorithm 17 line 6). `leaf` is strictly
            // 14 bits (< 2^14) and `tree < 22`, so `index < 22 * 2^14 = 360,448 < 2^19`, fitting
            // strictly inside ADRS word 3 (bits 0..31) with no overlap into word 2.
            uint256 index = (tree << FORS_HEIGHT) | leaf;

            // Algorithm 17 lines 4-7: node = F(PK.seed, ADRS, sk), where sk is the revealed
            // secret, the first word of this tree's part of the signature.
            bytes32 node;
            assembly ("memory-safe") {
                // Scratch at the free memory pointer, which is past rootsBuffer.
                let hashBuffer := mload(0x40)
                // hashBuffer[0x00, 0x20) = PK.seed.
                mstore(hashBuffer, seed)
                // hashBuffer[0x20, 0x40) = ADRS: FORS_TREE, height 0, global leaf index in word 3.
                mstore(add(hashBuffer, 0x20), or(treeAddress, index))
                // hashBuffer[0x40, 0x60) = the revealed secret value from calldata.
                mstore(add(hashBuffer, 0x40), calldataload(offset))
                // F: 96 bytes; every byte in [hashBuffer, hashBuffer + 0x60) was written above.
                node := keccak256(hashBuffer, 0x60)
            }
            // Algorithm 17 lines 8-19: climb the 14 siblings immediately following the secret.
            node = _climb(seed, treeAddress, index, node, offset + 32, FORS_HEIGHT);
            assembly ("memory-safe") {
                // Step over this tree's secret and 14 siblings: 15 * 32 = 480 = 0x1e0 bytes.
                offset := add(offset, 0x1e0)
                // Algorithm 17 line 20: store this tree's root in rootsBuffer[0x040, 0x300).
                mstore(rootTarget, node)
                // Advance the root cursor by one 32-byte word.
                rootTarget := add(rootTarget, 0x20)
                // Next FORS tree (tree < 22, so cannot overflow).
                tree := add(tree, 1)
            }
        }
        assembly ("memory-safe") {
            // T_k over PK.seed ‖ ADRS(FORS_ROOTS) ‖ 22 roots: 768 = 0x300 bytes. Every byte in
            // [rootsBuffer, rootsBuffer + 0x300) was written above.
            publicKey := keccak256(rootsBuffer, 0x300)
            // Restore the free memory pointer: rootsBuffer is scratch that does not escape.
            mstore(0x40, rootsBuffer)
        }
    }

    /// @dev wots_pkFromSig (Algorithm 8). keyPairAddress is the ADRS with the layer, tree and key
    /// pair set and a zero type, which is WOTS_HASH; offset is where the 67 chain values start.
    //
    // WOTS+ is the one-time signature. A key pair is 67 hash chains of 15 steps each: a chain's
    // secret is position 0 and its public end is position 15. To sign digit g the signer reveals
    // position g. The verifier applies the remaining 15 - g steps to reach position 15, and
    // compresses the 67 ends into the public key. A forger who wants a larger digit can step a
    // revealed value forward, which is why three checksum digits are signed too: raising any
    // message digit lowers the checksum, and lowering a checksum digit means stepping backward.
    function _wotsPublicKey(bytes32 seed, uint256 keyPairAddress, bytes32 message, uint256 offset)
        internal
        pure
        returns (bytes32 publicKey)
    {
        // Memory-safe: all writes are at and after the free memory pointer, which is left
        // unchanged. Nothing is called from inside this block, so nothing else uses that memory
        // while it runs. Every byte of both hashBuffer[0x00, 0x60) and endsBuffer[0x00, 0x8a0)
        // is written before hashing, so pre-existing dirty memory cannot affect the result.
        assembly ("memory-safe") {
            // Two contiguous scratch buffers, side by side:
            //   hashBuffer[0x00, 0x60)   the F input for one chain step (96 bytes):
            //                              [0x00, 0x20) PK.seed
            //                              [0x20, 0x40) ADRS (WOTS_HASH, chain, step)
            //                              [0x40, 0x60) current chain value
            //   endsBuffer[0x00, 0x8a0)  the T_len input (32 + 32 + 67 * 32 = 2208 = 0x8a0 bytes):
            //                              [0x00, 0x20) PK.seed
            //                              [0x20, 0x40) ADRS (WOTS_PK)
            //                              [0x40, 0x8a0) 67 chain ends
            // endsBuffer starts at hashBuffer + 0x60, right where hashBuffer stops, so they do
            // not overlap.
            let hashBuffer := mload(0x40)
            let addressSlot := add(hashBuffer, 0x20)
            let valueSlot := add(hashBuffer, 0x40)
            let endsBuffer := add(hashBuffer, 0x60)

            // hashBuffer[0x00, 0x20) = PK.seed, reused across every chain step.
            mstore(hashBuffer, seed)
            // endsBuffer[0x00, 0x20) = PK.seed, for the final T_len compression.
            mstore(endsBuffer, seed)
            // Algorithm 8 lines 15-18: ADRS for T_len is type WOTS_PK with the same layer, tree,
            // and key pair, and zero in words 2 and 3. keyPairAddress has a zero type field, so
            // OR sets it cleanly.
            mstore(add(endsBuffer, 0x20), or(keyPairAddress, TYPE_WOTS_PK))

            // Write cursor stepping across all 67 chain ends in endsBuffer[0x40, 0x8a0).
            // Chains 0..63 (message) land in [endsTarget, checksumStart); chains 64..66 (checksum)
            // land in [checksumStart, endsEnd).
            let endsTarget := add(endsBuffer, 0x40)
            let checksumStart := add(endsTarget, 0x800)
            let endsEnd := add(endsTarget, 0x860)

            // ADRS base for the current chain: type WOTS_HASH (0), layer/tree/keyPair from the
            // caller, word 2 = chain address (starting at 0, incremented by 1 << 32 per chain),
            // word 3 = 0 (hash address OR-ed in per chain).
            let chainAddress := keyPairAddress
            // Left-aligned stream of 4-bit digits: first the 64 message nibbles, then the 3
            // checksum nibbles loaded at chain 64.
            let remainingMessage := message
            // Running checksum = sum_{i=0}^{63} (15 - digit_i) = 960 - sum_{i=0}^{63} digit_i.
            // Each of the 64 message digits is in [0, 15], so after chain 63 the checksum is in
            // [0, 960], fitting strictly in 10 bits (< 2^12 = 3 hex digits).
            let checksum := 960

            // One iteration per chain: 64 message chains followed by 3 checksum chains (67 total).
            for {} iszero(eq(endsTarget, endsEnd)) { endsTarget := add(endsTarget, 0x20) } {
                // Algorithm 8 lines 8-10: on entry to chain 64, all 64 message digits have been
                // subtracted from checksum. FIPS 205 shifts checksum left by 4 into 16 bits and
                // reads the top 3 hex digits, which are bits 11..0 of checksum. Shifting left by
                // 256 - 12 = 244 aligns those 3 hex digits at the MSB of remainingMessage.
                if eq(endsTarget, checksumStart) { remainingMessage := shl(244, checksum) }

                // Algorithm 8 line 4: extract the next 4-bit digit from bits 255..252 (0..15).
                let digit := shr(252, remainingMessage)
                // Shift remainingMessage left by 4 bits to expose the next digit at the MSB.
                remainingMessage := shl(4, remainingMessage)
                // Algorithm 8 lines 5-7: subtract digit from checksum. During chains 0..63,
                // checksum stays in [0, 960] because 64 * 15 = 960. During chains 64..66,
                // checksum = 256*a + 16*b + c >= a + b + c (since 255*a + 15*b >= 0), so this
                // subtraction never underflows even at checksum = 0, and checksum is unused after
                // chain 64.
                checksum := sub(checksum, digit)

                // The signature's revealed value for this chain at position `digit`.
                let chainValue := calldataload(offset)
                // Advance to the next chain's value in calldata.
                offset := add(offset, 0x20)
                // ADRS for the first step of this chain: word 3 = digit (0..15). Since word 3 of
                // chainAddress is 0, OR sets it cleanly.
                let stepAddress := or(chainAddress, digit)
                // Algorithm 8 line 13, Algorithm 5 (chain): remaining steps = 15 - digit (0..15),
                // executing F at hash addresses digit, digit + 1, ..., 14. Decomposing
                // remainingSteps into its 4 binary bits (1, 2, 4, 8) runs the exact same sequence
                // of hash addresses straight-line with no inner loop control overhead. Since
                // digit + remainingSteps = 15, stepAddress's low 32 bits never exceed 15 and can
                // never carry into ADRS word 2 (bit 32).
                let remainingSteps := sub(15, digit)

                // Bit 0: execute 1 chain step if remainingSteps is odd.
                if and(remainingSteps, 1) {
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                }
                // Bit 1: execute 2 consecutive chain steps.
                if and(remainingSteps, 2) {
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                }
                // Bit 2: execute 4 consecutive chain steps.
                if and(remainingSteps, 4) {
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                }
                // Bit 3: execute 8 consecutive chain steps (the final step does not need to
                // increment stepAddress).
                if and(remainingSteps, 8) {
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                    stepAddress := add(stepAddress, 1)
                    mstore(addressSlot, stepAddress)
                    mstore(valueSlot, chainValue)
                    chainValue := keccak256(hashBuffer, 0x60)
                }

                // Increment ADRS word 2 (chain address) by 1 for the next chain. This runs 67
                // times (word 2 goes 0..67 < 2^32), so it never carries into word 1 (bit 64).
                chainAddress := add(chainAddress, 0x100000000)
                // Store this chain's end at endsBuffer[0x40 + 32 * chain].
                mstore(endsTarget, chainValue)
            }
            // Algorithm 8 lines 15-18: T_len over PK.seed ‖ ADRS(WOTS_PK) ‖ 67 ends (2208 bytes).
            publicKey := keccak256(endsBuffer, 0x8a0)
        }
    }

    /// @dev The root of a Merkle tree from the node at index and its siblings in calldata, as
    /// xmss_pkFromSig (Algorithm 11) and fors_pkFromSig climb it. nodeAddress is the ADRS with a
    /// zero height and index; a node's height and its index at that height go in the last two words.
    //
    // Algorithm 11 lines 6-18 and Algorithm 17 lines 8-19 are the same loop with different
    // heights and address types, so both use this function:
    //   XMSS: nodeAddress has type TREE, index is the leaf index (< 2^8),  height is 8
    //   FORS: nodeAddress has type FORS_TREE, index is the global leaf index (< 2^19), height 14
    // In both, the node at height z on the path has index (index >> z), and bit (z - 1) of
    // index says whether the path's node at height z - 1 was a left child (0) or a right child
    // (1). For FORS the tree number sits above bit 13 and so never affects a left/right choice.
    function _climb(bytes32 seed, uint256 nodeAddress, uint256 index, bytes32 node, uint256 offset, uint256 height)
        internal
        pure
        returns (bytes32 root)
    {
        // Memory-safe: writes 128 bytes at the free memory pointer and leaves the pointer
        // unchanged. When called from _forsPublicKey the pointer is already past rootsBuffer.
        // Every byte in [hashBuffer, hashBuffer + 0x80) is written before each keccak256, so
        // dirty scratch memory cannot affect the result.
        assembly ("memory-safe") {
            // The H input, 128 bytes: PK.seed ‖ ADRS ‖ left child ‖ right child.
            let hashBuffer := mload(0x40)
            let addressSlot := add(hashBuffer, 0x20)
            let leftSlot := add(hashBuffer, 0x40)
            let rightSlot := add(hashBuffer, 0x60)

            // hashBuffer[0x00, 0x20) = PK.seed, reused across all `height` levels.
            mstore(hashBuffer, seed)
            // Running ADRS with word 2 = parent height (0 initially, incremented to 1..height)
            // and word 3 = 0 (parent index OR-ed in each level).
            let parentAddress := nodeAddress

            // Climb `height` levels (14 for FORS, 8 for XMSS).
            for {} height { height := sub(height, 1) } {
                // Increment ADRS word 2 (tree height) by 1. height <= 14 < 2^32, so this cannot
                // carry into word 1 (bit 64).
                parentAddress := add(parentAddress, 0x100000000)
                // Branchless left/right placement: bit 0 of `index` is 0 if `node` is a left child
                // (childOffset = 0: node -> leftSlot, sibling -> rightSlot) and 1 if `node` is a
                // right child (childOffset = 0x20: node -> rightSlot, sibling -> leftSlot).
                let childOffset := shl(5, and(index, 1))
                // Parent's index at the next level up: index >> 1. Fits strictly in word 3
                // (< 2^19 for FORS, < 2^8 for XMSS), so OR cannot overlap word 2.
                index := shr(1, index)
                // hashBuffer[0x20, 0x40) = ADRS of the parent node.
                mstore(addressSlot, or(parentAddress, index))
                // hashBuffer[0x40, 0x80) = (node, sibling) or (sibling, node) per childOffset.
                mstore(add(leftSlot, childOffset), node)
                mstore(sub(rightSlot, childOffset), calldataload(offset))
                // Advance to the next sibling in calldata.
                offset := add(offset, 0x20)
                // H: 128 bytes.
                node := keccak256(hashBuffer, 0x80)
            }
            // After `height` levels, node is the tree's root.
            root := node
        }
    }
}

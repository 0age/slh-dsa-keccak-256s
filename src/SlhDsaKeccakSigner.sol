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

    // ADRS type field values, pre-shifted to bits 96..127 (FIPS 205 §4.2; WOTS_HASH = 0).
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
    // Algorithm 20 in outline:
    //    1-3   reject a signature of the wrong length              the first statement
    //    4-6   R, SIG_FORS, SIG_HT = the three parts of SIG        streamed from calldata via cdPtr
    //    7     digest = H_msg(R, PK.seed, PK.root, M)              two 129-byte keccak256 calls
    //    8-12  md, idx_tree, idx_leaf = parts of digest            bit shifts on (d0, d1)
    //    13-16 PK_FORS = fors_pkFromSig(SIG_FORS, md, ...)         recoverFors (Algorithm 17)
    //    17    return ht_verify(PK_FORS, SIG_HT, ...)              8x (wotsPublicKey + climb)
    //
    // Memory layout (single reusable 0x940 = 2,368-byte scratchpad at the free memory pointer,
    // which is left unchanged because nothing allocates inside this block):
    //   hBuf [0x000, 0x0a0)   129B H_msg buffer, then 96B F / 128B H buffer:
    //                           [0x00, 0x20) PK.seed (written once after H_msg)
    //                           [0x20, 0x40) ADRS
    //                           [0x40, 0x60) input / left child
    //                           [0x60, 0x80) right child
    //   tBuf [0x0a0, 0x940)   768B T_k (FORS roots) / 2,208B T_len (67 WOTS+ ends) buffer:
    //                           [0x0a0, 0x0c0) PK.seed (written once after H_msg)
    //                           [0x0c0, 0x0e0) ADRS (FORS_ROOTS or WOTS_PK)
    //                           [0x0e0, 0x940) 22 FORS roots or 67 WOTS+ chain ends
    //
    // `view`, not `pure`, only because reading an immutable is a read of the contract's code.
    function _isSignedByKey(bytes32 hash, bytes calldata signature) private view returns (bool ok) {
        // Algorithm 20 lines 1-3. After this check every calldataload below reads inside the
        // signature: the highest offset read is 29792 - 32. (A calldataload past the end of
        // calldata would return zeros, not revert, so this check is what rules that out.)
        if (signature.length != SIGNATURE_LENGTH) return false;
        bytes32 seed = publicSeed;
        bytes32 root = publicRoot;

        assembly ("memory-safe") {
            // Shared branchless Merkle climb for FORS (height = 14, type = 3) and XMSS
            // (height = 8, type = 2): Algorithms 11 (lines 6-18) and 17 (lines 8-19).
            // `baseAdrs` starts with height = 0 and index = 0; each iteration adds 1 << 32 to
            // advance tree height and places (node, sibling) into [hBuf+0x40, hBuf+0x80) without
            // branching via `off = (pos & 1) << 5` (0 if left child, 32 if right child).
            function climb(hBuf, baseAdrs, cdPtr, node, pos, height) -> nextCd, outRoot {
                let hBuf32 := add(hBuf, 0x20)
                let hBuf64 := add(hBuf, 0x40)
                let hBuf96 := add(hBuf, 0x60)
                for {} height { height := sub(height, 1) } {
                    baseAdrs := add(baseAdrs, 0x100000000)
                    let off := shl(5, and(pos, 1))
                    pos := shr(1, pos)
                    mstore(hBuf32, or(baseAdrs, pos))
                    mstore(add(hBuf64, off), node)
                    mstore(sub(hBuf96, off), calldataload(cdPtr))
                    cdPtr := add(cdPtr, 0x20)
                    node := keccak256(hBuf, 0x80)
                }
                nextCd := cdPtr
                outRoot := node
            }

            // fors_pkFromSig (Algorithm 17): recovers 22 FORS tree roots (height 14 each) into
            // tBuf[0x0e0, 0x3a0) and compresses PK.seed ‖ ADRS(FORS_ROOTS) ‖ 22 roots via T_k.
            function recoverFors(hBuf, cdPtr, tree0, leaf0, d0, d1) -> nextCd, forsPk {
                let forsBase := 0
                {
                    let treeShifted := shl(128, tree0)
                    let kpShifted := shl(64, leaf0)
                    // ADRS_roots: layer = 0, tree = tree0, type = FORS_ROOTS, keyPair = leaf0.
                    mstore(add(hBuf, 0xc0), or(treeShifted, or(TYPE_FORS_ROOTS, kpShifted)))
                    // ADRS_fors base: layer = 0, tree = tree0, type = FORS_TREE, keyPair = leaf0.
                    forsBase := or(treeShifted, or(TYPE_FORS_TREE, kpShifted))
                }

                let tDst := add(hBuf, 0xe0)
                let hBuf32 := add(hBuf, 0x20)
                let hBuf64 := add(hBuf, 0x40)
                for { let tree := 0 } lt(tree, 22) { tree := add(tree, 1) } {
                    // base_2b(md, 14, 22): stream 14-bit leaf indices MSB-first from d0 (256b) ‖ d1 (52b).
                    let leaf := 0
                    switch lt(tree, 18)
                    case 1 {
                        // Trees 0..17: all 14 bits sit in d0.
                        leaf := shr(242, d0)
                        d0 := shl(14, d0)
                    }
                    default {
                        switch eq(tree, 18)
                        case 1 {
                            // Tree 18: top 4 bits remain at MSB of shifted d0; low 10 bits at MSB of d1.
                            leaf := or(shl(10, shr(252, d0)), shr(246, d1))
                            d1 := shl(10, d1)
                        }
                        default {
                            // Trees 19..21: all 14 bits sit in d1.
                            leaf := shr(242, d1)
                            d1 := shl(14, d1)
                        }
                    }

                    // Global FORS leaf index = tree * 2^14 + leaf (< 22 * 2^14 < 2^19).
                    let idx := or(shl(14, tree), leaf)
                    // Algorithm 17 lines 4-7: F(PK.seed, ADRS(FORS_TREE, height = 0, idx), sk).
                    mstore(hBuf32, or(forsBase, idx))
                    mstore(hBuf64, calldataload(cdPtr))
                    cdPtr := add(cdPtr, 0x20)
                    let node := keccak256(hBuf, 0x60)

                    // Algorithm 17 lines 8-20: climb 14 siblings and store this tree's root.
                    cdPtr, node := climb(hBuf, forsBase, cdPtr, node, idx, 14)
                    mstore(tDst, node)
                    tDst := add(tDst, 0x20)
                }

                nextCd := cdPtr
                // Algorithm 17 lines 21-24: T_k over PK.seed ‖ ADRS(FORS_ROOTS) ‖ 22 roots (768 B).
                forsPk := keccak256(add(hBuf, 0xa0), 0x300)
            }

            // wots_pkFromSig (Algorithm 8): completes 67 WOTS+ chains (64 message nibbles + 3
            // checksum nibbles) and compresses PK.seed ‖ ADRS(WOTS_PK) ‖ 67 ends via T_len (2,208 B).
            //
            // Each chain requires `rem = 15 - digit` (0..15) consecutive F calls at hash addresses
            // `digit, digit + 1, ..., 14`. Decomposing `rem` into its 4 binary bits (1, 2, 4, 8)
            // executes `(rem & 1) + (rem & 2) + (rem & 4) + (rem & 8) = rem` straight-line steps
            // with zero inner loop control overhead across ~4,000 hashes per verification.
            function wotsPublicKey(hBuf, cdPtr, layerTree, leaf, msgIn) -> nextCd, wotsPk {
                let chainAdrs := or(layerTree, shl(64, leaf))
                // ADRS_pk: type = WOTS_PK, keyPair = leaf, word2 = 0, word3 = 0.
                mstore(add(hBuf, 0xc0), or(chainAdrs, TYPE_WOTS_PK))

                let hBuf32 := add(hBuf, 0x20)
                let hBuf64 := add(hBuf, 0x40)
                let tDst := add(hBuf, 0xe0)
                // Chains 0..63 land in [tDst, tMid); chains 64..66 (checksum) in [tMid, tEnd).
                let tMid := add(tDst, 0x800)
                let tEnd := add(tDst, 0x860)
                // Running checksum sum_{i=0}^{63} (15 - digit_i) = 960 - sum(digit_i), max 960 < 2^10.
                let checksum := 960

                for {} iszero(eq(tDst, tEnd)) { tDst := add(tDst, 0x20) } {
                    // On entry to chain 64, load the 3 checksum hex digits at the MSB of `msgIn`.
                    // Further decrements of `checksum` during chains 64..66 are unused.
                    if eq(tDst, tMid) { msgIn := shl(244, checksum) }
                    let digit := shr(252, msgIn)
                    msgIn := shl(4, msgIn)
                    checksum := sub(checksum, digit)

                    let val := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 0x20)
                    let adrs := or(chainAdrs, digit)
                    let rem := sub(15, digit)

                    if and(rem, 1) {
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                    }
                    if and(rem, 2) {
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                    }
                    if and(rem, 4) {
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                    }
                    if and(rem, 8) {
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                        adrs := add(adrs, 1)
                        mstore(hBuf32, adrs)
                        mstore(hBuf64, val)
                        val := keccak256(hBuf, 0x60)
                    }

                    // Advance ADRS word2 (chain index) by 1 for the next chain.
                    chainAdrs := add(chainAdrs, 0x100000000)
                    mstore(tDst, val)
                }

                nextCd := cdPtr
                // Algorithm 8 lines 15-18: T_len over PK.seed ‖ ADRS(WOTS_PK) ‖ 67 ends (2,208 B).
                wotsPk := keccak256(add(hBuf, 0xa0), 0x8a0)
            }

            let hBuf := mload(0x40)
            let cdPtr := signature.offset
            let treeIndex := 0
            let leafIndex := 0
            let node := 0

            // Algorithm 20 lines 7-16: H_msg (two 129-byte keccak256 calls) + FORS public key.
            {
                // H_msg input: R (32B) ‖ PK.seed (32B) ‖ PK.root (32B) ‖ hash (32B) ‖ counter (1B).
                mstore(hBuf, calldataload(cdPtr))
                mstore(add(hBuf, 0x20), seed)
                mstore(add(hBuf, 0x40), root)
                mstore(add(hBuf, 0x60), hash)
                mstore8(add(hBuf, 0x80), 0)
                let digestHigh := keccak256(hBuf, 0x81)
                mstore8(add(hBuf, 0x80), 1)
                let digestLow := keccak256(hBuf, 0x81)

                // Digest bytes 39..45 are treeIndex (56 bits); byte 46 is leafIndex (8 bits).
                treeIndex := and(shr(144, digestLow), 0xffffffffffffff)
                leafIndex := and(shr(136, digestLow), 0xff)

                // Write PK.seed ONCE into both hBuf[0x00, 0x20) and tBuf[0x0a0, 0x0c0).
                mstore(hBuf, seed)
                mstore(add(hBuf, 0xa0), seed)

                cdPtr, node := recoverFors(hBuf, add(cdPtr, 0x20), treeIndex, leafIndex, digestHigh, digestLow)
            }

            // ht_verify (Algorithm 13): 8 layers of height 8 (h = 64).
            for { let layer := 0 } lt(layer, 8) { layer := add(layer, 1) } {
                let layerTree := or(shl(224, layer), shl(128, treeIndex))
                cdPtr, node := wotsPublicKey(hBuf, cdPtr, layerTree, leafIndex, node)
                // ADRS type = TREE with zero keyPair word.
                cdPtr, node := climb(hBuf, or(layerTree, TYPE_TREE), cdPtr, node, leafIndex, 8)

                leafIndex := and(treeIndex, 0xff)
                treeIndex := shr(8, treeIndex)
            }

            // Algorithm 13 line 13: accept iff the recomputed top root matches PK.root.
            ok := eq(node, root)
        }
    }
}

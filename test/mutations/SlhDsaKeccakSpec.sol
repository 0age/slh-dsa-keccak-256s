// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

/// @dev The scheme the verifier checks, written from the algorithms of FIPS 205 and not from the
/// verifier's code: SLH-DSA-SHAKE-256s with keccak256 for every hash, the two-call H_msg and the
/// bare 32-byte message. It verifies, and it also signs, so a test can make a valid signature for
/// any hash without a fixed vector.
///
/// Signing is cheap (about 10,000 hashes instead of 3 million) because a verifier only ever sees
/// one path through the hypertree. The signer builds real WOTS+ keys on that path and invents the
/// sibling nodes next to it, so every tree below the top one is defined by the one path through
/// it. Such a key signs one message; nothing a verifier computes can tell.
abstract contract SlhDsaKeccakSpec {
    /// A key whose top tree is whole: all 256 WOTS+ leaves are real and its nodes are in _topTree,
    /// so any digest is signable without grinding for a top leaf.
    struct Key {
        bytes32 skSeed;
        bytes32 seed;
        bytes32 root;
    }

    /// A condition on the 47-byte digest that the signer grinds R to meet: bytes 0..31 as word 0
    /// and bytes 32..46 as the top 15 bytes of word 1.
    struct Grind {
        uint256 mask0;
        uint256 want0;
        uint256 mask1;
        uint256 want1;
    }

    uint256 internal constant SIGNATURE_LENGTH = 29_792;
    uint256 internal constant FORS_START = 32;
    uint256 internal constant FORS_TREE_LENGTH = 15 * 32;
    uint256 internal constant HYPERTREE_START = 32 + 22 * 15 * 32;
    uint256 internal constant CHAINS_LENGTH = 67 * 32;
    uint256 internal constant LAYER_LENGTH = 75 * 32;

    // FIPS 205 Table 1.
    uint256 internal constant WOTS_HASH = 0;
    uint256 internal constant WOTS_PK = 1;
    uint256 internal constant TREE = 2;
    uint256 internal constant FORS_TREE = 3;
    uint256 internal constant FORS_ROOTS = 4;

    /// The 511 nodes of the top tree: height h, index i is at (256 >> h) + i.
    bytes32[512] internal _topTree;

    // ───────────────────────────────────────────────────────────────── hashes and encodings

    /// FIPS 205 §4.2: layer (4 bytes) ‖ tree (12) ‖ type (4) ‖ three 4-byte words.
    function _adrs(uint256 layer, uint256 tree, uint256 typ, uint256 w1, uint256 w2, uint256 w3)
        internal
        pure
        returns (uint256)
    {
        return (layer << 224) | (tree << 128) | (typ << 96) | (w1 << 64) | (w2 << 32) | w3;
    }

    function _F(bytes32 seed, uint256 adrs, bytes32 x) internal pure returns (bytes32 out) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, seed)
            mstore(add(p, 0x20), adrs)
            mstore(add(p, 0x40), x)
            out := keccak256(p, 0x60)
        }
    }

    function _H(bytes32 seed, uint256 adrs, bytes32 left, bytes32 right) internal pure returns (bytes32 out) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, seed)
            mstore(add(p, 0x20), adrs)
            mstore(add(p, 0x40), left)
            mstore(add(p, 0x60), right)
            out := keccak256(p, 0x80)
        }
    }

    function _T(bytes32 seed, uint256 adrs, bytes memory values) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, adrs, values));
    }

    function _get(bytes memory data, uint256 position) internal pure returns (bytes32 word) {
        assembly ("memory-safe") {
            word := mload(add(add(data, 0x20), position))
        }
    }

    function _set(bytes memory data, uint256 position, bytes32 word) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(data, 0x20), position), word)
        }
    }

    /// Algorithm 2, toInt(X, n), on the n bytes of X from `start`.
    function _toInt(bytes memory X, uint256 start, uint256 n) internal pure returns (uint256 total) {
        for (uint256 i = 0; i < n; i++) {
            total = 256 * total + uint8(X[start + i]);
        }
    }

    /// Algorithm 4, base_2b(X, b, out_len), reading X from `start`. `total` wraps at 256 bits,
    /// which drops only bits already consumed.
    function _base2b(bytes memory X, uint256 start, uint256 b, uint256 outLen)
        internal
        pure
        returns (uint256[] memory baseb)
    {
        baseb = new uint256[](outLen);
        uint256 input = start;
        uint256 bits = 0;
        uint256 total = 0;
        for (uint256 out = 0; out < outLen; out++) {
            while (bits < b) {
                total = (total << 8) + uint8(X[input]);
                input++;
                bits += 8;
            }
            bits -= b;
            baseb[out] = (total >> bits) % (1 << b);
        }
    }

    // ───────────────────────────────────────────────────────────────── message digest

    /// The repository's H_msg: all of keccak256(R ‖ PK.seed ‖ PK.root ‖ M ‖ 0x00), then the first
    /// 15 bytes of the same with 0x01. 47 bytes.
    function _hmsg(bytes32 R, bytes32 seed, bytes32 root, bytes32 M) internal pure returns (bytes memory digest) {
        bytes memory input = abi.encodePacked(R, seed, root, M);
        digest = abi.encodePacked(
            keccak256(abi.encodePacked(input, uint8(0))), bytes15(keccak256(abi.encodePacked(input, uint8(1))))
        );
    }

    /// Algorithm 20 lines 8-12 and Algorithm 17 line 1.
    function _indices(bytes memory digest)
        internal
        pure
        returns (uint256[] memory fors, uint256 idxTree, uint256 idxLeaf)
    {
        // md = digest[0:39], k * a = 308 bits of it.
        fors = _base2b(digest, 0, 14, 22);
        // tmp_idx_tree = digest[39:46] mod 2^(h - h/d); tmp_idx_leaf = digest[46:47] mod 2^(h/d).
        idxTree = _toInt(digest, 39, 7) % (1 << 56);
        idxLeaf = _toInt(digest, 46, 1) % (1 << 8);
    }

    /// Algorithm 13: the layer, tree and leaf of the XMSS tree at `layer`. Layer 0 has
    /// (idx_tree, idx_leaf); each layer up takes the low 8 bits of the tree index as its leaf.
    function _coords(uint256 idxTree, uint256 idxLeaf, uint256 layer)
        internal
        pure
        returns (uint256 layerAddress, uint256 treeAddress, uint256 leaf)
    {
        treeAddress = idxTree;
        leaf = idxLeaf;
        for (uint256 j = 0; j < layer; j++) {
            leaf = treeAddress % 256;
            treeAddress = treeAddress >> 8;
        }
        layerAddress = layer;
    }

    // ───────────────────────────────────────────────────────────────── Merkle climb

    /// Algorithm 11 lines 6-18 and Algorithm 17 lines 8-19: from the node with index `index` at
    /// height 0, through loc[4] siblings read from sig at pos. loc is the layer, tree, type and key
    /// pair of the address, and the height of the tree.
    function _climbRoot(bytes32 seed, uint256[5] memory loc, uint256 index, bytes32 node, bytes memory sig, uint256 pos)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 j = 0; j < loc[4]; j++) {
            bool right = index % 2 == 1;
            uint256 adrs = _adrs(loc[0], loc[1], loc[2], loc[3], j + 1, index / 2);
            index = index / 2;
            bytes32 auth = _get(sig, pos + 32 * j);
            node = right ? _H(seed, adrs, auth, node) : _H(seed, adrs, node, auth);
        }
        return node;
    }

    // ───────────────────────────────────────────────────────────────── FORS

    /// Algorithm 17, fors_pkFromSig.
    function _forsPublicKey(bytes32 seed, uint256 idxTree, uint256 idxLeaf, uint256[] memory indices, bytes memory sig)
        internal
        pure
        returns (bytes32)
    {
        bytes memory roots = new bytes(22 * 32);
        for (uint256 i = 0; i < 22; i++) {
            uint256 pos = FORS_START + i * FORS_TREE_LENGTH;
            uint256 index = i * (1 << 14) + indices[i];
            bytes32 node = _F(seed, _adrs(0, idxTree, FORS_TREE, idxLeaf, 0, index), _get(sig, pos));
            node = _climbRoot(seed, [uint256(0), idxTree, FORS_TREE, idxLeaf, 14], index, node, sig, pos + 32);
            _set(roots, 32 * i, node);
        }
        return _T(seed, _adrs(0, idxTree, FORS_ROOTS, idxLeaf, 0, 0), roots);
    }

    // ───────────────────────────────────────────────────────────────── WOTS+

    /// Algorithm 8 lines 1-11: the 64 message digits and the 3 checksum digits.
    function _wotsDigits(bytes32 M) internal pure returns (uint256[] memory digits) {
        digits = new uint256[](67);
        uint256[] memory message = _base2b(abi.encodePacked(M), 0, 4, 64);
        uint256 csum = 0;
        for (uint256 i = 0; i < 64; i++) {
            digits[i] = message[i];
            csum += 15 - digits[i];
        }
        // csum << ((8 - ((len2 * lg w) mod 8)) mod 8) = csum << 4, as 2 bytes, then 3 digits.
        uint256[] memory check = _base2b(abi.encodePacked(uint16(csum << 4)), 0, 4, 3);
        for (uint256 i = 0; i < 3; i++) {
            digits[64 + i] = check[i];
        }
    }

    /// Algorithm 5, chain(X, i, s), in chain `chainIndex` of the key pair loc[2] of tree loc[1] of
    /// layer loc[0].
    function _chain(bytes32 seed, uint256[3] memory loc, uint256 chainIndex, bytes32 X, uint256 i, uint256 s)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 j = i; j < i + s; j++) {
            X = _F(seed, _adrs(loc[0], loc[1], WOTS_HASH, loc[2], chainIndex, j), X);
        }
        return X;
    }

    /// Algorithm 8, wots_pkFromSig, on the 67 values of sig at pos.
    function _wotsPublicKey(
        bytes32 seed,
        uint256[3] memory loc, // layer, tree, key pair
        bytes32 M,
        bytes memory sig,
        uint256 pos
    )
        internal
        pure
        returns (bytes32)
    {
        uint256[] memory digits = _wotsDigits(M);
        bytes memory ends = new bytes(CHAINS_LENGTH);
        for (uint256 i = 0; i < 67; i++) {
            _set(ends, 32 * i, _chain(seed, loc, i, _get(sig, pos + 32 * i), digits[i], 15 - digits[i]));
        }
        return _T(seed, _adrs(loc[0], loc[1], WOTS_PK, loc[2], 0, 0), ends);
    }

    // ───────────────────────────────────────────────────────────────── XMSS and the hypertree

    /// Algorithm 11, xmss_pkFromSig, on the layer's 75 words of sig at pos.
    function _xmssRoot(
        bytes32 seed,
        uint256[3] memory loc, // layer, tree, leaf
        bytes32 M,
        bytes memory sig,
        uint256 pos
    )
        internal
        pure
        returns (bytes32)
    {
        bytes32 node = _wotsPublicKey(seed, loc, M, sig, pos);
        return _climbRoot(seed, [loc[0], loc[1], TREE, 0, 8], loc[2], node, sig, pos + CHAINS_LENGTH);
    }

    /// Algorithm 20 lines 4-17 without the final comparison: the value the signature implies for
    /// PK.root.
    function _candidateRoot(bytes32 seed, bytes32 root, bytes32 M, bytes memory sig)
        internal
        pure
        returns (bytes32 node)
    {
        bytes memory digest = _hmsg(_get(sig, 0), seed, root, M);
        (uint256[] memory fors, uint256 idxTree, uint256 idxLeaf) = _indices(digest);
        node = _forsPublicKey(seed, idxTree, idxLeaf, fors, sig);
        for (uint256 layer = 0; layer < 8; layer++) {
            (uint256 la, uint256 ta, uint256 leaf) = _coords(idxTree, idxLeaf, layer);
            node = _xmssRoot(seed, [la, ta, leaf], node, sig, HYPERTREE_START + layer * LAYER_LENGTH);
        }
    }

    /// Algorithm 20, slh_verify_internal.
    function _verify(bytes32 seed, bytes32 root, bytes32 M, bytes memory sig) internal pure returns (bool) {
        if (sig.length != SIGNATURE_LENGTH) return false;
        return _candidateRoot(seed, root, M, sig) == root;
    }

    // ───────────────────────────────────────────────────────────────── signing

    /// A test's stand-in for PRF: any deterministic secret will do, since no verifier sees how a
    /// secret or an invented sibling was derived.
    function _secret(bytes32 skSeed, uint256 kind, uint256[3] memory loc, uint256 index)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(skSeed, kind, loc[0], loc[1], loc[2], index));
    }

    /// Signs M with the WOTS+ key at `loc` (layer, tree, leaf) and writes the layer's 75 words:
    /// 67 chain values, then 8 siblings (the real ones for the top tree, invented ones otherwise).
    /// Returns the root those imply.
    function _signLayer(Key memory key, uint256[3] memory loc, bool top, bytes32 M, bytes memory sig, uint256 pos)
        internal
        view
        returns (bytes32)
    {
        _signChains(key, loc, M, sig, pos);
        for (uint256 j = 0; j < 8; j++) {
            // The top tree's siblings are real; a lower tree exists only along this one path, so
            // its siblings are invented and nothing a verifier computes can tell.
            bytes32 sibling = top ? _topTree[(256 >> j) + ((loc[2] >> j) ^ 1)] : _secret(key.skSeed, 1, loc, j);
            _set(sig, pos + CHAINS_LENGTH + 32 * j, sibling);
        }
        return _xmssRoot(key.seed, loc, M, sig, pos);
    }

    /// wots_sign (Algorithm 7): chain i's secret advanced by its digit.
    function _signChains(Key memory key, uint256[3] memory loc, bytes32 M, bytes memory sig, uint256 pos) private pure {
        uint256[] memory digits = _wotsDigits(M);
        for (uint256 i = 0; i < 67; i++) {
            bytes32 secret = _secret(key.skSeed, 0, loc, i);
            _set(sig, pos + 32 * i, _chain(key.seed, loc, i, secret, 0, digits[i]));
        }
    }

    /// A key whose top tree is whole: 256 WOTS+ keys, about 275,000 hashes. Any digest is then
    /// signable, with no grinding for the top leaf.
    function _fullKey(bytes32 skSeed, bytes32 seed) internal returns (Key memory key) {
        key.skSeed = skSeed;
        key.seed = seed;
        bytes memory ends = new bytes(CHAINS_LENGTH);
        for (uint256 leaf = 0; leaf < 256; leaf++) {
            uint256[3] memory loc = [uint256(7), 0, leaf];
            for (uint256 i = 0; i < 67; i++) {
                bytes32 x = _secret(skSeed, 0, loc, i);
                uint256 adrs = _adrs(7, 0, WOTS_HASH, leaf, i, 0);
                // chain(sk, 0, 15): the hash address is the low word of the address.
                assembly ("memory-safe") {
                    let p := mload(0x40)
                    mstore(p, seed)
                    for { let j := 0 } lt(j, 15) { j := add(j, 1) } {
                        mstore(add(p, 0x20), or(adrs, j))
                        mstore(add(p, 0x40), x)
                        x := keccak256(p, 0x60)
                    }
                }
                _set(ends, 32 * i, x);
            }
            _topTree[256 + leaf] = _T(seed, _adrs(7, 0, WOTS_PK, leaf, 0, 0), ends);
        }
        for (uint256 height = 1; height <= 8; height++) {
            for (uint256 i = 0; i < (256 >> height); i++) {
                _topTree[(256 >> height) + i] = _H(
                    seed,
                    _adrs(7, 0, TREE, 0, height, i),
                    _topTree[(256 >> (height - 1)) + 2 * i],
                    _topTree[(256 >> (height - 1)) + 2 * i + 1]
                );
            }
        }
        key.root = _topTree[1];
    }

    function _grindOk(Grind memory g, bytes memory digest) private pure returns (bool) {
        uint256 word0 = uint256(_get(digest, 0));
        // Bytes 32..46, and 17 bytes past the digest's end that the mask must not select.
        uint256 word1 = uint256(_get(digest, 32)) & ~uint256(type(uint136).max);
        return word0 & g.mask0 == g.want0 && word1 & g.mask1 == g.want1;
    }

    /// slh_sign_internal (Algorithm 19) along one path. `salt` varies R; `g` constrains the digest.
    function _sign(Key memory key, bytes32 M, uint256 salt, Grind memory g) internal view returns (bytes memory sig) {
        bytes32 R;
        for (uint256 counter = 0;; counter++) {
            // Nothing allocated inside an attempt is kept, so each one reuses the same memory.
            uint256 free;
            assembly {
                free := mload(0x40)
            }
            R = keccak256(abi.encode(key.skSeed, M, salt, counter));
            bool ok = _grindOk(g, _hmsg(R, key.seed, key.root, M));
            assembly {
                mstore(0x40, free)
            }
            if (ok) break;
        }
        bytes32 node;
        (sig, node) = _signPath(key, M, R);
        require(node == key.root, "spec signer: the path does not end at the key's root");
    }

    /// The signature for a given R, and the root its path ends at. That is the root of the key's
    /// top tree whatever key.root says: key.root only enters the digest. So a key that declares
    /// another root than its tree's gets a signature that is right except for the last comparison.
    function _signPath(Key memory key, bytes32 M, bytes32 R) internal view returns (bytes memory sig, bytes32 node) {
        sig = new bytes(SIGNATURE_LENGTH);
        _set(sig, 0, R);
        (uint256[] memory fors, uint256 idxTree, uint256 idxLeaf) = _indices(_hmsg(R, key.seed, key.root, M));
        // FORS: a secret and 14 invented siblings per tree.
        for (uint256 i = 0; i < 22; i++) {
            for (uint256 j = 0; j < 15; j++) {
                _set(sig, FORS_START + i * FORS_TREE_LENGTH + 32 * j, _secret(key.skSeed, 2, [idxTree, idxLeaf, i], j));
            }
        }
        node = _forsPublicKey(key.seed, idxTree, idxLeaf, fors, sig);
        for (uint256 layer = 0; layer < 8; layer++) {
            (uint256 la, uint256 ta, uint256 leaf) = _coords(idxTree, idxLeaf, layer);
            node = _signLayer(key, [la, ta, leaf], layer == 7, node, sig, HYPERTREE_START + layer * LAYER_LENGTH);
        }
    }
}

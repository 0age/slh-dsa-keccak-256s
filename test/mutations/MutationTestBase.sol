// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {Test} from "forge-std/Test.sol";

import {SlhDsaKeccakSigner} from "../../src/SlhDsaKeccakSigner.sol";
import {SlhDsaKeccakSpec} from "./SlhDsaKeccakSpec.sol";

/// @dev The verifier under one key, the spec that signs for it, and the helpers the four tests
/// share. The spec is an independent re-derivation of the scheme from the FIPS 205 algorithms; a
/// test signs with it, deploys the real verifier on that key, and checks the two agree. The spec is
/// anchored to the committed vectors in testdata/ (see Spec.t.sol): it accepts both and refuses
/// each with any bit flipped, and the verifier accepts the signatures it makes, so a signature it
/// makes is one the scheme accepts, not one a shared mistake would.
abstract contract MutationTestBase is Test, SlhDsaKeccakSpec {
    bytes4 internal constant MAGIC_VALUE = 0x1626ba7e;
    bytes4 internal constant LEGACY_MAGIC_VALUE = 0x20c13b0b;
    bytes4 internal constant INVALID_SIGNATURE = 0xffffffff;
    // The selector of isValidSignature(bytes32,bytes), which is also the magic value it returns.
    bytes4 internal constant HASH_FORM = MAGIC_VALUE;

    /// Gives back the memory a loop body allocated, so a test can sign many signatures without
    /// growing memory each time.
    modifier scratch() {
        uint256 free;
        assembly {
            free := mload(0x40)
        }
        _;
        assembly {
            mstore(0x40, free)
        }
    }

    function _deploy(bytes32 seed, bytes32 root) internal returns (SlhDsaKeccakSigner) {
        return new SlhDsaKeccakSigner(seed, root);
    }

    /// The verifier returns `expected` for (hash, signature) on the bytes32 entry point.
    function _expect(
        SlhDsaKeccakSigner signer,
        bytes32 hash,
        bytes memory signature,
        bytes4 expected,
        string memory why
    ) internal view {
        assertEq(signer.isValidSignature(hash, signature), expected, why);
    }

    /// Adds to g that the digest's bits [firstBit, firstBit + bits) are `value`, most significant
    /// first. Bit 0 is the top bit of digest byte 0, as base_2b reads it.
    function _want(Grind memory g, uint256 firstBit, uint256 bits, uint256 value) internal pure {
        for (uint256 i = 0; i < bits; i++) {
            uint256 position = firstBit + i;
            uint256 bit = (value >> (bits - 1 - i)) & 1;
            if (position < 256) {
                g.mask0 |= 1 << (255 - position);
                g.want0 |= bit << (255 - position);
            } else {
                g.mask1 |= 1 << (511 - position);
                g.want1 |= bit << (511 - position);
            }
        }
    }

    /// The leaf index is digest byte 46.
    function _wantLeaf(Grind memory g, uint256 value) internal pure {
        _want(g, 8 * 46, 8, value);
    }

    /// The layer-0 tree and leaf indices the spec reads from the digest of (key, hash, signature).
    function _indicesOf(Key memory key, bytes32 hash, bytes memory signature)
        internal
        pure
        returns (uint256 idxTree, uint256 idxLeaf)
    {
        (, idxTree, idxLeaf) = _indices(_hmsg(_get(signature, 0), key.seed, key.root, hash));
    }
}

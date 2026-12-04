// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {MutationTestBase} from "./MutationTestBase.sol";
import {SlhDsaKeccakSigner} from "../../src/SlhDsaKeccakSigner.sol";

/// @dev The layer-0 leaf index, digest byte 46, read as all 8 bits. It picks which of a tree's 256
/// WOTS+ key pairs signs at the lowest layer, so a verifier that masked it to 7 bits would climb
/// from the wrong leaf for any index of 128 or more and reach a different root. Both committed
/// vectors have a layer-0 leaf index below 128, so the suite never exercises the top bit. This test
/// grinds R until the index is 128 or more and checks the signature is still accepted.
contract LeafIndexTest is MutationTestBase {
    Key private full;
    SlhDsaKeccakSigner private signer;

    function setUp() public {
        full = _fullKey(keccak256("leaf sk"), keccak256("leaf pk seed"));
        signer = _deploy(full.seed, full.root);
    }

    /// Leaf indices with the top bit set, including both ends and alternating bits.
    function test_AcceptsLeafIndicesAtOrAbove128() public view {
        uint8[6] memory leaves = [0x80, 0x81, 0xaa, 0xc0, 0xd7, 0xff];
        for (uint256 i = 0; i < leaves.length; i++) {
            Grind memory g;
            _wantLeaf(g, leaves[i]);
            bytes32 hash = keccak256(abi.encode("leaf", i));
            bytes memory signature = _sign(full, hash, 0, g);
            (, uint256 idxLeaf) = _indicesOf(full, hash, signature);
            assertEq(idxLeaf, leaves[i], "the grind reached the leaf index");
            assertTrue(idxLeaf >= 128, "the leaf index has its top bit set");
            assertTrue(_verify(full.seed, full.root, hash, signature), "spec");
            _expect(signer, hash, signature, MAGIC_VALUE, "leaf index at or above 128");
        }
    }
}

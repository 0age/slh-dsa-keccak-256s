// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {MutationTestBase} from "./MutationTestBase.sol";
import {SlhDsaKeccakSigner} from "../../src/SlhDsaKeccakSigner.sol";

/// @dev The length check. `isValidSignature` reads the signature at fixed calldata offsets after
/// one check, `signature.length != 29792`, so every other length must be refused before the reads
/// begin. The suite's existing length test shortens an ABI-encoded signature, which also zeroes the
/// dropped byte through padding, so a check that let a longer-than-stated signature through would
/// still refuse it there. This test keeps all 29,792 bytes in the calldata and only understates the
/// length word: a check written as `> 29792` would read the whole real signature and accept.
contract LengthTest is MutationTestBase {
    SlhDsaKeccakSigner private signer;
    bytes32 private hash;
    bytes private signature;

    function setUp() public {
        Key memory key = _fullKey(keccak256("length sk"), keccak256("length seed"));
        signer = _deploy(key.seed, key.root);
        hash = keccak256("a safe operation");
        signature = _sign(key, hash, 0, Grind(0, 0, 0, 0));
    }

    function _answer(bytes memory callData) private view returns (bytes4) {
        (bool ok, bytes memory ret) = address(signer).staticcall(callData);
        assertTrue(ok, "no revert");
        return abi.decode(ret, (bytes4));
    }

    /// The real signature is accepted when the length word is right.
    function test_AcceptsWhenTheLengthWordIsExact() public view {
        bytes memory callData = abi.encodePacked(HASH_FORM, hash, uint256(0x40), SIGNATURE_LENGTH, signature);
        assertEq(_answer(callData), MAGIC_VALUE, "exact length");
    }

    /// The length word understates or overstates 29,792 while the whole signature sits in the
    /// calldata: 64 trailing bytes keep the longer claims inside it too. Every one is refused.
    /// 29,791 is the one a `> 29792` check would accept; the rest are boundaries around it.
    function test_RefusesALengthWordThatIsNotTheSignatures() public view {
        uint256[5] memory claimed = [uint256(0), 29_760, 29_791, 29_793, 29_824];
        for (uint256 i = 0; i < claimed.length; i++) {
            bytes memory callData =
                abi.encodePacked(HASH_FORM, hash, uint256(0x40), claimed[i], signature, new bytes(64));
            assertEq(_answer(callData), INVALID_SIGNATURE, "the length word is not 29792");
        }
    }
}

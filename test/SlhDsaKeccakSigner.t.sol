// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {Test} from "forge-std/Test.sol";

import {SlhDsaKeccakSigner} from "../src/SlhDsaKeccakSigner.sol";

/// @dev The contract against two vectors in testdata/: one made by an independent Go implementation of the scheme,
/// and one made by this repository's Rust signer (signer/tests/vectors.rs writes and checks it).
contract SlhDsaKeccakSignerTest is Test {
    bytes4 private constant MAGIC_VALUE = 0x1626ba7e;
    bytes4 private constant LEGACY_MAGIC_VALUE = 0x20c13b0b;
    bytes4 private constant INVALID_SIGNATURE = 0xffffffff;

    uint256 private constant SIGNATURE_LENGTH = 29_792;
    uint256 private constant FORS_START = 32;
    uint256 private constant HYPERTREE_START = FORS_START + 22 * 15 * 32;
    uint256 private constant XMSS_LENGTH = (67 + 8) * 32;

    struct Vector {
        SlhDsaKeccakSigner signer;
        bytes data;
        bytes32 hash;
        bytes signature;
    }

    Vector[] private vectors;

    function setUp() public {
        _load("testdata/go_signer_vector.json");
        _load("testdata/rust_signer_vector.json");
    }

    function _load(string memory path) private {
        string memory fixture = vm.readFile(path);
        bytes32 publicSeed = vm.parseJsonBytes32(fixture, ".publicSeed");
        bytes32 publicRoot = vm.parseJsonBytes32(fixture, ".publicRoot");
        Vector storage vector = vectors.push();
        vector.signer = new SlhDsaKeccakSigner(publicSeed, publicRoot);
        vector.data = vm.parseJsonBytes(fixture, ".data");
        vector.hash = vm.parseJsonBytes32(fixture, ".hash");
        vector.signature = vm.parseJsonBytes(fixture, ".signature");

        assertEq(vector.signer.publicSeed(), publicSeed, "seed");
        assertEq(vector.signer.publicRoot(), publicRoot, "root");
        assertEq(keccak256(vector.data), vector.hash, "the fixture's hash is of its data");
        assertEq(vector.signature.length, SIGNATURE_LENGTH, "the fixture's signature length");
    }

    function test_AcceptsTheSignatureOnBothEntryPoints() public view {
        for (uint256 i = 0; i < vectors.length; i++) {
            Vector storage vector = vectors[i];
            assertEq(vector.signer.isValidSignature(vector.hash, vector.signature), MAGIC_VALUE, "hash form");
            assertEq(vector.signer.isValidSignature(vector.data, vector.signature), LEGACY_MAGIC_VALUE, "legacy form");
        }
    }

    function test_RefusesTheSignatureForAnotherHash() public view {
        for (uint256 i = 0; i < vectors.length; i++) {
            Vector storage vector = vectors[i];
            bytes memory other = "another safe operation";
            assertEq(vector.signer.isValidSignature(keccak256(other), vector.signature), INVALID_SIGNATURE, "hash");
            assertEq(vector.signer.isValidSignature(other, vector.signature), INVALID_SIGNATURE, "legacy");
        }
    }

    function test_RefusesTheSignatureUnderTheOtherKey() public view {
        assertEq(vectors[0].signer.isValidSignature(vectors[1].hash, vectors[1].signature), INVALID_SIGNATURE);
        assertEq(vectors[1].signer.isValidSignature(vectors[0].hash, vectors[0].signature), INVALID_SIGNATURE);
    }

    function test_RefusesAWrongLength() public view {
        for (uint256 i = 0; i < vectors.length; i++) {
            Vector storage vector = vectors[i];
            bytes memory signature = vector.signature;
            assertEq(vector.signer.isValidSignature(vector.hash, ""), INVALID_SIGNATURE, "empty");
            assertEq(
                vector.signer.isValidSignature(vector.hash, bytes.concat(signature, hex"00")), INVALID_SIGNATURE, "long"
            );
            assembly ("memory-safe") {
                mstore(signature, sub(mload(signature), 1))
            }
            assertEq(vector.signer.isValidSignature(vector.hash, signature), INVALID_SIGNATURE, "short");
        }
    }

    /// One bit changed in each part of the signature: R, FORS secrets and siblings, chain values and tree siblings.
    function test_RefusesATamperedSignature() public view {
        uint256[9] memory positions = [
            0,
            FORS_START,
            FORS_START + 32,
            HYPERTREE_START - 1,
            HYPERTREE_START,
            HYPERTREE_START + 66 * 32,
            HYPERTREE_START + 67 * 32,
            HYPERTREE_START + 7 * XMSS_LENGTH,
            SIGNATURE_LENGTH - 1
        ];
        for (uint256 i = 0; i < vectors.length; i++) {
            Vector storage vector = vectors[i];
            for (uint256 j = 0; j < positions.length; j++) {
                bytes memory tampered = vector.signature;
                tampered[positions[j]] ^= 0x01;
                assertEq(vector.signer.isValidSignature(vector.hash, tampered), INVALID_SIGNATURE, "tampered");
            }
        }
    }

    function testFuzz_RefusesAnyFlippedBit(uint256 position, uint8 bit) public view {
        position = bound(position, 0, SIGNATURE_LENGTH - 1);
        Vector storage vector = vectors[1];
        bytes memory tampered = vector.signature;
        tampered[position] ^= bytes1(uint8(1) << (bit % 8));
        assertEq(vector.signer.isValidSignature(vector.hash, tampered), INVALID_SIGNATURE);
    }
}

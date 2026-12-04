// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {MutationTestBase} from "./MutationTestBase.sol";
import {SlhDsaKeccakSigner} from "../../src/SlhDsaKeccakSigner.sol";

/// @dev The four mutation tests sign with the spec rather than with a fixed vector, so the spec has
/// to be the scheme and not a mistaken copy of the verifier. Two things show it is: it agrees with
/// the committed vectors, which an independent Go signer and this repository's Rust signer made, and
/// the real verifier accepts the signatures it produces. A shared mistake would have to survive
/// both an outside implementation and the contract.
contract SpecTest is MutationTestBase {
    struct Vector {
        bytes32 seed;
        bytes32 root;
        bytes32 hash;
        bytes signature;
    }

    function _vector(string memory path) private view returns (Vector memory v) {
        string memory fixture = vm.readFile(path);
        v.seed = vm.parseJsonBytes32(fixture, ".publicSeed");
        v.root = vm.parseJsonBytes32(fixture, ".publicRoot");
        v.hash = vm.parseJsonBytes32(fixture, ".hash");
        v.signature = vm.parseJsonBytes(fixture, ".signature");
    }

    /// The spec accepts each committed vector and refuses it with a single bit flipped, at the
    /// start, middle and end of the signature. The vectors were made outside this repository (the
    /// Go one) and by the Rust signer, so the spec reaching their roots is a check on the spec.
    function test_SpecAgreesWithTheCommittedVectors() public view {
        string[2] memory paths = ["testdata/go_signer_vector.json", "testdata/rust_signer_vector.json"];
        uint256[3] memory flips = [uint256(0), SIGNATURE_LENGTH / 2, SIGNATURE_LENGTH - 1];
        for (uint256 i = 0; i < paths.length; i++) {
            Vector memory v = _vector(paths[i]);
            assertEq(v.signature.length, SIGNATURE_LENGTH, "vector length");
            assertTrue(_verify(v.seed, v.root, v.hash, v.signature), paths[i]);
            for (uint256 j = 0; j < flips.length; j++) {
                bytes memory tampered = bytes.concat(v.signature);
                tampered[flips[j]] ^= 0x01;
                assertFalse(_verify(v.seed, v.root, v.hash, tampered), "flipped bit");
            }
        }
    }

    /// The verifier accepts the spec's signatures: a fresh key, several hashes, both entry points.
    function test_VerifierAcceptsSpecSignatures() public {
        Key memory key = _fullKey(keccak256("spec agreement sk"), keccak256("spec agreement seed"));
        SlhDsaKeccakSigner signer = _deploy(key.seed, key.root);
        for (uint256 i = 0; i < 4; i++) {
            bytes memory data = abi.encode("safe op", i);
            bytes32 hash = keccak256(data);
            bytes memory signature = _sign(key, hash, i, Grind(0, 0, 0, 0));
            assertTrue(_verify(key.seed, key.root, hash, signature), "spec");
            assertEq(signer.isValidSignature(hash, signature), MAGIC_VALUE, "hash form");
            assertEq(signer.isValidSignature(data, signature), LEGACY_MAGIC_VALUE, "legacy form");
        }
    }
}

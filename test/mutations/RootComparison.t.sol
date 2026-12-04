// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {MutationTestBase} from "./MutationTestBase.sol";

/// @dev The final comparison, `node == PK.root`, on all 256 bits. The suite flips signature and
/// hash bits, but a flipped bit anywhere on the path changes `node` through a hash, so it never
/// lands a candidate root that differs from PK.root in one chosen bit. This test does: it signs
/// under a key that declares a root one bit away from the root of its own top tree. Every hash on
/// the path is the key's own and the path ends at the tree's root, so only the last comparison, and
/// only in that one bit, stands between the signature and acceptance. A verifier that compared 255
/// of the 256 bits would accept it.
contract RootComparisonTest is MutationTestBase {
    Key private full;

    function setUp() public {
        full = _fullKey(keccak256("root sk"), keccak256("root pk seed"));
    }

    /// A key whose declared root is the tree's root with `mask` XORed in, and a signature for it.
    function _nearMiss(uint256 mask, bytes32 anyHash) private scratch {
        Key memory key = full;
        bytes32 treeRoot = key.root;
        key.root = treeRoot ^ bytes32(mask);
        (bytes memory sig, bytes32 node) = _signPath(key, anyHash, keccak256(abi.encode(mask, anyHash)));
        // key.root only enters the digest, so the path still ends at the real tree's root.
        assertEq(node, treeRoot, "the path ends at the tree's root");
        assertEq(_candidateRoot(key.seed, key.root, anyHash, sig), treeRoot, "spec candidate root");
        _expect(_deploy(key.seed, key.root), anyHash, sig, INVALID_SIGNATURE, "a root one bit away");
    }

    function _nearMisses(uint256 from) private {
        for (uint256 bit = from; bit < from + 32; bit++) {
            _nearMiss(1 << bit, keccak256(abi.encode("near miss", bit)));
        }
    }

    /// The same construction with no bit flipped: the signature is accepted. A refusal below is the
    /// one changed bit, not a signature the verifier would reject for some other reason.
    function test_AcceptsTheExactRoot() public {
        bytes32 anyHash = keccak256("exact root");
        (bytes memory sig, bytes32 node) = _signPath(full, anyHash, keccak256(abi.encode(uint256(0), anyHash)));
        assertEq(node, full.root, "the path ends at the tree's root");
        _expect(_deploy(full.seed, full.root), anyHash, sig, MAGIC_VALUE, "the exact root");
    }

    // Each of the 256 bits in turn, 32 to a test so each stays inside the default gas limit.

    function test_ComparesBits0To31OfTheRoot() public {
        _nearMisses(0);
    }

    function test_ComparesBits32To63OfTheRoot() public {
        _nearMisses(32);
    }

    function test_ComparesBits64To95OfTheRoot() public {
        _nearMisses(64);
    }

    function test_ComparesBits96To127OfTheRoot() public {
        _nearMisses(96);
    }

    function test_ComparesBits128To159OfTheRoot() public {
        _nearMisses(128);
    }

    function test_ComparesBits160To191OfTheRoot() public {
        _nearMisses(160);
    }

    function test_ComparesBits192To223OfTheRoot() public {
        _nearMisses(192);
    }

    function test_ComparesBits224To255OfTheRoot() public {
        _nearMisses(224);
    }

    function testFuzz_ComparesEveryBitOfTheRoot(uint8 bit, bytes32 anyHash) public {
        _nearMiss(1 << bit, anyHash);
    }
}

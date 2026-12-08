// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {SlhDsaKeccakSigner} from "../src/SlhDsaKeccakSigner.sol";
import {MutationTestBase} from "./mutations/MutationTestBase.sol";

/// @dev Tests that dirty or reused scratch memory at and above the free memory pointer, extreme
/// WOTS+ messages, maximum-width ADRS fields, and trailing calldata bytes never corrupt hashes,
/// overflow into adjacent ADRS words, or clobber live memory.
contract ScratchAndBoundsTest is MutationTestBase {
    struct Vector {
        bytes32 publicSeed;
        bytes32 publicRoot;
        bytes data;
        bytes32 hash;
        bytes signature;
    }

    Vector[] private vectors;
    SlhDsaKeccakSignerHarness[] private harnesses;

    function setUp() public {
        _load("testdata/go_signer_vector.json");
        _load("testdata/rust_signer_vector.json");
    }

    function _load(string memory path) private {
        string memory fixture = vm.readFile(path);
        bytes32 publicSeed = vm.parseJsonBytes32(fixture, ".publicSeed");
        bytes32 publicRoot = vm.parseJsonBytes32(fixture, ".publicRoot");
        Vector storage vector = vectors.push();
        vector.publicSeed = publicSeed;
        vector.publicRoot = publicRoot;
        vector.data = vm.parseJsonBytes(fixture, ".data");
        vector.hash = vm.parseJsonBytes32(fixture, ".hash");
        vector.signature = vm.parseJsonBytes(fixture, ".signature");
        harnesses.push(new SlhDsaKeccakSignerHarness(publicSeed, publicRoot));
    }

    /// Pre-filling 4 KiB past the free memory pointer with 0xff leaves full verification, the free
    /// memory pointer, pre-existing live memory below the pointer, and subsequent allocations intact.
    function test_DirtyScratchSpaceDoesNotAffectVerification() public view {
        for (uint256 i = 0; i < vectors.length; i++) {
            Vector storage vector = vectors[i];
            SlhDsaKeccakSignerHarness harness = harnesses[i];

            (bool valid, bool freePointerUnchanged, bool canaryIntact, bool postAllocationOk) =
                harness.verifyWithDirtyScratch(vector.hash, vector.signature, type(uint256).max);
            assertTrue(valid, "valid signature with 0xff dirty scratch");
            assertTrue(freePointerUnchanged, "free memory pointer restored");
            assertTrue(canaryIntact, "live memory below free pointer intact");
            assertTrue(postAllocationOk, "post-call dynamic allocation intact");

            // Flip a bit in R, FORS, WOTS+, and the top XMSS sibling under the same 0xff scratch.
            uint256[4] memory positions = [0, FORS_START + 32, HYPERTREE_START, SIGNATURE_LENGTH - 1];
            for (uint256 j = 0; j < positions.length; j++) {
                bytes memory tampered = vector.signature;
                tampered[positions[j]] ^= 0x01;
                (valid, freePointerUnchanged, canaryIntact, postAllocationOk) =
                    harness.verifyWithDirtyScratch(vector.hash, tampered, type(uint256).max);
                assertFalse(valid, "tampered signature rejected with 0xff dirty scratch");
                assertTrue(freePointerUnchanged, "free pointer restored on rejection");
                assertTrue(canaryIntact, "canary intact on rejection");
                assertTrue(postAllocationOk, "post-call allocation intact on rejection");
            }
        }
    }

    /// Any 32-byte garbage pattern pre-filled across [mload(0x40), mload(0x40) + 0x1000) yields
    /// identical acceptance and rejection behavior without moving 0x40 or corrupting live memory.
    function testFuzz_DirtyScratchSpace(uint256 pattern) public view {
        Vector storage vector = vectors[1];
        SlhDsaKeccakSignerHarness harness = harnesses[1];

        (bool valid, bool freePointerUnchanged, bool canaryIntact, bool postAllocationOk) =
            harness.verifyWithDirtyScratch(vector.hash, vector.signature, pattern);
        assertTrue(valid, "valid signature accepted");
        assertTrue(freePointerUnchanged, "free pointer unchanged");
        assertTrue(canaryIntact, "canary intact");
        assertTrue(postAllocationOk, "post-call allocation intact");

        bytes memory tampered = vector.signature;
        tampered[HYPERTREE_START + 66 * 32] ^= 0x80;
        (valid, freePointerUnchanged, canaryIntact, postAllocationOk) =
            harness.verifyWithDirtyScratch(vector.hash, tampered, pattern);
        assertFalse(valid, "tampered signature rejected");
        assertTrue(freePointerUnchanged, "free pointer unchanged on rejection");
        assertTrue(canaryIntact, "canary intact on rejection");
        assertTrue(postAllocationOk, "post-call allocation intact on rejection");
    }

    /// Back-to-back calls inside a single EVM frame reuse the exact same scratch region without
    /// zeroing between calls: valid -> invalid -> wrong-hash -> WOTS+ (0x900 B) -> H_msg (0x81 B) ->
    /// FORS (0x300 B) -> climb (0x80 B) -> valid must exhibit zero cross-call bleed.
    function test_SequentialReusedScratchSpaceHasZeroCrossCallBleed() public view {
        Vector storage vector0 = vectors[0];
        Vector storage vector1 = vectors[1];
        SlhDsaKeccakSignerHarness harness = harnesses[0];

        bytes memory tampered0 = vector0.signature;
        tampered0[FORS_START + 32] ^= 0x01;

        bytes32 expectedDigestHigh1;
        bytes15 expectedDigestLow1;
        {
            bytes memory d = _hmsg(_get(vector1.signature, 0), vector1.publicSeed, vector1.publicRoot, vector1.hash);
            expectedDigestHigh1 = _get(d, 0);
            expectedDigestLow1 = bytes15(_get(d, 32));
        }

        SlhDsaKeccakSignerHarness.SequenceResult memory res = harness.verifySequenceReusingScratch(
            [vector0.hash, keccak256("wrong-hash"), vector1.publicSeed, vector1.publicRoot, vector1.hash],
            vector0.signature,
            tampered0,
            vector1.signature
        );

        assertTrue(res.firstValid, "first valid verification");
        assertFalse(res.secondInvalid, "second tampered verification");
        assertFalse(res.thirdWrongHash, "third wrong-hash verification");
        assertTrue(res.fourthValid, "fourth repeat verification after WOTS+ and H_msg tail bytes");
        assertEq(bytes32(res.digestHigh1), expectedDigestHigh1, "H_msg digestHigh after dirty WOTS+ scratch");
        assertEq(bytes15(bytes32(res.digestLow1)), expectedDigestLow1, "H_msg digestLow after dirty WOTS+ scratch");
        assertTrue(res.freePointerUnchanged, "free memory pointer unchanged across sequence");
    }

    /// Extreme WOTS+ messages under 0xff-poisoned scratch space: all-zero message (checksum = 960,
    /// 15 steps on every message chain), all-ones message (checksum = 0, testing checksum -= digit
    /// during chains 64..66 never underflows), and every single remaining-step count 0..15.
    function test_ExtremeWotsMessagesUnderDirtyScratchSpace() public view {
        SlhDsaKeccakSignerHarness harness = harnesses[0];
        bytes32 seed = keccak256("extreme-wots-seed");
        bytes memory values = _arbitraryWords(67, keccak256("extreme-wots-values"));
        uint256[3] memory loc = [uint256(7), uint256((1 << 56) - 1), uint256(0xff)];
        uint256 keyPairAddress = (loc[0] << 224) | (loc[1] << 128) | (loc[2] << 64);

        bytes32[2] memory extremes = [bytes32(0), bytes32(type(uint256).max)];
        for (uint256 i = 0; i < extremes.length; i++) {
            bytes32 expected = _wotsPublicKey(seed, loc, extremes[i], values, 0);
            bytes32 actual = harness.wotsWithDirtyScratch(seed, keyPairAddress, extremes[i], values, type(uint256).max);
            assertEq(actual, expected, "extreme WOTS+ message under dirty scratch");
        }

        // Every uniform nibble 0..15 exercises every 4-bit binary unrolling combination (0..15 steps).
        for (uint256 nibble = 0; nibble < 16; nibble++) {
            uint256 repeated = 0;
            for (uint256 j = 0; j < 64; j++) {
                repeated = (repeated << 4) | nibble;
            }
            bytes32 message = bytes32(repeated);
            bytes32 expected = _wotsPublicKey(seed, loc, message, values, 0);
            bytes32 actual = harness.wotsWithDirtyScratch(seed, keyPairAddress, message, values, type(uint256).max);
            assertEq(actual, expected, "uniform nibble WOTS+ under dirty scratch");
        }
    }

    /// Maximum-width ADRS fields across WOTS+, FORS, and Merkle climbs under 0xff dirty scratch:
    /// every upper ADRS word is saturated with 1-bits so any unintended carry out of word 3 (bit 32)
    /// or word 2 (bit 64) would immediately corrupt word 1 / tree / layer and diverge from the spec.
    function test_MaxAdrsFieldBoundariesNoCarryOverflow() public view {
        SlhDsaKeccakSignerHarness harness = harnesses[0];
        bytes32 seed = keccak256("max-adrs-seed");

        uint256 maxLayer = type(uint32).max;
        uint256 maxTree = type(uint96).max;
        uint256 maxKeyPair = type(uint32).max;

        // 1. WOTS+ with all 160 upper ADRS bits saturated and maximum chain stepping (message = 0).
        {
            bytes memory values = _arbitraryWords(67, keccak256("max-adrs-wots"));
            uint256 keyPairAddress = (maxLayer << 224) | (maxTree << 128) | (maxKeyPair << 64);
            bytes32 expected = _wotsPublicKey(seed, [maxLayer, maxTree, maxKeyPair], bytes32(0), values, 0);
            bytes32 actual = harness.wotsWithDirtyScratch(seed, keyPairAddress, bytes32(0), values, type(uint256).max);
            assertEq(actual, expected, "WOTS+ max ADRS fields");
        }

        // 2. FORS climb (height 14) at tree 21, max leaf 0x3fff (global index 360,447) with saturated upper ADRS.
        {
            bytes memory siblings = _arbitraryWords(14, keccak256("max-adrs-fors-climb"));
            bytes32 startNode = keccak256("fors-start-node");
            uint256 maxForsIndex = (21 << 14) | 0x3fff;
            uint256 nodeAddress = (maxLayer << 224) | (maxTree << 128) | (uint256(3) << 96) | (maxKeyPair << 64);
            bytes32 expected =
                _climbRoot(seed, [maxLayer, maxTree, uint256(3), maxKeyPair, 14], maxForsIndex, startNode, siblings, 0);
            bytes32 actual = harness.climbWithDirtyScratch(
                seed, [nodeAddress, maxForsIndex, 14], startNode, siblings, type(uint256).max
            );
            assertEq(actual, expected, "FORS climb max ADRS fields");
        }

        // 3. XMSS climb (height 8) at max leaf 0xff with saturated layer and tree fields.
        {
            bytes memory siblings = _arbitraryWords(8, keccak256("max-adrs-xmss-climb"));
            bytes32 startNode = keccak256("xmss-start-node");
            uint256 nodeAddress = (maxLayer << 224) | (maxTree << 128) | (uint256(2) << 96);
            bytes32 expected =
                _climbRoot(seed, [maxLayer, maxTree, uint256(2), uint256(0), 8], 0xff, startNode, siblings, 0);
            bytes32 actual =
                harness.climbWithDirtyScratch(seed, [nodeAddress, 0xff, 8], startNode, siblings, type(uint256).max);
            assertEq(actual, expected, "XMSS climb max ADRS fields");
        }

        // 4. Full _forsPublicKey at max tree & keyPair across extreme digests: all-ones (every leaf
        //    0x3fff, tree 21 hits 360,447), all-zeros (every leaf 0), and alternating bit patterns
        //    stressing tree 18's 4-bit/10-bit split across the 256-bit word boundary.
        {
            bytes memory forsSig = _arbitraryWords(22 * 15, keccak256("max-adrs-fors-sig"));
            bytes memory fullSig = bytes.concat(new bytes(32), forsSig);
            uint256 keyPairAddress = (maxTree << 128) | (maxKeyPair << 64);

            uint256[4] memory highs = [
                type(uint256).max,
                uint256(0),
                0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,
                0x5555555555555555555555555555555555555555555555555555555555555555
            ];
            uint256[4] memory lows = [
                type(uint256).max,
                uint256(0),
                0x5555555555555555555555555555555555555555555555555555555555555555,
                0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
            ];

            for (uint256 i = 0; i < 4; i++) {
                bytes memory digest = bytes.concat(bytes32(highs[i]), bytes15(bytes32(lows[i])));
                (uint256[] memory indices,,) = _indices(digest);
                bytes32 expected = _forsPublicKey(seed, maxTree, maxKeyPair, indices, fullSig);
                bytes32 actual =
                    harness.forsWithDirtyScratch(seed, [highs[i], lows[i], keyPairAddress], forsSig, type(uint256).max);
                assertEq(actual, expected, "FORS public key at extreme digest and max ADRS");
            }
        }
    }

    /// Fuzzes _forsPublicKey and _climb against the independent spec under random dirty scratch
    /// patterns, arbitrary 256-bit digests, and full-width ADRS fields.
    function testFuzz_ForsAndClimbUnderDirtyScratch(
        bytes32 seed,
        uint256 digestHigh,
        uint256 digestLow,
        uint96 tree,
        uint32 keyPair,
        uint256 dirtyPattern
    ) public view scratch {
        bytes memory forsSig = _arbitraryWords(22 * 15, seed);
        bytes32 expected;
        {
            bytes memory digest = bytes.concat(bytes32(digestHigh), bytes15(bytes32(digestLow)));
            (uint256[] memory indices,,) = _indices(digest);
            expected = _forsPublicKey(seed, tree, keyPair, indices, bytes.concat(new bytes(32), forsSig));
        }

        uint256 keyPairAddress = (uint256(tree) << 128) | (uint256(keyPair) << 64);
        bytes32 actual =
            harnesses[0].forsWithDirtyScratch(seed, [digestHigh, digestLow, keyPairAddress], forsSig, dirtyPattern);
        assertEq(actual, expected, "fuzzed FORS under dirty scratch");
    }

    /// Non-zero garbage bytes appended after the 29,792-byte signature in raw calldata never affect
    /// verification: the verifier reads strictly within [signature.offset, signature.offset + 29792).
    function test_NonZeroTrailingCalldataDoesNotAffectVerification() public view {
        for (uint256 i = 0; i < vectors.length; i++) {
            Vector storage vector = vectors[i];
            SlhDsaKeccakSignerHarness harness = harnesses[i];

            bytes memory encoded = abi.encodeWithSelector(HASH_FORM, vector.hash, vector.signature);
            bytes memory withTrailingGarbage = bytes.concat(
                encoded,
                hex"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            );
            (bool ok, bytes memory ret) = address(harness).staticcall(withTrailingGarbage);
            assertTrue(ok, "staticcall succeeded");
            assertEq(abi.decode(ret, (bytes4)), MAGIC_VALUE, "valid signature with trailing calldata");

            bytes memory encodedLegacy = abi.encodeWithSelector(LEGACY_MAGIC_VALUE, vector.data, vector.signature);
            (ok, ret) = address(harness)
                .staticcall(
                    bytes.concat(encodedLegacy, hex"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                );
            assertTrue(ok, "legacy staticcall succeeded");
            assertEq(abi.decode(ret, (bytes4)), LEGACY_MAGIC_VALUE, "valid legacy signature with trailing calldata");

            bytes memory tampered = vector.signature;
            tampered[SIGNATURE_LENGTH - 1] ^= 0x01;
            bytes memory encodedTampered = abi.encodeWithSelector(HASH_FORM, vector.hash, tampered);
            bytes memory tamperedWithTrailing =
                bytes.concat(encodedTampered, hex"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
            (ok, ret) = address(harness).staticcall(tamperedWithTrailing);
            assertTrue(ok, "staticcall on tampered succeeded");
            assertEq(abi.decode(ret, (bytes4)), INVALID_SIGNATURE, "tampered signature with trailing calldata");
        }
    }

    function _arbitraryWords(uint256 count, bytes32 salt) private pure returns (bytes memory out) {
        out = new bytes(count * 32);
        for (uint256 i = 0; i < count; i++) {
            _set(out, 32 * i, keccak256(abi.encode(salt, i)));
        }
    }
}

/// @dev Inherits SlhDsaKeccakSigner so tests can poison the caller's live scratch region at
/// [mload(0x40), mload(0x40) + 0x1000) in the same EVM frame before invoking the live internal
/// verification helpers.
contract SlhDsaKeccakSignerHarness is SlhDsaKeccakSigner {
    uint256 private constant DIRTY_SCRATCH_BYTES = 0x1000;

    constructor(bytes32 publicSeed_, bytes32 publicRoot_) SlhDsaKeccakSigner(publicSeed_, publicRoot_) {}

    function _poisonScratch(uint256 pattern) private pure {
        assembly ("memory-safe") {
            let start := mload(0x40)
            let end := add(start, DIRTY_SCRATCH_BYTES)
            // Keep solid 0xff for type(uint256).max tests, and mix cursor into fuzzed patterns so
            // adjacent 32-byte scratch slots hold distinct garbage words.
            let mix := iszero(eq(pattern, not(0)))
            for { let cursor := start } lt(cursor, end) { cursor := add(cursor, 0x20) } {
                let word := pattern
                if mix { word := xor(pattern, cursor) }
                mstore(cursor, word)
            }
        }
    }

    function verifyWithDirtyScratch(bytes32 hash, bytes calldata signature, uint256 pattern)
        external
        view
        returns (bool valid, bool freePointerUnchanged, bool canaryIntact, bool postAllocationOk)
    {
        // Allocate a canary object below the free memory pointer before poisoning scratch space.
        bytes memory canary = abi.encode(uint256(0x1122334455667788), hash, pattern);
        bytes32 canaryHash = keccak256(canary);

        uint256 freeBefore;
        assembly ("memory-safe") {
            freeBefore := mload(0x40)
        }

        _poisonScratch(pattern);
        valid = _isSignedByKey(hash, signature);

        uint256 freeAfter;
        assembly ("memory-safe") {
            freeAfter := mload(0x40)
        }
        freePointerUnchanged = (freeAfter == freeBefore);
        canaryIntact = (keccak256(canary) == canaryHash);

        // Allocate fresh dynamic memory after verification to confirm the allocator is healthy.
        bytes memory post = abi.encode(canaryHash, valid, freeAfter);
        postAllocationOk = (post.length == 96 && abi.decode(post, (bytes32)) == canaryHash);
    }

    struct SequenceResult {
        bool firstValid;
        bool secondInvalid;
        bool thirdWrongHash;
        bool fourthValid;
        uint256 digestHigh1;
        uint256 digestLow1;
        bool freePointerUnchanged;
    }

    function verifySequenceReusingScratch(
        bytes32[5] calldata params, // [hash0, wrongHash, seed1, root1, hash1]
        bytes calldata sig0,
        bytes calldata tampered0,
        bytes calldata sig1
    ) external view returns (SequenceResult memory res) {
        uint256 freeBefore;
        assembly ("memory-safe") {
            freeBefore := mload(0x40)
        }
        // Start with dirty scratch, then run multiple verifications and H_msg back-to-back without
        // zeroing memory so 0x900-byte WOTS+ tails sit directly under subsequent 0x81-byte H_msg
        // and 0x300-byte FORS scratch buffers.
        _poisonScratch(type(uint256).max);
        res.firstValid = _isSignedByKey(params[0], sig0);
        res.secondInvalid = _isSignedByKey(params[0], tampered0);
        res.thirdWrongHash = _isSignedByKey(params[1], sig0);
        (res.digestHigh1, res.digestLow1) = _messageDigest(params[2], params[3], params[4], sig1);
        res.fourthValid = _isSignedByKey(params[0], sig0);

        uint256 freeAfter;
        assembly ("memory-safe") {
            freeAfter := mload(0x40)
        }
        res.freePointerUnchanged = (freeAfter == freeBefore);
    }

    function wotsWithDirtyScratch(
        bytes32 seed,
        uint256 keyPairAddress,
        bytes32 message,
        bytes calldata values,
        uint256 pattern
    ) external pure returns (bytes32) {
        require(values.length == 67 * 32);
        uint256 offset;
        assembly ("memory-safe") {
            offset := values.offset
        }
        _poisonScratch(pattern);
        return _wotsPublicKey(seed, keyPairAddress, message, offset);
    }

    function forsWithDirtyScratch(
        bytes32 seed,
        uint256[3] calldata params, // [digestHigh, digestLow, keyPairAddress]
        bytes calldata forsSig,
        uint256 pattern
    )
        external
        pure
        returns (bytes32)
    {
        require(forsSig.length == 22 * 15 * 32);
        uint256 offset;
        assembly ("memory-safe") {
            offset := forsSig.offset
        }
        _poisonScratch(pattern);
        return _forsPublicKey(seed, params[0], params[1], params[2], offset);
    }

    function climbWithDirtyScratch(
        bytes32 seed,
        uint256[3] calldata params, // [nodeAddress, index, height]
        bytes32 node,
        bytes calldata siblings,
        uint256 pattern
    ) external pure returns (bytes32) {
        require(siblings.length == params[2] * 32);
        uint256 offset;
        assembly ("memory-safe") {
            offset := siblings.offset
        }
        _poisonScratch(pattern);
        return _climb(seed, params[0], params[1], node, offset, params[2]);
    }
}

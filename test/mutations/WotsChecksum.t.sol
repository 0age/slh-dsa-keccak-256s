// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

import {MutationTestBase} from "./MutationTestBase.sol";
import {SlhDsaKeccakSigner} from "../../src/SlhDsaKeccakSigner.sol";

/// @dev The WOTS+ step on the messages a verification never reaches. Inside isValidSignature a
/// WOTS+ message is a hash output: its 64 digits sum to about 480, so the checksum (960 minus that
/// sum) is around 480 and its first digit is 1 or 2. It is 3 only for a digit sum of 192 or less,
/// about 2^-53 per layer, so no end-to-end signature reaches a checksum of 768 or more, and a
/// verifier that capped the checksum at 767 would still verify every signature the suite makes.
/// This calls the verifier's own WOTS+ step directly, through a thin wrapper (below) that inherits
/// the verifier and exposes that step, now that the four helpers are `internal`, on messages of
/// every checksum, and checks it against the spec.
contract WotsChecksumTest is MutationTestBase {
    SlhDsaKeccakSignerWots private wots;

    function setUp() public {
        wots = new SlhDsaKeccakSignerWots();
    }

    /// 67 arbitrary chain values, from `salt`.
    function _values(bytes32 salt) private pure returns (bytes memory values) {
        values = new bytes(CHAINS_LENGTH);
        for (uint256 i = 0; i < 67; i++) {
            _set(values, 32 * i, keccak256(abi.encode(salt, i)));
        }
    }

    /// The wrapper and the spec give the same WOTS+ public key for `message` under the key pair at
    /// loc (layer, tree, key pair).
    function _same(bytes32 seed, uint256[3] memory loc, bytes32 message, bytes memory values) private view scratch {
        bytes32 expected = _wotsPublicKey(seed, loc, message, values, 0);
        uint256 keyPairAddress = (loc[0] << 224) | (loc[1] << 128) | (loc[2] << 64);
        assertEq(wots.wotsPublicKey(seed, keyPairAddress, message, values), expected, "wots public key");
    }

    function _same(bytes32 message) private view {
        _same(keccak256("seed"), [uint256(3), 0x123456789abcde, 0xa5], message, _values(message));
    }

    /// A message whose 64 digits sum to `sum`, as 15s from the front, then the remainder. The
    /// checksum is 960 - sum, so sum 0..960 is every checksum 960..0.
    function _messageWithDigitSum(uint256 sum) private pure returns (bytes32) {
        uint256 message = 0;
        for (uint256 i = 0; i < 64; i++) {
            uint256 digit = sum > 15 ? 15 : sum;
            sum -= digit;
            message = (message << 4) | digit;
        }
        return bytes32(message);
    }

    /// Every checksum from 0 to 960, so every value of each of its three digits and each carry
    /// between them, including the first digit at 3 (a checksum of 768 or more).
    function test_EveryChecksumValue() public view {
        for (uint256 sum = 0; sum <= 960; sum++) {
            _same(_messageWithDigitSum(sum));
        }
    }

    /// Checksums of 768 and more on their own: the first digit is 3, which only these reach.
    function test_ChecksumsWithAThreeInTheFirstDigit() public view {
        for (uint256 sum = 0; sum <= 192; sum++) {
            bytes32 message = _messageWithDigitSum(sum);
            // Confirm the checksum's first digit is 3, so the cap at 767 would change this message.
            assertEq((960 - sum) >> 8, 3, "first checksum digit is 3");
            _same(message);
        }
    }

    /// One digit at 15 and the rest at 0, and the reverse: each of the 64 digit positions alone.
    function test_EachDigitPositionAlone() public view {
        for (uint256 i = 0; i < 64; i++) {
            uint256 one = uint256(0xf) << (252 - 4 * i);
            _same(bytes32(one));
            _same(bytes32(~one));
        }
    }

    /// Any message, any seed, and an address with every field at any value its width allows.
    function testFuzz_AnyMessageAndAddress(bytes32 seed, uint32 layer, uint96 tree, uint32 keyPair, bytes32 message)
        public
        view
    {
        _same(seed, [uint256(layer), tree, keyPair], message, _values(message));
    }

    /// Messages biased towards the digits 0 and 15, which random words almost never give, so that
    /// the checksum reaches its extremes.
    function testFuzz_MessagesOfExtremeDigits(uint256 a, uint256 b, uint256 c) public view {
        _same(bytes32(a & b & c));
        _same(bytes32(a | b | c));
        uint256 mask = 0;
        for (uint256 i = 0; i < 64; i++) {
            if ((a >> i) & 1 == 1) mask |= uint256(0xf) << (4 * i);
        }
        _same(bytes32(mask));
    }
}

/// @dev The verifier's WOTS+ step on a message, an address and 67 chain values the caller chooses.
/// The four helpers are `internal`, so a contract that inherits the verifier reaches _wotsPublicKey
/// directly, with no copy of the source to keep in step.
contract SlhDsaKeccakSignerWots is SlhDsaKeccakSigner(0, 0) {
    function wotsPublicKey(bytes32 seed, uint256 keyPairAddress, bytes32 message, bytes calldata values)
        external
        pure
        returns (bytes32)
    {
        require(values.length == 67 * 32);
        uint256 offset;
        assembly ("memory-safe") {
            offset := values.offset
        }
        return _wotsPublicKey(seed, keyPairAddress, message, offset);
    }
}

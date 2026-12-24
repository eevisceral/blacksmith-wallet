// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SLHDSASHA2128sSimple} from "../src/SLHDSASHA2128sSimple.sol";
import {SLHDSASHA2128sOpt} from "../src/SLHDSASHA2128sOpt.sol";

/// @notice Single-check negative vector suite for SLHDSASHA2128sSimple and SLHDSASHA2128sOpt.
///         Each test isolates a single verification rule or signature component so omitted
///         length checks, mask errors, ADRS offsets, FORS/WOTS+/XMSS checks, or root checks
///         cannot hide behind unrelated failures.
contract SLHDSANegativeVectorsTest is Test {
    using stdJson for string;

    uint256 private constant SIG_LEN = 7856;
    uint256 private constant FORS_OFFSET = 16;
    uint256 private constant FORS_TREE_BYTES = 13 * 16; // 208B per FORS tree (1 leaf + 12 auth)
    uint256 private constant HT_OFFSET = 2928; // 16 + 14 * 208
    uint256 private constant HT_LAYER_BYTES = 44 * 16; // 704B per layer (35 WOTS+ + 9 XMSS auth)

    SLHDSASHA2128sSimple internal simple;
    SLHDSASHA2128sOpt internal opt;

    bytes32 internal validPk;
    bytes internal validMsg;
    bytes internal validSig;

    bytes32 internal maxMsgPk;
    bytes internal maxMsg;
    bytes internal maxMsgSig;

    function setUp() public {
        simple = new SLHDSASHA2128sSimple();
        opt = new SLHDSASHA2128sOpt();

        string memory vectorsJson = vm.readFile("../pq-protocol/vectors/verifier-vectors-v1.json");
        validPk = vectorsJson.readBytes32(".cases[0].pk");
        validMsg = vectorsJson.readBytes(".cases[0].message");
        validSig = vectorsJson.readBytes(".cases[0].signature");

        // cases[3] is the 514-byte MAX_MSG_LEN boundary vector
        maxMsgPk = vectorsJson.readBytes32(".cases[3].pk");
        maxMsg = vectorsJson.readBytes(".cases[3].message");
        maxMsgSig = vectorsJson.readBytes(".cases[3].signature");

        assertTrue(simple.verify(validPk, validMsg, validSig), "baseline simple");
        assertTrue(opt.verify(validPk, validMsg, validSig), "baseline opt");
        assertEq(maxMsg.length, 514, "expected 514B boundary vector");
        assertTrue(simple.verify(maxMsgPk, maxMsg, maxMsgSig), "baseline 514B simple");
        assertTrue(opt.verify(maxMsgPk, maxMsg, maxMsgSig), "baseline 514B opt");
    }

    function _assertBothReject(bytes32 pk, bytes memory message, bytes memory sig, string memory label) internal view {
        assertFalse(simple.verify(pk, message, sig), string.concat("Simple accepted: ", label));
        assertFalse(opt.verify(pk, message, sig), string.concat("Opt accepted: ", label));
    }

    function _flipSigByte(uint256 byteIndex, bytes1 mask) internal view returns (bytes memory mutated) {
        mutated = abi.encodePacked(validSig);
        mutated[byteIndex] = mutated[byteIndex] ^ mask;
    }

    /// @notice Single-check length tests: a valid 7856B prefix with 1 trailing byte isolates
    ///         the exact SIG_LEN equality check (would pass if a verifier only checked `< SIG_LEN`).
    function test_singleCheck_wrongSignatureLength() public view {
        bytes memory validPlusOneZero = abi.encodePacked(validSig, bytes1(0x00));
        assertEq(validPlusOneZero.length, SIG_LEN + 1);
        _assertBothReject(validPk, validMsg, validPlusOneZero, "valid sig + 1 trailing zero byte");

        bytes memory validPlusOneNonZero = abi.encodePacked(validSig, bytes1(0xff));
        _assertBothReject(validPk, validMsg, validPlusOneNonZero, "valid sig + 1 trailing 0xff byte");

        bytes memory truncatedByOne = new bytes(SIG_LEN - 1);
        for (uint256 i = 0; i < SIG_LEN - 1; i++) {
            truncatedByOne[i] = validSig[i];
        }
        _assertBothReject(validPk, validMsg, truncatedByOne, "valid sig truncated by 1 byte");

        _assertBothReject(validPk, validMsg, new bytes(0), "empty signature");
        _assertBothReject(validPk, validMsg, new bytes(16), "R-only signature");
        _assertBothReject(validPk, validMsg, new bytes(HT_OFFSET), "R+FORS-only signature");
    }

    /// @notice Corrupted R (first byte, middle byte, last byte of the 16-byte randomizer).
    function test_singleCheck_corruptedR() public view {
        _assertBothReject(validPk, validMsg, _flipSigByte(0, 0x01), "R byte 0 LSB");
        _assertBothReject(validPk, validMsg, _flipSigByte(0, 0x80), "R byte 0 MSB");
        _assertBothReject(validPk, validMsg, _flipSigByte(7, 0x10), "R byte 7");
        _assertBothReject(validPk, validMsg, _flipSigByte(15, 0x01), "R byte 15 LSB");
    }

    /// @notice Every FORS tree leaf secret (i = 0..13) independently corrupted.
    function test_singleCheck_corruptedForsLeavesAllTrees() public view {
        for (uint256 i = 0; i < 14; i++) {
            uint256 leafStart = FORS_OFFSET + i * FORS_TREE_BYTES;
            _assertBothReject(
                validPk,
                validMsg,
                _flipSigByte(leafStart, 0x01),
                string.concat("FORS leaf start tree ", vm.toString(i))
            );
            _assertBothReject(
                validPk,
                validMsg,
                _flipSigByte(leafStart + 15, 0x80),
                string.concat("FORS leaf end tree ", vm.toString(i))
            );
        }
    }

    /// @notice FORS authentication path nodes across levels j = 0..11 for first and last trees.
    function test_singleCheck_corruptedForsAuthPath() public view {
        uint256[2] memory trees = [uint256(0), uint256(13)];
        for (uint256 t = 0; t < 2; t++) {
            uint256 treeIdx = trees[t];
            for (uint256 j = 0; j < 12; j++) {
                uint256 authOffset = FORS_OFFSET + treeIdx * FORS_TREE_BYTES + (1 + j) * 16;
                _assertBothReject(
                    validPk,
                    validMsg,
                    _flipSigByte(authOffset, 0x01),
                    string.concat("FORS auth tree ", vm.toString(treeIdx), " level ", vm.toString(j))
                );
            }
        }
    }

    /// @notice WOTS+ message chains (i = 0..31) and checksum chains (i = 32..34) across hypertree layers.
    function test_singleCheck_corruptedWotsChainsAndChecksum() public view {
        // Test first, middle, and last message digits plus ALL 3 checksum chains on layer 0 and layer 6.
        uint256[2] memory layers = [uint256(0), uint256(6)];
        uint256[6] memory chains = [uint256(0), uint256(15), uint256(31), uint256(32), uint256(33), uint256(34)];

        for (uint256 l = 0; l < 2; l++) {
            uint256 layer = layers[l];
            for (uint256 c = 0; c < 6; c++) {
                uint256 chain = chains[c];
                uint256 wotsOff = HT_OFFSET + layer * HT_LAYER_BYTES + chain * 16;
                _assertBothReject(
                    validPk,
                    validMsg,
                    _flipSigByte(wotsOff, 0x01),
                    string.concat("WOTS+ layer ", vm.toString(layer), " chain ", vm.toString(chain))
                );
                _assertBothReject(
                    validPk,
                    validMsg,
                    _flipSigByte(wotsOff + 15, 0x80),
                    string.concat("WOTS+ end layer ", vm.toString(layer), " chain ", vm.toString(chain))
                );
            }
        }

        // Also touch every intermediate layer (1..5) WOTS+ chain 0 and checksum chain 34
        for (uint256 layer = 1; layer < 6; layer++) {
            uint256 w0 = HT_OFFSET + layer * HT_LAYER_BYTES;
            uint256 w34 = HT_OFFSET + layer * HT_LAYER_BYTES + 34 * 16;
            _assertBothReject(validPk, validMsg, _flipSigByte(w0, 0x01), string.concat("WOTS+ layer ", vm.toString(layer), " chain 0"));
            _assertBothReject(validPk, validMsg, _flipSigByte(w34, 0x01), string.concat("WOTS+ layer ", vm.toString(layer), " csum 34"));
        }
    }

    /// @notice Every hypertree layer (0..6) XMSS authentication path nodes (k = 0..8).
    function test_singleCheck_corruptedHypertreeAuthPath() public view {
        for (uint256 layer = 0; layer < 7; layer++) {
            for (uint256 k = 0; k < 9; k++) {
                uint256 authOff = HT_OFFSET + layer * HT_LAYER_BYTES + (35 + k) * 16;
                _assertBothReject(
                    validPk,
                    validMsg,
                    _flipSigByte(authOff, 0x01),
                    string.concat("XMSS layer ", vm.toString(layer), " height ", vm.toString(k))
                );
            }
        }
    }

    /// @notice Public key seed vs root isolation (upper 16B = pkSeed, lower 16B = pkRoot).
    function test_singleCheck_wrongPkSeedAndRoot() public view {
        // Flip bit in pkSeed (byte 0 and byte 15)
        bytes32 badSeedHigh = validPk ^ bytes32(uint256(1) << 255);
        bytes32 badSeedLow = validPk ^ bytes32(uint256(1) << 128);
        _assertBothReject(badSeedHigh, validMsg, validSig, "pkSeed bit 255");
        _assertBothReject(badSeedLow, validMsg, validSig, "pkSeed bit 128");

        // Flip bit in pkRoot (byte 16 and byte 31)
        bytes32 badRootHigh = validPk ^ bytes32(uint256(1) << 127);
        bytes32 badRootLow = validPk ^ bytes32(uint256(1));
        _assertBothReject(badRootHigh, validMsg, validSig, "pkRoot bit 127");
        _assertBothReject(badRootLow, validMsg, validSig, "pkRoot bit 0");

        // Swapped pkSeed and pkRoot
        bytes32 swapped = bytes32((uint256(validPk) << 128) | (uint256(validPk) >> 128));
        _assertBothReject(swapped, validMsg, validSig, "swapped pkSeed/pkRoot");

        // All-zero pk
        _assertBothReject(bytes32(0), validMsg, validSig, "zero pk");
    }

    /// @notice Wrong message & pure-external domain framing (0x00 || 0x00 || message).
    function test_singleCheck_wrongMessageAndDomain() public view {
        // Single-bit flips at start, middle, end
        bytes memory mStart = abi.encodePacked(validMsg);
        mStart[0] ^= 0x01;
        _assertBothReject(validPk, mStart, validSig, "msg start flip");

        bytes memory mMid = abi.encodePacked(validMsg);
        mMid[mMid.length / 2] ^= 0x40;
        _assertBothReject(validPk, mMid, validSig, "msg mid flip");

        bytes memory mEnd = abi.encodePacked(validMsg);
        mEnd[mEnd.length - 1] ^= 0x80;
        _assertBothReject(validPk, mEnd, validSig, "msg end flip");

        // Length / framing changes
        _assertBothReject(validPk, "", validSig, "empty message with non-empty sig");
        _assertBothReject(validPk, abi.encodePacked(validMsg, bytes1(0x00)), validSig, "msg + trailing 0x00");

        // Prepending pure-external prefix 0x0000 explicitly must not alias
        _assertBothReject(validPk, abi.encodePacked(hex"0000", validMsg), validSig, "double 0x0000 domain prefix");

        // 515B message (1 byte past MAX_MSG_LEN = 514)
        bytes memory oversize = abi.encodePacked(maxMsg, bytes1(0x00));
        assertEq(oversize.length, 515);
        // A mismatched signature alone also returns false. Bound the call so
        // this checks early length rejection before full verification starts.
        assertFalse(simple.verify{gas: 50_000}(maxMsgPk, oversize, maxMsgSig));
        assertFalse(opt.verify{gas: 50_000}(maxMsgPk, oversize, maxMsgSig));
    }
}

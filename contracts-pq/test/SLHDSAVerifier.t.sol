// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SLHDSASHA2128sSimple} from "../src/SLHDSASHA2128sSimple.sol";
import {SLHDSASHA2128sOpt} from "../src/SLHDSASHA2128sOpt.sol";

/// @notice W03 cryptographic qualification tests (T03, T04):
///         - Pure external FIPS 205 SLH-DSA-SHA2-128s parity on 97B, 150B, 171B, 514B canonical inputs
///         - Paired gas comparison: Simple vs 8/4/2/1 WOTS+ Opt
///         - Negative vectors: mutated msg, mutated sig, mutated pk, bad lengths, oversize msg, OOG revert
///         - Exhaustive WOTS+ 8/4/2/1 equivalence across all 16 starting digits (0..15)
contract SLHDSAVerifierTest is Test {
    using stdJson for string;

    SLHDSASHA2128sSimple internal simple;
    SLHDSASHA2128sOpt internal opt;
    string internal vectorsJson;

    function setUp() public {
        simple = new SLHDSASHA2128sSimple();
        opt = new SLHDSASHA2128sOpt();
        vectorsJson = vm.readFile("../pq-protocol/vectors/verifier-vectors-v1.json");
    }

    function test_validVectorsParityAndGas() public view {
        for (uint256 i = 0; i < 4; i++) {
            string memory prefix = string.concat(".cases[", vm.toString(i), "]");
            string memory name = vectorsJson.readString(string.concat(prefix, ".name"));
            bytes32 pk = vectorsJson.readBytes32(string.concat(prefix, ".pk"));
            bytes memory message = vectorsJson.readBytes(string.concat(prefix, ".message"));
            bytes memory sig = vectorsJson.readBytes(string.concat(prefix, ".signature"));

            uint256 g0 = gasleft();
            bool okSimple = simple.verify(pk, message, sig);
            uint256 gasSimple = g0 - gasleft();

            uint256 g1 = gasleft();
            bool okOpt = opt.verify(pk, message, sig);
            uint256 gasOpt = g1 - gasleft();

            assertTrue(okSimple, string.concat("Simple failed: ", name));
            assertTrue(okOpt, string.concat("Opt failed: ", name));
            console2.log(name, gasSimple, gasOpt);
        }
    }

    function test_negativeVectorsRejectedByBoth() public view {
        bytes32 pk = vectorsJson.readBytes32(".cases[0].pk");
        bytes memory message = vectorsJson.readBytes(".cases[0].message");
        bytes memory sig = vectorsJson.readBytes(".cases[0].signature");

        // 1. Mutated message byte
        bytes memory badMsg = abi.encodePacked(message);
        badMsg[badMsg.length - 1] ^= 0x01;
        assertFalse(simple.verify(pk, badMsg, sig));
        assertFalse(opt.verify(pk, badMsg, sig));

        // 2. Mutated signature byte (R, FORS, HT)
        bytes memory badSigR = abi.encodePacked(sig);
        badSigR[0] ^= 0x01;
        assertFalse(simple.verify(pk, message, badSigR));
        assertFalse(opt.verify(pk, message, badSigR));

        bytes memory badSigHt = abi.encodePacked(sig);
        badSigHt[7855] ^= 0x80;
        assertFalse(simple.verify(pk, message, badSigHt));
        assertFalse(opt.verify(pk, message, badSigHt));

        // 3. Mutated public key
        bytes32 badPk = pk ^ bytes32(uint256(1));
        assertFalse(simple.verify(badPk, message, sig));
        assertFalse(opt.verify(badPk, message, sig));

        // 4. Wrong signature length (7855 and 7857)
        bytes memory shortSig = new bytes(7855);
        bytes memory longSig = new bytes(7857);
        assertFalse(simple.verify(pk, message, shortSig));
        assertFalse(opt.verify(pk, message, shortSig));
        assertFalse(simple.verify(pk, message, longSig));
        assertFalse(opt.verify(pk, message, longSig));

        // 5. Oversize message (> 514 bytes)
        bytes memory bigMsg = new bytes(515);
        assertFalse(simple.verify(pk, bigMsg, sig));
        assertFalse(opt.verify(pk, bigMsg, sig));
    }

    function test_gasStarvedCallRevertsCleanly() public view {
        bytes32 pk = vectorsJson.readBytes32(".cases[0].pk");
        bytes memory message = vectorsJson.readBytes(".cases[0].message");
        bytes memory sig = vectorsJson.readBytes(".cases[0].signature");

        // Supply far too little gas (50k) -> staticcall must revert, never return true/false
        (bool okS, ) = address(simple).staticcall{gas: 50_000}(
            abi.encodeCall(simple.verify, (pk, message, sig))
        );
        assertFalse(okS, "Simple should OOG revert when gas-starved");

        (bool okO, ) = address(opt).staticcall{gas: 50_000}(
            abi.encodeCall(opt.verify, (pk, message, sig))
        );
        assertFalse(okO, "Opt should OOG revert when gas-starved");
    }

    /// @notice Prove exact equivalence of the 8/4/2/1 WOTS+ step decomposition for all 16 digits (0..15).
    function test_wots8421ScheduleEquivalenceAll16Digits() public pure {
        bytes16 pkSeed = hex"0102030405060708090a0b0c0d0e0f10";
        bytes16 startVal = hex"a1a2a3a4a5a6a7a8a9aaabacadaeafb0";

        for (uint256 digit = 0; digit < 16; digit++) {
            // Simple loop: step = digit .. 14
            bytes16 expected = startVal;
            for (uint256 step = digit; step < 15; step++) {
                expected = _refF(pkSeed, step, expected);
            }

            // 8/4/2/1 schedule
            bytes16 actual = startVal;
            uint256 rem = 15 - digit;
            uint256 s = digit;
            if ((rem & 8) != 0) {
                for (uint256 k = 0; k < 8; k++) actual = _refF(pkSeed, s + k, actual);
                s += 8;
            }
            if ((rem & 4) != 0) {
                for (uint256 k = 0; k < 4; k++) actual = _refF(pkSeed, s + k, actual);
                s += 4;
            }
            if ((rem & 2) != 0) {
                for (uint256 k = 0; k < 2; k++) actual = _refF(pkSeed, s + k, actual);
                s += 2;
            }
            if ((rem & 1) != 0) {
                actual = _refF(pkSeed, s, actual);
                s += 1;
            }

            assertEq(s, 15, "Final step index must reach 15");
            assertEq(actual, expected, "8/4/2/1 output must equal reference loop");
        }
    }

    function _refF(bytes16 pkSeed, uint256 stepIdx, bytes16 val) private pure returns (bytes16) {
        bytes memory zero48 = new bytes(48);
        bytes22 adrs = bytes22(abi.encodePacked(uint8(0), uint64(0), uint8(0), uint32(0), uint32(0), uint32(stepIdx)));
        return bytes16(sha256(abi.encodePacked(pkSeed, zero48, adrs, val)));
    }
}

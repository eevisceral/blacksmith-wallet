// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SLHDSASHA2128sSimple} from "../src/SLHDSASHA2128sSimple.sol";
import {SLHDSASHA2128sOpt} from "../src/SLHDSASHA2128sOpt.sol";

/// @notice Official NIST ACVP FIPS 205 SLH-DSA-SHA2-128s Known Answer Tests for both
///         on-chain Solidity verifiers (SLHDSASHA2128sSimple and SLHDSASHA2128sOpt).
contract NistAcvpKatTest is Test {
    using stdJson for string;

    SLHDSASHA2128sSimple internal simple;
    SLHDSASHA2128sOpt internal opt;
    string internal katJson;

    function setUp() public {
        simple = new SLHDSASHA2128sSimple();
        opt = new SLHDSASHA2128sOpt();
        katJson = vm.readFile("../pq-protocol/vectors/nist-fips205-slh-dsa-sha2-128s.json");
    }

    function test_nistAcvpKeypairVectorsValidAndTampered() public view {
        for (uint256 i = 0; i < 2; i++) {
            string memory prefix = string.concat(".solidityEmptyContext[", vm.toString(i), "]");
            string memory name = katJson.readString(string.concat(prefix, ".name"));
            bytes32 pk = katJson.readBytes32(string.concat(prefix, ".pk"));
            bytes memory message = katJson.readBytes(string.concat(prefix, ".message"));
            bytes memory sig = katJson.readBytes(string.concat(prefix, ".signature"));

            assertTrue(simple.verify(pk, message, sig), string.concat("Simple valid failed: ", name));
            assertTrue(opt.verify(pk, message, sig), string.concat("Opt valid failed: ", name));

            // Tampered message
            bytes memory badMsg = abi.encodePacked(message);
            badMsg[0] ^= 0x01;
            assertFalse(simple.verify(pk, badMsg, sig), "Simple accepted tampered msg");
            assertFalse(opt.verify(pk, badMsg, sig), "Opt accepted tampered msg");

            // Tampered signature (R byte & HT byte)
            bytes memory badSigR = abi.encodePacked(sig);
            badSigR[0] ^= 0x01;
            assertFalse(simple.verify(pk, message, badSigR), "Simple accepted tampered R");
            assertFalse(opt.verify(pk, message, badSigR), "Opt accepted tampered R");

            bytes memory badSigHt = abi.encodePacked(sig);
            badSigHt[7855] ^= 0x80;
            assertFalse(simple.verify(pk, message, badSigHt), "Simple accepted tampered HT");
            assertFalse(opt.verify(pk, message, badSigHt), "Opt accepted tampered HT");

            // Tampered public key
            bytes32 badPk = pk ^ bytes32(uint256(1));
            assertFalse(simple.verify(badPk, message, sig), "Simple accepted tampered pk");
            assertFalse(opt.verify(badPk, message, sig), "Opt accepted tampered pk");
        }
    }

    /// @notice Official NIST ACVP sigGen tcId=159 (empty-context 1143B message) exceeds
    ///         MAX_MSG_LEN = 514 and must return false cleanly without reverting.
    ///         Official NIST ACVP sigVer tcId=260 (7857B signature, 249B message) must also return false.
    function test_nistAcvpInvalidAndBoundaryVectorsRejected() public view {
        // sigGen[0] is tgId=19 tcId=159 (ctx="", msgLen=1143 > 514)
        bytes32 pk159 = katJson.readBytes32(".sigGen[0].pk");
        bytes memory msg159 = katJson.readBytes(".sigGen[0].message");
        bytes memory sig159 = katJson.readBytes(".sigGen[0].signature");
        assertGt(msg159.length, 514);
        assertFalse(simple.verify(pk159, msg159, sig159), "Simple must reject msg > 514B");
        assertFalse(opt.verify(pk159, msg159, sig159), "Opt must reject msg > 514B");

        // sigVer[3] is tgId=19 tcId=260 (msgLen=249 <= 514, sigLen=7857 != 7856, testPassed=false)
        bytes32 pk260 = katJson.readBytes32(".sigVer[3].pk");
        bytes memory msg260 = katJson.readBytes(".sigVer[3].message");
        bytes memory sig260 = katJson.readBytes(".sigVer[3].signature");
        assertEq(sig260.length, 7857);
        assertFalse(simple.verify(pk260, msg260, sig260), "Simple must reject 7857B ACVP sig");
        assertFalse(opt.verify(pk260, msg260, sig260), "Opt must reject 7857B ACVP sig");
    }
}

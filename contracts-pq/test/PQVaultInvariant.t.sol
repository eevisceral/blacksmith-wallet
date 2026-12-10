// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {ISLHDSAVerifier} from "../src/ISLHDSAVerifier.sol";
import {PQVault} from "../src/PQVault.sol";

/// @notice Deterministic lightweight mock verifier for high-iteration stateful invariant fuzzing.
///         Accepts a signature iff sig == abi.encodePacked(keccak256(abi.encodePacked(pk, message))).
contract MockPQVerifier is ISLHDSAVerifier {
    function verify(bytes32 pk, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        if (signature.length != 32) return false;
        return bytes32(signature) == keccak256(abi.encodePacked(pk, message));
    }

    function sign(bytes32 pk, bytes memory message) external pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(pk, message)));
    }
}

/// @notice Stateful handler driving all PQVault operations + time warps for Foundry invariant testing.
contract PQVaultHandler is Test {
    bytes8 internal constant MAGIC_OP = "BKVLT001";
    bytes8 internal constant MAGIC_PK = "BKVPK001";

    PQVault public immutable vault;
    MockPQVerifier public immutable verifier;
    bytes32 public immutable profileId;

    uint256 public ghostDeposited;
    uint256 public ghostPaid;
    uint64 public ghostLastEpoch;
    uint64 public ghostLastOrdinarySeq;
    uint64 public ghostLastControlSeq;
    uint64 public ghostLastRecoverySeq;
    uint256 public keyNonce = 100;

    constructor(PQVault vault_, MockPQVerifier verifier_, bytes32 profileId_, uint256 initialDeposit) {
        vault = vault_;
        verifier = verifier_;
        profileId = profileId_;
        ghostDeposited = initialDeposit;
    }

    function _recordMonotonic() internal {
        uint64 e = vault.epoch();
        uint64 o = vault.ordinarySeq();
        uint64 c = vault.controlSeq();
        uint64 r = vault.recoverySeq();
        assertGe(e, ghostLastEpoch, "epoch regressed");
        assertGe(o, ghostLastOrdinarySeq, "ordinarySeq regressed");
        assertGe(c, ghostLastControlSeq, "controlSeq regressed");
        assertGe(r, ghostLastRecoverySeq, "recoverySeq regressed");
        ghostLastEpoch = e;
        ghostLastOrdinarySeq = o;
        ghostLastControlSeq = c;
        ghostLastRecoverySeq = r;
    }

    function _freshKey() internal returns (bytes32) {
        keyNonce++;
        return keccak256(abi.encodePacked("FRESH_KEY", keyNonce));
    }

    function _header(
        uint8 opKind,
        uint64 keyEpoch,
        uint64 seq,
        uint48 validFrom,
        uint48 validUntil
    ) internal view returns (bytes memory) {
        return abi.encodePacked(
            MAGIC_OP,
            opKind,
            uint64(block.chainid),
            address(vault),
            profileId,
            keyEpoch,
            seq,
            validFrom,
            validUntil
        );
    }

    function deposit(uint96 amtRaw) external {
        uint256 amt = bound(uint256(amtRaw), 1, 5 ether);
        vm.deal(address(this), amt);
        (bool ok, ) = address(vault).call{value: amt}("");
        if (ok) {
            ghostDeposited += amt;
        }
        _recordMonotonic();
    }

    function warpForward(uint32 deltaRaw) external {
        uint256 delta = bound(uint256(deltaRaw), 1, 4 days);
        vm.warp(block.timestamp + delta);
    }

    function doPay(uint96 amtRaw, uint16 recipSeed) external {
        if (vault.pendingRecovery().active) return;
        uint256 bal = address(vault).balance;
        if (bal == 0) return;
        uint256 amt = bound(uint256(amtRaw), 1, bal);
        address recip = address(uint160(0x10000 + uint256(recipSeed)));
        if (recip == address(0) || recip == address(vault)) return;

        uint48 nowTs = uint48(block.timestamp);
        bytes memory op = abi.encodePacked(
            _header(1, vault.epoch(), vault.ordinarySeq(), nowTs, nowTs + 900),
            uint8(1),
            recip,
            amt
        );
        bytes memory sig = verifier.sign(vault.dailyPk(), op);
        vault.pay(op, sig);
        ghostPaid += amt;
        _recordMonotonic();
    }

    function doVoid() external {
        if (vault.pendingRecovery().active) return;
        uint48 nowTs = uint48(block.timestamp);
        bytes memory op = _header(2, vault.epoch(), vault.ordinarySeq(), nowTs, nowTs + 900);
        bytes memory sig = verifier.sign(vault.dailyPk(), op);
        vault.voidOp(op, sig);
        _recordMonotonic();
    }

    function doRotate(uint8 maskRaw) external {
        if (vault.pendingRecovery().active) return;
        uint8 mask = uint8(bound(maskRaw, 1, 3));
        bytes32 curDaily = vault.dailyPk();
        bytes32 curRec = vault.recoveryPk();
        bytes32 newDaily = (mask & 1) != 0 ? _freshKey() : curDaily;
        bytes32 newRec = (mask & 2) != 0 ? _freshKey() : curRec;

        uint48 nowTs = uint48(block.timestamp);
        bytes memory op = abi.encodePacked(
            _header(3, vault.epoch(), vault.controlSeq(), nowTs, nowTs + 1 days),
            mask,
            newDaily,
            newRec
        );
        bytes memory dSig = verifier.sign(curDaily, op);
        bytes memory rSig = verifier.sign(curRec, op);
        uint256 nProofs = (mask == 3) ? 2 : 1;
        bytes[] memory proofs = new bytes[](nProofs);
        uint256 idx = 0;
        if ((mask & 1) != 0) {
            proofs[idx++] = verifier.sign(newDaily, abi.encodePacked(MAGIC_PK, uint8(1), op));
        }
        if ((mask & 2) != 0) {
            proofs[idx] = verifier.sign(newRec, abi.encodePacked(MAGIC_PK, uint8(2), op));
        }
        vault.rotate(op, dSig, rSig, proofs);
        _recordMonotonic();
    }

    function doStartRecovery() external {
        if (vault.pendingRecovery().active) return;
        bytes32 newDaily = _freshKey();
        bytes32 newRec = _freshKey();
        uint48 nowTs = uint48(block.timestamp);
        bytes memory op = abi.encodePacked(
            _header(4, vault.epoch(), vault.recoverySeq(), nowTs, nowTs + 1 days),
            newDaily,
            newRec
        );
        bytes memory rSig = verifier.sign(vault.recoveryPk(), op);
        bytes memory dProof = verifier.sign(newDaily, abi.encodePacked(MAGIC_PK, uint8(1), op));
        bytes memory rProof = verifier.sign(newRec, abi.encodePacked(MAGIC_PK, uint8(2), op));
        vault.startRecovery(op, rSig, dProof, rProof);
        _recordMonotonic();
    }

    function doCancelRecovery() external {
        PQVault.PendingRecovery memory p = vault.pendingRecovery();
        if (!p.active || block.timestamp >= p.expiresAt) return;
        uint48 nowTs = uint48(block.timestamp);
        bytes memory op = abi.encodePacked(
            _header(5, vault.epoch(), p.startSeq, nowTs, nowTs + 1 days),
            p.pendingId
        );
        bytes memory rSig = verifier.sign(vault.recoveryPk(), op);
        vault.cancelRecovery(op, rSig);
        _recordMonotonic();
    }

    function doFinalizeRecovery() external {
        PQVault.PendingRecovery memory p = vault.pendingRecovery();
        if (!p.active) return;
        if (block.timestamp < p.eligibleAt || block.timestamp >= p.expiresAt) return;
        vault.finalizeRecovery(p.pendingId);
        _recordMonotonic();
    }

    function doExpireRecovery() external {
        PQVault.PendingRecovery memory p = vault.pendingRecovery();
        if (!p.active || block.timestamp < p.expiresAt) return;
        vault.expireRecovery(p.pendingId);
        _recordMonotonic();
    }
}

/// @notice Stateful invariant and stateless fuzz test suite for PQVault core security properties.
contract PQVaultInvariantTest is StdInvariant, Test {
    bytes32 internal constant PROFILE_ID =
        0x56636da62bc56c219e33f2440e3a222dd2aa05b114415cb6cea06ea53b67c952;

    MockPQVerifier internal verifier;
    PQVault internal vault;
    PQVaultHandler internal handler;

    function setUp() public {
        vm.chainId(1);
        vm.warp(1_760_000_000);
        verifier = new MockPQVerifier();
        vault = new PQVault(
            verifier,
            PROFILE_ID,
            keccak256("INIT_DAILY"),
            keccak256("INIT_RECOVERY")
        );
        vm.deal(address(vault), 10 ether);
        handler = new PQVaultHandler(vault, verifier, PROFILE_ID, 10 ether);
        targetContract(address(handler));
    }

    function invariant_keysAlwaysNonZeroAndDistinct() public view {
        bytes32 d = vault.dailyPk();
        bytes32 r = vault.recoveryPk();
        assertTrue(d != bytes32(0), "dailyPk became zero");
        assertTrue(r != bytes32(0), "recoveryPk became zero");
        assertTrue(d != r, "dailyPk == recoveryPk");
    }

    function invariant_balanceConservation() public view {
        assertEq(
            address(vault).balance + handler.ghostPaid(),
            handler.ghostDeposited(),
            "ETH balance conservation violated"
        );
    }

    function invariant_pendingRecoveryConsistency() public view {
        PQVault.PendingRecovery memory p = vault.pendingRecovery();
        if (p.active) {
            assertTrue(p.pendingId != bytes32(0), "active pendingId is zero");
            assertTrue(p.pendingDailyPk != bytes32(0), "pendingDailyPk is zero");
            assertTrue(p.pendingRecoveryPk != bytes32(0), "pendingRecoveryPk is zero");
            assertTrue(p.pendingDailyPk != p.pendingRecoveryPk, "pending keys collide");
            assertTrue(p.pendingDailyPk != vault.dailyPk(), "pendingDaily reuses current daily");
            assertTrue(p.pendingDailyPk != vault.recoveryPk(), "pendingDaily reuses current recovery");
            assertTrue(p.pendingRecoveryPk != vault.dailyPk(), "pendingRecovery reuses current daily");
            assertTrue(p.pendingRecoveryPk != vault.recoveryPk(), "pendingRecovery reuses current recovery");
            assertEq(p.eligibleAt, p.startTime + 48 hours, "eligibleAt != start + 48h");
            assertEq(p.expiresAt, p.eligibleAt + 7 days, "expiresAt != start + 48h + 7d");
        } else {
            assertEq(p.pendingId, bytes32(0));
            assertEq(p.pendingDailyPk, bytes32(0));
            assertEq(p.pendingRecoveryPk, bytes32(0));
            assertEq(p.eligibleAt, 0);
            assertEq(p.expiresAt, 0);
        }
    }

    function testFuzz_recoveryWindowExactBoundaries(uint32 offsetSec) public {
        uint256 startTs = block.timestamp;
        bytes32 nd = keccak256("FUZZ_NEW_DAILY");
        bytes32 nr = keccak256("FUZZ_NEW_RECOVERY");
        bytes memory op = abi.encodePacked(
            bytes8("BKVLT001"),
            uint8(4),
            uint64(1),
            address(vault),
            PROFILE_ID,
            uint64(0),
            uint64(0),
            uint48(startTs),
            uint48(startTs + 1 days),
            nd,
            nr
        );
        vault.startRecovery(
            op,
            verifier.sign(vault.recoveryPk(), op),
            verifier.sign(nd, abi.encodePacked(bytes8("BKVPK001"), uint8(1), op)),
            verifier.sign(nr, abi.encodePacked(bytes8("BKVPK001"), uint8(2), op))
        );
        bytes32 pid = vault.pendingRecovery().pendingId;

        uint256 delay = 48 hours;
        uint256 expiry = 48 hours + 7 days;
        uint256 delta = bound(uint256(offsetSec), 0, expiry + 2 days);
        vm.warp(startTs + delta);

        if (delta < delay) {
            vm.expectRevert(PQVault.RecoveryNotEligible.selector);
            vault.finalizeRecovery(pid);
            vm.expectRevert(PQVault.RecoveryNotExpired.selector);
            vault.expireRecovery(pid);
        } else if (delta < expiry) {
            vm.expectRevert(PQVault.RecoveryNotExpired.selector);
            vault.expireRecovery(pid);
            vault.finalizeRecovery(pid);
            assertEq(vault.dailyPk(), nd);
            assertEq(vault.recoveryPk(), nr);
            assertFalse(vault.pendingRecovery().active);
        } else {
            vm.expectRevert(PQVault.RecoveryExpiredError.selector);
            vault.finalizeRecovery(pid);
            vault.expireRecovery(pid);
            assertFalse(vault.pendingRecovery().active);
            assertEq(vault.epoch(), 2);
        }
    }

    function testFuzz_payRejectsArbitraryMalformedInputs(bytes calldata rawOp, bytes calldata rawSig) public {
        vm.assume(rawOp.length != 150);
        vm.expectRevert();
        vault.pay(rawOp, rawSig);
    }
}

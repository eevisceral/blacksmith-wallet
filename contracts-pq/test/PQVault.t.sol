// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SLHDSASHA2128sOpt} from "../src/SLHDSASHA2128sOpt.sol";
import {PQVault} from "../src/PQVault.sol";
import {PQVaultFactory} from "../src/PQVaultFactory.sol";

contract RevertingReceiver {
    receive() external payable {
        revert("nope");
    }
}

contract GasBurningReceiver {
    uint256 public counter;
    receive() external payable {
        while (true) {
            counter++;
        }
    }
}

contract ReturnBombReceiver {
    receive() external payable {
        assembly {
            revert(0, 0x100000)
        }
    }
}

contract ReentrantReceiver {
    PQVault public target;
    bytes public op;
    bytes public sig;

    function configure(PQVault target_, bytes memory op_, bytes memory sig_) external {
        target = target_;
        op = op_;
        sig = sig_;
    }

    receive() external payable {
        target.pay(op, sig);
    }
}

/// @notice W04 comprehensive PQVault tests with real FIPS 205 SLH-DSA-SHA2-128s signatures:
///         - PAY (single + 8-leg batch), VOID, ROTATE (4-sig), START_RECOVERY (3-sig),
///           CANCEL_RECOVERY (recovery-only), FINALIZE_RECOVERY (48h..48h+7d), EXPIRE_RECOVERY (>=48h+7d)
///         - Atomic rollback on reverting / gas-burning / return-bombing / reentrant receivers
///         - Replay, wrong epoch/seq/chainId/vault/profileId, window boundaries, non-payable, unknown selector
///         - EIP-7623 calldata floor + EIP-7825 / engineering gas ceilings
contract PQVaultTest is Test {
    using stdJson for string;

    uint256 internal constant BUDGET_ORDINARY = 5_000_000;
    uint256 internal constant BUDGET_HEAVY = 10_000_000;

    SLHDSASHA2128sOpt internal verifier;
    PQVaultFactory internal factory;
    PQVault internal vault;
    string internal fx;

    bytes32 internal profileId;
    bytes32 internal daily1;
    bytes32 internal recovery1;
    bytes32 internal daily2;
    bytes32 internal recovery2;
    uint256 internal baseTime;
    uint256 internal finalizeTime;
    address internal hostile;

    function setUp() public {
        vm.chainId(1);
        fx = vm.readFile("../pq-protocol/vectors/vault-signed-v1.json");
        profileId = fx.readBytes32(".profileId");
        daily1 = fx.readBytes32(".keys.daily1");
        recovery1 = fx.readBytes32(".keys.recovery1");
        daily2 = fx.readBytes32(".keys.daily2");
        recovery2 = fx.readBytes32(".keys.recovery2");
        baseTime = fx.readUint(".baseTime");
        finalizeTime = fx.readUint(".finalizeTime");
        hostile = fx.readAddress(".hostileReceiver");

        verifier = new SLHDSASHA2128sOpt{salt: bytes32(0)}();
        factory = new PQVaultFactory{salt: bytes32(0)}(verifier, profileId);
        address deployed = factory.createVault(daily1, recovery1, bytes32(0));
        vault = PQVault(payable(deployed));

        assertEq(address(verifier), fx.readAddress(".verifierAddr"), "verifier CREATE2 mismatch");
        assertEq(address(factory), fx.readAddress(".factoryAddr"), "factory CREATE2 mismatch");
        assertEq(address(vault), fx.readAddress(".vaultAddr"), "vault CREATE2 mismatch");

        vm.deal(address(vault), 20 ether);
        vm.warp(baseTime);
    }

    function test_receiveEmitsEventAndAcceptsEth() public {
        address alice = address(0xa11ce);
        vm.deal(alice, 2 ether);
        vm.expectEmit(true, false, false, true, address(vault));
        emit PQVault.Received(alice, 1 ether);
        vm.prank(alice);
        (bool ok, ) = address(vault).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(vault).balance, 21 ether);
    }

    function test_paySingleAndGasBound() public {
        bytes memory op = fx.readBytes(".paySingle.op");
        bytes memory sig = fx.readBytes(".paySingle.sig");
        address recipient = address(0xb001);
        uint256 beforeBal = recipient.balance;

        uint256 g0 = gasleft();
        vault.pay(op, sig);
        uint256 used = g0 - gasleft();
        uint256 floor = _eip7623Floor(abi.encodeCall(vault.pay, (op, sig)));
        console2.log("paySingle execGas / eip7623Floor:", used, floor);

        assertLt(used, BUDGET_ORDINARY);
        assertLt(floor, BUDGET_ORDINARY);
        assertEq(recipient.balance, beforeBal + 1 ether);
        assertEq(vault.ordinarySeq(), 1);

        // Replay must fail (sequence already consumed)
        vm.expectRevert(PQVault.InvalidOperation.selector);
        vault.pay(op, sig);
    }

    function test_payMax8LegBatchAndGasBound() public {
        bytes memory op = fx.readBytes(".payBatch.op");
        bytes memory sig = fx.readBytes(".payBatch.sig");

        uint256 g0 = gasleft();
        vault.pay(op, sig);
        uint256 used = g0 - gasleft();
        uint256 floor = _eip7623Floor(abi.encodeCall(vault.pay, (op, sig)));
        console2.log("payBatch8 execGas / eip7623Floor:", used, floor);

        assertLt(used, BUDGET_ORDINARY);
        assertLt(floor, BUDGET_ORDINARY);
        assertEq(address(0xb001).balance, 0.1 ether);
        assertEq(address(0xb008).balance, 0.8 ether);
        assertEq(vault.ordinarySeq(), 1);
    }

    function test_voidConsumesOrdinarySeqAndBlocksPendingPay() public {
        bytes memory voidOp = fx.readBytes(".voidOp.op");
        bytes memory voidSig = fx.readBytes(".voidOp.sig");

        uint256 g0 = gasleft();
        vault.voidOp(voidOp, voidSig);
        uint256 used = g0 - gasleft();
        console2.log("voidOp execGas:", used);

        assertLt(used, BUDGET_ORDINARY);
        assertEq(vault.ordinarySeq(), 1);

        // Pending PAY at seq 0 is now permanently invalidated
        vm.expectRevert(PQVault.InvalidOperation.selector);
        vault.pay(fx.readBytes(".paySingle.op"), fx.readBytes(".paySingle.sig"));
    }

    function test_rotateBoth4SigsAndGasBound() public {
        bytes memory op = fx.readBytes(".rotateBoth.op");
        bytes memory dSig = fx.readBytes(".rotateBoth.dailySig");
        bytes memory rSig = fx.readBytes(".rotateBoth.recoverySig");
        bytes[] memory poss = new bytes[](2);
        poss[0] = fx.readBytes(".rotateBoth.possDaily");
        poss[1] = fx.readBytes(".rotateBoth.possRecovery");

        uint256 g0 = gasleft();
        vault.rotate(op, dSig, rSig, poss);
        uint256 used = g0 - gasleft();
        uint256 floor = _eip7623Floor(abi.encodeCall(vault.rotate, (op, dSig, rSig, poss)));
        console2.log("rotateBoth4Sig execGas / eip7623Floor:", used, floor);

        assertLt(used, BUDGET_HEAVY);
        assertLt(floor, BUDGET_HEAVY);
        assertEq(vault.dailyPk(), daily2);
        assertEq(vault.recoveryPk(), recovery2);
        assertEq(vault.epoch(), 1);
        assertEq(vault.controlSeq(), 1);

        // Old epoch 0 PAY is rejected
        vm.expectRevert(PQVault.InvalidOperation.selector);
        vault.pay(fx.readBytes(".paySingle.op"), fx.readBytes(".paySingle.sig"));
    }

    function test_recoveryLifecycleFinalizeAndPostRecoverySpend() public {
        bytes memory startOp = fx.readBytes(".startRecovery.op");
        bytes32 expectedPid = fx.readBytes32(".startRecovery.pendingId");
        bytes memory rSig = fx.readBytes(".startRecovery.recoverySig");
        bytes memory pDaily = fx.readBytes(".startRecovery.possDaily");
        bytes memory pRec = fx.readBytes(".startRecovery.possRecovery");

        uint256 g0 = gasleft();
        vault.startRecovery(startOp, rSig, pDaily, pRec);
        uint256 used = g0 - gasleft();
        uint256 floor = _eip7623Floor(abi.encodeCall(vault.startRecovery, (startOp, rSig, pDaily, pRec)));
        console2.log("startRecovery3Sig execGas / eip7623Floor:", used, floor);
        assertLt(used, BUDGET_HEAVY);
        assertLt(floor, BUDGET_HEAVY);

        PQVault.PendingRecovery memory p = vault.pendingRecovery();
        assertTrue(p.active);
        assertEq(p.pendingId, expectedPid, "pendingId cross-impl mismatch with pq-protocol");
        assertEq(p.eligibleAt, uint64(baseTime + 48 hours));
        assertEq(p.expiresAt, uint64(baseTime + 48 hours + 7 days));
        assertEq(vault.epoch(), 1);
        assertEq(vault.recoverySeq(), 1);

        // Spending & VOID & ROTATE are frozen while recovery is active
        vm.expectRevert(PQVault.RecoveryPending.selector);
        vault.pay(fx.readBytes(".paySingle.op"), fx.readBytes(".paySingle.sig"));
        vm.expectRevert(PQVault.RecoveryPending.selector);
        vault.voidOp(fx.readBytes(".voidOp.op"), fx.readBytes(".voidOp.sig"));

        vm.expectRevert(PQVault.RecoveryPending.selector);
        vault.rotate("", "", "", new bytes[](0));

        // Daily key CANNOT cancel recovery (no veto!)
        vm.expectRevert(PQVault.InvalidSignature.selector);
        vault.cancelRecovery(fx.readBytes(".cancelRecovery.op"), fx.readBytes(".cancelRecovery.dailySig"));

        // Finalize reverts 1 second before 48h eligibility
        vm.warp(baseTime + 48 hours - 1);
        vm.expectRevert(PQVault.RecoveryNotEligible.selector);
        vault.finalizeRecovery(expectedPid);

        // Anyone (independent outer payer) can finalize at exactly start + 48h
        vm.warp(finalizeTime);
        vm.prank(address(0x9999));
        vault.finalizeRecovery(expectedPid);

        assertEq(vault.dailyPk(), daily2);
        assertEq(vault.recoveryPk(), recovery2);
        assertEq(vault.epoch(), 2);
        assertFalse(vault.pendingRecovery().active);

        // New daily key executes PAY at epoch 2
        vault.pay(fx.readBytes(".payAfterRecovery.op"), fx.readBytes(".payAfterRecovery.sig"));
        assertEq(address(0xb002).balance, 2 ether);
        assertEq(vault.ordinarySeq(), 1);
    }

    function test_recoveryCancelByRecoveryKey() public {
        vault.startRecovery(
            fx.readBytes(".startRecovery.op"),
            fx.readBytes(".startRecovery.recoverySig"),
            fx.readBytes(".startRecovery.possDaily"),
            fx.readBytes(".startRecovery.possRecovery")
        );

        bytes memory cancelOp = fx.readBytes(".cancelRecovery.op");
        bytes memory cancelSig = fx.readBytes(".cancelRecovery.recoverySig");

        uint256 g0 = gasleft();
        vault.cancelRecovery(cancelOp, cancelSig);
        uint256 used = g0 - gasleft();
        console2.log("cancelRecovery execGas:", used);
        assertLt(used, BUDGET_ORDINARY);

        assertFalse(vault.pendingRecovery().active);
        assertEq(vault.dailyPk(), daily1);
        assertEq(vault.recoveryPk(), recovery1);
        assertEq(vault.epoch(), 2);
    }

    function test_recoveryExpiryEnforcesExact7DayWindowAndNoImplicitUnfreeze() public {
        vault.startRecovery(
            fx.readBytes(".startRecovery.op"),
            fx.readBytes(".startRecovery.recoverySig"),
            fx.readBytes(".startRecovery.possDaily"),
            fx.readBytes(".startRecovery.possRecovery")
        );
        bytes32 pid = fx.readBytes32(".startRecovery.pendingId");

        // 1 second before expiry: expireRecovery reverts
        vm.warp(baseTime + 48 hours + 7 days - 1);
        vm.expectRevert(PQVault.RecoveryNotExpired.selector);
        vault.expireRecovery(pid);

        // At exact expiry (start + 48h + 7d): finalizeRecovery reverts; still frozen until expireRecovery!
        vm.warp(baseTime + 48 hours + 7 days);
        vm.expectRevert(PQVault.RecoveryExpiredError.selector);
        vault.finalizeRecovery(pid);

        vm.expectRevert(PQVault.RecoveryPending.selector);
        vault.pay(fx.readBytes(".paySingle.op"), fx.readBytes(".paySingle.sig"));

        // Permissionless cleanup clears pending, retains old keys, advances epoch
        vm.prank(address(0x8888));
        vault.expireRecovery(pid);
        assertFalse(vault.pendingRecovery().active);
        assertEq(vault.dailyPk(), daily1);
        assertEq(vault.recoveryPk(), recovery1);
        assertEq(vault.epoch(), 2);
    }

    function test_atomicRollbackOnRevertingGasBurningReturnBombAndReentrantReceivers() public {
        bytes memory op = fx.readBytes(".payHostile.op");
        bytes memory sig = fx.readBytes(".payHostile.sig");
        uint256 startBal = address(vault).balance;

        // 1. Reverting receiver at leg 2 -> leg 1 and ordinarySeq roll back completely
        RevertingReceiver rev = new RevertingReceiver();
        vm.etch(hostile, address(rev).code);
        vm.expectRevert(abi.encodeWithSelector(PQVault.TransferFailed.selector, uint8(1), hostile, 0.5 ether));
        vault.pay(op, sig);
        assertEq(address(0xb001).balance, 0);
        assertEq(address(vault).balance, startBal);
        assertEq(vault.ordinarySeq(), 0);

        // 2. Gas-burning receiver -> capped at 30,000 gas, reverts atomically
        GasBurningReceiver burner = new GasBurningReceiver();
        vm.etch(hostile, address(burner).code);
        vm.expectRevert(abi.encodeWithSelector(PQVault.TransferFailed.selector, uint8(1), hostile, 0.5 ether));
        vault.pay(op, sig);
        assertEq(vault.ordinarySeq(), 0);

        // 3. Return-data bomb receiver -> 0 bytes copied, reverts cleanly
        ReturnBombReceiver bomb = new ReturnBombReceiver();
        vm.etch(hostile, address(bomb).code);
        vm.expectRevert(abi.encodeWithSelector(PQVault.TransferFailed.selector, uint8(1), hostile, 0.5 ether));
        vault.pay(op, sig);
        assertEq(vault.ordinarySeq(), 0);

        // 4. Reentrant receiver -> inner call hits nonReentrant -> outer TransferFailed rolls back all
        ReentrantReceiver reent = new ReentrantReceiver();
        vm.etch(hostile, address(reent).code);
        ReentrantReceiver(payable(hostile)).configure(vault, op, sig);
        vm.expectRevert(abi.encodeWithSelector(PQVault.TransferFailed.selector, uint8(1), hostile, 0.5 ether));
        vault.pay(op, sig);
        assertEq(address(0xb001).balance, 0);
        assertEq(vault.ordinarySeq(), 0);
    }

    function test_windowBoundariesChainIdAndNoFallbackOrUnexpectedValue() public {
        bytes memory op = fx.readBytes(".paySingle.op");
        bytes memory sig = fx.readBytes(".paySingle.sig");

        // Before validFrom -> revert
        vm.warp(baseTime - 1);
        vm.expectRevert(PQVault.InvalidWindow.selector);
        vault.pay(op, sig);

        // At exact validUntil (exclusive!) -> revert
        vm.warp(baseTime + 900);
        vm.expectRevert(PQVault.InvalidWindow.selector);
        vault.pay(op, sig);

        // Wrong chainId -> revert
        vm.warp(baseTime);
        vm.chainId(8453);
        vm.expectRevert(PQVault.InvalidOperation.selector);
        vault.pay(op, sig);
        vm.chainId(1);

        // Unknown selector (no fallback) -> revert
        (bool okUnknown, ) = address(vault).call(hex"deadbeef");
        assertFalse(okUnknown);

        // Unexpected attached ETH on non-payable state method -> revert
        (bool okVal, ) = address(vault).call{value: 1 wei}(abi.encodeCall(vault.pay, (op, sig)));
        assertFalse(okVal);
    }

    function _eip7623Floor(bytes memory data) private pure returns (uint256) {
        uint256 zero = 0;
        uint256 nonZero = 0;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) zero++;
            else nonZero++;
        }
        return 21_000 + zero * 10 + nonZero * 40;
    }
}

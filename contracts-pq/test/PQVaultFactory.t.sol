// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {ISLHDSAVerifier} from "../src/ISLHDSAVerifier.sol";
import {SLHDSASHA2128sOpt} from "../src/SLHDSASHA2128sOpt.sol";
import {PQVault} from "../src/PQVault.sol";
import {PQVaultFactory} from "../src/PQVaultFactory.sol";
import {DeployPQ} from "../script/DeployPQ.s.sol";

contract PQVaultFactoryTest is Test {
    bytes32 internal constant PROFILE_ID =
        0x56636da62bc56c219e33f2440e3a222dd2aa05b114415cb6cea06ea53b67c952;
    bytes32 internal constant DAILY_PK = bytes32(uint256(0x1111));
    bytes32 internal constant RECOVERY_PK = bytes32(uint256(0x2222));
    uint256 internal constant EIP7825_70PCT_CEILING = 11_744_051;

    SLHDSASHA2128sOpt internal verifier;
    PQVaultFactory internal factory;

    function setUp() public {
        verifier = new SLHDSASHA2128sOpt{salt: bytes32(0)}();
        factory = new PQVaultFactory{salt: bytes32(0)}(verifier, PROFILE_ID);
    }

    function test_createVaultPredictableIdempotentAndWithinGasBound() public {
        bytes32 salt = bytes32(uint256(42));
        address predicted = factory.predictVault(DAILY_PK, RECOVERY_PK, salt);
        assertEq(predicted.code.length, 0);

        uint256 g0 = gasleft();
        address deployed = factory.createVault(DAILY_PK, RECOVERY_PK, salt);
        uint256 deployGas = g0 - gasleft();
        console2.log("createVault gas:", deployGas);

        assertEq(deployed, predicted);
        assertGt(deployed.code.length, 0);
        assertLt(deployGas, EIP7825_70PCT_CEILING);

        PQVault v = PQVault(payable(deployed));
        assertEq(v.verifier(), address(verifier));
        assertEq(v.profileId(), PROFILE_ID);
        assertEq(v.dailyPk(), DAILY_PK);
        assertEq(v.recoveryPk(), RECOVERY_PK);
        assertEq(v.epoch(), 0);
        assertEq(v.ordinarySeq(), 0);
        assertEq(v.controlSeq(), 0);
        assertEq(v.recoverySeq(), 0);

        // Second call with identical config is idempotent
        address again = factory.createVault(DAILY_PK, RECOVERY_PK, salt);
        assertEq(again, deployed);
    }

    function test_rejectsInvalidConfig() public {
        vm.expectRevert(PQVaultFactory.InvalidConfig.selector);
        new PQVaultFactory(ISLHDSAVerifier(address(0)), PROFILE_ID);

        vm.expectRevert(PQVaultFactory.InvalidConfig.selector);
        new PQVaultFactory(ISLHDSAVerifier(address(0xdead)), PROFILE_ID);

        vm.expectRevert(PQVaultFactory.InvalidConfig.selector);
        new PQVaultFactory(verifier, bytes32(0));

        vm.expectRevert(PQVaultFactory.InvalidConfig.selector);
        factory.createVault(bytes32(0), RECOVERY_PK, bytes32(0));

        vm.expectRevert(PQVaultFactory.InvalidConfig.selector);
        factory.createVault(DAILY_PK, bytes32(0), bytes32(0));

        vm.expectRevert(PQVaultFactory.InvalidConfig.selector);
        factory.createVault(DAILY_PK, DAILY_PK, bytes32(0));
    }

    function test_failsClosedOnUnexpectedExistingCode() public {
        bytes32 salt = bytes32(uint256(99));
        address predicted = factory.predictVault(DAILY_PK, RECOVERY_PK, salt);
        vm.etch(predicted, hex"60006000fd"); // hostile contract that reverts on verifier()

        vm.expectRevert(abi.encodeWithSelector(PQVaultFactory.UnexpectedExistingCode.selector, predicted));
        factory.createVault(DAILY_PK, RECOVERY_PK, salt);
    }

    function test_failsClosedOnMismatchedVerifierOrProfileId() public {
        SLHDSASHA2128sOpt otherVerifier = new SLHDSASHA2128sOpt();
        bytes32 otherProfile = keccak256("OTHER_PROFILE");

        // 1. Existing vault with mismatched verifier
        bytes32 salt1 = bytes32(uint256(101));
        address pred1 = factory.predictVault(DAILY_PK, RECOVERY_PK, salt1);
        PQVault wrongVerVault = new PQVault(otherVerifier, PROFILE_ID, DAILY_PK, RECOVERY_PK);
        vm.etch(pred1, address(wrongVerVault).code);
        vm.expectRevert(abi.encodeWithSelector(PQVaultFactory.UnexpectedExistingCode.selector, pred1));
        factory.createVault(DAILY_PK, RECOVERY_PK, salt1);

        // 2. Existing vault with matching verifier but mismatched profileId
        bytes32 salt2 = bytes32(uint256(102));
        address pred2 = factory.predictVault(DAILY_PK, RECOVERY_PK, salt2);
        PQVault wrongProfVault = new PQVault(verifier, otherProfile, DAILY_PK, RECOVERY_PK);
        vm.etch(pred2, address(wrongProfVault).code);
        vm.expectRevert(abi.encodeWithSelector(PQVaultFactory.UnexpectedExistingCode.selector, pred2));
        factory.createVault(DAILY_PK, RECOVERY_PK, salt2);
    }

    function test_deployScriptPredictionsDeterministic() public {
        DeployPQ script = new DeployPQ();
        address v = script.predictVerifier(bytes32(0));
        address f = script.predictFactory(v, bytes32(0));
        assertTrue(v != address(0));
        assertTrue(f != address(0));
        assertTrue(v != f);

        // Byte-for-byte parity with offline `blacksmith-signer predict-vault`
        bytes32 salt = bytes32(uint256(42));
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(type(PQVault).creationCode, abi.encode(v, PROFILE_ID, DAILY_PK, RECOVERY_PK))
        );
        address predicted = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), f, salt, initCodeHash)))));
        assertEq(predicted, 0x574b09fB5fBAA1c9FD43068dDd9e1F1A271958e7, "CREATE2 parity with blacksmith-signer");
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {BlacksmithSessionValidator} from "../../src/v2/BlacksmithSessionValidator.sol";

contract BlacksmithSessionValidatorTest is Test {
    BlacksmithSessionValidator internal validator;

    address internal constant ACCOUNT_A = address(0xA001);
    address internal constant ACCOUNT_B = address(0xB002);
    address internal constant USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;
    address internal constant DEST = 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045;
    address internal constant OTHER = address(0x07E7);

    uint256 internal constant SK1_PK = 0x1111111111111111111111111111111111111111111111111111111111111111;
    uint256 internal constant SK2_PK = 0x2222222222222222222222222222222222222222222222222222222222222222;
    address internal sk1;
    address internal sk2;

    bytes32 internal constant MODE_SINGLE = bytes32(0);
    bytes32 internal constant MODE_BATCH = bytes32(uint256(0x01) << 248);
    bytes32 internal constant MODE_DELEGATECALL = bytes32(uint256(0xff) << 248);
    bytes4 internal constant EXECUTE_SEL = 0xe9ae5c53;
    bytes4 internal constant TRANSFER_SEL = 0xa9059cbb;
    bytes4 internal constant APPROVE_SEL = 0x095ea7b3;

    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function setUp() public {
        vm.warp(1_750_000_000);
        validator = new BlacksmithSessionValidator();
        sk1 = vm.addr(SK1_PK);
        sk2 = vm.addr(SK2_PK);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _signPersonal(uint256 pk, bytes32 userOpHash) internal pure returns (bytes memory) {
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", userOpHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _makeOp(address sender, bytes memory callData, bytes memory signature)
        internal
        pure
        returns (BlacksmithSessionValidator.PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = 0;
        op.initCode = "";
        op.callData = callData;
        op.accountGasLimits = bytes32(0);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32(0);
        op.paymasterAndData = "";
        op.signature = signature;
    }

    function _encodeSingleExecute(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory execData = abi.encodePacked(target, value, data);
        return abi.encodeWithSelector(EXECUTE_SEL, MODE_SINGLE, execData);
    }

    function _encodeBatchExecute(BlacksmithSessionValidator.Execution[] memory execs)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(EXECUTE_SEL, MODE_BATCH, abi.encode(execs));
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function _packExpectedValidation(uint48 validAfter, uint48 validUntil) internal pure returns (uint256) {
        return (uint256(validUntil) << 160) | (uint256(validAfter) << 208);
    }

    // -------------------------------------------------------------------------
    // Lifecycle & Unrestricted Session Validation
    // -------------------------------------------------------------------------

    function test_moduleTypeAndInstallLifecycle() public {
        assertTrue(validator.isModuleType(1));
        assertFalse(validator.isModuleType(4));
        assertFalse(validator.isInitialized(ACCOUNT_A));

        vm.startPrank(ACCOUNT_A);
        validator.onInstall(abi.encode(sk1, bytes32(0), uint48(100), uint48(5000)));
        assertTrue(validator.isInitialized(ACCOUNT_A));
        assertTrue(validator.isSessionActive(ACCOUNT_A, sk1));
        assertEq(validator.accountEpoch(ACCOUNT_A), 0);

        // Double install reverts
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSessionValidator.AlreadyInitialized.selector, ACCOUNT_A));
        validator.onInstall("");

        // Uninstall bumps epoch and disables session
        validator.onUninstall(abi.encode(sk1));
        assertFalse(validator.isInitialized(ACCOUNT_A));
        assertFalse(validator.isSessionActive(ACCOUNT_A, sk1));
        assertEq(validator.accountEpoch(ACCOUNT_A), 1);
        vm.stopPrank();
    }

    function test_unrestrictedSessionValidationAndEip2LowS() public {
        uint48 va = 1_750_000_000;
        uint48 vu = 1_750_086_400;
        vm.prank(ACCOUNT_A);
        validator.onInstall(abi.encode(sk1, bytes32(0), va, vu));

        bytes32 opHash = keccak256("test-userop-1");
        bytes memory cd = _encodeSingleExecute(DEST, 1 ether, "");
        bytes memory ecdsa = _signPersonal(SK1_PK, opHash);
        bytes memory sig = abi.encodePacked(sk1, ecdsa);

        vm.prank(ACCOUNT_A);
        uint256 vd = validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash);
        assertEq(vd, _packExpectedValidation(va, vu));

        // Wrong signer returns SIG_VALIDATION_FAILED
        bytes memory wrongSig = abi.encodePacked(sk1, _signPersonal(SK2_PK, opHash));
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, cd, wrongSig), opHash), SIG_VALIDATION_FAILED);

        // High-S malleable signature rejected
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", opHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SK1_PK, digest);
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory mallSig = abi.encodePacked(sk1, r, highS, flippedV);
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, cd, mallSig), opHash), SIG_VALIDATION_FAILED);

        // ERC-1271 always rejects session keys
        assertEq(validator.isValidSignatureWithSender(DEST, opHash, sig), bytes4(0xffffffff));
    }

    // -------------------------------------------------------------------------
    // Merkle Permission Proofs (Single, Batch, ParamRules, ExecutionRule)
    // -------------------------------------------------------------------------

    function test_singleCallMerklePermissionWithParamRules() public {
        BlacksmithSessionValidator.Permission memory perm;
        perm.index = 0;
        perm.target = USDC;
        perm.sig = TRANSFER_SEL;
        perm.valueLimit = 0;
        perm.rules = new BlacksmithSessionValidator.ParamRule[](2);
        perm.rules[0] = BlacksmithSessionValidator.ParamRule({
            offset: 0,
            condition: BlacksmithSessionValidator.ParamCondition.EQUAL,
            param: bytes32(uint256(uint160(DEST)))
        });
        perm.rules[1] = BlacksmithSessionValidator.ParamRule({
            offset: 32,
            condition: BlacksmithSessionValidator.ParamCondition.LESS_THAN_OR_EQUAL,
            param: bytes32(uint256(1_000_000))
        });
        perm.executionRule = BlacksmithSessionValidator.ExecutionRule({validAfter: 0, interval: 0, runs: 0});
        perm.operation = BlacksmithSessionValidator.Operation.Call;

        bytes32 leaf = keccak256(abi.encode(perm));
        // Golden vector parity with SessionLeaf.t.sol & mcp/session-merkle.mjs
        assertEq(leaf, 0xe918aa63b7493230684ae1eaca4f818e2aa7238ba4aefa662313a11880cee33f);

        vm.prank(ACCOUNT_A);
        validator.onInstall(abi.encode(sk1, leaf, uint48(0), uint48(2_000_000_000)));

        bytes32 opHash = keccak256("erc20-transfer-op");
        bytes32[] memory emptyProof = new bytes32[](0);
        bytes memory tail = abi.encode(perm, emptyProof);
        bytes memory sig = abi.encodePacked(sk1, _signPersonal(SK1_PK, opHash), tail);

        // Valid transfer <= 1_000_000 to DEST passes
        bytes memory okCd = _encodeSingleExecute(USDC, 0, abi.encodeWithSelector(TRANSFER_SEL, DEST, 500_000));
        vm.prank(ACCOUNT_A);
        assertEq(
            validator.validateUserOp(_makeOp(ACCOUNT_A, okCd, sig), opHash),
            _packExpectedValidation(0, 2_000_000_000)
        );

        // Amount > 1_000_000 fails ParamRule
        bytes memory overCd = _encodeSingleExecute(USDC, 0, abi.encodeWithSelector(TRANSFER_SEL, DEST, 1_000_001));
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, overCd, sig), opHash), SIG_VALIDATION_FAILED);

        // Wrong recipient fails ParamRule
        bytes memory wrongDestCd = _encodeSingleExecute(USDC, 0, abi.encodeWithSelector(TRANSFER_SEL, OTHER, 500_000));
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, wrongDestCd, sig), opHash), SIG_VALIDATION_FAILED);

        // Non-zero ETH value > valueLimit(0) fails
        bytes memory withEthCd = _encodeSingleExecute(USDC, 1, abi.encodeWithSelector(TRANSFER_SEL, DEST, 500_000));
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, withEthCd, sig), opHash), SIG_VALIDATION_FAILED);

        // DelegateCall rejected when Permission.operation == Call
        bytes memory dcCd = abi.encodeWithSelector(
            EXECUTE_SEL, MODE_DELEGATECALL, abi.encodePacked(USDC, abi.encodeWithSelector(TRANSFER_SEL, DEST, 500_000))
        );
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, dcCd, sig), opHash), SIG_VALIDATION_FAILED);
    }

    function test_sessionRejectsStandingAllowanceEvenWithValidProof() public {
        BlacksmithSessionValidator.Permission memory permission;
        permission.target = USDC;
        permission.sig = APPROVE_SEL;
        permission.rules = new BlacksmithSessionValidator.ParamRule[](0);
        bytes32 leaf = keccak256(abi.encode(permission));
        vm.prank(ACCOUNT_A);
        validator.onInstall(abi.encode(sk1, leaf, uint48(0), uint48(2_000_000_000)));
        bytes32 opHash = keccak256("allowance-op");
        bytes memory sig = abi.encodePacked(sk1, _signPersonal(SK1_PK, opHash), abi.encode(permission, new bytes32[](0)));
        bytes memory data = _encodeSingleExecute(USDC, 0, abi.encodeWithSelector(APPROVE_SEL, DEST, 100));
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, data, sig), opHash), SIG_VALIDATION_FAILED);
    }

    function test_batchCallMerkleProofs() public {
        BlacksmithSessionValidator.Permission memory p0;
        p0.index = 0;
        p0.target = USDC;
        p0.sig = TRANSFER_SEL;
        p0.valueLimit = 0;
        p0.rules = new BlacksmithSessionValidator.ParamRule[](0);
        p0.executionRule = BlacksmithSessionValidator.ExecutionRule(0, 0, 0);
        p0.operation = BlacksmithSessionValidator.Operation.Call;

        BlacksmithSessionValidator.Permission memory p1;
        p1.index = 1;
        p1.target = USDC;
        p1.sig = TRANSFER_SEL;
        p1.valueLimit = 0;
        p1.rules = new BlacksmithSessionValidator.ParamRule[](0);
        p1.executionRule = BlacksmithSessionValidator.ExecutionRule(0, 0, 0);
        p1.operation = BlacksmithSessionValidator.Operation.Call;

        bytes32 l0 = keccak256(abi.encode(p0));
        bytes32 l1 = keccak256(abi.encode(p1));
        bytes32 root = _hashPair(l0, l1);

        vm.prank(ACCOUNT_A);
        validator.onInstall(abi.encode(sk1, root, uint48(0), uint48(2_000_000_000)));

        BlacksmithSessionValidator.Execution[] memory execs = new BlacksmithSessionValidator.Execution[](2);
        execs[0] = BlacksmithSessionValidator.Execution({
            target: USDC, value: 0, callData: abi.encodeWithSelector(TRANSFER_SEL, DEST, 100)
        });
        execs[1] = BlacksmithSessionValidator.Execution({
            target: USDC, value: 0, callData: abi.encodeWithSelector(TRANSFER_SEL, DEST, 100)
        });
        bytes memory batchCd = _encodeBatchExecute(execs);

        BlacksmithSessionValidator.Permission[] memory perms = new BlacksmithSessionValidator.Permission[](2);
        perms[0] = p0;
        perms[1] = p1;
        bytes32[][] memory proofs = new bytes32[][](2);
        proofs[0] = new bytes32[](1);
        proofs[0][0] = l1;
        proofs[1] = new bytes32[](1);
        proofs[1][0] = l0;

        bytes32 opHash = keccak256("batch-op");
        bytes memory sig = abi.encodePacked(sk1, _signPersonal(SK1_PK, opHash), abi.encode(perms, proofs));

        vm.prank(ACCOUNT_A);
        assertEq(
            validator.validateUserOp(_makeOp(ACCOUNT_A, batchCd, sig), opHash),
            _packExpectedValidation(0, 2_000_000_000)
        );

        // Tampered proof fails
        proofs[1][0] = bytes32(uint256(0xdead));
        bytes memory badSig = abi.encodePacked(sk1, _signPersonal(SK1_PK, opHash), abi.encode(perms, proofs));
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, batchCd, badSig), opHash), SIG_VALIDATION_FAILED);
    }

    function test_executionRuleRunCapAndIntervalReset() public {
        BlacksmithSessionValidator.Permission memory perm;
        perm.index = 7;
        perm.target = USDC;
        perm.sig = TRANSFER_SEL;
        perm.valueLimit = 0;
        perm.rules = new BlacksmithSessionValidator.ParamRule[](0);
        perm.executionRule = BlacksmithSessionValidator.ExecutionRule({
            validAfter: 1_750_000_100, interval: 3600, runs: 2
        });
        perm.operation = BlacksmithSessionValidator.Operation.Call;

        bytes32 leaf = keccak256(abi.encode(perm));
        vm.prank(ACCOUNT_A);
        validator.onInstall(abi.encode(sk1, leaf, uint48(0), uint48(2_000_000_000)));

        bytes memory cd = _encodeSingleExecute(USDC, 0, abi.encodeWithSelector(TRANSFER_SEL, DEST, 10));
        bytes memory tail = abi.encode(perm, new bytes32[](0));
        bytes32 opHash = keccak256("run-capped-op");
        bytes memory sig = abi.encodePacked(sk1, _signPersonal(SK1_PK, opHash), tail);

        // Run 1 passes and returns effective validAfter = max(0, perm.validAfter)
        vm.prank(ACCOUNT_A);
        assertEq(
            validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash),
            _packExpectedValidation(1_750_000_100, 2_000_000_000)
        );
        // Run 2 passes
        vm.prank(ACCOUNT_A);
        assertEq(
            validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash),
            _packExpectedValidation(1_750_000_100, 2_000_000_000)
        );
        // Run 3 in same interval fails
        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash), SIG_VALIDATION_FAILED);

        // Warp past interval -> resets run counter
        vm.warp(vm.getBlockTimestamp() + 3600);
        vm.prank(ACCOUNT_A);
        assertEq(
            validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash),
            _packExpectedValidation(1_750_000_100, 2_000_000_000)
        );
    }

    // -------------------------------------------------------------------------
    // O(1) Epoch Revocation & Cross-Account Isolation
    // -------------------------------------------------------------------------

    function test_o1BumpEpochRevokesAllPriorKeysWithoutPerKeyDeletion() public {
        vm.startPrank(ACCOUNT_A);
        validator.onInstall("");

        uint256 count = 12;
        uint256[] memory pks = new uint256[](count);
        address[] memory keys = new address[](count);
        for (uint256 i = 0; i < count; ++i) {
            pks[i] = 0x1000 + i;
            keys[i] = vm.addr(pks[i]);
            validator.enableSession(keys[i], bytes32(0), 0, 2_000_000_000);
            assertTrue(validator.isSessionActive(ACCOUNT_A, keys[i]));
        }

        // Also enable a key on ACCOUNT_B to prove cross-account isolation
        vm.stopPrank();
        vm.prank(ACCOUNT_B);
        validator.onInstall(abi.encode(sk2, bytes32(0), uint48(0), uint48(2_000_000_000)));

        // Single O(1) bumpEpoch() on ACCOUNT_A (12 keys) vs ACCOUNT_C (1 key): identical O(1) gas
        address accountC = address(0xC003);
        vm.prank(accountC);
        validator.onInstall(abi.encode(sk1, bytes32(0), uint48(0), uint48(2_000_000_000)));

        vm.prank(accountC);
        uint256 gC0 = gasleft();
        validator.bumpEpoch();
        uint256 gasOneKey = gC0 - gasleft();

        vm.prank(ACCOUNT_A);
        uint256 gA0 = gasleft();
        uint64 newEpoch = validator.bumpEpoch();
        uint256 gasTwelveKeys = gA0 - gasleft();

        assertEq(newEpoch, 1);
        assertApproxEqAbs(gasTwelveKeys, gasOneKey, 500, "bumpEpoch gas must be strictly O(1) independent of key count");

        // All 12 prior keys on ACCOUNT_A are immediately inactive and fail validateUserOp
        bytes32 opHash = keccak256("post-bump-op");
        bytes memory cd = _encodeSingleExecute(DEST, 0.1 ether, "");
        for (uint256 i = 0; i < count; ++i) {
            assertFalse(validator.isSessionActive(ACCOUNT_A, keys[i]));
            bytes memory sig = abi.encodePacked(keys[i], _signPersonal(pks[i], opHash));
            vm.prank(ACCOUNT_A);
            assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash), SIG_VALIDATION_FAILED);
        }

        // Newly enabled key at epoch 1 validates cleanly
        vm.prank(ACCOUNT_A);
        validator.enableSession(sk1, bytes32(0), 0, 2_000_000_000);
        assertTrue(validator.isSessionActive(ACCOUNT_A, sk1));
        bytes memory freshSig = abi.encodePacked(sk1, _signPersonal(SK1_PK, opHash));
        vm.prank(ACCOUNT_A);
        assertEq(
            validator.validateUserOp(_makeOp(ACCOUNT_A, cd, freshSig), opHash),
            _packExpectedValidation(0, 2_000_000_000)
        );

        // ACCOUNT_B is completely unaffected
        assertTrue(validator.isSessionActive(ACCOUNT_B, sk2));
        assertEq(validator.accountEpoch(ACCOUNT_B), 0);
        bytes memory sigB = abi.encodePacked(sk2, _signPersonal(SK2_PK, opHash));
        vm.prank(ACCOUNT_B);
        assertEq(
            validator.validateUserOp(_makeOp(ACCOUNT_B, cd, sigB), opHash),
            _packExpectedValidation(0, 2_000_000_000)
        );
    }

    // -------------------------------------------------------------------------
    // Fuzz Tests
    // -------------------------------------------------------------------------

    function testFuzz_ecdsaValidationAndEpochRevocation(uint256 rawPk, bytes32 opHash, uint48 vaRaw, uint48 vu)
        public
    {
        uint256 pk = bound(rawPk, 1, SECP256K1_N - 1);
        address key = vm.addr(pk);
        uint48 va = uint48(bound(vaRaw, 0, type(uint48).max - 1));
        if (vu != 0 && vu <= va) {
            vu = va + 1;
        }

        vm.prank(ACCOUNT_A);
        validator.onInstall(abi.encode(key, bytes32(0), va, vu));

        bytes memory cd = _encodeSingleExecute(DEST, 1, "");
        bytes memory sig = abi.encodePacked(key, _signPersonal(pk, opHash));

        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash), _packExpectedValidation(va, vu));

        vm.prank(ACCOUNT_A);
        validator.bumpEpoch();

        vm.prank(ACCOUNT_A);
        assertEq(validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash), SIG_VALIDATION_FAILED);
    }

    function testFuzz_merkleParamRuleConditions(uint256 got, uint256 want, uint8 condRaw) public {
        BlacksmithSessionValidator.ParamCondition cond =
            BlacksmithSessionValidator.ParamCondition(uint8(bound(condRaw, 0, 5)));

        BlacksmithSessionValidator.Permission memory perm;
        perm.index = 0;
        perm.target = USDC;
        perm.sig = TRANSFER_SEL;
        perm.valueLimit = 0;
        perm.rules = new BlacksmithSessionValidator.ParamRule[](1);
        perm.rules[0] = BlacksmithSessionValidator.ParamRule({offset: 32, condition: cond, param: bytes32(want)});
        perm.executionRule = BlacksmithSessionValidator.ExecutionRule(0, 0, 0);
        perm.operation = BlacksmithSessionValidator.Operation.Call;

        bytes32 leaf = keccak256(abi.encode(perm));
        vm.prank(ACCOUNT_A);
        validator.onInstall(abi.encode(sk1, leaf, uint48(0), uint48(2_000_000_000)));

        bytes32 opHash = keccak256(abi.encode(got, want, condRaw));
        bytes memory cd = _encodeSingleExecute(USDC, 0, abi.encodeWithSelector(TRANSFER_SEL, DEST, got));
        bytes memory sig = abi.encodePacked(sk1, _signPersonal(SK1_PK, opHash), abi.encode(perm, new bytes32[](0)));

        bool expected;
        if (cond == BlacksmithSessionValidator.ParamCondition.EQUAL) expected = got == want;
        else if (cond == BlacksmithSessionValidator.ParamCondition.GREATER_THAN) expected = got > want;
        else if (cond == BlacksmithSessionValidator.ParamCondition.LESS_THAN) expected = got < want;
        else if (cond == BlacksmithSessionValidator.ParamCondition.GREATER_THAN_OR_EQUAL) expected = got >= want;
        else if (cond == BlacksmithSessionValidator.ParamCondition.LESS_THAN_OR_EQUAL) expected = got <= want;
        else expected = got != want;

        vm.prank(ACCOUNT_A);
        uint256 res = validator.validateUserOp(_makeOp(ACCOUNT_A, cd, sig), opHash);
        if (expected) {
            assertEq(res, _packExpectedValidation(0, 2_000_000_000));
        } else {
            assertEq(res, SIG_VALIDATION_FAILED);
        }
    }
}

/// @notice Stateful invariant handler for `BlacksmithSessionValidator` O(1) epoch monotonicity & revocation.
contract SessionValidatorInvariantHandler is Test {
    BlacksmithSessionValidator public immutable validator;
    address public constant ACCOUNT = address(0xA777);

    uint64 public maxObservedEpoch;
    address[] public trackedKeys;
    mapping(address => uint64) public keyEpoch;
    mapping(address => bool) public keyDisabled;

    constructor() {
        validator = new BlacksmithSessionValidator();
        vm.prank(ACCOUNT);
        validator.onInstall("");
    }

    function enableKey(uint160 rawSeed) external {
        if (trackedKeys.length >= 32) return;
        address key = address(uint160(bound(rawSeed, 1, type(uint160).max)));
        vm.prank(ACCOUNT);
        validator.enableSession(key, bytes32(0), 0, 2_000_000_000);
        if (keyEpoch[key] == 0 && !keyDisabled[key]) {
            trackedKeys.push(key);
        }
        keyEpoch[key] = validator.accountEpoch(ACCOUNT);
        keyDisabled[key] = false;
    }

    function disableKey(uint256 idxRaw) external {
        if (trackedKeys.length == 0) return;
        address key = trackedKeys[idxRaw % trackedKeys.length];
        vm.prank(ACCOUNT);
        validator.disableSession(key);
        keyDisabled[key] = true;
    }

    function bumpEpoch() external {
        vm.prank(ACCOUNT);
        uint64 next = validator.bumpEpoch();
        if (next > maxObservedEpoch) {
            maxObservedEpoch = next;
        }
    }

    function trackedCount() external view returns (uint256) {
        return trackedKeys.length;
    }
}

contract BlacksmithSessionValidatorInvariantTest is Test {
    SessionValidatorInvariantHandler internal handler;

    function setUp() public {
        vm.warp(1_750_000_000);
        handler = new SessionValidatorInvariantHandler();
        bytes4[] memory selectors = new bytes4[](3);
        selectors[0] = handler.enableKey.selector;
        selectors[1] = handler.disableKey.selector;
        selectors[2] = handler.bumpEpoch.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    function invariant_epochStrictlyMonotonic() public view {
        uint64 cur = handler.validator().accountEpoch(handler.ACCOUNT());
        assertEq(cur, handler.maxObservedEpoch());
    }

    function invariant_priorEpochSessionsAlwaysInactive() public view {
        uint64 cur = handler.validator().accountEpoch(handler.ACCOUNT());
        uint256 n = handler.trackedCount();
        for (uint256 i = 0; i < n; ++i) {
            address key = handler.trackedKeys(i);
            bool active = handler.validator().isSessionActive(handler.ACCOUNT(), key);
            if (handler.keyEpoch(key) < cur || handler.keyDisabled(key)) {
                assertFalse(active);
            } else {
                assertTrue(active);
            }
        }
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {BlacksmithSpendHook} from "../../src/v2/BlacksmithSpendHook.sol";

/// @notice Test ERC-20 with `approve` + `transferFrom` to exercise both direct and indirect drains.
contract MockERC20 {
    string public constant name = "MockUSD";
    string public constant symbol = "mUSD";
    uint8 public constant decimals = 6;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amount;
        }
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @notice Indirect router that pulls ERC-20 via `transferFrom` during execution.
contract PullRouter {
    function pull(MockERC20 token, address from, address to, uint256 amount) external {
        require(token.transferFrom(from, to, amount), "pull failed");
    }
}

/// @notice Reentrant target that attempts to call back into the smart account during execution.
contract ReentrantTarget {
    MockERC7579Account public immutable account;

    constructor(MockERC7579Account acct) {
        account = acct;
    }

    function trigger() external {
        bytes32 mode = bytes32(0);
        bytes memory execData = abi.encodePacked(address(this), uint256(0), abi.encodeWithSignature("noop()"));
        account.execute(mode, execData);
    }

    function noop() external pure {}
}

/// @notice Minimal ERC-7579 smart account harness invoking `preCheck` and `postCheck` around `execute`.
contract MockERC7579Account {
    BlacksmithSpendHook public hook;

    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    receive() external payable {}

    function installHook(BlacksmithSpendHook _hook, bytes calldata initData) external {
        hook = _hook;
        _hook.onInstall(initData);
    }

    function uninstallHook(bytes calldata deInitData) external {
        hook.onUninstall(deInitData);
        hook = BlacksmithSpendHook(address(0));
    }

    function callHook(bytes calldata data) external {
        (bool ok, bytes memory ret) = address(hook).call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function approveToken(MockERC20 token, address spender, uint256 amount) external {
        require(token.approve(spender, amount), "approve failed");
    }

    function measureHookPairGas(bytes calldata msgData) external returns (uint256 gasUsed) {
        uint256 g0 = gasleft();
        bytes memory hd = hook.preCheck(msg.sender, 0, msgData);
        hook.postCheck(hd);
        gasUsed = g0 - gasleft();
    }

    function execute(bytes32 mode, bytes calldata executionCalldata) external payable {
        bytes memory hookData;
        if (address(hook) != address(0)) {
            hookData = hook.preCheck(msg.sender, msg.value, msg.data);
        }

        bytes1 callType = bytes1(mode);
        if (callType == 0x00) {
            address target = address(bytes20(executionCalldata[:20]));
            uint256 value = uint256(bytes32(executionCalldata[20:52]));
            bytes calldata inner = executionCalldata[52:];
            (bool ok, bytes memory ret) = target.call{value: value}(inner);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        } else if (callType == 0x01) {
            Execution[] memory execs = abi.decode(executionCalldata, (Execution[]));
            for (uint256 i = 0; i < execs.length; ++i) {
                (bool ok, bytes memory ret) = execs[i].target.call{value: execs[i].value}(execs[i].callData);
                if (!ok) {
                    assembly {
                        revert(add(ret, 32), mload(ret))
                    }
                }
            }
        } else if (callType == 0xff) {
            address target = address(bytes20(executionCalldata[:20]));
            bytes calldata inner = executionCalldata[20:];
            (bool ok, bytes memory ret) = target.delegatecall(inner);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        } else {
            revert("unsupported callType");
        }

        if (address(hook) != address(0)) {
            hook.postCheck(hookData);
        }
    }
}

contract BlacksmithSpendHookTest is Test {
    BlacksmithSpendHook internal hook;
    MockERC7579Account internal account;
    MockERC20 internal usdc;
    PullRouter internal router;

    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);
    address internal constant EVE = address(0xE0E);

    bytes32 internal constant MODE_SINGLE = bytes32(0);
    bytes32 internal constant MODE_BATCH = bytes32(uint256(0x01) << 248);
    bytes32 internal constant MODE_DELEGATECALL = bytes32(uint256(0xff) << 248);

    function setUp() public {
        vm.warp(1_750_000_000);
        hook = new BlacksmithSpendHook();
        account = new MockERC7579Account();
        usdc = new MockERC20();
        router = new PullRouter();

        vm.deal(address(account), 101 ether);
        usdc.mint(address(account), 101_000e6);
    }

    function _installNative(uint256 limitWei, uint64 windowSec, address[] memory recipients) internal {
        bytes memory initData = abi.encode(address(0), limitWei, windowSec, recipients);
        account.installHook(hook, initData);
    }

    function _singleExec(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(target, value, data);
    }

    // -------------------------------------------------------------------------
    // Lifecycle & Module Metadata
    // -------------------------------------------------------------------------

    function test_moduleTypeAndLifecycle() public {
        assertTrue(hook.isModuleType(4));
        assertFalse(hook.isModuleType(1));
        assertFalse(hook.isModuleType(2));
        assertFalse(hook.isModuleType(3));
        assertFalse(hook.isInitialized(address(account)));

        address[] memory recips = new address[](1);
        recips[0] = ALICE;
        _installNative(1 ether, 3600, recips);

        assertTrue(hook.isInitialized(address(account)));
        assertTrue(hook.isRecipientAllowed(address(account), ALICE));
        assertFalse(hook.isRecipientAllowed(address(account), BOB));

        // Double install reverts
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.AlreadyInitialized.selector, address(account)));
        account.installHook(hook, abi.encode(address(0), 1 ether, uint64(3600), recips));

        // Uninstall clears initialized + allowlists via configVersion++
        account.uninstallHook("");
        assertFalse(hook.isInitialized(address(account)));
        assertFalse(hook.isRecipientAllowed(address(account), ALICE));
        assertEq(hook.getWatchedTokens(address(account)).length, 0);

        // Reinstall starts completely clean with no stale recipients
        address[] memory emptyRecips = new address[](0);
        _installNative(2 ether, 7200, emptyRecips);
        assertTrue(hook.isInitialized(address(account)));
        assertFalse(hook.isRecipientAllowed(address(account), ALICE));
    }

    function test_installValidationReverts() public {
        address[] memory empty = new address[](0);

        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.InvalidSpendLimit.selector, 0));
        account.installHook(hook, abi.encode(address(0), uint256(0), uint64(3600), empty));

        uint256 tooLarge = uint256(type(uint128).max) + 1;
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.InvalidSpendLimit.selector, tooLarge));
        account.installHook(hook, abi.encode(address(0), tooLarge, uint64(3600), empty));

        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.InvalidWindowSeconds.selector, 0));
        account.installHook(hook, abi.encode(address(0), uint256(1 ether), uint64(0), empty));

        address[] memory badRecip = new address[](1);
        badRecip[0] = address(0);
        vm.expectRevert(BlacksmithSpendHook.ZeroAddress.selector);
        account.installHook(hook, abi.encode(address(0), uint256(1 ether), uint64(3600), badRecip));
    }

    // -------------------------------------------------------------------------
    // Rolling-Window Native ETH & ERC-20 Spend Ceilings
    // -------------------------------------------------------------------------

    function test_loweringLimitPreservesSpendWithoutUnderflow() public {
        _installNative(1 ether, 3600, new address[](0));
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.8 ether, ""));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setSpendLimit, (address(0), 0.5 ether, 3600)));
        (uint256 rem,) = hook.remainingBudget(address(account), address(0));
        assertEq(rem, 0);
        vm.expectRevert(
            abi.encodeWithSelector(BlacksmithSpendHook.SpendLimitExceeded.selector, address(0), 1, 0)
        );
        account.execute(MODE_SINGLE, _singleExec(ALICE, 1, ""));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setSpendLimit, (address(0), 1 ether, 3600)));
        (rem,) = hook.remainingBudget(address(account), address(0));
        assertEq(rem, 0.2 ether);
    }

    function test_nativeRollingWindowEnforcedAndResets() public {
        _installNative(1 ether, 3600, new address[](0));

        // Spend 0.6 ETH -> ok, 0.4 ETH remaining
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.6 ether, ""));
        assertEq(ALICE.balance, 0.6 ether);
        (uint256 rem,) = hook.remainingBudget(address(account), address(0));
        assertEq(rem, 0.4 ether);

        // Spend 0.41 ETH -> reverts SpendLimitExceeded
        vm.expectRevert(
            abi.encodeWithSelector(
                BlacksmithSpendHook.SpendLimitExceeded.selector, address(0), 0.41 ether, 0.4 ether
            )
        );
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.41 ether, ""));

        // Exact remaining 0.4 ETH -> ok
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.4 ether, ""));
        (rem,) = hook.remainingBudget(address(account), address(0));
        assertEq(rem, 0);

        // 1 wei more in same window -> reverts
        vm.expectRevert(
            abi.encodeWithSelector(BlacksmithSpendHook.SpendLimitExceeded.selector, address(0), 1, 0)
        );
        account.execute(MODE_SINGLE, _singleExec(ALICE, 1, ""));

        // Warp past window -> resets to full 1 ether
        vm.warp(vm.getBlockTimestamp() + 3600);
        (rem,) = hook.remainingBudget(address(account), address(0));
        assertEq(rem, 1 ether);

        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.9 ether, ""));
        assertEq(ALICE.balance, 1.9 ether);
    }

    function test_standingAllowanceRejectedWithoutAllowlists() public {
        account.installHook(hook, abi.encode(address(usdc), uint256(1_000e6), uint64(86400), new address[](0)));
        bytes memory grant = abi.encodeCall(usdc.approve, (ALICE, 1));
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.TargetSelectorNotAllowed.selector, address(usdc), usdc.approve.selector));
        account.execute(MODE_SINGLE, _singleExec(address(usdc), 0, grant));
    }

    function test_erc20DirectAndIndirectDrainCaughtByPostCheck() public {
        bytes memory initData = abi.encode(address(usdc), uint256(1_000e6), uint64(86400), new address[](0));
        account.installHook(hook, initData);

        // Direct ERC-20 transfer of 600 USDC succeeds
        bytes memory xfer1 = abi.encodeWithSelector(MockERC20.transfer.selector, ALICE, 600e6);
        account.execute(MODE_SINGLE, _singleExec(address(usdc), 0, xfer1));
        assertEq(usdc.balanceOf(ALICE), 600e6);

        // Pre-approve PullRouter, then attempt stealth indirect drain of 500 USDC via router.pull()
        account.approveToken(usdc, address(router), 10_000e6);
        bytes memory pullCall =
            abi.encodeWithSelector(PullRouter.pull.selector, usdc, address(account), EVE, 500e6);
        vm.expectRevert(
            abi.encodeWithSelector(
                BlacksmithSpendHook.SpendLimitExceeded.selector, address(usdc), 500e6, 400e6
            )
        );
        account.execute(MODE_SINGLE, _singleExec(address(router), 0, pullCall));

        // Indirect pull of 400 USDC within remaining budget succeeds
        bytes memory pullOk =
            abi.encodeWithSelector(PullRouter.pull.selector, usdc, address(account), ALICE, 400e6);
        account.execute(MODE_SINGLE, _singleExec(address(router), 0, pullOk));
        assertEq(usdc.balanceOf(ALICE), 1_000e6);
    }

    function test_multiTokenAndMaxWatchedCap() public {
        _installNative(5 ether, 3600, new address[](0));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setSpendLimit, (address(usdc), 500e6, 3600)));

        // Batch sending both ETH and USDC in one atomic execute
        MockERC7579Account.Execution[] memory batch = new MockERC7579Account.Execution[](2);
        batch[0] = MockERC7579Account.Execution({target: ALICE, value: 2 ether, callData: ""});
        batch[1] = MockERC7579Account.Execution({
            target: address(usdc),
            value: 0,
            callData: abi.encodeWithSelector(MockERC20.transfer.selector, BOB, 300e6)
        });
        account.execute(MODE_BATCH, abi.encode(batch));
        assertEq(ALICE.balance, 2 ether);
        assertEq(usdc.balanceOf(BOB), 300e6);

        // Fill up to MAX_WATCHED_TOKENS (8) then verify 9th reverts
        for (uint160 i = 10; i < 16; ++i) {
            account.callHook(abi.encodeCall(BlacksmithSpendHook.setSpendLimit, (address(i), 100, 60)));
        }
        assertEq(hook.getWatchedTokens(address(account)).length, 8);

        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.MaxWatchedTokensExceeded.selector, 8));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setSpendLimit, (address(999), 100, 60)));

        // Removing a token frees a slot
        account.callHook(abi.encodeCall(BlacksmithSpendHook.removeSpendLimit, (address(10))));
        assertEq(hook.getWatchedTokens(address(account)).length, 7);
    }

    // -------------------------------------------------------------------------
    // Recipient Allowlist, Target+Selector Bounds, DelegateCall, Pause, Reentrancy
    // -------------------------------------------------------------------------

    function test_recipientAllowlistSingleAndBatch() public {
        address[] memory recips = new address[](1);
        recips[0] = ALICE;
        _installNative(10 ether, 3600, recips);

        // Allowed ETH recipient passes
        account.execute(MODE_SINGLE, _singleExec(ALICE, 1 ether, ""));

        // Disallowed ETH recipient reverts
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.RecipientNotAllowed.selector, EVE));
        account.execute(MODE_SINGLE, _singleExec(EVE, 1 ether, ""));

        // ERC-20 transfer extracts `to` recipient
        bytes memory okXfer = abi.encodeWithSelector(MockERC20.transfer.selector, ALICE, 100e6);
        account.execute(MODE_SINGLE, _singleExec(address(usdc), 0, okXfer));

        bytes memory badXfer = abi.encodeWithSelector(MockERC20.transfer.selector, EVE, 100e6);
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.RecipientNotAllowed.selector, EVE));
        account.execute(MODE_SINGLE, _singleExec(address(usdc), 0, badXfer));

        // Standing allowances are refused before recipient checks.
        bytes memory badApprove = abi.encodeWithSelector(MockERC20.approve.selector, EVE, 100e6);
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.TargetSelectorNotAllowed.selector, address(usdc), usdc.approve.selector));
        account.execute(MODE_SINGLE, _singleExec(address(usdc), 0, badApprove));

        // Batch with one disallowed recipient reverts entire batch
        MockERC7579Account.Execution[] memory batch = new MockERC7579Account.Execution[](2);
        batch[0] = MockERC7579Account.Execution({target: ALICE, value: 0.5 ether, callData: ""});
        batch[1] = MockERC7579Account.Execution({target: BOB, value: 0.5 ether, callData: ""});
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.RecipientNotAllowed.selector, BOB));
        account.execute(MODE_BATCH, abi.encode(batch));

        // Adding BOB allows the batch
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setRecipientAllowed, (BOB, true)));
        account.execute(MODE_BATCH, abi.encode(batch));
        assertEq(BOB.balance, 0.5 ether);
    }

    function test_targetSelectorBounds() public {
        _installNative(10 ether, 3600, new address[](0));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setTargetSelectorAllowlistEnabled, (true)));
        account.callHook(
            abi.encodeCall(
                BlacksmithSpendHook.setTargetSelectorAllowed, (address(usdc), MockERC20.transfer.selector, true)
            )
        );
        account.callHook(
            abi.encodeCall(BlacksmithSpendHook.setTargetSelectorAllowed, (ALICE, bytes4(0), true))
        );

        // Allowed (usdc, transfer) passes
        account.execute(
            MODE_SINGLE,
            _singleExec(address(usdc), 0, abi.encodeWithSelector(MockERC20.transfer.selector, ALICE, 10e6))
        );

        // Disallowed (usdc, approve) reverts
        vm.expectRevert(
            abi.encodeWithSelector(
                BlacksmithSpendHook.TargetSelectorNotAllowed.selector, address(usdc), MockERC20.approve.selector
            )
        );
        account.execute(
            MODE_SINGLE,
            _singleExec(address(usdc), 0, abi.encodeWithSelector(MockERC20.approve.selector, ALICE, 10e6))
        );

        // Allowed plain ETH transfer (ALICE, 0x00000000) passes
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.25 ether, ""));

        // Disallowed plain ETH transfer to BOB reverts
        vm.expectRevert(
            abi.encodeWithSelector(BlacksmithSpendHook.TargetSelectorNotAllowed.selector, BOB, bytes4(0))
        );
        account.execute(MODE_SINGLE, _singleExec(BOB, 0.25 ether, ""));
    }

    function test_delegateCallBlocked() public {
        _installNative(10 ether, 3600, new address[](0));
        vm.expectRevert(BlacksmithSpendHook.DelegateCallNotAllowed.selector);
        account.execute(MODE_DELEGATECALL, abi.encodePacked(address(router), bytes("")));
    }

    function test_pauseBlocksExecutionAndUnpauseRestores() public {
        _installNative(10 ether, 3600, new address[](0));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setPaused, (true)));

        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.AccountPaused.selector, address(account)));
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.1 ether, ""));

        account.callHook(abi.encodeCall(BlacksmithSpendHook.setPaused, (false)));
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.1 ether, ""));
        assertEq(ALICE.balance, 0.1 ether);
    }

    function test_reentrancyBlocked() public {
        _installNative(10 ether, 3600, new address[](0));
        ReentrantTarget reentrant = new ReentrantTarget(account);

        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.ReentrancyDetected.selector, address(account)));
        account.execute(
            MODE_SINGLE, _singleExec(address(reentrant), 0, abi.encodeWithSelector(ReentrantTarget.trigger.selector))
        );
    }

    function test_postCheckWithoutPreCheckReverts() public {
        _installNative(10 ether, 3600, new address[](0));
        bytes memory fakeData = abi.encode(address(account), new address[](0), new uint256[](0));
        vm.expectRevert(abi.encodeWithSelector(BlacksmithSpendHook.NotInExecution.selector, address(account)));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.postCheck, (fakeData)));
    }

    function test_warmHookGasOverheadUnder35k() public {
        _installNative(10 ether, 3600, new address[](0));
        // Warm up storage slots with first spend
        account.execute(MODE_SINGLE, _singleExec(ALICE, 0.1 ether, ""));

        bytes memory execCall = abi.encodeWithSignature(
            "execute(bytes32,bytes)", MODE_SINGLE, _singleExec(ALICE, 0.1 ether, "")
        );

        uint256 used = account.measureHookPairGas(execCall);
        assertLt(used, 35_000, "warm preCheck+postCheck gas overhead exceeded 35k budget");
    }

    // -------------------------------------------------------------------------
    // Fuzz Tests
    // -------------------------------------------------------------------------

    function testFuzz_rollingWindowNativeSpend(uint128 limitRaw, uint64 windowRaw, uint128 spendA, uint128 spendB)
        public
    {
        uint128 limit = uint128(bound(limitRaw, 1, 50 ether));
        uint64 win = uint64(bound(windowRaw, 1, 30 days));
        uint128 a = uint128(bound(spendA, 0, limit));
        uint128 b = uint128(bound(spendB, 0, limit + 1 ether));

        _installNative(limit, win, new address[](0));

        if (a > 0) {
            account.execute(MODE_SINGLE, _singleExec(ALICE, a, ""));
        }

        if (uint256(a) + uint256(b) <= uint256(limit)) {
            if (b > 0) {
                account.execute(MODE_SINGLE, _singleExec(ALICE, b, ""));
            }
            (, uint128 spent,,,) = hook.getSpendPolicy(address(account), address(0));
            assertLe(spent, limit);
        } else {
            vm.expectRevert(
                abi.encodeWithSelector(
                    BlacksmithSpendHook.SpendLimitExceeded.selector, address(0), b, uint256(limit) - uint256(a)
                )
            );
            account.execute(MODE_SINGLE, _singleExec(ALICE, b, ""));
        }

        // After window elapses, full limit is available again
        vm.warp(vm.getBlockTimestamp() + win);
        (uint256 rem,) = hook.remainingBudget(address(account), address(0));
        assertEq(rem, limit);
    }

    function testFuzz_rollingWindowErc20Spend(uint128 limitRaw, uint128 spend1, uint128 spend2) public {
        uint128 limit = uint128(bound(limitRaw, 1, 50_000e6));
        uint128 s1 = uint128(bound(spend1, 1, limit));
        uint128 s2 = uint128(bound(spend2, 1, limit + 1_000e6));

        bytes memory initData = abi.encode(address(usdc), uint256(limit), uint64(3600), new address[](0));
        account.installHook(hook, initData);

        account.execute(
            MODE_SINGLE, _singleExec(address(usdc), 0, abi.encodeWithSelector(MockERC20.transfer.selector, ALICE, s1))
        );

        if (uint256(s1) + uint256(s2) <= uint256(limit)) {
            account.execute(
                MODE_SINGLE,
                _singleExec(address(usdc), 0, abi.encodeWithSelector(MockERC20.transfer.selector, ALICE, s2))
            );
            (, uint128 spent,,,) = hook.getSpendPolicy(address(account), address(usdc));
            assertEq(spent, s1 + s2);
        } else {
            vm.expectRevert(
                abi.encodeWithSelector(
                    BlacksmithSpendHook.SpendLimitExceeded.selector,
                    address(usdc),
                    s2,
                    uint256(limit) - uint256(s1)
                )
            );
            account.execute(
                MODE_SINGLE,
                _singleExec(address(usdc), 0, abi.encodeWithSelector(MockERC20.transfer.selector, ALICE, s2))
            );
        }
    }
}

/// @notice Stateful invariant handler driving `BlacksmithSpendHook` across random spends and time warps.
contract SpendHookInvariantHandler is Test {
    BlacksmithSpendHook public immutable hook;
    MockERC7579Account public immutable account;
    MockERC20 public immutable usdc;

    uint128 public constant ETH_LIMIT = 10 ether;
    uint128 public constant USDC_LIMIT = 10_000e6;
    uint64 public constant WINDOW_SEC = 1 hours;
    address internal constant RECIPIENT = address(0xCAFE);

    constructor() {
        hook = new BlacksmithSpendHook();
        account = new MockERC7579Account();
        usdc = new MockERC20();
        vm.deal(address(account), 10_000 ether);
        usdc.mint(address(account), 10_000_000e6);

        account.installHook(hook, abi.encode(address(0), uint256(ETH_LIMIT), WINDOW_SEC, new address[](0)));
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setSpendLimit, (address(usdc), USDC_LIMIT, WINDOW_SEC)));
    }

    function spendEth(uint128 rawAmount) external {
        uint128 amount = uint128(bound(rawAmount, 0, ETH_LIMIT + 2 ether));
        bytes memory execData = abi.encodePacked(RECIPIENT, uint256(amount), bytes(""));
        try account.execute(bytes32(0), execData) {} catch {}
    }

    function spendUsdc(uint128 rawAmount) external {
        uint128 amount = uint128(bound(rawAmount, 0, USDC_LIMIT + 2_000e6));
        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, RECIPIENT, amount);
        bytes memory execData = abi.encodePacked(address(usdc), uint256(0), xfer);
        try account.execute(bytes32(0), execData) {} catch {}
    }

    function warpTime(uint32 rawDt) external {
        uint64 dt = uint64(bound(rawDt, 0, 3 hours));
        vm.warp(vm.getBlockTimestamp() + dt);
    }

    function togglePause(bool p) external {
        account.callHook(abi.encodeCall(BlacksmithSpendHook.setPaused, (p)));
    }
}

contract BlacksmithSpendHookInvariantTest is Test {
    SpendHookInvariantHandler internal handler;

    function setUp() public {
        vm.warp(1_750_000_000);
        handler = new SpendHookInvariantHandler();
        bytes4[] memory selectors = new bytes4[](4);
        selectors[0] = handler.spendEth.selector;
        selectors[1] = handler.spendUsdc.selector;
        selectors[2] = handler.warpTime.selector;
        selectors[3] = handler.togglePause.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    function invariant_nativeSpendNeverExceedsWindowLimit() public view {
        (uint128 limit, uint128 spent,,, bool configured) =
            handler.hook().getSpendPolicy(address(handler.account()), address(0));
        assertTrue(configured);
        assertLe(spent, limit);
    }

    function invariant_erc20SpendNeverExceedsWindowLimit() public view {
        (uint128 limit, uint128 spent,,, bool configured) =
            handler.hook().getSpendPolicy(address(handler.account()), address(handler.usdc()));
        assertTrue(configured);
        assertLe(spent, limit);
    }

    function invariant_executionLockAlwaysCleared() public view {
        BlacksmithSpendHook.AccountState memory st = handler.hook().getAccountState(address(handler.account()));
        assertFalse(st.inExecution);
    }
}

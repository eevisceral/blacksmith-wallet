// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

/// @notice Stateful handler modeling Blacksmith permission trees, rolling-window spend conservation,
///         and monotonic epoch revocation invariants for Foundry invariant fuzzing.
contract PolicyInvariantHandler is Test {
    enum Operation {
        Call,
        DelegateCall
    }

    enum ParamCondition {
        EQUAL,
        GREATER_THAN,
        LESS_THAN,
        GREATER_THAN_OR_EQUAL,
        LESS_THAN_OR_EQUAL,
        NOT_EQUAL
    }

    struct ParamRule {
        uint256 offset;
        ParamCondition condition;
        bytes32 param;
    }

    struct ExecutionRule {
        uint48 validAfter;
        uint48 interval;
        uint48 runs;
    }

    struct Permission {
        uint32 index;
        address target;
        bytes4 sig;
        uint256 valueLimit;
        ParamRule[] rules;
        ExecutionRule executionRule;
        Operation operation;
    }

    struct SpendRecord {
        uint64 ts;
        uint128 amount;
    }

    uint64 public constant WINDOW_DURATION = 1 hours;
    uint128 public constant WINDOW_CAP = 100 ether;
    uint128 public constant LIFETIME_CAP = 500 ether;
    uint256 public constant MAX_LEAVES = 16;

    bytes32[] public leaves;
    uint256[] public leafRuleCounts;
    uint256[] public leafEncodedLengths;
    bytes32[] public recordedParams;
    bytes32 public merkleRoot;

    SpendRecord[] public spends;
    uint128 public lifetimeSpent;

    uint64 public currentEpoch;
    uint64 public maxSeenEpoch;
    uint64[] public sessionEpochs;

    function addPermission(
        address target,
        bytes4 sig,
        uint128 valueLimit,
        uint8 condRaw,
        bytes32 param,
        uint48 validAfter,
        uint48 interval,
        uint48 runs,
        bool isDelegateCall,
        bool includeRule
    ) external {
        if (leaves.length >= MAX_LEAVES) return;

        Permission memory p;
        p.index = uint32(leaves.length);
        p.target = target;
        p.sig = sig;
        p.valueLimit = valueLimit;
        if (includeRule) {
            p.rules = new ParamRule[](1);
            p.rules[0] = ParamRule({
                offset: 0,
                condition: ParamCondition(uint8(bound(condRaw, 0, 5))),
                param: param
            });
            recordedParams.push(param);
        } else {
            p.rules = new ParamRule[](0);
        }
        p.executionRule = ExecutionRule({validAfter: validAfter, interval: interval, runs: runs});
        p.operation = isDelegateCall ? Operation.DelegateCall : Operation.Call;

        bytes memory enc = abi.encode(p);
        leaves.push(keccak256(enc));
        leafRuleCounts.push(p.rules.length);
        leafEncodedLengths.push(enc.length);
        merkleRoot = _computeRoot(leaves);
    }

    function recordSpend(uint128 rawAmount, uint32 rawDt) external {
        uint64 dt = uint64(bound(rawDt, 0, 2 hours));
        vm.warp(block.timestamp + dt);

        uint128 amount = uint128(bound(rawAmount, 0, WINDOW_CAP + 25 ether));
        if (lifetimeSpent + amount > LIFETIME_CAP) return;

        uint128 winSum = activeWindowSpend(uint64(block.timestamp));
        if (winSum + amount > WINDOW_CAP) return;

        spends.push(SpendRecord({ts: uint64(block.timestamp), amount: amount}));
        lifetimeSpent += amount;
    }

    function warpTime(uint32 rawDt) external {
        uint64 dt = uint64(bound(rawDt, 0, 4 hours));
        vm.warp(block.timestamp + dt);
    }

    function registerSession() external {
        if (sessionEpochs.length >= 32) return;
        sessionEpochs.push(currentEpoch);
    }

    function bumpEpoch() external {
        unchecked {
            currentEpoch += 1;
        }
        if (currentEpoch > maxSeenEpoch) {
            maxSeenEpoch = currentEpoch;
        }
    }

    function isSessionActive(uint256 idx) external view returns (bool) {
        return sessionEpochs[idx] == currentEpoch;
    }

    function activeWindowSpend(uint64 nowTs) public view returns (uint128 sum) {
        uint64 cutoff = nowTs > WINDOW_DURATION ? nowTs - WINDOW_DURATION : 0;
        for (uint256 i; i < spends.length; ++i) {
            if (spends[i].ts >= cutoff) {
                sum += spends[i].amount;
            }
        }
    }

    function leafCount() external view returns (uint256) {
        return leaves.length;
    }

    function sessionCount() external view returns (uint256) {
        return sessionEpochs.length;
    }

    function recordedParamCount() external view returns (uint256) {
        return recordedParams.length;
    }

    function getProof(uint256 targetIdx) external view returns (bytes32[] memory proof) {
        uint256 n = leaves.length;
        require(targetIdx < n, "index out of bounds");
        if (n == 1) return new bytes32[](0);

        bytes32[] memory buf = new bytes32[](8);
        uint256 proofLen;
        bytes32[] memory level = new bytes32[](n);
        for (uint256 i; i < n; ++i) level[i] = leaves[i];

        uint256 pos = targetIdx;
        uint256 len = n;
        while (len > 1) {
            uint256 nextLen = (len + 1) / 2;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i; i < len; i += 2) {
                if (i + 1 == len) {
                    next[i / 2] = level[i];
                } else {
                    if (pos == i) {
                        buf[proofLen++] = level[i + 1];
                    } else if (pos == i + 1) {
                        buf[proofLen++] = level[i];
                    }
                    next[i / 2] = _hashPair(level[i], level[i + 1]);
                }
            }
            pos = pos / 2;
            level = next;
            len = nextLen;
        }

        proof = new bytes32[](proofLen);
        for (uint256 i; i < proofLen; ++i) proof[i] = buf[i];
    }

    function verifyProof(bytes32 leaf, bytes32[] memory proof, bytes32 root) external pure returns (bool) {
        bytes32 acc = leaf;
        for (uint256 i; i < proof.length; ++i) {
            acc = _hashPair(acc, proof[i]);
        }
        return acc == root;
    }

    function evalCondition(uint256 got, ParamCondition cond, uint256 want) external pure returns (bool) {
        if (cond == ParamCondition.EQUAL) return got == want;
        if (cond == ParamCondition.GREATER_THAN) return got > want;
        if (cond == ParamCondition.LESS_THAN) return got < want;
        if (cond == ParamCondition.GREATER_THAN_OR_EQUAL) return got >= want;
        if (cond == ParamCondition.LESS_THAN_OR_EQUAL) return got <= want;
        return got != want;
    }

    function _computeRoot(bytes32[] memory input) internal pure returns (bytes32) {
        uint256 len = input.length;
        if (len == 0) return bytes32(0);
        if (len == 1) return input[0];
        bytes32[] memory level = new bytes32[](len);
        for (uint256 i; i < len; ++i) level[i] = input[i];
        while (len > 1) {
            uint256 nextLen = (len + 1) / 2;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i; i < len; i += 2) {
                if (i + 1 == len) next[i / 2] = level[i];
                else next[i / 2] = _hashPair(level[i], level[i + 1]);
            }
            level = next;
            len = nextLen;
        }
        return level[0];
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }
}

contract PolicyInvariantTest is Test {
    PolicyInvariantHandler internal handler;

    function setUp() public {
        vm.warp(1_750_000_000);
        handler = new PolicyInvariantHandler();
        bytes4[] memory selectors = new bytes4[](5);
        selectors[0] = handler.addPermission.selector;
        selectors[1] = handler.recordSpend.selector;
        selectors[2] = handler.warpTime.selector;
        selectors[3] = handler.registerSession.selector;
        selectors[4] = handler.bumpEpoch.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    function invariant_permissionMerkleTreeIntegrity() public view {
        uint256 count = handler.leafCount();
        bytes32 root = handler.merkleRoot();
        for (uint256 i; i < count; ++i) {
            uint256 rules = handler.leafRuleCounts(i);
            assertEq(handler.leafEncodedLengths(i), 352 + 96 * rules);
            bytes32 leaf = handler.leaves(i);
            bytes32[] memory proof = handler.getProof(i);
            assertTrue(handler.verifyProof(leaf, proof, root));
        }
    }

    function invariant_rollingWindowSpendConservation() public view {
        uint128 winSum = handler.activeWindowSpend(uint64(block.timestamp));
        assertLe(winSum, handler.WINDOW_CAP());
        assertLe(handler.lifetimeSpent(), handler.LIFETIME_CAP());
    }

    function invariant_epochMonotonicAndRevokesPriorSessions() public view {
        uint64 epoch = handler.currentEpoch();
        assertEq(epoch, handler.maxSeenEpoch());
        uint256 n = handler.sessionCount();
        for (uint256 i; i < n; ++i) {
            uint64 sessEpoch = handler.sessionEpochs(i);
            if (sessEpoch < epoch) {
                assertFalse(handler.isSessionActive(i));
            } else {
                assertTrue(handler.isSessionActive(i));
            }
        }
    }

    function invariant_paramConditionComplementarity() public view {
        uint256 n = handler.recordedParamCount();
        for (uint256 i; i < n; ++i) {
            uint256 want = uint256(handler.recordedParams(i));
            uint256[3] memory probes = [want > 0 ? want - 1 : 0, want, want < type(uint256).max ? want + 1 : want];
            for (uint256 j; j < 3; ++j) {
                uint256 got = probes[j];
                assertEq(
                    handler.evalCondition(got, PolicyInvariantHandler.ParamCondition.EQUAL, want),
                    !handler.evalCondition(got, PolicyInvariantHandler.ParamCondition.NOT_EQUAL, want)
                );
                assertEq(
                    handler.evalCondition(got, PolicyInvariantHandler.ParamCondition.GREATER_THAN, want),
                    !handler.evalCondition(got, PolicyInvariantHandler.ParamCondition.LESS_THAN_OR_EQUAL, want)
                );
                assertEq(
                    handler.evalCondition(got, PolicyInvariantHandler.ParamCondition.LESS_THAN, want),
                    !handler.evalCondition(got, PolicyInvariantHandler.ParamCondition.GREATER_THAN_OR_EQUAL, want)
                );
            }
        }
    }
}

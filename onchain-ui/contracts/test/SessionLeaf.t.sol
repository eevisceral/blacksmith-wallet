// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

/// @notice Locks the SessionKeyValidator Permission abi.encode used as a merkle leaf.
contract SessionLeafTest is Test {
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

    address internal constant DEST = 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045;
    address internal constant USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;

    function _perm() internal pure returns (Permission memory p) {
        p.index = 0;
        p.target = address(0x1111111111111111111111111111111111111111);
        p.sig = 0xa9059cbb;
        p.valueLimit = 1000;
        p.executionRule = ExecutionRule(0, 0, 0);
        p.operation = Operation.Call;
    }

    function test_leafEncoding() public pure {
        Permission memory p = _perm();
        bytes memory enc = abi.encode(p);
        assertEq(enc.length, 352);
        assertEq(keccak256(enc), 0xd4254abddf801fed6a9eafe0ed21295eea9cb69a686bb4a4976f6f22f15bdd61);
    }

    function test_singleProofTailEncoding() public pure {
        Permission memory p = _perm();
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = bytes32(uint256(0xabc));
        bytes memory tail = abi.encode(p, proof);
        assertEq(keccak256(tail), 0x367a4d49ebe510638f41eca78b1852a1dd6a968116f56e8b4309363e116290d3);
    }

    function test_leafWithSingleParamRule() public pure {
        Permission memory p = _perm();
        p.rules = new ParamRule[](1);
        p.rules[0] = ParamRule({
            offset: 0,
            condition: ParamCondition.EQUAL,
            param: bytes32(uint256(uint160(DEST)))
        });
        bytes memory enc = abi.encode(p);
        assertEq(enc.length, 448);
        assertEq(keccak256(enc), 0xf1e68125cf3ef0db58fb4601e62aaa6c3044bcdb42f22b4f64798d9dc1b17fc8);
    }

    function test_leafWithTransferRecipientAndCapParamRules() public pure {
        Permission memory p;
        p.index = 0;
        p.target = USDC;
        p.sig = 0xa9059cbb;
        p.valueLimit = 0;
        p.rules = new ParamRule[](2);
        p.rules[0] = ParamRule({
            offset: 0,
            condition: ParamCondition.EQUAL,
            param: bytes32(uint256(uint160(DEST)))
        });
        p.rules[1] = ParamRule({
            offset: 32,
            condition: ParamCondition.LESS_THAN_OR_EQUAL,
            param: bytes32(uint256(1_000_000))
        });
        p.executionRule = ExecutionRule(0, 0, 0);
        p.operation = Operation.Call;

        bytes memory enc = abi.encode(p);
        assertEq(enc.length, 544);
        assertEq(keccak256(enc), 0xe918aa63b7493230684ae1eaca4f818e2aa7238ba4aefa662313a11880cee33f);
    }

    function test_leafWithAllParamConditions() public pure {
        assertEq(uint8(ParamCondition.EQUAL), 0);
        assertEq(uint8(ParamCondition.GREATER_THAN), 1);
        assertEq(uint8(ParamCondition.LESS_THAN), 2);
        assertEq(uint8(ParamCondition.GREATER_THAN_OR_EQUAL), 3);
        assertEq(uint8(ParamCondition.LESS_THAN_OR_EQUAL), 4);
        assertEq(uint8(ParamCondition.NOT_EQUAL), 5);

        Permission memory p = _perm();
        p.rules = new ParamRule[](6);
        p.rules[0] = ParamRule({offset: 0, condition: ParamCondition.EQUAL, param: bytes32(uint256(1))});
        p.rules[1] = ParamRule({offset: 32, condition: ParamCondition.GREATER_THAN, param: bytes32(uint256(2))});
        p.rules[2] = ParamRule({offset: 64, condition: ParamCondition.LESS_THAN, param: bytes32(uint256(3))});
        p.rules[3] = ParamRule({offset: 96, condition: ParamCondition.GREATER_THAN_OR_EQUAL, param: bytes32(uint256(4))});
        p.rules[4] = ParamRule({offset: 128, condition: ParamCondition.LESS_THAN_OR_EQUAL, param: bytes32(uint256(5))});
        p.rules[5] = ParamRule({offset: 160, condition: ParamCondition.NOT_EQUAL, param: bytes32(uint256(6))});

        bytes memory enc = abi.encode(p);
        assertEq(enc.length, 928);
        assertEq(keccak256(enc), 0x11361e7432d0bab7ce486df1957b06ba567af217a231dd000a075b2241c03f77);
    }

    function test_leafWithExecutionRule() public pure {
        Permission memory p = _perm();
        p.executionRule = ExecutionRule({validAfter: 1700000000, interval: 3600, runs: 24});
        bytes memory enc = abi.encode(p);
        assertEq(enc.length, 352);
        assertEq(keccak256(enc), 0x267da30f59800b6805a38f8044a2bd0a2a5a22440de3de144d9768be26916344);
    }

    function test_leafWithParamRulesAndExecutionRule() public pure {
        Permission memory p;
        p.index = 2;
        p.target = USDC;
        p.sig = 0xa9059cbb;
        p.valueLimit = 0;
        p.rules = new ParamRule[](2);
        p.rules[0] = ParamRule({
            offset: 0,
            condition: ParamCondition.EQUAL,
            param: bytes32(uint256(uint160(DEST)))
        });
        p.rules[1] = ParamRule({
            offset: 32,
            condition: ParamCondition.LESS_THAN_OR_EQUAL,
            param: bytes32(uint256(1_000_000))
        });
        p.executionRule = ExecutionRule({validAfter: 1700000000, interval: 86400, runs: 7});
        p.operation = Operation.Call;

        bytes memory enc = abi.encode(p);
        assertEq(enc.length, 544);
        assertEq(keccak256(enc), 0x3c90a59ffdad53be02084aa9c71eaf6a51fcba6f6b4fa1a83bd474a7927978e8);
    }

    function test_leafWithDelegateCallOperation() public pure {
        Permission memory p = _perm();
        p.operation = Operation.DelegateCall;
        bytes memory enc = abi.encode(p);
        assertEq(enc.length, 352);
        assertNotEq(keccak256(enc), keccak256(abi.encode(_perm())));
        assertEq(keccak256(enc), 0x62f2c7a0cddadb444b44d914263d78788450094d5810f92fc9692fccd77f1e74);
    }

    function test_batchTailEncoding() public pure {
        Permission memory a = _perm();
        Permission memory b = _perm();
        b.index = 1;
        b.sig = 0x095ea7b3;
        Permission[] memory ps = new Permission[](2);
        ps[0] = a;
        ps[1] = b;
        bytes32[][] memory proofs = new bytes32[][](2);
        proofs[0] = new bytes32[](1);
        proofs[0][0] = bytes32(uint256(0xabc));
        proofs[1] = new bytes32[](1);
        proofs[1][0] = bytes32(uint256(0xdef));
        bytes memory tail = abi.encode(ps, proofs);
        assertEq(keccak256(tail), 0x0c912ba9af8b4e5c1ec1b0d815bcdb5fc8722ccee9c069ace957e1e540783574);
    }

    function test_batchTailWithVariableParamRules() public pure {
        Permission memory a;
        a.index = 2;
        a.target = USDC;
        a.sig = 0xa9059cbb;
        a.valueLimit = 0;
        a.rules = new ParamRule[](2);
        a.rules[0] = ParamRule({
            offset: 0,
            condition: ParamCondition.EQUAL,
            param: bytes32(uint256(uint160(DEST)))
        });
        a.rules[1] = ParamRule({
            offset: 32,
            condition: ParamCondition.LESS_THAN_OR_EQUAL,
            param: bytes32(uint256(1_000_000))
        });
        a.executionRule = ExecutionRule({validAfter: 1700000000, interval: 86400, runs: 7});
        a.operation = Operation.Call;

        Permission memory b;
        b.index = 3;
        b.target = USDC;
        b.sig = 0x095ea7b3;
        b.valueLimit = 0;
        b.rules = new ParamRule[](1);
        b.rules[0] = ParamRule({
            offset: 32,
            condition: ParamCondition.LESS_THAN_OR_EQUAL,
            param: bytes32(uint256(500_000))
        });
        b.executionRule = ExecutionRule(0, 0, 0);
        b.operation = Operation.Call;

        Permission[] memory ps = new Permission[](2);
        ps[0] = a;
        ps[1] = b;
        bytes32[][] memory proofs = new bytes32[][](2);
        proofs[0] = new bytes32[](1);
        proofs[0][0] = bytes32(uint256(0xabc));
        proofs[1] = new bytes32[](1);
        proofs[1][0] = bytes32(uint256(0xdef));

        bytes memory tail = abi.encode(ps, proofs);
        assertEq(keccak256(tail), 0xaa5943287a00ba087f211ceaadd8ececf7d70e2fcf4d44b283b873c4241b881e);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script, console2} from "forge-std/Script.sol";
import {ISLHDSAVerifier} from "../src/ISLHDSAVerifier.sol";
import {SLHDSASHA2128sOpt} from "../src/SLHDSASHA2128sOpt.sol";
import {PQVaultFactory} from "../src/PQVaultFactory.sol";

/// @title DeployPQ
/// @notice Deterministic CREATE2 deployment via Nick's factory (0x4e59b448...).
///         Run with Foundry `--account` keystore (never `--private-key`).
contract DeployPQ is Script {
    address public constant NICK_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 public constant FIRST_RELEASE_PROFILE_ID =
        0x56636da62bc56c219e33f2440e3a222dd2aa05b114415cb6cea06ea53b67c952;
    bytes32 public constant DEFAULT_SALT = bytes32(0);

    error UnsupportedChain(uint256 chainId);
    error NickFactoryMissing();
    error Create2DeployFailed();

    function predictVerifier(bytes32 salt) public pure returns (address) {
        bytes32 initHash = keccak256(type(SLHDSASHA2128sOpt).creationCode);
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK_FACTORY, salt, initHash)))));
    }

    function predictFactory(address verifierAddr, bytes32 salt) public pure returns (address) {
        bytes32 initHash = keccak256(
            abi.encodePacked(type(PQVaultFactory).creationCode, abi.encode(ISLHDSAVerifier(verifierAddr), FIRST_RELEASE_PROFILE_ID))
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK_FACTORY, salt, initHash)))));
    }

    function run() external {
        if (block.chainid != 1) revert UnsupportedChain(block.chainid);
        if (NICK_FACTORY.code.length == 0) revert NickFactoryMissing();

        address verifierAddr = predictVerifier(DEFAULT_SALT);
        address factoryAddr = predictFactory(verifierAddr, DEFAULT_SALT);

        vm.startBroadcast();
        if (verifierAddr.code.length == 0) {
            (bool ok, ) = NICK_FACTORY.call(abi.encodePacked(DEFAULT_SALT, type(SLHDSASHA2128sOpt).creationCode));
            if (!ok || verifierAddr.code.length == 0) revert Create2DeployFailed();
        }
        if (factoryAddr.code.length == 0) {
            bytes memory init = abi.encodePacked(
                type(PQVaultFactory).creationCode,
                abi.encode(ISLHDSAVerifier(verifierAddr), FIRST_RELEASE_PROFILE_ID)
            );
            (bool ok, ) = NICK_FACTORY.call(abi.encodePacked(DEFAULT_SALT, init));
            if (!ok || factoryAddr.code.length == 0) revert Create2DeployFailed();
        }
        vm.stopBroadcast();

        console2.log("SLHDSASHA2128sOpt:", verifierAddr);
        console2.log("PQVaultFactory:   ", factoryAddr);
        console2.logBytes32(verifierAddr.codehash);
        console2.logBytes32(factoryAddr.codehash);
    }
}

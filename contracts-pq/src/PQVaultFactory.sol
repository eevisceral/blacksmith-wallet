// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISLHDSAVerifier} from "./ISLHDSAVerifier.sol";
import {PQVault} from "./PQVault.sol";

/// @title PQVaultFactory
/// @notice Permissionless CREATE2 factory for immutable PQVault deployments (P04, W04).
///         Pins an immutable verifier and profileId. Idempotent for exact matching config;
///         fails closed on unexpected existing code or invalid keys.
contract PQVaultFactory {
    ISLHDSAVerifier public immutable VERIFIER;
    bytes32 public immutable PROFILE_ID;

    error InvalidConfig();
    error UnexpectedExistingCode(address predicted);

    event VaultDeployed(
        address indexed vault,
        bytes32 indexed salt,
        bytes32 dailyPkFingerprint,
        bytes32 recoveryPkFingerprint
    );

    constructor(ISLHDSAVerifier verifier_, bytes32 profileId_) {
        if (address(verifier_) == address(0) || address(verifier_).code.length == 0 || profileId_ == bytes32(0)) {
            revert InvalidConfig();
        }
        VERIFIER = verifier_;
        PROFILE_ID = profileId_;
    }

    function verifier() external view returns (address) {
        return address(VERIFIER);
    }

    function profileId() external view returns (bytes32) {
        return PROFILE_ID;
    }

    function predictVault(
        bytes32 initialDailyPk,
        bytes32 initialRecoveryPk,
        bytes32 salt
    ) public view returns (address) {
        bytes32 initCodeHash = keccak256(_initCode(initialDailyPk, initialRecoveryPk));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }

    function createVault(
        bytes32 initialDailyPk,
        bytes32 initialRecoveryPk,
        bytes32 salt
    ) external returns (address vault) {
        if (
            initialDailyPk == bytes32(0) ||
            initialRecoveryPk == bytes32(0) ||
            initialDailyPk == initialRecoveryPk
        ) {
            revert InvalidConfig();
        }

        address predicted = predictVault(initialDailyPk, initialRecoveryPk, salt);
        if (predicted.code.length > 0) {
            // Idempotent only if existing contract matches pinned verifier and profileId
            try PQVault(payable(predicted)).verifier() returns (address v) {
                if (v != address(VERIFIER)) revert UnexpectedExistingCode(predicted);
            } catch {
                revert UnexpectedExistingCode(predicted);
            }
            try PQVault(payable(predicted)).profileId() returns (bytes32 p) {
                if (p != PROFILE_ID) revert UnexpectedExistingCode(predicted);
            } catch {
                revert UnexpectedExistingCode(predicted);
            }
            return predicted;
        }

        vault = address(new PQVault{salt: salt}(VERIFIER, PROFILE_ID, initialDailyPk, initialRecoveryPk));
        if (vault != predicted) revert UnexpectedExistingCode(vault);

        emit VaultDeployed(
            vault,
            salt,
            keccak256(abi.encodePacked(initialDailyPk)),
            keccak256(abi.encodePacked(initialRecoveryPk))
        );
    }

    function _initCode(bytes32 initialDailyPk, bytes32 initialRecoveryPk) private view returns (bytes memory) {
        return abi.encodePacked(
            type(PQVault).creationCode,
            abi.encode(VERIFIER, PROFILE_ID, initialDailyPk, initialRecoveryPk)
        );
    }
}

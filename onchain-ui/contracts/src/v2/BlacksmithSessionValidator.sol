// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title BlacksmithSessionValidator
/// @notice ERC-7579 Validator (Module Type 1) supporting ECDSA session keys,
///         Merkle-verified Permission trees (target, selector, valueLimit, ParamRule[], ExecutionRule),
///         and O(1) `bumpEpoch()` bulk revocation without per-key storage deletion.
/// @dev Isolated under src/v2/; does not touch immutable V1 freeze contracts.
///      Permission ABI encoding matches `mcp/session-merkle.mjs` and `test/SessionLeaf.t.sol`.
contract BlacksmithSessionValidator {
    uint256 public constant MODULE_TYPE_VALIDATOR = 1;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    // EIP-2 secp256k1n / 2 for low-S canonical ECDSA signature check
    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes4 internal constant ERC7579_EXECUTE_SELECTOR = 0xe9ae5c53;
    bytes1 internal constant CALLTYPE_SINGLE = 0x00;
    bytes1 internal constant CALLTYPE_BATCH = 0x01;
    bytes1 internal constant CALLTYPE_DELEGATECALL = 0xff;

    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
        bytes signature;
    }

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

    struct Execution {
        address target;
        uint256 value;
        bytes callData;
    }

    struct SessionData {
        bytes32 merkleRoot;
        uint64 epoch;
        uint48 validAfter;
        uint48 validUntil;
        bool active;
    }

    struct ExecutionUsage {
        uint48 lastUsed;
        uint48 runsUsed;
    }

    mapping(address account => bool) internal _initialized;
    mapping(address account => uint64) public accountEpoch;
    mapping(address account => mapping(address sessionKey => SessionData)) internal _sessions;
    mapping(
        address account => mapping(uint64 epoch => mapping(address sessionKey => mapping(uint32 permIndex => ExecutionUsage)))
    ) internal _execUsage;

    event ValidatorInstalled(address indexed account, uint64 epoch);
    event ValidatorUninstalled(address indexed account, uint64 nextEpoch);
    event SessionEnabled(
        address indexed account,
        address indexed sessionKey,
        bytes32 merkleRoot,
        uint64 epoch,
        uint48 validAfter,
        uint48 validUntil
    );
    event SessionDisabled(address indexed account, address indexed sessionKey, uint64 epoch);
    event EpochBumped(address indexed account, uint64 newEpoch);

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error ZeroAddress();
    error InvalidValidityWindow(uint48 validAfter, uint48 validUntil);

    modifier onlyInitialized() {
        if (!_initialized[msg.sender]) revert NotInitialized(msg.sender);
        _;
    }

    // -------------------------------------------------------------------------
    // ERC-7579 IModule Lifecycle
    // -------------------------------------------------------------------------

    /// @notice Install validator for `msg.sender`. Optionally registers an initial session key.
    /// @param data Empty bytes, or ABI-encoded `(address sessionKey, bytes32 merkleRoot, uint48 validAfter, uint48 validUntil)`.
    function onInstall(bytes calldata data) external {
        if (_initialized[msg.sender]) revert AlreadyInitialized(msg.sender);
        _initialized[msg.sender] = true;
        uint64 epoch = accountEpoch[msg.sender];

        emit ValidatorInstalled(msg.sender, epoch);

        if (data.length > 0) {
            (address sessionKey, bytes32 merkleRoot, uint48 validAfter, uint48 validUntil) =
                abi.decode(data, (address, bytes32, uint48, uint48));
            _enableSession(msg.sender, sessionKey, merkleRoot, validAfter, validUntil, epoch);
        }
    }

    /// @notice Uninstall validator for `msg.sender` and bump epoch in O(1) to invalidate all sessions.
    /// @param data Empty bytes or ABI-encoded `(address sessionKey)`.
    function onUninstall(bytes calldata data) external onlyInitialized {
        uint64 prevEpoch = accountEpoch[msg.sender];
        if (data.length >= 32) {
            address sessionKey = abi.decode(data, (address));
            if (sessionKey != address(0) && _sessions[msg.sender][sessionKey].active) {
                _sessions[msg.sender][sessionKey].active = false;
                emit SessionDisabled(msg.sender, sessionKey, prevEpoch);
            }
        }

        uint64 nextEpoch = prevEpoch + 1;
        accountEpoch[msg.sender] = nextEpoch;
        _initialized[msg.sender] = false;

        emit EpochBumped(msg.sender, nextEpoch);
        emit ValidatorUninstalled(msg.sender, nextEpoch);
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    function isInitialized(address smartAccount) external view returns (bool) {
        return _initialized[smartAccount];
    }

    // -------------------------------------------------------------------------
    // Session Management & O(1) Epoch Revocation
    // -------------------------------------------------------------------------

    function enableSession(address sessionKey, bytes32 merkleRoot, uint48 validAfter, uint48 validUntil)
        external
        onlyInitialized
    {
        _enableSession(msg.sender, sessionKey, merkleRoot, validAfter, validUntil, accountEpoch[msg.sender]);
    }

    function disableSession(address sessionKey) external onlyInitialized {
        if (sessionKey == address(0)) revert ZeroAddress();
        SessionData storage s = _sessions[msg.sender][sessionKey];
        if (s.active) {
            s.active = false;
            emit SessionDisabled(msg.sender, sessionKey, accountEpoch[msg.sender]);
        }
    }

    /// @notice O(1) bulk revocation: increments `accountEpoch[msg.sender]` so every prior
    ///         session key immediately fails validation without per-key storage deletion.
    function bumpEpoch() external onlyInitialized returns (uint64 newEpoch) {
        newEpoch = accountEpoch[msg.sender] + 1;
        accountEpoch[msg.sender] = newEpoch;
        emit EpochBumped(msg.sender, newEpoch);
    }

    // -------------------------------------------------------------------------
    // ERC-7579 IValidator
    // -------------------------------------------------------------------------

    /// @notice Validate an EntryPoint v0.7 `PackedUserOperation` signed by an active session key.
    /// @dev `userOp.signature` layout:
    ///      `sessionKey (20 bytes) || ecdsaSig (65 bytes, personal_sign) || optional Merkle proof tail`.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        returns (uint256 validationData)
    {
        address account = msg.sender;
        if (!_initialized[account] || userOp.sender != account) {
            return SIG_VALIDATION_FAILED;
        }

        bytes calldata sig = userOp.signature;
        if (sig.length < 85) {
            return SIG_VALIDATION_FAILED;
        }

        address sessionKey = address(bytes20(sig[:20]));
        if (sessionKey == address(0)) {
            return SIG_VALIDATION_FAILED;
        }

        SessionData memory s = _sessions[account][sessionKey];
        uint64 curEpoch = accountEpoch[account];
        if (!s.active || s.epoch != curEpoch) {
            return SIG_VALIDATION_FAILED;
        }

        // Verify EIP-191 personal_sign ECDSA signature with strict EIP-2 low-S check
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", userOpHash));
        if (!_verifyEcdsa(digest, sig[20:85], sessionKey)) {
            return SIG_VALIDATION_FAILED;
        }

        uint48 effectiveValidAfter = s.validAfter;
        uint48 effectiveValidUntil = s.validUntil;

        // If merkleRoot == 0, session is unrestricted (requires exact 85-byte signature)
        if (s.merkleRoot == bytes32(0)) {
            if (sig.length != 85) return SIG_VALIDATION_FAILED;
            return _packValidationData(effectiveValidAfter, effectiveValidUntil);
        }

        // Restricted session: validate ERC-7579 execute calldata against Merkle permission proofs
        if (sig.length == 85) return SIG_VALIDATION_FAILED;
        (bool ok, uint48 permValidAfter) =
            _validateMerklePermissions(account, curEpoch, sessionKey, s.merkleRoot, userOp.callData, sig[85:]);
        if (!ok) {
            return SIG_VALIDATION_FAILED;
        }

        if (permValidAfter > effectiveValidAfter) {
            effectiveValidAfter = permValidAfter;
        }
        if (effectiveValidUntil != 0 && effectiveValidAfter >= effectiveValidUntil) {
            return SIG_VALIDATION_FAILED;
        }

        return _packValidationData(effectiveValidAfter, effectiveValidUntil);
    }

    /// @notice Session keys are bounded to UserOp callData permissions and never sign arbitrary ERC-1271 messages.
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return ERC1271_INVALID;
    }

    // -------------------------------------------------------------------------
    // View Helpers
    // -------------------------------------------------------------------------

    function isSessionActive(address account, address sessionKey) external view returns (bool) {
        if (!_initialized[account]) return false;
        SessionData memory s = _sessions[account][sessionKey];
        return s.active && s.epoch == accountEpoch[account];
    }

    function getSession(address account, address sessionKey) external view returns (SessionData memory) {
        return _sessions[account][sessionKey];
    }

    function getExecutionUsage(address account, address sessionKey, uint32 permIndex)
        external
        view
        returns (uint48 lastUsed, uint48 runsUsed)
    {
        ExecutionUsage memory u = _execUsage[account][accountEpoch[account]][sessionKey][permIndex];
        return (u.lastUsed, u.runsUsed);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _enableSession(
        address account,
        address sessionKey,
        bytes32 merkleRoot,
        uint48 validAfter,
        uint48 validUntil,
        uint64 epoch
    ) internal {
        if (sessionKey == address(0)) revert ZeroAddress();
        if (validUntil != 0 && validUntil <= validAfter) {
            revert InvalidValidityWindow(validAfter, validUntil);
        }

        _sessions[account][sessionKey] = SessionData({
            merkleRoot: merkleRoot,
            epoch: epoch,
            validAfter: validAfter,
            validUntil: validUntil,
            active: true
        });

        emit SessionEnabled(account, sessionKey, merkleRoot, epoch, validAfter, validUntil);
    }

    function _validateMerklePermissions(
        address account,
        uint64 epoch,
        address sessionKey,
        bytes32 merkleRoot,
        bytes calldata callData,
        bytes calldata proofTail
    ) internal returns (bool ok, uint48 maxValidAfter) {
        if (callData.length < 4 || bytes4(callData[:4]) != ERC7579_EXECUTE_SELECTOR) {
            return (false, 0);
        }

        (bytes32 mode, bytes memory executionCalldata) = abi.decode(callData[4:], (bytes32, bytes));
        bytes1 callType = bytes1(mode);

        if (callType == CALLTYPE_SINGLE) {
            if (executionCalldata.length < 52) return (false, 0);
            address target;
            uint256 value;
            assembly {
                target := shr(96, mload(add(executionCalldata, 32)))
                value := mload(add(executionCalldata, 52))
            }
            bytes memory innerData = _sliceMemory(executionCalldata, 52);
            (Permission memory perm, bytes32[] memory proof) = abi.decode(proofTail, (Permission, bytes32[]));
            if (perm.operation != Operation.Call) return (false, 0);
            if (!_checkSinglePermission(account, epoch, sessionKey, merkleRoot, perm, proof, target, value, innerData))
            {
                return (false, 0);
            }
            return (true, perm.executionRule.validAfter);
        }

        if (callType == CALLTYPE_BATCH) {
            Execution[] memory execs = abi.decode(executionCalldata, (Execution[]));
            (Permission[] memory perms, bytes32[][] memory proofs) = abi.decode(proofTail, (Permission[], bytes32[][]));
            uint256 n = execs.length;
            if (n == 0 || perms.length != n || proofs.length != n) return (false, 0);

            for (uint256 i; i < n; ++i) {
                if (perms[i].operation != Operation.Call) return (false, 0);
                if (
                    !_checkSinglePermission(
                        account,
                        epoch,
                        sessionKey,
                        merkleRoot,
                        perms[i],
                        proofs[i],
                        execs[i].target,
                        execs[i].value,
                        execs[i].callData
                    )
                ) {
                    return (false, 0);
                }
                if (perms[i].executionRule.validAfter > maxValidAfter) {
                    maxValidAfter = perms[i].executionRule.validAfter;
                }
            }
            return (true, maxValidAfter);
        }

        if (callType == CALLTYPE_DELEGATECALL) {
            if (executionCalldata.length < 20) return (false, 0);
            address target;
            assembly {
                target := shr(96, mload(add(executionCalldata, 32)))
            }
            bytes memory innerData = _sliceMemory(executionCalldata, 20);
            (Permission memory perm, bytes32[] memory proof) = abi.decode(proofTail, (Permission, bytes32[]));
            if (perm.operation != Operation.DelegateCall) return (false, 0);
            if (!_checkSinglePermission(account, epoch, sessionKey, merkleRoot, perm, proof, target, 0, innerData)) {
                return (false, 0);
            }
            return (true, perm.executionRule.validAfter);
        }

        return (false, 0);
    }

    function _checkSinglePermission(
        address account,
        uint64 epoch,
        address sessionKey,
        bytes32 merkleRoot,
        Permission memory perm,
        bytes32[] memory proof,
        address target,
        uint256 value,
        bytes memory data
    ) internal returns (bool) {
        // 1. Verify Merkle leaf membership
        bytes32 leaf = keccak256(abi.encode(perm));
        if (!_verifyMerkleProof(leaf, proof, merkleRoot)) return false;

        // 2. Verify target, valueLimit, and selector
        if (perm.target != target) return false;
        if (value > perm.valueLimit) return false;

        if (perm.sig == bytes4(0)) {
            if (data.length != 0) return false;
        } else {
            if (data.length < 4) return false;
            bytes4 gotSel;
            assembly {
                gotSel := mload(add(data, 32))
            }
            if (gotSel != perm.sig) return false;
            // No standing withdrawal authority for session keys.
            if (gotSel == 0x095ea7b3 || gotSel == 0x39509351 || gotSel == 0xa22cb465) return false;
        }

        // 3. Verify ParamRule[] against callData arguments
        uint256 ruleLen = perm.rules.length;
        for (uint256 i; i < ruleLen; ++i) {
            ParamRule memory r = perm.rules[i];
            if (r.offset > data.length || data.length < 4 || r.offset > data.length - 4) return false;
            uint256 argOffset = 4 + r.offset;
            if (data.length - argOffset < 32) return false;

            uint256 got;
            assembly {
                got := mload(add(add(data, 32), argOffset))
            }
            if (!_evalParamCondition(got, r.condition, uint256(r.param))) return false;
        }

        // 4. Enforce ExecutionRule run count / interval
        ExecutionRule memory er = perm.executionRule;
        if (er.runs > 0) {
            ExecutionUsage storage usage = _execUsage[account][epoch][sessionKey][perm.index];
            uint48 nowTs = uint48(block.timestamp);
            if (er.interval > 0) {
                if (usage.lastUsed == 0 || nowTs >= usage.lastUsed + er.interval) {
                    usage.lastUsed = nowTs;
                    usage.runsUsed = 1;
                } else {
                    if (usage.runsUsed >= er.runs) return false;
                    usage.runsUsed += 1;
                }
            } else {
                if (usage.runsUsed >= er.runs) return false;
                usage.lastUsed = nowTs;
                usage.runsUsed += 1;
            }
        }

        return true;
    }

    function _evalParamCondition(uint256 got, ParamCondition cond, uint256 want) internal pure returns (bool) {
        if (cond == ParamCondition.EQUAL) return got == want;
        if (cond == ParamCondition.GREATER_THAN) return got > want;
        if (cond == ParamCondition.LESS_THAN) return got < want;
        if (cond == ParamCondition.GREATER_THAN_OR_EQUAL) return got >= want;
        if (cond == ParamCondition.LESS_THAN_OR_EQUAL) return got <= want;
        return got != want;
    }

    function _verifyMerkleProof(bytes32 leaf, bytes32[] memory proof, bytes32 root) internal pure returns (bool) {
        bytes32 acc = leaf;
        uint256 len = proof.length;
        for (uint256 i; i < len; ++i) {
            bytes32 sibling = proof[i];
            acc = acc < sibling
                ? keccak256(abi.encodePacked(acc, sibling))
                : keccak256(abi.encodePacked(sibling, acc));
        }
        return acc == root;
    }

    function _verifyEcdsa(bytes32 digest, bytes calldata sig, address expectedSigner) internal pure returns (bool) {
        if (sig.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (uint256(s) > SECP256K1_HALF_N) return false;
        if (v != 27 && v != 28) return false;
        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == expectedSigner;
    }

    function _packValidationData(uint48 validAfter, uint48 validUntil) internal pure returns (uint256) {
        return (uint256(validUntil) << 160) | (uint256(validAfter) << 208);
    }

    function _sliceMemory(bytes memory src, uint256 start) internal pure returns (bytes memory out) {
        uint256 outLen = src.length - start;
        out = new bytes(outLen);
        uint256 srcPtr;
        uint256 dstPtr;
        assembly {
            srcPtr := add(add(src, 32), start)
            dstPtr := add(out, 32)
        }
        for (uint256 i; i < outLen; i += 32) {
            assembly {
                mstore(add(dstPtr, i), mload(add(srcPtr, i)))
            }
        }
    }
}

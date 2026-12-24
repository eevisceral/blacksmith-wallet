// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISLHDSAVerifier} from "./ISLHDSAVerifier.sol";

/// @title PQVault
/// @notice Immutable Ethereum L1 native ETH post-quantum savings vault (W04).
///         All spending and key-management authority is enforced solely by pure external
///         FIPS 205 SLH-DSA-SHA2-128s signatures from independent daily and recovery keys.
///         No ECDSA owner, no proxy/upgrade, no admin key, no vault gas reimbursement.
contract PQVault {
    bytes8 private constant MAGIC_OP = "BKVLT001";
    bytes8 private constant MAGIC_PK = "BKVPK001";

    uint8 private constant OP_PAY = 1;
    uint8 private constant OP_VOID = 2;
    uint8 private constant OP_ROTATE = 3;
    uint8 private constant OP_START_RECOVERY = 4;
    uint8 private constant OP_CANCEL_RECOVERY = 5;

    uint8 private constant ROLE_DAILY = 1;
    uint8 private constant ROLE_RECOVERY = 2;

    uint8 private constant MASK_DAILY = 1;
    uint8 private constant MASK_RECOVERY = 2;
    uint8 private constant MASK_BOTH = 3;

    uint256 private constant HEADER_LEN = 97;
    uint256 private constant MAX_OP_LEN = 514;
    uint256 private constant MAX_LEGS = 8;
    uint256 private constant LEG_LEN = 52;
    uint256 private constant ROTATE_LEN = 162;
    uint256 private constant START_RECOVERY_LEN = 161;
    uint256 private constant CANCEL_RECOVERY_LEN = 129;

    uint256 public constant ORDINARY_MAX_WINDOW = 1 hours;
    uint256 public constant MGMT_MAX_WINDOW = 7 days;

    // Locked Decision D6: finalization window is [start + 48h, start + 48h + 7d).
    uint64 public constant RECOVERY_DELAY = 48 hours;
    uint64 public constant RECOVERY_FINALIZE_WINDOW = 7 days;

    // 30,000-gas effective recipient budget:
    // cold account (2,600) + value transfer (9,000) + ceil(30,000 * 64 / 63) (30,477) = 42,077 caller headroom.
    uint256 public constant RECIPIENT_CALL_GAS = 30_000;
    uint256 public constant RECIPIENT_CALLER_HEADROOM = 42_077;

    ISLHDSAVerifier private immutable VERIFIER;
    bytes32 private immutable PROFILE_ID;

    bytes32 public dailyPk;
    bytes32 public recoveryPk;
    uint64 public epoch;
    uint64 public ordinarySeq;
    uint64 public controlSeq;
    uint64 public recoverySeq;

    struct PendingRecovery {
        bytes32 pendingId;
        bytes32 pendingDailyPk;
        bytes32 pendingRecoveryPk;
        uint64 startSeq;
        uint64 startTime;
        uint64 eligibleAt;
        uint64 expiresAt;
        bool active;
    }

    PendingRecovery private _pending;
    uint256 private _locked;

    error InvalidConfig();
    error ReentrantCall();
    error InvalidOperation();
    error InvalidWindow();
    error InvalidSignature();
    error RecoveryPending();
    error NoPendingRecovery();
    error PendingIdMismatch();
    error RecoveryNotEligible();
    error RecoveryExpiredError();
    error RecoveryNotExpired();
    error CounterExhausted();
    error InsufficientBalance();
    error InsufficientGasForRecipient();
    error TransferFailed(uint8 index, address recipient, uint256 amount);

    event VaultCreated(
        address indexed vault,
        address indexed verifier,
        bytes32 indexed profileId,
        bytes32 dailyPkFingerprint,
        bytes32 recoveryPkFingerprint
    );
    event Received(address indexed from, uint256 amount);
    event Paid(
        address indexed vault,
        uint64 indexed epoch,
        uint64 indexed sequence,
        bytes32 operationId,
        uint8 legCount,
        uint256 totalAmount
    );
    event LegTransferred(bytes32 indexed operationId, uint8 index, address indexed recipient, uint256 amount);
    event Voided(address indexed vault, uint64 indexed epoch, uint64 indexed sequence, bytes32 operationId);
    event Rotated(
        address indexed vault,
        uint64 indexed newEpoch,
        uint64 indexed controlSequence,
        bytes32 operationId,
        uint8 changeMask,
        bytes32 newDailyPkFingerprint,
        bytes32 newRecoveryPkFingerprint
    );
    event RecoveryStarted(
        address indexed vault,
        uint64 indexed frozenEpoch,
        uint64 indexed startSequence,
        bytes32 pendingId,
        bytes32 pendingDailyPkFingerprint,
        bytes32 pendingRecoveryPkFingerprint,
        uint64 eligibleAt,
        uint64 expiresAt
    );
    event RecoveryCancelled(
        address indexed vault,
        uint64 indexed newEpoch,
        bytes32 indexed pendingId,
        bytes32 operationId
    );
    event RecoveryFinalized(
        address indexed vault,
        uint64 indexed newEpoch,
        bytes32 indexed pendingId,
        bytes32 newDailyPkFingerprint,
        bytes32 newRecoveryPkFingerprint
    );
    event RecoveryExpired(address indexed vault, uint64 indexed newEpoch, bytes32 indexed pendingId);

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(
        ISLHDSAVerifier verifier_,
        bytes32 profileId_,
        bytes32 initialDailyPk_,
        bytes32 initialRecoveryPk_
    ) {
        if (
            address(verifier_) == address(0) ||
            address(verifier_).code.length == 0 ||
            profileId_ == bytes32(0) ||
            initialDailyPk_ == bytes32(0) ||
            initialRecoveryPk_ == bytes32(0) ||
            initialDailyPk_ == initialRecoveryPk_
        ) {
            revert InvalidConfig();
        }
        VERIFIER = verifier_;
        PROFILE_ID = profileId_;
        dailyPk = initialDailyPk_;
        recoveryPk = initialRecoveryPk_;
        _locked = 1;

        emit VaultCreated(
            address(this),
            address(verifier_),
            profileId_,
            keccak256(abi.encodePacked(initialDailyPk_)),
            keccak256(abi.encodePacked(initialRecoveryPk_))
        );
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    function verifier() external view returns (address) {
        return address(VERIFIER);
    }

    function profileId() external view returns (bytes32) {
        return PROFILE_ID;
    }

    function vaultState()
        external
        view
        returns (
            bytes32 dailyPk_,
            bytes32 recoveryPk_,
            uint64 epoch_,
            uint64 ordinarySeq_,
            uint64 controlSeq_,
            uint64 recoverySeq_,
            bool recoveryActive_
        )
    {
        return (dailyPk, recoveryPk, epoch, ordinarySeq, controlSeq, recoverySeq, _pending.active);
    }

    function pendingRecovery() external view returns (PendingRecovery memory) {
        return _pending;
    }

    /// @notice Execute 1..8 atomic native ETH transfers authorized by the daily PQ key.
    function pay(bytes calldata op, bytes calldata dailySig) external nonReentrant {
        if (_pending.active) revert RecoveryPending();
        uint64 seq = ordinarySeq;
        if (seq == type(uint64).max) revert CounterExhausted();

        _validateHeader(op, OP_PAY, epoch, seq, ORDINARY_MAX_WINDOW);

        if (op.length < HEADER_LEN + 1 + LEG_LEN) revert InvalidOperation();
        uint8 count = uint8(op[HEADER_LEN]);
        if (count == 0 || count > MAX_LEGS) revert InvalidOperation();
        if (op.length != HEADER_LEN + 1 + uint256(count) * LEG_LEN) revert InvalidOperation();

        uint256 totalAmount = 0;
        uint256 off = HEADER_LEN + 1;
        for (uint8 i = 0; i < count; i++) {
            address recipient = _readAddress(op, off);
            uint256 amount = _readUint256(op, off + 20);
            if (recipient == address(0) || recipient == address(this) || amount == 0) {
                revert InvalidOperation();
            }
            totalAmount += amount;
            off += LEG_LEN;
        }
        if (totalAmount > address(this).balance) revert InsufficientBalance();

        if (!VERIFIER.verify(dailyPk, op, dailySig)) revert InvalidSignature();

        ordinarySeq = seq + 1;
        bytes32 opId = keccak256(abi.encodePacked("BKVLT001:OPID", op));

        off = HEADER_LEN + 1;
        for (uint8 i = 0; i < count; i++) {
            address recipient = _readAddress(op, off);
            uint256 amount = _readUint256(op, off + 20);
            _transferEth(i, recipient, amount);
            emit LegTransferred(opId, i, recipient, amount);
            off += LEG_LEN;
        }

        emit Paid(address(this), epoch, seq, opId, count, totalAmount);
    }

    /// @notice Consume the current ordinary sequence without moving funds (cancels pending PAY).
    function voidOp(bytes calldata op, bytes calldata dailySig) external nonReentrant {
        if (_pending.active) revert RecoveryPending();
        uint64 seq = ordinarySeq;
        if (seq == type(uint64).max) revert CounterExhausted();

        _validateHeader(op, OP_VOID, epoch, seq, ORDINARY_MAX_WINDOW);
        if (op.length != HEADER_LEN) revert InvalidOperation();

        if (!VERIFIER.verify(dailyPk, op, dailySig)) revert InvalidSignature();

        ordinarySeq = seq + 1;
        bytes32 opId = keccak256(abi.encodePacked("BKVLT001:OPID", op));
        emit Voided(address(this), epoch, seq, opId);
    }

    /// @notice Cooperatively rotate daily, recovery, or both keys.
    ///         Requires current daily + current recovery signatures and possession proofs
    ///         for each changed key in daily-then-recovery order.
    function rotate(
        bytes calldata op,
        bytes calldata dailySig,
        bytes calldata recoverySig,
        bytes[] calldata possessionSigs
    ) external nonReentrant {
        if (_pending.active) revert RecoveryPending();
        uint64 seq = controlSeq;
        uint64 curEpoch = epoch;
        if (seq == type(uint64).max || curEpoch == type(uint64).max) revert CounterExhausted();

        _validateHeader(op, OP_ROTATE, curEpoch, seq, MGMT_MAX_WINDOW);
        if (op.length != ROTATE_LEN) revert InvalidOperation();

        uint8 changeMask = uint8(op[HEADER_LEN]);
        if (changeMask != MASK_DAILY && changeMask != MASK_RECOVERY && changeMask != MASK_BOTH) {
            revert InvalidOperation();
        }

        bytes32 newDaily = _readBytes32(op, HEADER_LEN + 1);
        bytes32 newRecovery = _readBytes32(op, HEADER_LEN + 33);
        if (newDaily == bytes32(0) || newRecovery == bytes32(0) || newDaily == newRecovery) {
            revert InvalidOperation();
        }

        bytes32 curDaily = dailyPk;
        bytes32 curRecovery = recoveryPk;
        bool changeDaily = (changeMask & MASK_DAILY) != 0;
        bool changeRecovery = (changeMask & MASK_RECOVERY) != 0;

        if (changeDaily) {
            if (newDaily == curDaily) revert InvalidOperation();
        } else {
            if (newDaily != curDaily) revert InvalidOperation();
        }

        if (changeRecovery) {
            if (newRecovery == curRecovery) revert InvalidOperation();
        } else {
            if (newRecovery != curRecovery) revert InvalidOperation();
        }

        uint256 expectedProofs = (changeDaily && changeRecovery) ? 2 : 1;
        if (possessionSigs.length != expectedProofs) revert InvalidOperation();

        if (!VERIFIER.verify(curDaily, op, dailySig)) revert InvalidSignature();
        if (!VERIFIER.verify(curRecovery, op, recoverySig)) revert InvalidSignature();

        uint256 pIdx = 0;
        if (changeDaily) {
            _verifyPossession(newDaily, ROLE_DAILY, op, possessionSigs[pIdx]);
            pIdx++;
        }
        if (changeRecovery) {
            _verifyPossession(newRecovery, ROLE_RECOVERY, op, possessionSigs[pIdx]);
        }

        controlSeq = seq + 1;
        uint64 nextEpoch = curEpoch + 1;
        epoch = nextEpoch;
        dailyPk = newDaily;
        recoveryPk = newRecovery;

        bytes32 opId = keccak256(abi.encodePacked("BKVLT001:OPID", op));
        emit Rotated(
            address(this),
            nextEpoch,
            seq,
            opId,
            changeMask,
            keccak256(abi.encodePacked(newDaily)),
            keccak256(abi.encodePacked(newRecovery))
        );
    }

    /// @notice Initiate delayed recovery (freezes PAY/VOID/ROTATE immediately).
    ///         Signed by current recovery key plus possession proofs from both fresh replacement keys.
    function startRecovery(
        bytes calldata op,
        bytes calldata recoverySig,
        bytes calldata newDailyProof,
        bytes calldata newRecoveryProof
    ) external nonReentrant {
        if (_pending.active) revert RecoveryPending();
        uint64 seq = recoverySeq;
        uint64 curEpoch = epoch;
        if (seq == type(uint64).max || curEpoch == type(uint64).max) revert CounterExhausted();

        _validateHeader(op, OP_START_RECOVERY, curEpoch, seq, MGMT_MAX_WINDOW);
        if (op.length != START_RECOVERY_LEN) revert InvalidOperation();

        bytes32 newDaily = _readBytes32(op, HEADER_LEN);
        bytes32 newRecovery = _readBytes32(op, HEADER_LEN + 32);
        bytes32 curDaily = dailyPk;
        bytes32 curRecovery = recoveryPk;

        if (
            newDaily == bytes32(0) ||
            newRecovery == bytes32(0) ||
            newDaily == newRecovery ||
            newDaily == curDaily ||
            newDaily == curRecovery ||
            newRecovery == curDaily ||
            newRecovery == curRecovery
        ) {
            revert InvalidOperation();
        }

        if (!VERIFIER.verify(curRecovery, op, recoverySig)) revert InvalidSignature();
        _verifyPossession(newDaily, ROLE_DAILY, op, newDailyProof);
        _verifyPossession(newRecovery, ROLE_RECOVERY, op, newRecoveryProof);

        recoverySeq = seq + 1;
        uint64 frozenEpoch = curEpoch + 1;
        epoch = frozenEpoch;

        bytes32 pid = keccak256(abi.encodePacked("BKVLT001:PEND", address(this), frozenEpoch, seq, op));
        uint64 startTime = uint64(block.timestamp);
        uint64 eligibleAt = startTime + RECOVERY_DELAY;
        uint64 expiresAt = eligibleAt + RECOVERY_FINALIZE_WINDOW;

        _pending = PendingRecovery({
            pendingId: pid,
            pendingDailyPk: newDaily,
            pendingRecoveryPk: newRecovery,
            startSeq: seq,
            startTime: startTime,
            eligibleAt: eligibleAt,
            expiresAt: expiresAt,
            active: true
        });

        emit RecoveryStarted(
            address(this),
            frozenEpoch,
            seq,
            pid,
            keccak256(abi.encodePacked(newDaily)),
            keccak256(abi.encodePacked(newRecovery)),
            eligibleAt,
            expiresAt
        );
    }

    /// @notice Cancel an active, unexpired recovery request. Recovery key only; daily key has no veto.
    function cancelRecovery(bytes calldata op, bytes calldata recoverySig) external nonReentrant {
        PendingRecovery memory p = _pending;
        if (!p.active) revert NoPendingRecovery();
        if (block.timestamp >= p.expiresAt) revert RecoveryExpiredError();

        uint64 curEpoch = epoch;
        if (curEpoch == type(uint64).max) revert CounterExhausted();

        _validateHeader(op, OP_CANCEL_RECOVERY, curEpoch, p.startSeq, MGMT_MAX_WINDOW);
        if (op.length != CANCEL_RECOVERY_LEN) revert InvalidOperation();

        bytes32 pid = _readBytes32(op, HEADER_LEN);
        if (pid != p.pendingId) revert PendingIdMismatch();

        if (!VERIFIER.verify(recoveryPk, op, recoverySig)) revert InvalidSignature();

        delete _pending;
        uint64 nextEpoch = curEpoch + 1;
        epoch = nextEpoch;

        bytes32 opId = keccak256(abi.encodePacked("BKVLT001:OPID", op));
        emit RecoveryCancelled(address(this), nextEpoch, pid, opId);
    }

    /// @notice Permissionlessly finalize an eligible, unexpired recovery request.
    ///         Window: [eligibleAt, expiresAt) = [start + 48h, start + 48h + 7d).
    function finalizeRecovery(bytes32 pid) external nonReentrant {
        PendingRecovery memory p = _pending;
        if (!p.active) revert NoPendingRecovery();
        if (p.pendingId != pid) revert PendingIdMismatch();
        if (block.timestamp < p.eligibleAt) revert RecoveryNotEligible();
        if (block.timestamp >= p.expiresAt) revert RecoveryExpiredError();

        uint64 curEpoch = epoch;
        if (curEpoch == type(uint64).max) revert CounterExhausted();

        dailyPk = p.pendingDailyPk;
        recoveryPk = p.pendingRecoveryPk;
        delete _pending;
        uint64 nextEpoch = curEpoch + 1;
        epoch = nextEpoch;

        emit RecoveryFinalized(
            address(this),
            nextEpoch,
            pid,
            keccak256(abi.encodePacked(p.pendingDailyPk)),
            keccak256(abi.encodePacked(p.pendingRecoveryPk))
        );
    }

    /// @notice Permissionlessly clear an expired recovery request (at or after expiresAt).
    ///         No implicit unfreeze; advances epoch and retains old keys.
    function expireRecovery(bytes32 pid) external nonReentrant {
        PendingRecovery memory p = _pending;
        if (!p.active) revert NoPendingRecovery();
        if (p.pendingId != pid) revert PendingIdMismatch();
        if (block.timestamp < p.expiresAt) revert RecoveryNotExpired();

        uint64 curEpoch = epoch;
        if (curEpoch == type(uint64).max) revert CounterExhausted();

        delete _pending;
        uint64 nextEpoch = curEpoch + 1;
        epoch = nextEpoch;

        emit RecoveryExpired(address(this), nextEpoch, pid);
    }

    function _validateHeader(
        bytes calldata op,
        uint8 expectedKind,
        uint64 expectedEpoch,
        uint64 expectedSeq,
        uint256 maxWindow
    ) private view {
        if (op.length < HEADER_LEN || op.length > MAX_OP_LEN) revert InvalidOperation();

        bytes8 magic;
        uint8 opKind;
        uint64 chainId;
        address vault;
        bytes32 pid;
        uint64 keyEpoch;
        uint64 seq;
        uint48 validFrom;
        uint48 validUntil;

        assembly ("memory-safe") {
            let base := op.offset
            let w0 := calldataload(base)
            magic := shl(192, shr(192, w0))
            opKind := and(shr(184, w0), 0xff)
            chainId := and(shr(120, w0), 0xffffffffffffffff)

            let w1 := calldataload(add(base, 17))
            vault := shr(96, w1)

            pid := calldataload(add(base, 37))

            let w2 := calldataload(add(base, 69))
            keyEpoch := shr(192, w2)
            seq := and(shr(128, w2), 0xffffffffffffffff)
            validFrom := and(shr(80, w2), 0xffffffffffff)
            validUntil := and(shr(32, w2), 0xffffffffffff)
        }

        if (
            magic != MAGIC_OP ||
            opKind != expectedKind ||
            uint256(chainId) != block.chainid ||
            vault != address(this) ||
            pid != PROFILE_ID ||
            keyEpoch != expectedEpoch ||
            seq != expectedSeq
        ) {
            revert InvalidOperation();
        }

        if (validFrom >= validUntil || uint256(validUntil - validFrom) > maxWindow) {
            revert InvalidWindow();
        }
        if (block.timestamp < validFrom || block.timestamp >= validUntil) {
            revert InvalidWindow();
        }
    }

    function _verifyPossession(bytes32 pk, uint8 role, bytes calldata op, bytes calldata sig) private view {
        bytes memory msgBuf = abi.encodePacked(MAGIC_PK, role, op);
        if (!VERIFIER.verify(pk, msgBuf, sig)) revert InvalidSignature();
    }

    function _transferEth(uint8 index, address recipient, uint256 amount) private {
        if (gasleft() < RECIPIENT_CALLER_HEADROOM) revert InsufficientGasForRecipient();
        bool ok;
        assembly ("memory-safe") {
            ok := call(RECIPIENT_CALL_GAS, recipient, amount, 0, 0, 0, 0)
        }
        if (!ok) revert TransferFailed(index, recipient, amount);
    }

    function _readAddress(bytes calldata data, uint256 off) private pure returns (address a) {
        assembly ("memory-safe") {
            a := shr(96, calldataload(add(data.offset, off)))
        }
    }

    function _readBytes32(bytes calldata data, uint256 off) private pure returns (bytes32 b) {
        assembly ("memory-safe") {
            b := calldataload(add(data.offset, off))
        }
    }

    function _readUint256(bytes calldata data, uint256 off) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := calldataload(add(data.offset, off))
        }
    }
}

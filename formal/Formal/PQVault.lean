/-
  Formal specification of `contracts-pq/src/PQVault.sol` and
  `contracts-pq/src/PQVaultFactory.sol` (protocol BKVLT001 / BKVPK001).

  This model describes completed actions at the vault boundary. It takes
  decoded fields alongside the signed bytes and abstracts verification,
  gas and transfer outcomes. See formal/README.md for the assumptions.
-/

namespace Blacksmith.PQVault

-- ============================================================================
-- Protocol Constants (PQVault.sol lines 12-46 & pq-protocol/constants.mjs)
-- ============================================================================

abbrev Address := Nat
abbrev Bytes32 := Nat
abbrev Bytes8 := String
abbrev Signature := List Nat
abbrev RawBytes := List Nat

def ZERO_ADDRESS : Address := 0
def ZERO_BYTES32 : Bytes32 := 0

def MAGIC_OP : Bytes8 := "BKVLT001"
def MAGIC_PK : Bytes8 := "BKVPK001"

def OP_PAY : Nat := 1
def OP_VOID : Nat := 2
def OP_ROTATE : Nat := 3
def OP_START_RECOVERY : Nat := 4
def OP_CANCEL_RECOVERY : Nat := 5

def ROLE_DAILY : Nat := 1
def ROLE_RECOVERY : Nat := 2

def MASK_DAILY : Nat := 1
def MASK_RECOVERY : Nat := 2
def MASK_BOTH : Nat := 3

def HEADER_LEN : Nat := 97
def MAX_OP_LEN : Nat := 514
def MAX_LEGS : Nat := 8
def LEG_LEN : Nat := 52
def ROTATE_LEN : Nat := 162
def START_RECOVERY_LEN : Nat := 161
def CANCEL_RECOVERY_LEN : Nat := 129

def ORDINARY_MAX_WINDOW : Nat := 3600        -- 1 hour
def MGMT_MAX_WINDOW : Nat := 604800          -- 7 days

-- Locked Decision D6: finalization window is [start + 48h, start + 48h + 7d).
def RECOVERY_DELAY : Nat := 172800           -- 48 hours
def RECOVERY_FINALIZE_WINDOW : Nat := 604800 -- 7 days

def RECIPIENT_CALL_GAS : Nat := 30000
def RECIPIENT_CALLER_HEADROOM : Nat := 42077

def U64_MAX : Nat := 18446744073709551615    -- 2^64 - 1

-- ============================================================================
-- Abstract Cryptographic Verifier (ISLHDSAVerifier.sol) & Hashing Model
-- ============================================================================

/-- Abstract pure external FIPS 205 SLH-DSA-SHA2-128s verifier & pendingId derivation. -/
structure CryptoModel where
  /-- Models `VERIFIER.verify(pk, op, sig)` over raw canonical operation bytes. -/
  verifyOp : Bytes32 → RawBytes → Signature → Bool
  /-- Models `_verifyPossession(pk, role, op, sig)` = `VERIFIER.verify(pk, "BKVPK001" || role || op, sig)`. -/
  verifyPossession : Bytes32 → Nat → RawBytes → Signature → Bool
  /-- Models `keccak256(abi.encodePacked("BKVLT001:PEND", vault, frozenEpoch, seq, op))`. -/
  computePendingId : Address → Nat → Nat → RawBytes → Bytes32

-- ============================================================================
-- Operation Wire Types & Block Environment
-- ============================================================================

structure BlockEnv where
  chainId : Nat
  timestamp : Nat
  deriving Repr, DecidableEq

/-- Decoded 97-byte canonical BKVLT001 header (`_validateHeader`, PQVault.sol:486-542). -/
structure OpHeader where
  magic : Bytes8
  opKind : Nat
  chainId : Nat
  vault : Address
  profileId : Bytes32
  keyEpoch : Nat
  seq : Nat
  validFrom : Nat
  validUntil : Nat
  deriving Repr, DecidableEq

/-- Single payment leg (52 bytes: 20B recipient || 32B amount). -/
structure PayLeg where
  recipient : Address
  amount : Nat
  deriving Repr, DecidableEq

def sumLegs : List PayLeg → Nat
  | [] => 0
  | l :: ls => l.amount + sumLegs ls

def legsValid (selfAddr : Address) : List PayLeg → Bool
  | [] => true
  | l :: ls =>
    (l.recipient != ZERO_ADDRESS && l.recipient != selfAddr && l.amount > 0) &&
      legsValid selfAddr ls

-- ============================================================================
-- Vault Storage State & Custom Errors (PQVault.sol:48-86)
-- ============================================================================

structure PendingRecovery where
  pendingId : Bytes32
  pendingDailyPk : Bytes32
  pendingRecoveryPk : Bytes32
  startSeq : Nat
  startTime : Nat
  eligibleAt : Nat
  expiresAt : Nat
  active : Bool
  deriving Repr, DecidableEq

def PendingRecovery.empty : PendingRecovery :=
  { pendingId := ZERO_BYTES32
    pendingDailyPk := ZERO_BYTES32
    pendingRecoveryPk := ZERO_BYTES32
    startSeq := 0
    startTime := 0
    eligibleAt := 0
    expiresAt := 0
    active := false }

@[simp] theorem PendingRecovery.empty_active : PendingRecovery.empty.active = false := rfl

structure VaultState where
  -- Immutable deployment identity
  selfAddr : Address
  verifier : Address
  profileId : Bytes32
  -- Mutable storage
  dailyPk : Bytes32
  recoveryPk : Bytes32
  epoch : Nat
  ordinarySeq : Nat
  controlSeq : Nat
  recoverySeq : Nat
  pending : PendingRecovery
  locked : Nat
  -- Native ETH balance (`address(this).balance`)
  balance : Nat
  deriving Repr, DecidableEq

/-- Custom error names (PQVault.sol:72-86). TransferFailed omits its arguments. -/
inductive VaultError where
  | InvalidConfig
  | ReentrantCall
  | InvalidOperation
  | InvalidWindow
  | InvalidSignature
  | RecoveryPending
  | NoPendingRecovery
  | PendingIdMismatch
  | RecoveryNotEligible
  | RecoveryExpiredError
  | RecoveryNotExpired
  | CounterExhausted
  | InsufficientBalance
  | InsufficientGasForRecipient
  | TransferFailed
  deriving Repr, DecidableEq

-- ============================================================================
-- Constructor (`PQVault.constructor`, lines 147-176)
-- ============================================================================

def mkVault
    (selfAddr : Address)
    (verifierAddr : Address)
    (verifierCodeLen : Nat)
    (profileId : Bytes32)
    (initialDailyPk : Bytes32)
    (initialRecoveryPk : Bytes32)
    (initialBalance : Nat := 0) : Except VaultError VaultState :=
  if verifierAddr == ZERO_ADDRESS ||
     verifierCodeLen == 0 ||
     profileId == ZERO_BYTES32 ||
     initialDailyPk == ZERO_BYTES32 ||
     initialRecoveryPk == ZERO_BYTES32 ||
     initialDailyPk == initialRecoveryPk then
    .error .InvalidConfig
  else
    .ok {
      selfAddr := selfAddr
      verifier := verifierAddr
      profileId := profileId
      dailyPk := initialDailyPk
      recoveryPk := initialRecoveryPk
      epoch := 0
      ordinarySeq := 0
      controlSeq := 0
      recoverySeq := 0
      pending := PendingRecovery.empty
      locked := 1
      balance := initialBalance
    }

-- ============================================================================
-- Header Validation (`_validateHeader`, lines 486-542)
-- ============================================================================

def validateHeader
    (s : VaultState)
    (env : BlockEnv)
    (opLen : Nat)
    (h : OpHeader)
    (expectedKind : Nat)
    (expectedEpoch : Nat)
    (expectedSeq : Nat)
    (maxWindow : Nat) : Except VaultError Unit :=
  if opLen < HEADER_LEN || opLen > MAX_OP_LEN then
    .error .InvalidOperation
  else if h.magic != MAGIC_OP ||
          h.opKind != expectedKind ||
          h.chainId != env.chainId ||
          h.vault != s.selfAddr ||
          h.profileId != s.profileId ||
          h.keyEpoch != expectedEpoch ||
          h.seq != expectedSeq then
    .error .InvalidOperation
  else if h.validFrom >= h.validUntil || (h.validUntil - h.validFrom) > maxWindow then
    .error .InvalidWindow
  else if env.timestamp < h.validFrom || env.timestamp >= h.validUntil then
    .error .InvalidWindow
  else
    .ok ()

-- ============================================================================
-- External State Transitions (PQVault.sol:178-484)
-- ============================================================================

/-- `receive() external payable` (lines 178-180). -/
def receive (s : VaultState) (msgValue : Nat) : VaultState :=
  { s with balance := s.balance + msgValue }

/-- `pay(bytes calldata op, bytes calldata dailySig)` (lines 211-251). -/
def pay
    (c : CryptoModel)
    (s : VaultState)
    (env : BlockEnv)
    (rawOp : RawBytes)
    (h : OpHeader)
    (legs : List PayLeg)
    (dailySig : Signature)
    (gasAvailable : Nat)
    (transfersOk : Bool) : Except VaultError VaultState :=
  if s.locked != 1 then
    .error .ReentrantCall
  else if s.pending.active then
    .error .RecoveryPending
  else if s.ordinarySeq == U64_MAX then
    .error .CounterExhausted
  else
    match validateHeader s env rawOp.length h OP_PAY s.epoch s.ordinarySeq ORDINARY_MAX_WINDOW with
    | .error e => .error e
    | .ok () =>
      let count := legs.length
      if rawOp.length < HEADER_LEN + 1 + LEG_LEN ||
         count == 0 || count > MAX_LEGS ||
         rawOp.length != HEADER_LEN + 1 + count * LEG_LEN ||
         !(legsValid s.selfAddr legs) then
        .error .InvalidOperation
      else
        let totalAmount := sumLegs legs
        if totalAmount > s.balance then
          .error .InsufficientBalance
        else if !(c.verifyOp s.dailyPk rawOp dailySig) then
          .error .InvalidSignature
        else if gasAvailable < RECIPIENT_CALLER_HEADROOM then
          .error .InsufficientGasForRecipient
        else if !transfersOk then
          .error .TransferFailed
        else
          .ok { s with
            ordinarySeq := s.ordinarySeq + 1
            balance := s.balance - totalAmount }

/-- `voidOp(bytes calldata op, bytes calldata dailySig)` (lines 254-267). -/
def voidOp
    (c : CryptoModel)
    (s : VaultState)
    (env : BlockEnv)
    (rawOp : RawBytes)
    (h : OpHeader)
    (dailySig : Signature) : Except VaultError VaultState :=
  if s.locked != 1 then
    .error .ReentrantCall
  else if s.pending.active then
    .error .RecoveryPending
  else if s.ordinarySeq == U64_MAX then
    .error .CounterExhausted
  else
    match validateHeader s env rawOp.length h OP_VOID s.epoch s.ordinarySeq ORDINARY_MAX_WINDOW with
    | .error e => .error e
    | .ok () =>
      if rawOp.length != HEADER_LEN then
        .error .InvalidOperation
      else if !(c.verifyOp s.dailyPk rawOp dailySig) then
        .error .InvalidSignature
      else
        .ok { s with ordinarySeq := s.ordinarySeq + 1 }

def rotateConfigOk
    (s : VaultState)
    (changeMask : Nat)
    (newDaily newRecovery : Bytes32)
    (possessionSigs : List Signature) : Bool :=
  let changeDaily := changeMask == MASK_DAILY || changeMask == MASK_BOTH
  let changeRecovery := changeMask == MASK_RECOVERY || changeMask == MASK_BOTH
  let dailyOk := if changeDaily then newDaily != s.dailyPk else newDaily == s.dailyPk
  let recOk := if changeRecovery then newRecovery != s.recoveryPk else newRecovery == s.recoveryPk
  let expectedProofs := if changeDaily && changeRecovery then 2 else 1
  dailyOk && recOk && (possessionSigs.length == expectedProofs)

def rotateProofsValid
    (c : CryptoModel)
    (changeMask : Nat)
    (newDaily newRecovery : Bytes32)
    (rawOp : RawBytes)
    (possessionSigs : List Signature) : Bool :=
  let changeDaily := changeMask == MASK_DAILY || changeMask == MASK_BOTH
  let changeRecovery := changeMask == MASK_RECOVERY || changeMask == MASK_BOTH
  match changeDaily, changeRecovery, possessionSigs with
  | true, true, [pDaily, pRec] =>
    c.verifyPossession newDaily ROLE_DAILY rawOp pDaily &&
      c.verifyPossession newRecovery ROLE_RECOVERY rawOp pRec
  | true, false, [pDaily] =>
    c.verifyPossession newDaily ROLE_DAILY rawOp pDaily
  | false, true, [pRec] =>
    c.verifyPossession newRecovery ROLE_RECOVERY rawOp pRec
  | _, _, _ => false

/-- `rotate(op, dailySig, recoverySig, possessionSigs)` (lines 272-345). -/
def rotate
    (c : CryptoModel)
    (s : VaultState)
    (env : BlockEnv)
    (rawOp : RawBytes)
    (h : OpHeader)
    (changeMask : Nat)
    (newDaily : Bytes32)
    (newRecovery : Bytes32)
    (dailySig : Signature)
    (recoverySig : Signature)
    (possessionSigs : List Signature) : Except VaultError VaultState :=
  if s.locked != 1 then
    .error .ReentrantCall
  else if s.pending.active then
    .error .RecoveryPending
  else if s.controlSeq == U64_MAX || s.epoch == U64_MAX then
    .error .CounterExhausted
  else
    match validateHeader s env rawOp.length h OP_ROTATE s.epoch s.controlSeq MGMT_MAX_WINDOW with
    | .error e => .error e
    | .ok () =>
      if rawOp.length != ROTATE_LEN then
        .error .InvalidOperation
      else if changeMask != MASK_DAILY && changeMask != MASK_RECOVERY && changeMask != MASK_BOTH then
        .error .InvalidOperation
      else if newDaily == ZERO_BYTES32 || newRecovery == ZERO_BYTES32 || newDaily == newRecovery then
        .error .InvalidOperation
      else if !(rotateConfigOk s changeMask newDaily newRecovery possessionSigs) then
        .error .InvalidOperation
      else if !(c.verifyOp s.dailyPk rawOp dailySig) then
        .error .InvalidSignature
      else if !(c.verifyOp s.recoveryPk rawOp recoverySig) then
        .error .InvalidSignature
      else if !(rotateProofsValid c changeMask newDaily newRecovery rawOp possessionSigs) then
        .error .InvalidSignature
      else
        .ok { s with
          controlSeq := s.controlSeq + 1
          epoch := s.epoch + 1
          dailyPk := newDaily
          recoveryPk := newRecovery }

/-- `startRecovery(op, recoverySig, newDailyProof, newRecoveryProof)` (lines 349-414). -/
def startRecovery
    (c : CryptoModel)
    (s : VaultState)
    (env : BlockEnv)
    (rawOp : RawBytes)
    (h : OpHeader)
    (newDaily : Bytes32)
    (newRecovery : Bytes32)
    (recoverySig : Signature)
    (newDailyProof : Signature)
    (newRecoveryProof : Signature) : Except VaultError VaultState :=
  if s.locked != 1 then
    .error .ReentrantCall
  else if s.pending.active then
    .error .RecoveryPending
  else if s.recoverySeq == U64_MAX || s.epoch == U64_MAX then
    .error .CounterExhausted
  else
    match validateHeader s env rawOp.length h OP_START_RECOVERY s.epoch s.recoverySeq MGMT_MAX_WINDOW with
    | .error e => .error e
    | .ok () =>
      if rawOp.length != START_RECOVERY_LEN then
        .error .InvalidOperation
      else if newDaily == ZERO_BYTES32 ||
              newRecovery == ZERO_BYTES32 ||
              newDaily == newRecovery ||
              newDaily == s.dailyPk ||
              newDaily == s.recoveryPk ||
              newRecovery == s.dailyPk ||
              newRecovery == s.recoveryPk then
        .error .InvalidOperation
      else if !(c.verifyOp s.recoveryPk rawOp recoverySig) then
        .error .InvalidSignature
      else if !(c.verifyPossession newDaily ROLE_DAILY rawOp newDailyProof) then
        .error .InvalidSignature
      else if !(c.verifyPossession newRecovery ROLE_RECOVERY rawOp newRecoveryProof) then
        .error .InvalidSignature
      else
        let frozenEpoch := s.epoch + 1
        let pid := c.computePendingId s.selfAddr frozenEpoch s.recoverySeq rawOp
        let startTime := env.timestamp
        let eligibleAt := startTime + RECOVERY_DELAY
        let expiresAt := eligibleAt + RECOVERY_FINALIZE_WINDOW
        .ok { s with
          recoverySeq := s.recoverySeq + 1
          epoch := frozenEpoch
          pending := {
            pendingId := pid
            pendingDailyPk := newDaily
            pendingRecoveryPk := newRecovery
            startSeq := s.recoverySeq
            startTime := startTime
            eligibleAt := eligibleAt
            expiresAt := expiresAt
            active := true
          } }

/-- `cancelRecovery(op, recoverySig)` (lines 417-439). -/
def cancelRecovery
    (c : CryptoModel)
    (s : VaultState)
    (env : BlockEnv)
    (rawOp : RawBytes)
    (h : OpHeader)
    (pid : Bytes32)
    (recoverySig : Signature) : Except VaultError VaultState :=
  if s.locked != 1 then
    .error .ReentrantCall
  else if !s.pending.active then
    .error .NoPendingRecovery
  else if env.timestamp >= s.pending.expiresAt then
    .error .RecoveryExpiredError
  else if s.epoch == U64_MAX then
    .error .CounterExhausted
  else
    match validateHeader s env rawOp.length h OP_CANCEL_RECOVERY s.epoch s.pending.startSeq MGMT_MAX_WINDOW with
    | .error e => .error e
    | .ok () =>
      if rawOp.length != CANCEL_RECOVERY_LEN then
        .error .InvalidOperation
      else if pid != s.pending.pendingId then
        .error .PendingIdMismatch
      else if !(c.verifyOp s.recoveryPk rawOp recoverySig) then
        .error .InvalidSignature
      else
        .ok { s with
          pending := PendingRecovery.empty
          epoch := s.epoch + 1 }

/-- `finalizeRecovery(bytes32 pid)` (lines 443-466). -/
def finalizeRecovery
    (s : VaultState)
    (env : BlockEnv)
    (pid : Bytes32) : Except VaultError VaultState :=
  if s.locked != 1 then
    .error .ReentrantCall
  else if !s.pending.active then
    .error .NoPendingRecovery
  else if s.pending.pendingId != pid then
    .error .PendingIdMismatch
  else if env.timestamp < s.pending.eligibleAt then
    .error .RecoveryNotEligible
  else if env.timestamp >= s.pending.expiresAt then
    .error .RecoveryExpiredError
  else if s.epoch == U64_MAX then
    .error .CounterExhausted
  else
    .ok { s with
      dailyPk := s.pending.pendingDailyPk
      recoveryPk := s.pending.pendingRecoveryPk
      pending := PendingRecovery.empty
      epoch := s.epoch + 1 }

/-- `expireRecovery(bytes32 pid)` (lines 470-484). -/
def expireRecovery
    (s : VaultState)
    (env : BlockEnv)
    (pid : Bytes32) : Except VaultError VaultState :=
  if s.locked != 1 then
    .error .ReentrantCall
  else if !s.pending.active then
    .error .NoPendingRecovery
  else if s.pending.pendingId != pid then
    .error .PendingIdMismatch
  else if env.timestamp < s.pending.expiresAt then
    .error .RecoveryNotExpired
  else if s.epoch == U64_MAX then
    .error .CounterExhausted
  else
    .ok { s with
      pending := PendingRecovery.empty
      epoch := s.epoch + 1 }

-- ============================================================================
-- Unified Transition System & Multi-Step Reachability
-- ============================================================================

inductive VaultAction where
  | receive (msgValue : Nat)
  | pay (rawOp : RawBytes) (h : OpHeader) (legs : List PayLeg)
        (dailySig : Signature) (gasAvailable : Nat) (transfersOk : Bool)
  | voidOp (rawOp : RawBytes) (h : OpHeader) (dailySig : Signature)
  | rotate (rawOp : RawBytes) (h : OpHeader) (changeMask : Nat)
           (newDaily newRecovery : Bytes32) (dailySig recoverySig : Signature)
           (possessionSigs : List Signature)
  | startRecovery (rawOp : RawBytes) (h : OpHeader)
                  (newDaily newRecovery : Bytes32)
                  (recoverySig newDailyProof newRecoveryProof : Signature)
  | cancelRecovery (rawOp : RawBytes) (h : OpHeader) (pid : Bytes32)
                   (recoverySig : Signature)
  | finalizeRecovery (pid : Bytes32)
  | expireRecovery (pid : Bytes32)

def step (c : CryptoModel) (s : VaultState) (env : BlockEnv) (a : VaultAction) :
    Except VaultError VaultState :=
  match a with
  | .receive v => .ok (receive s v)
  | .pay rawOp h legs sig gas ok => pay c s env rawOp h legs sig gas ok
  | .voidOp rawOp h sig => voidOp c s env rawOp h sig
  | .rotate rawOp h mask nd nr dSig rSig pSigs =>
      rotate c s env rawOp h mask nd nr dSig rSig pSigs
  | .startRecovery rawOp h nd nr rSig dp rp =>
      startRecovery c s env rawOp h nd nr rSig dp rp
  | .cancelRecovery rawOp h pid rSig =>
      cancelRecovery c s env rawOp h pid rSig
  | .finalizeRecovery pid => finalizeRecovery s env pid
  | .expireRecovery pid => expireRecovery s env pid

/-- Deposit delta contributed by an action. -/
def actionDeposited : VaultAction → Nat
  | .receive v => v
  | _ => 0

/-- Outgoing ETH payment delta contributed by an action. -/
def actionPaid : VaultAction → Nat
  | .pay _ _ legs _ _ _ => sumLegs legs
  | _ => 0

/-- Multi-step execution relation with ghost deposit/payment accounting. -/
inductive Reachable (c : CryptoModel) : VaultState → VaultState → Nat → Nat → Prop where
  | refl (s : VaultState) : Reachable c s s 0 0
  | snoc {s₀ s₁ s₂ : VaultState} {env : BlockEnv} {a : VaultAction} {dep paid : Nat} :
      Reachable c s₀ s₁ dep paid →
      step c s₁ env a = .ok s₂ →
      Reachable c s₀ s₂ (dep + actionDeposited a) (paid + actionPaid a)

-- ============================================================================
-- PQVaultFactory Model (contracts-pq/src/PQVaultFactory.sol)
-- ============================================================================

structure FactoryConfig where
  factoryAddr : Address
  verifier : Address
  verifierCodeLen : Nat
  profileId : Bytes32
  deriving Repr, DecidableEq

/-- Representation of existing code (if any) at the predicted CREATE2 address. -/
inductive ExistingCode where
  | none
  | nonVault
  | vault (verifier : Address) (profileId : Bytes32)
  deriving Repr, DecidableEq

inductive FactoryError where
  | InvalidConfig
  | UnexpectedExistingCode (predicted : Address)
  deriving Repr, DecidableEq

def mkFactory (addr verifierAddr : Address) (codeLen : Nat) (pid : Bytes32) :
    Except FactoryError FactoryConfig :=
  if verifierAddr == ZERO_ADDRESS || codeLen == 0 || pid == ZERO_BYTES32 then
    .error .InvalidConfig
  else
    .ok { factoryAddr := addr, verifier := verifierAddr, verifierCodeLen := codeLen, profileId := pid }

def createVault
    (f : FactoryConfig)
    (initialDailyPk : Bytes32)
    (initialRecoveryPk : Bytes32)
    (predicted : Address)
    (existing : ExistingCode) : Except FactoryError Address :=
  if initialDailyPk == ZERO_BYTES32 ||
     initialRecoveryPk == ZERO_BYTES32 ||
     initialDailyPk == initialRecoveryPk then
    .error .InvalidConfig
  else
    match existing with
    | .none => .ok predicted
    | .nonVault => .error (.UnexpectedExistingCode predicted)
    | .vault v p =>
      if v != f.verifier || p != f.profileId then
        .error (.UnexpectedExistingCode predicted)
      else
        .ok predicted

end Blacksmith.PQVault

import Formal.PQVault

/-
  Machine-checked security and correctness theorems for `PQVault.sol` and
  `PQVaultFactory.sol`.

  Zero `sorry`s. Zero custom axioms. Zero warnings (`-DwarningAsError=true`).
-/

namespace Blacksmith.PQVault

private theorem eq_true_of_not_not_eq_true {b : Bool} (h : ¬ (!b) = true) : b = true := by
  cases b <;> simp_all

private theorem eq_false_of_not_eq_true {b : Bool} (h : ¬ b = true) : b = false := by
  cases b <;> simp_all

-- ============================================================================
-- 1. Header Validation & Payment Leg Lemmas
-- ============================================================================

theorem validateHeader_ok
    {s : VaultState} {env : BlockEnv} {opLen : Nat} {h : OpHeader}
    {expectedKind expectedEpoch expectedSeq maxWindow : Nat}
    (hv : validateHeader s env opLen h expectedKind expectedEpoch expectedSeq maxWindow = .ok ()) :
    HEADER_LEN ≤ opLen ∧
    opLen ≤ MAX_OP_LEN ∧
    h.magic = MAGIC_OP ∧
    h.opKind = expectedKind ∧
    h.chainId = env.chainId ∧
    h.vault = s.selfAddr ∧
    h.profileId = s.profileId ∧
    h.keyEpoch = expectedEpoch ∧
    h.seq = expectedSeq ∧
    h.validFrom < h.validUntil ∧
    h.validUntil - h.validFrom ≤ maxWindow ∧
    h.validFrom ≤ env.timestamp ∧
    env.timestamp < h.validUntil := by
  unfold validateHeader at hv
  split at hv; · cases hv
  split at hv; · cases hv
  split at hv; · cases hv
  split at hv; · cases hv
  rename_i h1 h2 h3 h4
  simp only [Bool.or_eq_true, decide_eq_true_eq, bne_iff_ne, ne_eq, not_or] at h1 h2 h3 h4
  obtain ⟨h1a, h1b⟩ := h1
  obtain ⟨⟨⟨⟨⟨⟨hMagic, hKind⟩, hChain⟩, hVault⟩, hProf⟩, hEpoch⟩, hSeq⟩ := h2
  obtain ⟨hVfLt, hWin⟩ := h3
  obtain ⟨hTsGe, hTsLt⟩ := h4
  exact ⟨by omega, by omega,
         Decidable.of_not_not hMagic, Decidable.of_not_not hKind,
         Decidable.of_not_not hChain, Decidable.of_not_not hVault,
         Decidable.of_not_not hProf, Decidable.of_not_not hEpoch,
         Decidable.of_not_not hSeq,
         by omega, by omega, by omega, by omega⟩

theorem validateHeader_seq_ne
    {s : VaultState} {env : BlockEnv} {opLen : Nat} {h : OpHeader}
    {expectedKind expectedEpoch expectedSeq maxWindow : Nat}
    (hne : h.seq ≠ expectedSeq) :
    validateHeader s env opLen h expectedKind expectedEpoch expectedSeq maxWindow ≠ .ok () := by
  intro hv
  have ⟨_, _, _, _, _, _, _, _, hSeq, _⟩ := validateHeader_ok hv
  exact hne hSeq

theorem validateHeader_epoch_ne
    {s : VaultState} {env : BlockEnv} {opLen : Nat} {h : OpHeader}
    {expectedKind expectedEpoch expectedSeq maxWindow : Nat}
    (hne : h.keyEpoch ≠ expectedEpoch) :
    validateHeader s env opLen h expectedKind expectedEpoch expectedSeq maxWindow ≠ .ok () := by
  intro hv
  have ⟨_, _, _, _, _, _, _, hEp, _, _⟩ := validateHeader_ok hv
  exact hne hEp

theorem sumLegs_pos_of_valid
    {selfAddr : Address} {legs : List PayLeg}
    (hne : legs ≠ []) (hval : legsValid selfAddr legs = true) :
    0 < sumLegs legs := by
  cases legs with
  | nil => exact absurd rfl hne
  | cons l ls =>
    simp only [legsValid, Bool.and_eq_true, decide_eq_true_eq] at hval
    simp only [sumLegs]
    omega

-- ============================================================================
-- 2. Inductive State Invariants (`WellFormedVault`) & Non-Vacuity Witness
-- ============================================================================

def PendingWellFormed (s : VaultState) : Prop :=
  if s.pending.active then
    s.pending.pendingDailyPk ≠ ZERO_BYTES32 ∧
    s.pending.pendingRecoveryPk ≠ ZERO_BYTES32 ∧
    s.pending.pendingDailyPk ≠ s.pending.pendingRecoveryPk ∧
    s.pending.pendingDailyPk ≠ s.dailyPk ∧
    s.pending.pendingDailyPk ≠ s.recoveryPk ∧
    s.pending.pendingRecoveryPk ≠ s.dailyPk ∧
    s.pending.pendingRecoveryPk ≠ s.recoveryPk ∧
    s.pending.eligibleAt = s.pending.startTime + RECOVERY_DELAY ∧
    s.pending.expiresAt = s.pending.eligibleAt + RECOVERY_FINALIZE_WINDOW
  else
    s.pending = PendingRecovery.empty

structure WellFormedVault (s : VaultState) : Prop where
  verifier_nonzero : s.verifier ≠ ZERO_ADDRESS
  profile_nonzero : s.profileId ≠ ZERO_BYTES32
  daily_nonzero : s.dailyPk ≠ ZERO_BYTES32
  recovery_nonzero : s.recoveryPk ≠ ZERO_BYTES32
  keys_distinct : s.dailyPk ≠ s.recoveryPk
  unlocked : s.locked = 1
  pending_wf : PendingWellFormed s

theorem mkVault_wellFormed
    {selfAddr verifierAddr codeLen profileId dailyPk recoveryPk initBal : Nat}
    {s : VaultState}
    (hmk : mkVault selfAddr verifierAddr codeLen profileId dailyPk recoveryPk initBal = .ok s) :
    WellFormedVault s := by
  unfold mkVault at hmk
  split at hmk; · cases hmk
  rename_i hcond
  injection hmk with hs
  subst hs
  simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hcond
  obtain ⟨⟨⟨⟨⟨hv, _⟩, hp⟩, hd⟩, hr⟩, hne⟩ := hcond
  exact ⟨hv, hp, hd, hr, hne, rfl, by simp [PendingWellFormed]⟩

/-- Non-vacuity witness: valid constructor arguments produce an inhabited `WellFormedVault`. -/
theorem vault_reachable_witness :
    ∃ s, mkVault 1 2 100 3 4 5 1000 = .ok s ∧ WellFormedVault s := by
  have h : mkVault 1 2 100 3 4 5 1000 = .ok
      { selfAddr := 1, verifier := 2, profileId := 3, dailyPk := 4, recoveryPk := 5,
        epoch := 0, ordinarySeq := 0, controlSeq := 0, recoverySeq := 0,
        pending := PendingRecovery.empty, locked := 1, balance := 1000 } := rfl
  exact ⟨_, h, mkVault_wellFormed h⟩

-- ============================================================================
-- 3. Per-Transition Specification Lemmas (Extraction from `= .ok s'`)
-- ============================================================================

theorem pay_requires_daily_authorization_and_domain
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {legs : List PayLeg}
    {dailySig : Signature} {gas : Nat} {ok : Bool}
    (hpay : pay c s env rawOp h legs dailySig gas ok = .ok s') :
    s.pending.active = false ∧
    h.magic = MAGIC_OP ∧
    h.opKind = OP_PAY ∧
    h.chainId = env.chainId ∧
    h.vault = s.selfAddr ∧
    h.profileId = s.profileId ∧
    h.keyEpoch = s.epoch ∧
    h.seq = s.ordinarySeq ∧
    h.validFrom ≤ env.timestamp ∧
    env.timestamp < h.validUntil ∧
    h.validUntil - h.validFrom ≤ ORDINARY_MAX_WINDOW ∧
    1 ≤ legs.length ∧
    legs.length ≤ MAX_LEGS ∧
    legsValid s.selfAddr legs = true ∧
    c.verifyOp s.dailyPk rawOp dailySig = true ∧
    sumLegs legs ≤ s.balance ∧
    RECIPIENT_CALLER_HEADROOM ≤ gas ∧
    ok = true ∧
    s' = { s with ordinarySeq := s.ordinarySeq + 1, balance := s.balance - sumLegs legs } := by
  unfold pay at hpay
  split at hpay; · cases hpay
  split at hpay; · cases hpay
  rename_i _ hnotPend
  split at hpay; · cases hpay
  cases hvh : validateHeader s env rawOp.length h OP_PAY s.epoch s.ordinarySeq ORDINARY_MAX_WINDOW with
  | error e => simp [hvh] at hpay
  | ok u =>
    simp only [hvh] at hpay
    split at hpay; · cases hpay
    rename_i hlegsCond
    split at hpay; · cases hpay
    rename_i hbal
    split at hpay; · cases hpay
    rename_i hsig
    split at hpay; · cases hpay
    rename_i hgas
    split at hpay; · cases hpay
    rename_i hok
    injection hpay with hs
    have ⟨_, _, hMag, hKind, hChain, hVault, hProf, hEp, hSeq, _, hWin, hTsGe, hTsLt⟩ :=
      validateHeader_ok hvh
    simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq, bne_iff_ne, ne_eq, not_or] at hlegsCond
    obtain ⟨⟨⟨⟨_, hCntNe0⟩, hCntLe⟩, _⟩, hLegsVal⟩ := hlegsCond
    exact ⟨eq_false_of_not_eq_true hnotPend, hMag, hKind, hChain, hVault, hProf, hEp, hSeq,
           hTsGe, hTsLt, hWin, by omega, by omega, eq_true_of_not_not_eq_true hLegsVal,
           eq_true_of_not_not_eq_true hsig, by omega, by omega,
           eq_true_of_not_not_eq_true hok, hs.symm⟩

theorem voidOp_spec
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {sig : Signature}
    (hv : voidOp c s env rawOp h sig = .ok s') :
    s.pending.active = false ∧
    h.magic = MAGIC_OP ∧
    h.opKind = OP_VOID ∧
    h.chainId = env.chainId ∧
    h.vault = s.selfAddr ∧
    h.profileId = s.profileId ∧
    h.keyEpoch = s.epoch ∧
    h.seq = s.ordinarySeq ∧
    h.validFrom ≤ env.timestamp ∧
    env.timestamp < h.validUntil ∧
    h.validUntil - h.validFrom ≤ ORDINARY_MAX_WINDOW ∧
    c.verifyOp s.dailyPk rawOp sig = true ∧
    s' = { s with ordinarySeq := s.ordinarySeq + 1 } := by
  unfold voidOp at hv
  split at hv; · cases hv
  split at hv; · cases hv
  rename_i _ hnotPend
  split at hv; · cases hv
  cases hvh : validateHeader s env rawOp.length h OP_VOID s.epoch s.ordinarySeq ORDINARY_MAX_WINDOW with
  | error e => simp [hvh] at hv
  | ok u =>
    simp only [hvh] at hv
    split at hv; · cases hv
    split at hv; · cases hv
    rename_i _ hsig
    injection hv with hs
    have ⟨_, _, hMag, hKind, hChain, hVault, hProf, hEp, hSeq, _, hWin, hTsGe, hTsLt⟩ :=
      validateHeader_ok hvh
    exact ⟨eq_false_of_not_eq_true hnotPend, hMag, hKind, hChain, hVault, hProf, hEp, hSeq,
           hTsGe, hTsLt, hWin, eq_true_of_not_not_eq_true hsig, hs.symm⟩

theorem rotate_requires_dual_keys_and_domain
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {mask : Nat}
    {nd nr : Bytes32} {dSig rSig : Signature} {pSigs : List Signature}
    (hrot : rotate c s env rawOp h mask nd nr dSig rSig pSigs = .ok s') :
    s.pending.active = false ∧
    h.magic = MAGIC_OP ∧
    h.opKind = OP_ROTATE ∧
    h.chainId = env.chainId ∧
    h.vault = s.selfAddr ∧
    h.profileId = s.profileId ∧
    h.keyEpoch = s.epoch ∧
    h.seq = s.controlSeq ∧
    h.validFrom ≤ env.timestamp ∧
    env.timestamp < h.validUntil ∧
    h.validUntil - h.validFrom ≤ MGMT_MAX_WINDOW ∧
    (mask = MASK_DAILY ∨ mask = MASK_RECOVERY ∨ mask = MASK_BOTH) ∧
    nd ≠ ZERO_BYTES32 ∧
    nr ≠ ZERO_BYTES32 ∧
    nd ≠ nr ∧
    rotateConfigOk s mask nd nr pSigs = true ∧
    c.verifyOp s.dailyPk rawOp dSig = true ∧
    c.verifyOp s.recoveryPk rawOp rSig = true ∧
    rotateProofsValid c mask nd nr rawOp pSigs = true ∧
    s' = { s with controlSeq := s.controlSeq + 1, epoch := s.epoch + 1, dailyPk := nd, recoveryPk := nr } := by
  unfold rotate at hrot
  split at hrot; · cases hrot
  split at hrot; · cases hrot
  rename_i _ hnotPend
  split at hrot; · cases hrot
  cases hvh : validateHeader s env rawOp.length h OP_ROTATE s.epoch s.controlSeq MGMT_MAX_WINDOW with
  | error e => simp [hvh] at hrot
  | ok u =>
    simp only [hvh] at hrot
    split at hrot; · cases hrot
    split at hrot; · cases hrot
    rename_i _ hmask
    split at hrot; · cases hrot
    rename_i hkeys
    split at hrot; · cases hrot
    rename_i hcfg
    split at hrot; · cases hrot
    rename_i hdSig
    split at hrot; · cases hrot
    rename_i hrSig
    split at hrot; · cases hrot
    rename_i hproofs
    injection hrot with hs
    have ⟨_, _, hMag, hKind, hChain, hVault, hProf, hEp, hSeq, _, hWin, hTsGe, hTsLt⟩ :=
      validateHeader_ok hvh
    simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hkeys
    obtain ⟨⟨hnd, hnr⟩, hne⟩ := hkeys
    have hMaskValid : mask = MASK_DAILY ∨ mask = MASK_RECOVERY ∨ mask = MASK_BOTH := by
      simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at hmask
      by_cases h1 : mask = MASK_DAILY
      · exact Or.inl h1
      · by_cases h2 : mask = MASK_RECOVERY
        · exact Or.inr (Or.inl h2)
        · by_cases h3 : mask = MASK_BOTH
          · exact Or.inr (Or.inr h3)
          · exact absurd ⟨⟨h1, h2⟩, h3⟩ hmask
    exact ⟨eq_false_of_not_eq_true hnotPend, hMag, hKind, hChain, hVault, hProf, hEp, hSeq,
           hTsGe, hTsLt, hWin, hMaskValid, hnd, hnr, hne,
           eq_true_of_not_not_eq_true hcfg,
           eq_true_of_not_not_eq_true hdSig,
           eq_true_of_not_not_eq_true hrSig,
           eq_true_of_not_not_eq_true hproofs, hs.symm⟩

theorem startRecovery_requires_recovery_key_and_possessions
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {nd nr : Bytes32}
    {rSig dp rp : Signature}
    (hsr : startRecovery c s env rawOp h nd nr rSig dp rp = .ok s') :
    s.pending.active = false ∧
    h.magic = MAGIC_OP ∧
    h.opKind = OP_START_RECOVERY ∧
    h.chainId = env.chainId ∧
    h.vault = s.selfAddr ∧
    h.profileId = s.profileId ∧
    h.keyEpoch = s.epoch ∧
    h.seq = s.recoverySeq ∧
    h.validFrom ≤ env.timestamp ∧
    env.timestamp < h.validUntil ∧
    h.validUntil - h.validFrom ≤ MGMT_MAX_WINDOW ∧
    nd ≠ ZERO_BYTES32 ∧
    nr ≠ ZERO_BYTES32 ∧
    nd ≠ nr ∧
    nd ≠ s.dailyPk ∧
    nd ≠ s.recoveryPk ∧
    nr ≠ s.dailyPk ∧
    nr ≠ s.recoveryPk ∧
    c.verifyOp s.recoveryPk rawOp rSig = true ∧
    c.verifyPossession nd ROLE_DAILY rawOp dp = true ∧
    c.verifyPossession nr ROLE_RECOVERY rawOp rp = true ∧
    s' = { s with
      recoverySeq := s.recoverySeq + 1
      epoch := s.epoch + 1
      pending := {
        pendingId := c.computePendingId s.selfAddr (s.epoch + 1) s.recoverySeq rawOp
        pendingDailyPk := nd
        pendingRecoveryPk := nr
        startSeq := s.recoverySeq
        startTime := env.timestamp
        eligibleAt := env.timestamp + RECOVERY_DELAY
        expiresAt := env.timestamp + RECOVERY_DELAY + RECOVERY_FINALIZE_WINDOW
        active := true
      } } := by
  unfold startRecovery at hsr
  split at hsr; · cases hsr
  split at hsr; · cases hsr
  rename_i _ hnotPend
  split at hsr; · cases hsr
  cases hvh : validateHeader s env rawOp.length h OP_START_RECOVERY s.epoch s.recoverySeq MGMT_MAX_WINDOW with
  | error e => simp [hvh] at hsr
  | ok u =>
    simp only [hvh] at hsr
    split at hsr; · cases hsr
    split at hsr; · cases hsr
    rename_i _ hkeys
    split at hsr; · cases hsr
    rename_i hrSig
    split at hsr; · cases hsr
    rename_i hdp
    split at hsr; · cases hsr
    rename_i hrp
    injection hsr with hs
    have ⟨_, _, hMag, hKind, hChain, hVault, hProf, hEp, hSeq, _, hWin, hTsGe, hTsLt⟩ :=
      validateHeader_ok hvh
    simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hkeys
    obtain ⟨⟨⟨⟨⟨⟨hnd0, hnr0⟩, hndnr⟩, hndd⟩, hndr⟩, hnrd⟩, hnrr⟩ := hkeys
    exact ⟨eq_false_of_not_eq_true hnotPend, hMag, hKind, hChain, hVault, hProf, hEp, hSeq,
           hTsGe, hTsLt, hWin, hnd0, hnr0, hndnr, hndd, hndr, hnrd, hnrr,
           eq_true_of_not_not_eq_true hrSig,
           eq_true_of_not_not_eq_true hdp,
           eq_true_of_not_not_eq_true hrp, hs.symm⟩

theorem cancelRecovery_requires_recovery_key
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {pid : Bytes32} {rSig : Signature}
    (hcr : cancelRecovery c s env rawOp h pid rSig = .ok s') :
    s.pending.active = true ∧
    env.timestamp < s.pending.expiresAt ∧
    pid = s.pending.pendingId ∧
    h.magic = MAGIC_OP ∧
    h.opKind = OP_CANCEL_RECOVERY ∧
    h.chainId = env.chainId ∧
    h.vault = s.selfAddr ∧
    h.profileId = s.profileId ∧
    h.keyEpoch = s.epoch ∧
    h.seq = s.pending.startSeq ∧
    h.validFrom ≤ env.timestamp ∧
    env.timestamp < h.validUntil ∧
    h.validUntil - h.validFrom ≤ MGMT_MAX_WINDOW ∧
    c.verifyOp s.recoveryPk rawOp rSig = true ∧
    s' = { s with pending := PendingRecovery.empty, epoch := s.epoch + 1 } := by
  unfold cancelRecovery at hcr
  split at hcr; · cases hcr
  split at hcr; · cases hcr
  rename_i _ hact
  split at hcr; · cases hcr
  rename_i hnotExp
  split at hcr; · cases hcr
  cases hvh : validateHeader s env rawOp.length h OP_CANCEL_RECOVERY s.epoch s.pending.startSeq MGMT_MAX_WINDOW with
  | error e => simp [hvh] at hcr
  | ok u =>
    simp only [hvh] at hcr
    split at hcr; · cases hcr
    split at hcr; · cases hcr
    rename_i _ hpid
    split at hcr; · cases hcr
    rename_i hrSig
    injection hcr with hs
    have ⟨_, _, hMag, hKind, hChain, hVault, hProf, hEp, hSeq, _, hWin, hTsGe, hTsLt⟩ :=
      validateHeader_ok hvh
    have hPidEq : pid = s.pending.pendingId := by
      simp only [bne_iff_ne, ne_eq] at hpid; exact Decidable.of_not_not hpid
    exact ⟨eq_true_of_not_not_eq_true hact, by omega, hPidEq,
           hMag, hKind, hChain, hVault, hProf, hEp, hSeq, hTsGe, hTsLt, hWin,
           eq_true_of_not_not_eq_true hrSig, hs.symm⟩

theorem finalizeRecovery_spec
    {s s' : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hfin : finalizeRecovery s env pid = .ok s') :
    s.locked = 1 ∧
    s.pending.active = true ∧
    s.pending.pendingId = pid ∧
    s.pending.eligibleAt ≤ env.timestamp ∧
    env.timestamp < s.pending.expiresAt ∧
    s' = { s with
      dailyPk := s.pending.pendingDailyPk
      recoveryPk := s.pending.pendingRecoveryPk
      pending := PendingRecovery.empty
      epoch := s.epoch + 1 } := by
  unfold finalizeRecovery at hfin
  split at hfin; · cases hfin
  rename_i hLock
  split at hfin; · cases hfin
  rename_i hAct
  split at hfin; · cases hfin
  rename_i hPid
  split at hfin; · cases hfin
  rename_i hElig
  split at hfin; · cases hfin
  rename_i hExp
  split at hfin; · cases hfin
  injection hfin with hs
  have hLockEq : s.locked = 1 := by
    simp only [bne_iff_ne, ne_eq] at hLock; exact Decidable.of_not_not hLock
  have hPidEq : s.pending.pendingId = pid := by
    simp only [bne_iff_ne, ne_eq] at hPid; exact Decidable.of_not_not hPid
  exact ⟨hLockEq, eq_true_of_not_not_eq_true hAct, hPidEq, by omega, by omega, hs.symm⟩

theorem expireRecovery_spec
    {s s' : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hexp : expireRecovery s env pid = .ok s') :
    s.locked = 1 ∧
    s.pending.active = true ∧
    s.pending.pendingId = pid ∧
    s.pending.expiresAt ≤ env.timestamp ∧
    s' = { s with pending := PendingRecovery.empty, epoch := s.epoch + 1 } := by
  unfold expireRecovery at hexp
  split at hexp; · cases hexp
  rename_i hLock
  split at hexp; · cases hexp
  rename_i hAct
  split at hexp; · cases hexp
  rename_i hPid
  split at hexp; · cases hexp
  rename_i hExp
  split at hexp; · cases hexp
  injection hexp with hs
  have hLockEq : s.locked = 1 := by
    simp only [bne_iff_ne, ne_eq] at hLock; exact Decidable.of_not_not hLock
  have hPidEq : s.pending.pendingId = pid := by
    simp only [bne_iff_ne, ne_eq] at hPid; exact Decidable.of_not_not hPid
  exact ⟨hLockEq, eq_true_of_not_not_eq_true hAct, hPidEq, by omega, hs.symm⟩

-- ============================================================================
-- 4. Inductive Preservation of `WellFormedVault`
-- ============================================================================

theorem step_preserves_wellFormed
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv} {a : VaultAction}
    (hwf : WellFormedVault s)
    (hstep : step c s env a = .ok s') :
    WellFormedVault s' := by
  cases a with
  | receive v =>
    simp only [step, receive, Except.ok.injEq] at hstep
    subst hstep
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hwf.daily_nonzero,
           hwf.recovery_nonzero, hwf.keys_distinct, hwf.unlocked, hwf.pending_wf⟩
  | pay _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      pay_requires_daily_authorization_and_domain hstep
    subst hs'
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hwf.daily_nonzero,
           hwf.recovery_nonzero, hwf.keys_distinct, hwf.unlocked, hwf.pending_wf⟩
  | voidOp _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := voidOp_spec hstep
    subst hs'
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hwf.daily_nonzero,
           hwf.recovery_nonzero, hwf.keys_distinct, hwf.unlocked, hwf.pending_wf⟩
  | rotate _ _ _ _ _ _ _ _ =>
    have ⟨hNotPend, _, _, _, _, _, _, _, _, _, _, _, hnd, hnr, hne, _, _, _, _, hs'⟩ :=
      rotate_requires_dual_keys_and_domain hstep
    subst hs'
    have hp := hwf.pending_wf
    simp only [PendingWellFormed, hNotPend, Bool.false_eq_true, ↓reduceIte] at hp
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hnd, hnr, hne, hwf.unlocked,
           by simp [PendingWellFormed, hp]⟩
  | startRecovery _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, hnd0, hnr0, hndnr, hndd, hndr, hnrd, hnrr, _, _, _, hs'⟩ :=
      startRecovery_requires_recovery_key_and_possessions hstep
    subst hs'
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hwf.daily_nonzero,
           hwf.recovery_nonzero, hwf.keys_distinct, hwf.unlocked,
           by simp [PendingWellFormed, hnd0, hnr0, hndnr, hndd, hndr, hnrd, hnrr]⟩
  | cancelRecovery _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := cancelRecovery_requires_recovery_key hstep
    subst hs'
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hwf.daily_nonzero,
           hwf.recovery_nonzero, hwf.keys_distinct, hwf.unlocked,
           by simp [PendingWellFormed]⟩
  | finalizeRecovery _ =>
    have ⟨_, hAct, _, _, _, hs'⟩ := finalizeRecovery_spec hstep
    subst hs'
    have hp := hwf.pending_wf
    simp only [PendingWellFormed, hAct, ↓reduceIte] at hp
    obtain ⟨hnd0, hnr0, hndnr, _⟩ := hp
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hnd0, hnr0, hndnr, hwf.unlocked,
           by simp [PendingWellFormed]⟩
  | expireRecovery _ =>
    have ⟨_, _, _, _, hs'⟩ := expireRecovery_spec hstep
    subst hs'
    exact ⟨hwf.verifier_nonzero, hwf.profile_nonzero, hwf.daily_nonzero,
           hwf.recovery_nonzero, hwf.keys_distinct, hwf.unlocked,
           by simp [PendingWellFormed]⟩

theorem reachable_wellFormed
    {c : CryptoModel} {s₀ s : VaultState} {dep paid : Nat}
    (hwf₀ : WellFormedVault s₀)
    (hr : Reachable c s₀ s dep paid) :
    WellFormedVault s := by
  induction hr with
  | refl => exact hwf₀
  | snoc _ hstep ih => exact step_preserves_wellFormed ih hstep

theorem keys_always_nonzero_and_distinct
    {c : CryptoModel} {s₀ s : VaultState} {dep paid : Nat}
    (hwf₀ : WellFormedVault s₀)
    (hr : Reachable c s₀ s dep paid) :
    s.dailyPk ≠ ZERO_BYTES32 ∧ s.recoveryPk ≠ ZERO_BYTES32 ∧ s.dailyPk ≠ s.recoveryPk := by
  have hwf := reachable_wellFormed hwf₀ hr
  exact ⟨hwf.daily_nonzero, hwf.recovery_nonzero, hwf.keys_distinct⟩

theorem pending_recovery_consistent
    {c : CryptoModel} {s₀ s : VaultState} {dep paid : Nat}
    (hwf₀ : WellFormedVault s₀)
    (hr : Reachable c s₀ s dep paid) :
    PendingWellFormed s :=
  (reachable_wellFormed hwf₀ hr).pending_wf

-- ============================================================================
-- 5. Immutability & Reentrancy Guard
-- ============================================================================

theorem step_immutables_unchanged
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv} {a : VaultAction}
    (hstep : step c s env a = .ok s') :
    s'.selfAddr = s.selfAddr ∧ s'.verifier = s.verifier ∧ s'.profileId = s.profileId := by
  cases a with
  | receive v =>
    simp only [step, receive, Except.ok.injEq] at hstep; subst hstep; exact ⟨rfl, rfl, rfl⟩
  | pay _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      pay_requires_daily_authorization_and_domain hstep
    subst hs'; exact ⟨rfl, rfl, rfl⟩
  | voidOp _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := voidOp_spec hstep
    subst hs'; exact ⟨rfl, rfl, rfl⟩
  | rotate _ _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      rotate_requires_dual_keys_and_domain hstep
    subst hs'; exact ⟨rfl, rfl, rfl⟩
  | startRecovery _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      startRecovery_requires_recovery_key_and_possessions hstep
    subst hs'; exact ⟨rfl, rfl, rfl⟩
  | cancelRecovery _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := cancelRecovery_requires_recovery_key hstep
    subst hs'; exact ⟨rfl, rfl, rfl⟩
  | finalizeRecovery _ =>
    have ⟨_, _, _, _, _, hs'⟩ := finalizeRecovery_spec hstep
    subst hs'; exact ⟨rfl, rfl, rfl⟩
  | expireRecovery _ =>
    have ⟨_, _, _, _, hs'⟩ := expireRecovery_spec hstep
    subst hs'; exact ⟨rfl, rfl, rfl⟩

theorem reachable_immutables_unchanged
    {c : CryptoModel} {s₀ s : VaultState} {dep paid : Nat}
    (hr : Reachable c s₀ s dep paid) :
    s.selfAddr = s₀.selfAddr ∧ s.verifier = s₀.verifier ∧ s.profileId = s₀.profileId := by
  induction hr with
  | refl => exact ⟨rfl, rfl, rfl⟩
  | snoc _ hstep ih =>
    have ⟨h1, h2, h3⟩ := step_immutables_unchanged hstep
    exact ⟨h1.trans ih.1, h2.trans ih.2.1, h3.trans ih.2.2⟩

theorem step_reentrant_rejected
    {c : CryptoModel} {s : VaultState} {env : BlockEnv} {a : VaultAction}
    (hlocked : s.locked ≠ 1)
    (hnotRecv : ∀ v, a ≠ .receive v) :
    step c s env a = .error .ReentrantCall := by
  have hne : (s.locked != 1) = true := by simp [hlocked]
  cases a with
  | receive v => exact absurd rfl (hnotRecv v)
  | pay _ _ _ _ _ _ => simp [step, pay, hne]
  | voidOp _ _ _ => simp [step, voidOp, hne]
  | rotate _ _ _ _ _ _ _ _ => simp [step, rotate, hne]
  | startRecovery _ _ _ _ _ _ _ => simp [step, startRecovery, hne]
  | cancelRecovery _ _ _ _ => simp [step, cancelRecovery, hne]
  | finalizeRecovery _ => simp [step, finalizeRecovery, hne]
  | expireRecovery _ => simp [step, expireRecovery, hne]

-- ============================================================================
-- 6. No Unauthorized Value Drain, Freeze Enforcement & Balance Conservation
-- ============================================================================

theorem only_pay_decreases_balance
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv} {a : VaultAction}
    (hstep : step c s env a = .ok s')
    (hnotPay : ∀ r h l sig g ok, a ≠ .pay r h l sig g ok) :
    s.balance ≤ s'.balance := by
  cases a with
  | receive v =>
    simp only [step, receive, Except.ok.injEq] at hstep; subst hstep; dsimp; omega
  | pay r h l sig g ok =>
    exact absurd rfl (hnotPay r h l sig g ok)
  | voidOp _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := voidOp_spec hstep; subst hs'; exact Nat.le_refl _
  | rotate _ _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      rotate_requires_dual_keys_and_domain hstep
    subst hs'; exact Nat.le_refl _
  | startRecovery _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      startRecovery_requires_recovery_key_and_possessions hstep
    subst hs'; exact Nat.le_refl _
  | cancelRecovery _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := cancelRecovery_requires_recovery_key hstep
    subst hs'; exact Nat.le_refl _
  | finalizeRecovery _ =>
    have ⟨_, _, _, _, _, hs'⟩ := finalizeRecovery_spec hstep; subst hs'; exact Nat.le_refl _
  | expireRecovery _ =>
    have ⟨_, _, _, _, hs'⟩ := expireRecovery_spec hstep; subst hs'; exact Nat.le_refl _

theorem pay_blocked_during_recovery
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {legs : List PayLeg}
    {sig : Signature} {gas : Nat} {ok : Bool}
    (hunlocked : s.locked = 1) (hpending : s.pending.active = true) :
    pay c s env rawOp h legs sig gas ok = .error .RecoveryPending := by
  simp [pay, hunlocked, hpending]

theorem voidOp_blocked_during_recovery
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {sig : Signature}
    (hunlocked : s.locked = 1) (hpending : s.pending.active = true) :
    voidOp c s env rawOp h sig = .error .RecoveryPending := by
  simp [voidOp, hunlocked, hpending]

theorem rotate_blocked_during_recovery
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {mask : Nat}
    {nd nr : Bytes32} {dSig rSig : Signature} {pSigs : List Signature}
    (hunlocked : s.locked = 1) (hpending : s.pending.active = true) :
    rotate c s env rawOp h mask nd nr dSig rSig pSigs = .error .RecoveryPending := by
  simp [rotate, hunlocked, hpending]

theorem startRecovery_blocked_during_recovery
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {nd nr : Bytes32}
    {rSig dp rp : Signature}
    (hunlocked : s.locked = 1) (hpending : s.pending.active = true) :
    startRecovery c s env rawOp h nd nr rSig dp rp = .error .RecoveryPending := by
  simp [startRecovery, hunlocked, hpending]

/-- While recovery is pending, no accepted action of any kind can decrease vault ETH balance. -/
theorem no_balance_decrease_during_recovery
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv} {a : VaultAction}
    (hpending : s.pending.active = true)
    (hstep : step c s env a = .ok s') :
    s.balance ≤ s'.balance := by
  cases a with
  | pay r h l sig g ok =>
    have ⟨hFalse, _⟩ := pay_requires_daily_authorization_and_domain hstep
    simp [hpending] at hFalse
  | receive _ => exact only_pay_decreases_balance hstep (by intro _ _ _ _ _ _ h; cases h)
  | voidOp _ _ _ => exact only_pay_decreases_balance hstep (by intro _ _ _ _ _ _ h; cases h)
  | rotate _ _ _ _ _ _ _ _ => exact only_pay_decreases_balance hstep (by intro _ _ _ _ _ _ h; cases h)
  | startRecovery _ _ _ _ _ _ _ => exact only_pay_decreases_balance hstep (by intro _ _ _ _ _ _ h; cases h)
  | cancelRecovery _ _ _ _ => exact only_pay_decreases_balance hstep (by intro _ _ _ _ _ _ h; cases h)
  | finalizeRecovery _ => exact only_pay_decreases_balance hstep (by intro _ _ _ _ _ _ h; cases h)
  | expireRecovery _ => exact only_pay_decreases_balance hstep (by intro _ _ _ _ _ _ h; cases h)

theorem receive_balance_exact (s : VaultState) (msgValue : Nat) :
    (receive s msgValue).balance = s.balance + msgValue := rfl

theorem pay_balance_exact
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {legs : List PayLeg}
    {sig : Signature} {gas : Nat} {ok : Bool}
    (hpay : pay c s env rawOp h legs sig gas ok = .ok s') :
    sumLegs legs ≤ s.balance ∧ s'.balance + sumLegs legs = s.balance := by
  have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hle, _, _, hs'⟩ :=
    pay_requires_daily_authorization_and_domain hpay
  subst hs'
  exact ⟨hle, by dsimp; omega⟩

theorem step_balance_equation
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv} {a : VaultAction}
    (hstep : step c s env a = .ok s') :
    s'.balance + actionPaid a = s.balance + actionDeposited a := by
  cases a with
  | receive v =>
    simp only [step, receive, Except.ok.injEq] at hstep; subst hstep; simp [actionPaid, actionDeposited]
  | pay r h legs sig gas ok =>
    have ⟨_, hEq⟩ := pay_balance_exact hstep
    simpa [actionPaid, actionDeposited] using hEq
  | voidOp _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := voidOp_spec hstep; subst hs'; simp [actionPaid, actionDeposited]
  | rotate _ _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      rotate_requires_dual_keys_and_domain hstep
    subst hs'; simp [actionPaid, actionDeposited]
  | startRecovery _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      startRecovery_requires_recovery_key_and_possessions hstep
    subst hs'; simp [actionPaid, actionDeposited]
  | cancelRecovery _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := cancelRecovery_requires_recovery_key hstep
    subst hs'; simp [actionPaid, actionDeposited]
  | finalizeRecovery _ =>
    have ⟨_, _, _, _, _, hs'⟩ := finalizeRecovery_spec hstep; subst hs'; simp [actionPaid, actionDeposited]
  | expireRecovery _ =>
    have ⟨_, _, _, _, hs'⟩ := expireRecovery_spec hstep; subst hs'; simp [actionPaid, actionDeposited]

theorem trace_balance_conservation
    {c : CryptoModel} {s₀ s : VaultState} {dep paid : Nat}
    (hr : Reachable c s₀ s dep paid) :
    s.balance + paid = s₀.balance + dep := by
  induction hr with
  | refl => simp
  | snoc _ hstep ih =>
    have hs := step_balance_equation hstep
    omega

-- ============================================================================
-- 7. Strict Sequence & Epoch Monotonicity, Counter Exhaustion & Replay Immunity
-- ============================================================================

theorem step_counters_monotone
    {c : CryptoModel} {s s' : VaultState} {env : BlockEnv} {a : VaultAction}
    (hstep : step c s env a = .ok s') :
    s.epoch ≤ s'.epoch ∧
    s.ordinarySeq ≤ s'.ordinarySeq ∧
    s.controlSeq ≤ s'.controlSeq ∧
    s.recoverySeq ≤ s'.recoverySeq := by
  cases a with
  | receive v =>
    simp only [step, receive, Except.ok.injEq] at hstep; subst hstep
    exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | pay _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      pay_requires_daily_authorization_and_domain hstep
    subst hs'; exact ⟨Nat.le_refl _, Nat.le_succ _, Nat.le_refl _, Nat.le_refl _⟩
  | voidOp _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := voidOp_spec hstep
    subst hs'; exact ⟨Nat.le_refl _, Nat.le_succ _, Nat.le_refl _, Nat.le_refl _⟩
  | rotate _ _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      rotate_requires_dual_keys_and_domain hstep
    subst hs'; exact ⟨Nat.le_succ _, Nat.le_refl _, Nat.le_succ _, Nat.le_refl _⟩
  | startRecovery _ _ _ _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
      startRecovery_requires_recovery_key_and_possessions hstep
    subst hs'; exact ⟨Nat.le_succ _, Nat.le_refl _, Nat.le_refl _, Nat.le_succ _⟩
  | cancelRecovery _ _ _ _ =>
    have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := cancelRecovery_requires_recovery_key hstep
    subst hs'; exact ⟨Nat.le_succ _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | finalizeRecovery _ =>
    have ⟨_, _, _, _, _, hs'⟩ := finalizeRecovery_spec hstep
    subst hs'; exact ⟨Nat.le_succ _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | expireRecovery _ =>
    have ⟨_, _, _, _, hs'⟩ := expireRecovery_spec hstep
    subst hs'; exact ⟨Nat.le_succ _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩

theorem reachable_counters_monotone
    {c : CryptoModel} {s₀ s : VaultState} {dep paid : Nat}
    (hr : Reachable c s₀ s dep paid) :
    s₀.epoch ≤ s.epoch ∧
    s₀.ordinarySeq ≤ s.ordinarySeq ∧
    s₀.controlSeq ≤ s.controlSeq ∧
    s₀.recoverySeq ≤ s.recoverySeq := by
  induction hr with
  | refl => exact ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | snoc _ hstep ih =>
    have ⟨h1, h2, h3, h4⟩ := step_counters_monotone hstep
    exact ⟨Nat.le_trans ih.1 h1, Nat.le_trans ih.2.1 h2,
           Nat.le_trans ih.2.2.1 h3, Nat.le_trans ih.2.2.2 h4⟩

theorem pay_counter_exhausted
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {legs : List PayLeg}
    {sig : Signature} {gas : Nat} {ok : Bool}
    (hunlocked : s.locked = 1) (hnotPend : s.pending.active = false)
    (hmax : s.ordinarySeq = U64_MAX) :
    pay c s env rawOp h legs sig gas ok = .error .CounterExhausted := by
  simp [pay, hunlocked, hnotPend, hmax]

theorem rotate_counter_exhausted
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {mask : Nat}
    {nd nr : Bytes32} {dSig rSig : Signature} {pSigs : List Signature}
    (hunlocked : s.locked = 1) (hnotPend : s.pending.active = false)
    (hmax : s.controlSeq = U64_MAX ∨ s.epoch = U64_MAX) :
    rotate c s env rawOp h mask nd nr dSig rSig pSigs = .error .CounterExhausted := by
  rcases hmax with hseq | hep
  · simp [rotate, hunlocked, hnotPend, hseq]
  · simp [rotate, hunlocked, hnotPend, hep]

/-- Replaying any previously accepted `pay` fails in every future reachable state. -/
theorem pay_replay_fails
    {c : CryptoModel} {s s' s'' s''' : VaultState} {env env' : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {legs : List PayLeg}
    {sig sig' : Signature} {gas gas' : Nat} {ok ok' : Bool} {dep paid : Nat}
    (h1 : pay c s env rawOp h legs sig gas ok = .ok s')
    (hr : Reachable c s' s'' dep paid)
    (h2 : pay c s'' env' rawOp h legs sig' gas' ok' = .ok s''') :
    False := by
  have ⟨_, _, _, _, _, _, _, hSeq1, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
    pay_requires_daily_authorization_and_domain h1
  have ⟨_, _, _, _, _, _, _, hSeq2, _⟩ := pay_requires_daily_authorization_and_domain h2
  have ⟨_, hMono, _, _⟩ := reachable_counters_monotone hr
  subst hs'; dsimp at hMono; omega

/-- Replaying any previously accepted `voidOp` fails in every future reachable state. -/
theorem voidOp_replay_fails
    {c : CryptoModel} {s s' s'' s''' : VaultState} {env env' : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {sig sig' : Signature} {dep paid : Nat}
    (h1 : voidOp c s env rawOp h sig = .ok s')
    (hr : Reachable c s' s'' dep paid)
    (h2 : voidOp c s'' env' rawOp h sig' = .ok s''') :
    False := by
  have ⟨_, _, _, _, _, _, _, hSeq1, _, _, _, _, hs'⟩ := voidOp_spec h1
  have ⟨_, _, _, _, _, _, _, hSeq2, _⟩ := voidOp_spec h2
  have ⟨_, hMono, _, _⟩ := reachable_counters_monotone hr
  subst hs'; dsimp at hMono; omega

/-- Executing `voidOp` at `ordinarySeq` permanently invalidates any `pay` signed for that sequence. -/
theorem voidOp_invalidates_pay_at_same_seq
    {c : CryptoModel} {s s' s'' s''' : VaultState} {env env' : BlockEnv}
    {voidRaw payRaw : RawBytes} {hVoid hPay : OpHeader}
    {legs : List PayLeg} {vSig pSig : Signature} {gas : Nat} {ok : Bool} {dep paid : Nat}
    (hv : voidOp c s env voidRaw hVoid vSig = .ok s')
    (hSameSeq : hPay.seq = hVoid.seq)
    (hr : Reachable c s' s'' dep paid)
    (hp : pay c s'' env' payRaw hPay legs pSig gas ok = .ok s''') :
    False := by
  have ⟨_, _, _, _, _, _, _, hSeqV, _, _, _, _, hs'⟩ := voidOp_spec hv
  have ⟨_, _, _, _, _, _, _, hSeqP, _⟩ := pay_requires_daily_authorization_and_domain hp
  have ⟨_, hMono, _, _⟩ := reachable_counters_monotone hr
  subst hs'; dsimp at hMono; omega

/-- Replaying any previously accepted `rotate` fails in every future reachable state. -/
theorem rotate_replay_fails
    {c : CryptoModel} {s s' s'' s''' : VaultState} {env env' : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {mask : Nat} {nd nr : Bytes32}
    {dSig rSig dSig' rSig' : Signature} {pSigs pSigs' : List Signature} {dep paid : Nat}
    (h1 : rotate c s env rawOp h mask nd nr dSig rSig pSigs = .ok s')
    (hr : Reachable c s' s'' dep paid)
    (h2 : rotate c s'' env' rawOp h mask nd nr dSig' rSig' pSigs' = .ok s''') :
    False := by
  have ⟨_, _, _, _, _, _, _, hSeq1, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
    rotate_requires_dual_keys_and_domain h1
  have ⟨_, _, _, _, _, _, _, hSeq2, _⟩ := rotate_requires_dual_keys_and_domain h2
  have ⟨_, _, hMono, _⟩ := reachable_counters_monotone hr
  subst hs'; dsimp at hMono; omega

/-- Replaying any previously accepted `startRecovery` fails in every future reachable state. -/
theorem startRecovery_replay_fails
    {c : CryptoModel} {s s' s'' s''' : VaultState} {env env' : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {nd nr : Bytes32}
    {rSig dp rp rSig' dp' rp' : Signature} {dep paid : Nat}
    (h1 : startRecovery c s env rawOp h nd nr rSig dp rp = .ok s')
    (hr : Reachable c s' s'' dep paid)
    (h2 : startRecovery c s'' env' rawOp h nd nr rSig' dp' rp' = .ok s''') :
    False := by
  have ⟨_, _, _, _, _, _, _, hSeq1, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ :=
    startRecovery_requires_recovery_key_and_possessions h1
  have ⟨_, _, _, _, _, _, _, hSeq2, _⟩ :=
    startRecovery_requires_recovery_key_and_possessions h2
  have ⟨_, _, _, hMono⟩ := reachable_counters_monotone hr
  subst hs'; dsimp at hMono; omega

/-- Replaying any previously accepted `cancelRecovery` fails in every future reachable state. -/
theorem cancelRecovery_replay_fails
    {c : CryptoModel} {s s' s'' s''' : VaultState} {env env' : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {pid : Bytes32}
    {rSig rSig' : Signature} {dep paid : Nat}
    (h1 : cancelRecovery c s env rawOp h pid rSig = .ok s')
    (hr : Reachable c s' s'' dep paid)
    (h2 : cancelRecovery c s'' env' rawOp h pid rSig' = .ok s''') :
    False := by
  have ⟨_, _, _, _, _, _, _, _, hEp1, _, _, _, _, _, hs'⟩ := cancelRecovery_requires_recovery_key h1
  have ⟨_, _, _, _, _, _, _, _, hEp2, _⟩ := cancelRecovery_requires_recovery_key h2
  have ⟨hMono, _, _, _⟩ := reachable_counters_monotone hr
  subst hs'; dsimp at hMono; omega

/-- Any epoch bump permanently invalidates ordinary `pay` operations signed under earlier epochs. -/
theorem epoch_bump_invalidates_prior_pay
    {c : CryptoModel} {s s' s'' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {legs : List PayLeg}
    {sig : Signature} {gas : Nat} {ok : Bool} {dep paid : Nat}
    (hStaleEpoch : h.keyEpoch < s.epoch)
    (hr : Reachable c s s' dep paid)
    (hp : pay c s' env rawOp h legs sig gas ok = .ok s'') :
    False := by
  have ⟨_, _, _, _, _, _, hEp, _⟩ := pay_requires_daily_authorization_and_domain hp
  have ⟨hMono, _, _, _⟩ := reachable_counters_monotone hr
  omega

/-- Any epoch bump permanently invalidates `voidOp` operations signed under earlier epochs. -/
theorem epoch_bump_invalidates_prior_voidOp
    {c : CryptoModel} {s s' s'' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {sig : Signature} {dep paid : Nat}
    (hStaleEpoch : h.keyEpoch < s.epoch)
    (hr : Reachable c s s' dep paid)
    (hv : voidOp c s' env rawOp h sig = .ok s'') :
    False := by
  have ⟨_, _, _, _, _, _, hEp, _⟩ := voidOp_spec hv
  have ⟨hMono, _, _, _⟩ := reachable_counters_monotone hr
  omega

/-- Any epoch bump permanently invalidates `rotate` operations signed under earlier epochs. -/
theorem epoch_bump_invalidates_prior_rotate
    {c : CryptoModel} {s s' s'' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {mask : Nat} {nd nr : Bytes32}
    {dSig rSig : Signature} {pSigs : List Signature} {dep paid : Nat}
    (hStaleEpoch : h.keyEpoch < s.epoch)
    (hr : Reachable c s s' dep paid)
    (hrot : rotate c s' env rawOp h mask nd nr dSig rSig pSigs = .ok s'') :
    False := by
  have ⟨_, _, _, _, _, _, hEp, _⟩ := rotate_requires_dual_keys_and_domain hrot
  have ⟨hMono, _, _, _⟩ := reachable_counters_monotone hr
  omega

/-- Any epoch bump permanently invalidates `startRecovery` operations signed under earlier epochs. -/
theorem epoch_bump_invalidates_prior_startRecovery
    {c : CryptoModel} {s s' s'' : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {nd nr : Bytes32}
    {rSig dp rp : Signature} {dep paid : Nat}
    (hStaleEpoch : h.keyEpoch < s.epoch)
    (hr : Reachable c s s' dep paid)
    (hsr : startRecovery c s' env rawOp h nd nr rSig dp rp = .ok s'') :
    False := by
  have ⟨_, _, _, _, _, _, hEp, _⟩ := startRecovery_requires_recovery_key_and_possessions hsr
  have ⟨hMono, _, _, _⟩ := reachable_counters_monotone hr
  omega

-- ============================================================================
-- 8. Exact Recovery Timelock Window [start + 48h, start + 48h + 7d)
-- ============================================================================

theorem finalizeRecovery_iff_window
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hwf : WellFormedVault s)
    (hActive : s.pending.active = true)
    (hPid : s.pending.pendingId = pid)
    (hEpochOk : s.epoch < U64_MAX) :
    (∃ s', finalizeRecovery s env pid = .ok s') ↔
    (s.pending.startTime + RECOVERY_DELAY ≤ env.timestamp ∧
     env.timestamp < s.pending.startTime + RECOVERY_DELAY + RECOVERY_FINALIZE_WINDOW) := by
  have hp := hwf.pending_wf
  simp only [PendingWellFormed, hActive, ↓reduceIte] at hp
  obtain ⟨_, _, _, _, _, _, _, hElig, hExp⟩ := hp
  constructor
  · intro ⟨s', hfin⟩
    have ⟨_, _, _, hLo, hHi, _⟩ := finalizeRecovery_spec hfin
    omega
  · intro ⟨hLo, hHi⟩
    refine ⟨{ s with
      dailyPk := s.pending.pendingDailyPk
      recoveryPk := s.pending.pendingRecoveryPk
      pending := PendingRecovery.empty
      epoch := s.epoch + 1 }, ?_⟩
    have h1 : ¬ (env.timestamp < s.pending.eligibleAt) := by omega
    have h2 : ¬ (env.timestamp ≥ s.pending.expiresAt) := by omega
    have hEpNe : s.epoch ≠ U64_MAX := Nat.ne_of_lt hEpochOk
    simp [finalizeRecovery, hwf.unlocked, hActive, hPid, h1, h2, hEpNe]

/-- Exact boundary: `start + 48h - 1` reverts with `RecoveryNotEligible`. -/
theorem finalizeRecovery_fails_before_48h
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hwf : WellFormedVault s)
    (hActive : s.pending.active = true)
    (hPid : s.pending.pendingId = pid)
    (hTs : env.timestamp = s.pending.startTime + RECOVERY_DELAY - 1) :
    finalizeRecovery s env pid = .error .RecoveryNotEligible := by
  have hp := hwf.pending_wf
  simp only [PendingWellFormed, hActive, ↓reduceIte] at hp
  obtain ⟨_, _, _, _, _, _, _, hElig, _⟩ := hp
  have hLt : env.timestamp < s.pending.eligibleAt := by
    unfold RECOVERY_DELAY at *; omega
  simp [finalizeRecovery, hwf.unlocked, hActive, hPid, hLt]

/-- Exact boundary: `start + 48h` succeeds. -/
theorem finalizeRecovery_succeeds_at_48h
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hwf : WellFormedVault s)
    (hActive : s.pending.active = true)
    (hPid : s.pending.pendingId = pid)
    (hEpochOk : s.epoch < U64_MAX)
    (hTs : env.timestamp = s.pending.startTime + RECOVERY_DELAY) :
    ∃ s', finalizeRecovery s env pid = .ok s' := by
  rw [finalizeRecovery_iff_window hwf hActive hPid hEpochOk]
  unfold RECOVERY_DELAY RECOVERY_FINALIZE_WINDOW at *
  omega

/-- Exact boundary: `start + 48h + 7d - 1` succeeds. -/
theorem finalizeRecovery_succeeds_at_window_last_second
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hwf : WellFormedVault s)
    (hActive : s.pending.active = true)
    (hPid : s.pending.pendingId = pid)
    (hEpochOk : s.epoch < U64_MAX)
    (hTs : env.timestamp = s.pending.startTime + RECOVERY_DELAY + RECOVERY_FINALIZE_WINDOW - 1) :
    ∃ s', finalizeRecovery s env pid = .ok s' := by
  rw [finalizeRecovery_iff_window hwf hActive hPid hEpochOk]
  unfold RECOVERY_DELAY RECOVERY_FINALIZE_WINDOW at *
  omega

/-- Exact boundary: `start + 48h + 7d` reverts with `RecoveryExpiredError`. -/
theorem finalizeRecovery_fails_at_expiry
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hwf : WellFormedVault s)
    (hActive : s.pending.active = true)
    (hPid : s.pending.pendingId = pid)
    (hTs : env.timestamp = s.pending.startTime + RECOVERY_DELAY + RECOVERY_FINALIZE_WINDOW) :
    finalizeRecovery s env pid = .error .RecoveryExpiredError := by
  have hp := hwf.pending_wf
  simp only [PendingWellFormed, hActive, ↓reduceIte] at hp
  obtain ⟨_, _, _, _, _, _, _, hElig, hExp⟩ := hp
  have hNotLt : ¬ (env.timestamp < s.pending.eligibleAt) := by
    unfold RECOVERY_DELAY RECOVERY_FINALIZE_WINDOW at *; omega
  have hGe : env.timestamp ≥ s.pending.expiresAt := by
    unfold RECOVERY_DELAY RECOVERY_FINALIZE_WINDOW at *; omega
  simp [finalizeRecovery, hwf.unlocked, hActive, hPid, hNotLt, hGe]

theorem cancelRecovery_fails_at_or_after_expiry
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {pid : Bytes32} {rSig : Signature}
    (hunlocked : s.locked = 1)
    (hActive : s.pending.active = true)
    (hExp : s.pending.expiresAt ≤ env.timestamp) :
    cancelRecovery c s env rawOp h pid rSig = .error .RecoveryExpiredError := by
  simp [cancelRecovery, hunlocked, hActive, hExp]

theorem expireRecovery_fails_before_expiry
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hwf : WellFormedVault s)
    (hActive : s.pending.active = true)
    (hPid : s.pending.pendingId = pid)
    (hTs : env.timestamp < s.pending.startTime + RECOVERY_DELAY + RECOVERY_FINALIZE_WINDOW) :
    expireRecovery s env pid = .error .RecoveryNotExpired := by
  have hp := hwf.pending_wf
  simp only [PendingWellFormed, hActive, ↓reduceIte] at hp
  obtain ⟨_, _, _, _, _, _, _, hElig, hExp⟩ := hp
  have hLt : env.timestamp < s.pending.expiresAt := by omega
  simp [expireRecovery, hwf.unlocked, hActive, hPid, hLt]

theorem expireRecovery_succeeds_at_expiry
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hwf : WellFormedVault s)
    (hActive : s.pending.active = true)
    (hPid : s.pending.pendingId = pid)
    (hEpochOk : s.epoch < U64_MAX)
    (hTs : env.timestamp = s.pending.startTime + RECOVERY_DELAY + RECOVERY_FINALIZE_WINDOW) :
    ∃ s', expireRecovery s env pid = .ok s' ∧
          s'.pending = PendingRecovery.empty ∧
          s'.dailyPk = s.dailyPk ∧
          s'.recoveryPk = s.recoveryPk ∧
          s'.epoch = s.epoch + 1 := by
  have hp := hwf.pending_wf
  simp only [PendingWellFormed, hActive, ↓reduceIte] at hp
  obtain ⟨_, _, _, _, _, _, _, hElig, hExp⟩ := hp
  have hNotLt : ¬ (env.timestamp < s.pending.expiresAt) := by omega
  have hEpNe : s.epoch ≠ U64_MAX := Nat.ne_of_lt hEpochOk
  refine ⟨{ s with pending := PendingRecovery.empty, epoch := s.epoch + 1 }, ?_, rfl, rfl, rfl, rfl⟩
  simp [expireRecovery, hwf.unlocked, hActive, hPid, hNotLt, hEpNe]

-- ============================================================================
-- 9. Cancellation, Finalization & Pending-ID / Inactive Guards
-- ============================================================================

theorem cancelRecovery_fails_when_inactive
    {c : CryptoModel} {s : VaultState} {env : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {pid : Bytes32} {rSig : Signature}
    (hunlocked : s.locked = 1) (hinactive : s.pending.active = false) :
    cancelRecovery c s env rawOp h pid rSig = .error .NoPendingRecovery := by
  simp [cancelRecovery, hunlocked, hinactive]

theorem finalizeRecovery_fails_when_inactive
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hunlocked : s.locked = 1) (hinactive : s.pending.active = false) :
    finalizeRecovery s env pid = .error .NoPendingRecovery := by
  simp [finalizeRecovery, hunlocked, hinactive]

theorem expireRecovery_fails_when_inactive
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hunlocked : s.locked = 1) (hinactive : s.pending.active = false) :
    expireRecovery s env pid = .error .NoPendingRecovery := by
  simp [expireRecovery, hunlocked, hinactive]

theorem finalizeRecovery_wrong_pid
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hunlocked : s.locked = 1) (hActive : s.pending.active = true)
    (hne : s.pending.pendingId ≠ pid) :
    finalizeRecovery s env pid = .error .PendingIdMismatch := by
  simp [finalizeRecovery, hunlocked, hActive, hne]

theorem expireRecovery_wrong_pid
    {s : VaultState} {env : BlockEnv} {pid : Bytes32}
    (hunlocked : s.locked = 1) (hActive : s.pending.active = true)
    (hne : s.pending.pendingId ≠ pid) :
    expireRecovery s env pid = .error .PendingIdMismatch := by
  simp [expireRecovery, hunlocked, hActive, hne]

theorem cancelRecovery_clears_pending_and_blocks_finalize
    {c : CryptoModel} {s s' : VaultState} {env env' : BlockEnv}
    {rawOp : RawBytes} {h : OpHeader} {pid pid' : Bytes32} {rSig : Signature}
    (hwf : WellFormedVault s)
    (hcr : cancelRecovery c s env rawOp h pid rSig = .ok s') :
    s'.pending = PendingRecovery.empty ∧
    s'.epoch = s.epoch + 1 ∧
    s'.dailyPk = s.dailyPk ∧
    s'.recoveryPk = s.recoveryPk ∧
    finalizeRecovery s' env' pid' = .error .NoPendingRecovery := by
  have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, hs'⟩ := cancelRecovery_requires_recovery_key hcr
  subst hs'
  exact ⟨rfl, rfl, rfl, rfl, by simp [finalizeRecovery, hwf.unlocked]⟩

theorem finalizeRecovery_atomic_rotation
    {s s' : VaultState} {env env' : BlockEnv} {pid pid' : Bytes32}
    (hfin : finalizeRecovery s env pid = .ok s') :
    s'.dailyPk = s.pending.pendingDailyPk ∧
    s'.recoveryPk = s.pending.pendingRecoveryPk ∧
    s'.pending = PendingRecovery.empty ∧
    s'.epoch = s.epoch + 1 ∧
    finalizeRecovery s' env' pid' = .error .NoPendingRecovery := by
  have ⟨hLockEq, _, _, _, _, hs'⟩ := finalizeRecovery_spec hfin
  subst hs'
  exact ⟨rfl, rfl, rfl, rfl, by simp [finalizeRecovery, hLockEq]⟩

-- ============================================================================
-- 10. PQVaultFactory Invariants (PQVaultFactory.sol)
-- ============================================================================

theorem mkFactory_rejects_invalid_config
    (addr verifierAddr codeLen pid : Nat)
    (hbad : verifierAddr = ZERO_ADDRESS ∨ codeLen = 0 ∨ pid = ZERO_BYTES32) :
    mkFactory addr verifierAddr codeLen pid = .error .InvalidConfig := by
  rcases hbad with rfl | rfl | rfl <;> simp [mkFactory, ZERO_ADDRESS, ZERO_BYTES32]

theorem mkFactory_ok
    {addr verifierAddr codeLen pid : Nat} {f : FactoryConfig}
    (hmk : mkFactory addr verifierAddr codeLen pid = .ok f) :
    f.verifier ≠ ZERO_ADDRESS ∧ 0 < f.verifierCodeLen ∧ f.profileId ≠ ZERO_BYTES32 := by
  unfold mkFactory at hmk
  split at hmk; · cases hmk
  rename_i hcond
  injection hmk with hf
  subst hf
  simp only [Bool.or_eq_true, beq_iff_eq, not_or] at hcond
  obtain ⟨⟨hv, hc⟩, hp⟩ := hcond
  exact ⟨hv, by dsimp; omega, hp⟩

theorem factory_rejects_invalid_keys
    (f : FactoryConfig) (d r predicted : Nat) (existing : ExistingCode)
    (hbad : d = ZERO_BYTES32 ∨ r = ZERO_BYTES32 ∨ d = r) :
    createVault f d r predicted existing = .error .InvalidConfig := by
  rcases hbad with rfl | rfl | rfl <;> simp [createVault, ZERO_BYTES32]

theorem factory_deploys_on_none
    (f : FactoryConfig) (d r predicted : Nat)
    (hd : d ≠ ZERO_BYTES32) (hr : r ≠ ZERO_BYTES32) (hne : d ≠ r) :
    createVault f d r predicted .none = .ok predicted := by
  simp [createVault, hd, hr, hne]

theorem factory_idempotent_on_matching_deployment
    (f : FactoryConfig) (d r predicted : Nat)
    (hd : d ≠ ZERO_BYTES32) (hr : r ≠ ZERO_BYTES32) (hne : d ≠ r) :
    createVault f d r predicted (.vault f.verifier f.profileId) = .ok predicted := by
  simp [createVault, hd, hr, hne]

theorem factory_fails_closed_on_mismatched_code
    (f : FactoryConfig) (d r predicted v p : Nat)
    (hd : d ≠ ZERO_BYTES32) (hr : r ≠ ZERO_BYTES32) (hne : d ≠ r)
    (hmis : v ≠ f.verifier ∨ p ≠ f.profileId) :
    createVault f d r predicted (.vault v p) = .error (.UnexpectedExistingCode predicted) := by
  rcases hmis with hv | hp <;> simp [createVault, *]

theorem factory_fails_closed_on_non_vault_code
    (f : FactoryConfig) (d r predicted : Nat)
    (hd : d ≠ ZERO_BYTES32) (hr : r ≠ ZERO_BYTES32) (hne : d ≠ r) :
    createVault f d r predicted .nonVault = .error (.UnexpectedExistingCode predicted) := by
  simp [createVault, hd, hr, hne]

end Blacksmith.PQVault

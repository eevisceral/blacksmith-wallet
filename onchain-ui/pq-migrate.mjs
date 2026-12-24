/**
 * Resumable Legacy V1 Kernel (0.2.1–0.2.4) -> Ethereum L1 PQ Vault migration planner & journal (W09).
 * Order: optional test transfer -> EntryPoint v0.6 deposit withdrawal first -> Kernel ETH sweep last.
 * Single-leg only on Kernel 0.2.1; batch-capable on Kernel 0.2.2–0.2.4.
 */

import {
  ENTRY_POINT,
  USER_OP_TOPIC,
  logTopicAddr,
  parseUserOpEventData,
  encodeExecute,
  encodeExecuteBatch,
  encodeWithdrawTo,
  epOutValue,
  isAddress,
  kernelBatchImpl,
  kernelEip712Version,
  nativeOutValue,
} from './kernel.mjs';
import { EVIDENCE_STATE } from '../pq-protocol/evidence.mjs';
import { GAS_BOUNDS, ZERO_BYTES32 } from '../pq-protocol/constants.mjs';
import { readJson, removeKey, writeJson } from './pq-state.mjs';

const LS_MIG_PREFIX = 'v1w-pq-mig-v1-';
const MIN_EFFECTIVE_GAS_PRICE_WEI = 1_000_000_000n; // 1 gwei floor for dust checks
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;

function fmtEthShort(wei) {
  const w = BigInt(wei || 0n);
  const whole = w / 10n ** 18n;
  const frac = ((w % 10n ** 18n) * 10000n) / 10n ** 18n;
  return `${whole}.${frac.toString().padStart(4, '0')} ETH`;
}

/**
 * Evaluate pre-migration recovery readiness and L1 PQ gas-dust viability before sweeping ETH
 * into an immutable PQ Vault.
 */
export function evaluatePreMigrationChecks({
  destDailyPk,
  destRecoveryPk,
  recoveryReadinessConfirmed,
  destBalanceWei = 0n,
  totalSweepWei = 0n,
  baseFeePerGas,
}) {
  const warnings = [];

  if (destRecoveryPk !== undefined) {
    const rec = String(destRecoveryPk || '').toLowerCase();
    if (!BYTES32_RE.test(rec) || rec === ZERO_BYTES32) {
      return {
        ok: false,
        blockedBy: 'invalid_recovery_pk',
        reason:
          'Destination PQ Vault has a missing or zero recoveryPk. Refusing migration into an unrecoverable vault.',
        warnings,
        pqGasCheck: null,
      };
    }
    if (destDailyPk !== undefined && rec === String(destDailyPk || '').toLowerCase()) {
      return {
        ok: false,
        blockedBy: 'invalid_recovery_pk',
        reason:
          'Destination PQ Vault dailyPk and recoveryPk are identical. Refusing migration.',
        warnings,
        pqGasCheck: null,
      };
    }
  }

  if (recoveryReadinessConfirmed === false) {
    return {
      ok: false,
      blockedBy: 'recovery_readiness',
      reason:
        'Confirm offline recovery key backup and vault descriptor verification (`blacksmith-signer verify-descriptor`) before migrating into an immutable PQ Vault.',
      warnings,
      pqGasCheck: null,
    };
  }

  let pqGasCheck = null;
  if (baseFeePerGas !== undefined && baseFeePerGas !== null) {
    const rawPrice = BigInt(baseFeePerGas);
    const effectiveGasPriceWei = rawPrice > MIN_EFFECTIVE_GAS_PRICE_WEI ? rawPrice : MIN_EFFECTIVE_GAS_PRICE_WEI;
    const minPqGasDustWei = GAS_BOUNDS.BUDGET_ORDINARY_GAS * effectiveGasPriceWei;
    const recommendedPqGasWei =
      (GAS_BOUNDS.BUDGET_ORDINARY_GAS + GAS_BOUNDS.BUDGET_HEAVY_GAS) * effectiveGasPriceWei;
    const projectedVaultEthWei = BigInt(destBalanceWei || 0n) + BigInt(totalSweepWei || 0n);

    pqGasCheck = {
      effectiveGasPriceWei: effectiveGasPriceWei.toString(),
      minPqGasDustWei: minPqGasDustWei.toString(),
      recommendedPqGasWei: recommendedPqGasWei.toString(),
      projectedVaultEthWei: projectedVaultEthWei.toString(),
      sufficientForOrdinary: projectedVaultEthWei >= minPqGasDustWei,
      sufficientForRecovery: projectedVaultEthWei >= recommendedPqGasWei,
    };

    if (projectedVaultEthWei < minPqGasDustWei) {
      return {
        ok: false,
        blockedBy: 'pq_gas_dust',
        reason:
          `Insufficient ETH for L1 PQ gas dust: projected vault balance (${fmtEthShort(projectedVaultEthWei)}) ` +
          `is below the minimum ordinary PQ operation gas reserve (${fmtEthShort(minPqGasDustWei)} at ` +
          `${effectiveGasPriceWei / 1_000_000_000n} gwei). Add ETH or wait for lower L1 fees before migrating.`,
        warnings,
        pqGasCheck,
      };
    }

    if (projectedVaultEthWei < recommendedPqGasWei) {
      warnings.push(
        `Projected vault balance (${fmtEthShort(projectedVaultEthWei)}) covers ordinary PAY gas ` +
          `but is below the recommended ${fmtEthShort(recommendedPqGasWei)} reserve for heavy key rotation / recovery.`
      );
    }
  }

  return { ok: true, blockedBy: null, reason: null, warnings, pqGasCheck };
}

export function migrationStatus(step, account, receipt) {
  if (!receipt || receipt.transactionHash?.toLowerCase() !== step.txHash.toLowerCase()) return 'submitted';
  if (receipt.status === '0x0') return 'reverted';
  if (receipt.status !== '0x1' || !step.userOpHash) return 'submitted';
  const event = receipt.logs?.find(log => !log.removed &&
    log.address?.toLowerCase() === ENTRY_POINT.toLowerCase() &&
    log.topics?.[0]?.toLowerCase() === USER_OP_TOPIC &&
    log.topics?.[1]?.toLowerCase() === step.userOpHash.toLowerCase() &&
    logTopicAddr(log.topics?.[2]).toLowerCase() === account.toLowerCase());
  const outcome = event && parseUserOpEventData(event.data);
  if (!outcome) return 'submitted';
  return outcome.ok ? 'confirmed' : 'reverted';
}

function journalKey(chainId, legacyAa, destVault) {
  return `${LS_MIG_PREFIX}${chainId}-${String(legacyAa).toLowerCase()}-${String(destVault).toLowerCase()}`;
}

export function loadMigrationJournal(chainId, legacyAa, destVault) {
  return readJson(journalKey(chainId, legacyAa, destVault), null);
}

export function saveMigrationJournal(chainId, legacyAa, destVault, journal) {
  writeJson(journalKey(chainId, legacyAa, destVault), journal);
  return journal;
}

export function clearMigrationJournal(chainId, legacyAa, destVault) {
  removeKey(journalKey(chainId, legacyAa, destVault));
}

/**
 * Pure migration planner for V1 Kernel -> Verified Ethereum L1 PQ Vault.
 * Strictly preserves EntryPoint deposit withdrawal before Kernel ETH sweep and 0.2.1 single-leg cap.
 */
export function planV1Migration({
  chainId,
  legacyAa,
  legacyDeployed,
  legacyImpl,
  legacyEthWei,
  legacyDepositWei,
  destVault,
  destDeployed,
  destEvidenceState,
  destDailyPk,
  destRecoveryPk,
  destBalanceWei = 0n,
  recoveryReadinessConfirmed,
  baseFeePerGas,
  prefundWei,
  batchPrefundWei = prefundWei,
  testTransferWei = 0n,
  existingJournal = null,
}) {
  if (Number(chainId) !== 1) {
    return { ok: false, reason: 'Legacy migration to a PQ Vault is available on Ethereum L1 (chain 1) only.' };
  }
  if (!isAddress(destVault) || !destDeployed) {
    return { ok: false, reason: 'Destination PQ Vault must be deployed on Ethereum L1 before migration.' };
  }
  if (destEvidenceState !== EVIDENCE_STATE.VERIFIED) {
    return {
      ok: false,
      reason: `Destination PQ Vault chain evidence is ${destEvidenceState || 'unverified'}. Migration requires Verified L1 evidence.`,
    };
  }
  if (!isAddress(legacyAa) || !legacyDeployed) {
    return { ok: false, reason: 'No deployed legacy V1 Kernel found for the connected EOA on Ethereum L1.' };
  }

  const eth = BigInt(legacyEthWei || 0n);
  const dep = BigInt(legacyDepositWei || 0n);
  const prefund = BigInt(prefundWei || 0n);
  const testWei = BigInt(testTransferWei || 0n);
  const canBatch = kernelBatchImpl(legacyImpl);
  const kernelVersion = kernelEip712Version(legacyImpl) || '0.2.x';

  const priorSteps = (existingJournal && existingJournal.steps) || {};
  const steps = [];

  let remEth = eth;
  let remDep = dep;

  // Step 1: Optional small test transfer (only if requested and spendable)
  if (testWei > 0n) {
    const maxNow = nativeOutValue(remEth, prefund, remDep);
    const done = priorSteps.test && priorSteps.test.status === 'confirmed';
    if (!done && testWei > maxNow) {
      return { ok: false, reason: 'Optional test transfer exceeds spendable Kernel ETH after V1 prefund.' };
    }
    steps.push({
      id: 'test',
      label: 'Test ETH transfer to PQ Vault',
      kind: 'eth',
      amountWei: testWei.toString(),
      callData: encodeExecute(destVault, testWei, '0x'),
      status: done ? 'confirmed' : (priorSteps.test?.status || 'pending'),
      txHash: priorSteps.test?.txHash || null,
    });
    if (!done) remEth = remEth > testWei ? remEth - testWei : 0n;
  }

  // Step 2: EntryPoint v0.6 deposit withdrawal FIRST (reserves prefund)
  const depOut = epOutValue(remDep, prefund);
  const batchPrefund = BigInt(batchPrefundWei || 0n);
  const batchDeposit = epOutValue(remDep, batchPrefund);
  const ethAfterDep = nativeOutValue(remEth, batchPrefund, remDep);

  // On Kernel 0.2.2–0.2.4, if both deposit withdrawal and ETH sweep are non-zero and neither is done yet,
  // we can batch them in a single UserOp (deposit withdraw first, ETH sweep last) OR run sequentially.
  const depDone = priorSteps.deposit && priorSteps.deposit.status === 'confirmed';
  const ethDone = priorSteps.eth && priorSteps.eth.status === 'confirmed';
  const batchDone = priorSteps.batch && priorSteps.batch.status === 'confirmed';

  if (canBatch && batchDeposit > 0n && ethAfterDep > 0n && !depDone && !ethDone) {
    const calls = [
      { to: ENTRY_POINT, value: 0n, data: encodeWithdrawTo(destVault, batchDeposit) },
      { to: destVault, value: ethAfterDep, data: '0x' },
    ];
    steps.push({
      id: 'batch',
      label: `Batch migrate (Deposit first, then Kernel ETH) [Kernel ${kernelVersion}]`,
      kind: 'batch',
      depositWei: batchDeposit.toString(),
      ethWei: ethAfterDep.toString(),
      amountWei: (batchDeposit + ethAfterDep).toString(),
      callData: encodeExecuteBatch(calls),
      status: batchDone ? 'confirmed' : (priorSteps.batch?.status || 'pending'),
      txHash: priorSteps.batch?.txHash || null,
    });
  } else {
    if (depOut > 0n) {
      steps.push({
        id: 'deposit',
        label: `Withdraw EntryPoint v0.6 deposit first [Kernel ${kernelVersion}]`,
        kind: 'deposit',
        amountWei: depOut.toString(),
        callData: encodeExecute(ENTRY_POINT, 0n, encodeWithdrawTo(destVault, depOut)),
        status: depDone ? 'confirmed' : (priorSteps.deposit?.status || 'pending'),
        txHash: priorSteps.deposit?.txHash || null,
      });
    }
    const ethOut = nativeOutValue(remEth, prefund, depOut > 0n ? prefund : remDep);
    if (ethOut > 0n) {
      steps.push({
        id: 'eth',
        label: `Sweep Kernel ETH last [Kernel ${kernelVersion}]`,
        kind: 'eth',
        amountWei: ethOut.toString(),
        callData: encodeExecute(destVault, ethOut, '0x'),
        status: ethDone ? 'confirmed' : (priorSteps.eth?.status || 'pending'),
        txHash: priorSteps.eth?.txHash || null,
      });
    }
  }

  const totalSweepWei = steps.reduce((acc, s) => acc + BigInt(s.amountWei || 0n), 0n);
  const preCheck = evaluatePreMigrationChecks({
    destDailyPk,
    destRecoveryPk,
    recoveryReadinessConfirmed,
    destBalanceWei,
    totalSweepWei,
    baseFeePerGas,
  });
  if (!preCheck.ok) {
    return {
      ok: false,
      blockedBy: preCheck.blockedBy,
      reason: preCheck.reason,
      pqGasCheck: preCheck.pqGasCheck,
    };
  }

  // An in-flight operation takes precedence even if balances, fees or the
  // optional test checkbox have changed the shape of the proposed plan.
  const inflight = Object.values(priorSteps).find(s => s?.status === 'submitted');
  if (inflight && !steps.some(s => s.status === 'submitted')) {
    steps.unshift({ status: 'submitted', label: 'Previous migration', txHash: inflight.txHash, amountWei: '0' });
  }
  const nextStep = steps.find(s => s.status === 'submitted') || steps.find((s) => s.status !== 'confirmed') || null;
  return {
    ok: true,
    chainId: 1,
    legacyAa: legacyAa.toLowerCase(),
    destVault: destVault.toLowerCase(),
    kernelVersion,
    canBatch,
    legacyEthWei: eth.toString(),
    legacyDepositWei: dep.toString(),
    prefundWei: (steps.some(s => s.kind === 'batch') ? batchPrefund : prefund).toString(),
    totalSweepWei: totalSweepWei.toString(),
    pqGasCheck: preCheck.pqGasCheck,
    warnings: preCheck.warnings,
    steps,
    nextStep,
    complete: steps.length > 0 && !nextStep,
    nothingSpendable: steps.length === 0,
    caveats: [
      ...preCheck.warnings,
      'ERC-20 tokens remain in your legacy V1 Kernel (first-release PQ Vault holds Ethereum L1 native ETH only).',
      'Moving ETH does not revoke existing ERC-20 approvals on your legacy Kernel, and old addresses can still receive funds.',
    ],
  };
}

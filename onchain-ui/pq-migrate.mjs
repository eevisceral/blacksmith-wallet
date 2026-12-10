/**
 * Resumable Legacy V1 Kernel (0.2.1–0.2.4) -> Ethereum L1 PQ Vault migration planner & journal (W09).
 * Order: optional test transfer -> EntryPoint v0.6 deposit withdrawal first -> Kernel ETH sweep last.
 * Single-leg only on Kernel 0.2.1; batch-capable on Kernel 0.2.2–0.2.4.
 */

import {
  ENTRY_POINT,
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

const LS_MIG_PREFIX = 'v1w-pq-mig-v1-';

function journalKey(chainId, legacyAa, destVault) {
  return `${LS_MIG_PREFIX}${chainId}-${String(legacyAa).toLowerCase()}-${String(destVault).toLowerCase()}`;
}

export function loadMigrationJournal(chainId, legacyAa, destVault) {
  try {
    const raw = localStorage.getItem(journalKey(chainId, legacyAa, destVault));
    if (!raw) return null;
    const j = JSON.parse(raw);
    return j && typeof j === 'object' ? j : null;
  } catch {
    return null;
  }
}

export function saveMigrationJournal(chainId, legacyAa, destVault, journal) {
  try {
    localStorage.setItem(journalKey(chainId, legacyAa, destVault), JSON.stringify(journal));
  } catch {}
  return journal;
}

export function clearMigrationJournal(chainId, legacyAa, destVault) {
  try {
    localStorage.removeItem(journalKey(chainId, legacyAa, destVault));
  } catch {}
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
  prefundWei,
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
  const ethAfterDep = nativeOutValue(remEth, prefund, depOut > 0n ? prefund : remDep);

  // On Kernel 0.2.2–0.2.4, if both deposit withdrawal and ETH sweep are non-zero and neither is done yet,
  // we can batch them in a single UserOp (deposit withdraw first, ETH sweep last) OR run sequentially.
  const depDone = priorSteps.deposit && priorSteps.deposit.status === 'confirmed';
  const ethDone = priorSteps.eth && priorSteps.eth.status === 'confirmed';
  const batchDone = priorSteps.batch && priorSteps.batch.status === 'confirmed';

  if (canBatch && depOut > 0n && ethAfterDep > 0n && !depDone && !ethDone) {
    const calls = [
      { to: ENTRY_POINT, value: 0n, data: encodeWithdrawTo(destVault, depOut) },
      { to: destVault, value: ethAfterDep, data: '0x' },
    ];
    steps.push({
      id: 'batch',
      label: `Batch migrate (Deposit first, then Kernel ETH) [Kernel ${kernelVersion}]`,
      kind: 'batch',
      depositWei: depOut.toString(),
      ethWei: ethAfterDep.toString(),
      amountWei: (depOut + ethAfterDep).toString(),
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

  const nextStep = steps.find((s) => s.status !== 'confirmed') || null;
  return {
    ok: true,
    chainId: 1,
    legacyAa: legacyAa.toLowerCase(),
    destVault: destVault.toLowerCase(),
    kernelVersion,
    canBatch,
    legacyEthWei: eth.toString(),
    legacyDepositWei: dep.toString(),
    prefundWei: prefund.toString(),
    steps,
    nextStep,
    complete: steps.length > 0 && !nextStep,
    nothingSpendable: steps.length === 0,
    caveats: [
      'ERC-20 tokens remain in your legacy V1 Kernel (first-release PQ Vault holds Ethereum L1 native ETH only).',
      'Moving ETH does not revoke existing ERC-20 approvals on your legacy Kernel, and old addresses can still receive funds.',
    ],
  };
}

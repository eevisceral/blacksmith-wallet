/**
 * Zero-dependency EIP-1193 Provider adapter (`mcp/bridges/eip1193.mjs`).
 * Exposes `request({ method, params })` + EIP-1193 event emitter (`on`/`removeListener`),
 * routing `eth_sendTransaction` and EIP-5792 `wallet_sendCalls` through Blacksmith's
 * circuit breaker, Policy Engine v2 + cross-chain global budget, state-diff simulation,
 * WYSIWYS summary, HITL approval gate, and `signerd` signing/submission pipeline.
 */
import {
  ENTRY_POINT,
  encodeGetNonce,
  PLACEHOLDER_ECDSA,
  encodeExecute,
  encodeExecuteBatch,
  hashUserOp,
  isAddress,
} from '../../onchain-ui/kernel.mjs';
import { operationStatus } from '../userop-receipt.mjs';
import { CHAINS, isSupportedChain, normChain } from '../../onchain-ui/chains.mjs';
import { jrpc } from '../../onchain-ui/rpc.mjs';
import { blacksmithHome, loadPolicy, policyEvaluate, reserveSpend } from '../policy.mjs';
import { checkBreakerGate } from '../monitor.mjs';
import { buildWysiwysSummary } from '../wysiwys.mjs';
import { signerdCall } from '../daemon/client.mjs';
import { recordSimulationOutcome, startSpan } from '../telemetry.mjs';
import {
  handleWalletGrantPermissions,
  handleWalletRevokePermissions,
} from './erc7715.mjs';

const READ_ONLY_RPC_METHODS = new Set([
  'eth_call',
  'eth_getBalance',
  'eth_getCode',
  'eth_blockNumber',
  'eth_estimateGas',
  'eth_gasPrice',
  'eth_maxPriorityFeePerGas',
  'eth_feeHistory',
  'eth_getTransactionReceipt',
  'eth_getTransactionByHash',
  'eth_getTransactionCount',
  'eth_getLogs',
]);

function makeProviderError(code, message, data = undefined) {
  const err = new Error(message);
  err.code = code;
  if (data !== undefined) err.data = data;
  return err;
}

function parseHexOrInt(v, fallback = 0n) {
  if (v == null || v === '') return fallback;
  return BigInt(v);
}

function normCall(tx, label = 'tx') {
  if (!tx || typeof tx !== 'object') {
    throw makeProviderError(-32602, `${label} must be an object.`);
  }
  const to = String(tx.to || '').trim();
  if (!isAddress(to)) {
    throw makeProviderError(-32602, `${label}.to must be a valid Ethereum address (contract creation not supported via Kernel execute).`);
  }
  const value = parseHexOrInt(tx.value, 0n);
  if (value < 0n) throw makeProviderError(-32602, `${label}.value must be non-negative.`);
  const data = String(tx.data || '0x').trim();
  if (!/^0x([0-9a-fA-F]{2})*$/.test(data)) {
    throw makeProviderError(-32602, `${label}.data must be valid 0x-hex.`);
  }
  return { to: to.toLowerCase(), value, data };
}

/**
 * Create an EIP-1193 compatible Provider backed by Blacksmith's policy, simulation,
 * WYSIWYS, and signerd pipeline.
 */
export function createEip1193Provider({
  account,
  chainId = 1,
  policy = null,
  policyOpts = {},
  homeDir = blacksmithHome(),
  permissionPrincipal,
  approvePermission,
  useSignerd = false,
  live = false,
  signer = 'auto',
  gasPayer = 'auto',
  prices = null,
  approved = false,
  getNonce = null,
  getGasParams = null,
  simulateFn = null,
  signAndSubmit = null,
  rpcCall = null,
  rpc = null,
} = {}) {
  const sender = String(account || '').trim().toLowerCase();
  if (!isAddress(sender)) {
    throw new Error('eip1193: valid smart account address is required.');
  }
  let currentChainId = normChain(chainId);
  let localNonce = 0n;
  const listeners = new Map();
  const batchStatuses = new Map();

  function endpoint(chain) {
    return typeof rpc === 'string' ? (chain === normChain(chainId) ? rpc : null) : rpc?.[chain];
  }

  function read(method, params, chain) {
    if (typeof rpcCall === 'function') return rpcCall(method, params, chain);
    return jrpc(endpoint(chain) || CHAINS[chain].rpcs[0], method, Array.isArray(params) ? params : [params]);
  }

  function submissionHash(res, userOpHash) {
    const hash = res?.txHash || res?.hash;
    if (res?.status === 'pending_approval') throw makeProviderError(4001, 'Human approval required.', res);
    if (live && (res?.dry_run || res?.dryRun || res?.live === false || !/^0x[0-9a-f]{64}$/i.test(hash) ||
        hash.toLowerCase() === userOpHash.toLowerCase())) {
      throw makeProviderError(-32603, 'No live transaction hash returned.');
    }
    return hash || userOpHash;
  }

  function emit(event, ...args) {
    const set = listeners.get(event);
    if (!set) return;
    for (const fn of [...set]) {
      try {
        fn(...args);
      } catch {
      }
    }
  }

  function on(event, listener) {
    if (typeof listener !== 'function') return provider;
    if (!listeners.has(event)) listeners.set(event, new Set());
    listeners.get(event).add(listener);
    return provider;
  }

  function removeListener(event, listener) {
    const set = listeners.get(event);
    if (set) set.delete(listener);
    return provider;
  }

  async function buildDraftUserOp(calls, targetChain) {
    const callData =
      calls.length === 1
        ? encodeExecute(calls[0].to, calls[0].value, calls[0].data)
        : encodeExecuteBatch(calls);
    if (live && typeof signAndSubmit !== 'function') {
      if (!useSignerd) throw makeProviderError(4200, 'Live submission requires a backend.');
      if (!endpoint(targetChain)) throw makeProviderError(4200, 'Live signerd submission requires an explicit RPC.');
    }
    const nonce = typeof getNonce === 'function' ? BigInt(await getNonce(sender, targetChain))
      : live ? BigInt(await read('eth_call', [{ to: ENTRY_POINT, data: encodeGetNonce(sender) }, 'latest'], targetChain))
      : localNonce++;
    const gas =
      typeof getGasParams === 'function'
        ? await getGasParams(targetChain)
        : {
            callGasLimit: 250_000n,
            verificationGasLimit: 300_000n,
            preVerificationGas: 80_000n,
            maxFeePerGas: 2_000_000_000n,
            maxPriorityFeePerGas: 1_000_000_000n,
          };
    const op = {
      sender,
      nonce,
      initCode: '0x',
      callData,
      callGasLimit: BigInt(gas.callGasLimit ?? 250_000n),
      verificationGasLimit: BigInt(gas.verificationGasLimit ?? 300_000n),
      preVerificationGas: BigInt(gas.preVerificationGas ?? 80_000n),
      maxFeePerGas: BigInt(gas.maxFeePerGas ?? 2_000_000_000n),
      maxPriorityFeePerGas: BigInt(gas.maxPriorityFeePerGas ?? 1_000_000_000n),
      paymasterAndData: '0x',
      signature: PLACEHOLDER_ECDSA,
    };
    const userOpHash = hashUserOp(op, targetChain);
    return { op, userOpHash };
  }

  async function executePipeline(calls, { targetChain = currentChainId, txFrom = '' } = {}) {
    if (txFrom && String(txFrom).trim().toLowerCase() !== sender) {
      throw makeProviderError(4100, `Unauthorized from address ${txFrom} (provider bound to ${sender}).`);
    }

    // 1. Circuit breaker gate.
    const gate = checkBreakerGate({
      stage: live ? 'eip1193_live' : 'eip1193_dry_run',
      actor: 'eip1193',
      account: sender,
      chainId: targetChain,
      homeDir,
    });
    if (!gate.allowed) {
      throw makeProviderError(4001, gate.error);
    }

    // 2. Construct Kernel execute / executeBatch UserOp.
    const { op, userOpHash } = await buildDraftUserOp(calls, targetChain);

    // 3. Policy Engine v2 + cross-chain global budget evaluation.
    const pol = policy || loadPolicy(policyOpts);
    const evalRes = policyEvaluate(op, pol, {
      chainId: targetChain,
      homeDir,
      prices,
    });
    if (evalRes.action === 'DENY') {
      throw makeProviderError(4001, evalRes.reason);
    }

    // 4. Simulation (when simulateFn provided).
    let simulationDiff = null;
    if (typeof simulateFn === 'function') {
      const simT0 = Date.now();
      const sim = await simulateFn({ op, userOpHash, chainId: targetChain, calls });
      const simMs = Date.now() - simT0;
      if (sim && sim.ok === false) {
        recordSimulationOutcome(
          { outcome: 'revert', chainId: targetChain, opHash: userOpHash, durationMs: simMs, reason: sim.error || 'reverted' },
          { homeDir },
        );
        throw makeProviderError(-32000, `Simulation failed: ${sim.error || 'execution reverted'}`);
      }
      recordSimulationOutcome(
        { outcome: 'pass', chainId: targetChain, opHash: userOpHash, durationMs: simMs },
        { homeDir },
      );
      simulationDiff = sim && sim.diff ? sim.diff : sim || null;
    }

    // 5. Tamper-proof WYSIWYS summary.
    const wysiwys = buildWysiwysSummary({
      userOp: op,
      userOpHash,
      chainId: targetChain,
      simulationDiff,
    });

    // 6. HITL approval gate.
    if (evalRes.action === 'APPROVE' && !approved) {
      throw makeProviderError(4001, `Human approval required (${evalRes.reason}).`, {
        code: 'APPROVAL_REQUIRED',
        userOpHash,
        wysiwysHash: wysiwys.summaryHash,
        triggers: evalRes.triggers,
        summaryLines: wysiwys.summaryLines,
      });
    }

    // 7. Reserve spend atomically (including cross-chain global budget).
    // signerd manages its own holds and commits.
    if (!useSignerd || typeof signAndSubmit === 'function') {
      const reserveErr = reserveSpend(op, userOpHash, pol, Boolean(live), {
        chainId: targetChain,
        homeDir,
        prices,
        approved: Boolean(approved),
      });
      if (reserveErr) {
        throw makeProviderError(4001, reserveErr);
      }
    }

    // 8. Execute via signAndSubmit, signerd, or return dry-run receipt.
    if (typeof signAndSubmit === 'function') {
      const res = await signAndSubmit({ op, userOpHash, chainId: targetChain, wysiwys, live });
      return {
        txHash: submissionHash(res, userOpHash),
        userOpHash,
        wysiwys,
        result: res,
      };
    }

    if (useSignerd) {
      const signed = await signerdCall('userop.sign', {
        chain: targetChain,
        rpc: endpoint(targetChain),
        userOp: JSON.stringify(op, (_, v) => typeof v === 'bigint' ? '0x' + v.toString(16) : v),
        signer,
      });
      if (signed?.status !== 'signed' || !signed.opJson || signed.userOpHash !== userOpHash) {
        throw makeProviderError(4001, 'Operation was not signed.', signed);
      }
      const submitted = await signerdCall('userop.submit', {
        chain: targetChain,
        userOp: signed.opJson,
        rpc: endpoint(targetChain),
        expectedSummaryHash: signed.summaryHash,
        live: Boolean(live),
        gasPayer,
      });
      return {
        txHash: submissionHash(submitted, userOpHash),
        userOpHash,
        wysiwys,
        result: submitted,
      };
    }

    return {
      txHash: userOpHash,
      userOpHash,
      wysiwys,
      result: { dryRun: !live, userOpHash },
    };
  }

  async function request({ method, params = [] } = {}) {
    if (!method || typeof method !== 'string') {
      throw makeProviderError(-32600, 'Invalid EIP-1193 request: method must be a string.');
    }
    const span = startSpan('bridge.eip1193.request', {
      homeDir,
      kind: 'SERVER',
      attributes: { method, chain_id: currentChainId },
    });

    try {
      let result;
      switch (method) {
        case 'eth_chainId':
          result = '0x' + currentChainId.toString(16);
          break;

        case 'net_version':
          result = String(currentChainId);
          break;

        case 'eth_accounts':
        case 'eth_requestAccounts':
          result = [sender];
          break;

        case 'wallet_switchEthereumChain': {
          const arg = Array.isArray(params) ? params[0] : params;
          const nextId = Number(BigInt(arg && arg.chainId));
          if (!isSupportedChain(nextId)) {
            throw makeProviderError(4902, `Unrecognized or unsupported chainId ${arg && arg.chainId}.`);
          }
          currentChainId = nextId;
          emit('chainChanged', '0x' + currentChainId.toString(16));
          result = null;
          break;
        }

        case 'eth_sendTransaction': {
          const tx = Array.isArray(params) ? params[0] : params;
          const call = normCall(tx, 'tx');
          const out = await executePipeline([call], { targetChain: currentChainId, txFrom: tx && tx.from });
          result = out.txHash;
          break;
        }

        case 'wallet_sendCalls': {
          const req = Array.isArray(params) ? params[0] : params;
          if (!req || typeof req !== 'object' || !Array.isArray(req.calls) || !req.calls.length) {
            throw makeProviderError(-32602, 'wallet_sendCalls requires a non-empty calls array.');
          }
          const targetChain = req.chainId != null ? normChain(Number(BigInt(req.chainId))) : currentChainId;
          const calls = req.calls.map((c, i) => normCall(c, `calls[${i}]`));
          const out = await executePipeline(calls, { targetChain, txFrom: req.from });
          batchStatuses.set(out.userOpHash, {
            id: out.userOpHash,
            chainId: '0x' + targetChain.toString(16),
            txHash: out.txHash,
            wysiwysHash: out.wysiwys.summaryHash,
          });
          result = { id: out.userOpHash, wysiwysHash: out.wysiwys.summaryHash };
          break;
        }

        case 'wallet_getCallsStatus': {
          const id = Array.isArray(params) ? params[0] : params;
          const st = batchStatuses.get(String(id || ''));
          if (!st) throw makeProviderError(-32602, `Unknown wallet_sendCalls batch id "${id}".`);
          const { txHash, ...metadata } = st;
          const receipt = live ? await read('eth_getTransactionReceipt', [txHash], Number(st.chainId)) : null;
          result = { ...metadata, status: operationStatus(receipt, txHash, st.id), receipts: receipt ? [receipt] : [] };
          break;
        }

        case 'wallet_grantPermissions':
          result = handleWalletGrantPermissions(params, { homeDir, authority: {
            account: sender, chainId: currentChainId, principal: permissionPrincipal, approve: approvePermission,
          } });
          break;

        case 'wallet_revokePermissions':
          result = handleWalletRevokePermissions(params, { homeDir, authority: {
            account: sender, chainId: currentChainId, principal: permissionPrincipal, approve: approvePermission,
          } });
          break;

        default: {
          if (READ_ONLY_RPC_METHODS.has(method)) {
            result = await read(method, params, currentChainId);
            break;
          }
          throw makeProviderError(4200, `Unsupported method: ${method}`);
        }
      }

      span.end({ status: 'OK' });
      return result;
    } catch (e) {
      span.end({ status: 'ERROR', message: (e && e.message) || String(e) });
      throw e;
    }
  }

  const provider = {
    isBlacksmith: true,
    request,
    on,
    removeListener,
    emit,
  };
  return provider;
}

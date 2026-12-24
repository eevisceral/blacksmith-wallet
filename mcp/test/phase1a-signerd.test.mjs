import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ENTRY_POINT, encodeExecute, encodeTransfer } from '../../onchain-ui/kernel.mjs';
import { resolveGasPayer } from '../aa-sign.mjs';
import {
  keystoreLock,
  relayerLock,
  relayerStatus,
  relayerUnlock,
  unlockedOwner,
  unlockedRelayer,
  withPasswordFile,
  writeKeystore,
  writeRelayerKeystore,
} from '../keystore.mjs';
import { loadPolicy, policyCanonicalHash, signPolicyFile } from '../policy.mjs';
import { sessionCreate, sessionLock, sessionUnlock } from '../session.mjs';
import { callTool } from '../tools.mjs';
import { startSignerd } from '../daemon/signerd.mjs';
import { signerdCall } from '../daemon/client.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SERVER_PATH = join(HERE, '..', 'server.mjs');
const SIGNERD_PATH = join(HERE, '..', 'daemon', 'signerd.mjs');

const OWNER_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const OWNER_ADDR = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
const RELAYER_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const RELAYER_ADDR = '0x70997970c51812dc3a010c7d01b50e0d17dc79c8';
const AA = '0x2222222222222222222222222222222222222222';
const DEST = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

function setupEnv(t) {
  const dir = mkdtempSync(join(tmpdir(), 'bs-p1a-'));
  const keys = [
    'BLACKSMITH_HOME',
    'BLACKSMITH_KEYSTORE',
    'BLACKSMITH_RELAYER_KEYSTORE',
    'BLACKSMITH_SESSIONS',
    'BLACKSMITH_POLICY',
    'BLACKSMITH_POLICY_OWNER',
    'BLACKSMITH_REQUIRE_SIGNED_POLICY',
    'BLACKSMITH_KEYSTORE_PASS_FILE',
    'BLACKSMITH_RELAYER_PASS_FILE',
    'BLACKSMITH_SIGNERD_SOCK',
    'BLACKSMITH_SIGNERD_TOKEN_FILE',
  ];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  process.env.BLACKSMITH_HOME = dir;
  process.env.BLACKSMITH_KEYSTORE = join(dir, 'keystore.json');
  process.env.BLACKSMITH_RELAYER_KEYSTORE = join(dir, 'relayer.keystore.json');
  process.env.BLACKSMITH_SESSIONS = join(dir, 'sessions.json');
  process.env.BLACKSMITH_POLICY = join(dir, 'policy.json');
  delete process.env.BLACKSMITH_POLICY_OWNER;
  delete process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY;
  delete process.env.BLACKSMITH_RELAYER_PASS_FILE;
  delete process.env.BLACKSMITH_SIGNERD_SOCK;
  delete process.env.BLACKSMITH_SIGNERD_TOKEN_FILE;

  const passFile = join(dir, 'passphrase');
  writeFileSync(passFile, 'p1a-owner-pass\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;

  t.after(() => {
    keystoreLock();
    relayerLock();
    sessionLock();
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, passFile };
}

async function startMockRpc(t) {
  const seen = { calls: [], rawTxs: [], txCountAddrs: [], callFrom: [] };
  const srv = createHttpServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (!body.trim()) {
        res.writeHead(400);
        res.end();
        return;
      }
      const m = JSON.parse(body);
      seen.calls.push(m.method);
      let result = '0x';
      if (m.method === 'eth_chainId') result = '0x1';
      else if (m.method === 'eth_getBalance') result = '0xde0b6b3a7640000';
      else if (m.method === 'eth_getLogs') result = [{ address: USDC, topics: [], data: '0x' }];
      else if (m.method === 'eth_call') {
        const tx = m.params && m.params[0];
        if (tx && tx.from) seen.callFrom.push(String(tx.from).toLowerCase());
        result = '0x' + '00'.repeat(32);
      } else if (m.method === 'eth_getTransactionCount') {
        seen.txCountAddrs.push(String(m.params[0]).toLowerCase());
        result = '0x5';
      } else if (m.method === 'eth_getBlockByNumber') {
        result = { baseFeePerGas: '0x3b9aca00' };
      } else if (m.method === 'eth_estimateGas') {
        result = '0x52080';
      } else if (m.method === 'eth_sendRawTransaction') {
        seen.rawTxs.push(m.params[0]);
        result = '0x' + 'ab'.repeat(32);
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  return { url: `http://127.0.0.1:${srv.address().port}`, seen };
}

test('resolveGasPayer matrix: session prefers relayer, owner ops keep owner backwards compat', () => {
  const owner = { address: OWNER_ADDR };
  const relayer = { address: RELAYER_ADDR };

  // Session-signed live op: relayer works with owner completely absent.
  assert.deepEqual(
    resolveGasPayer({ isLive: true, isSessionOp: true, owner: null, relayer }),
    { from: RELAYER_ADDR, role: 'relayer' },
  );
  // Session-signed live op: prefers relayer even if both unlocked.
  assert.deepEqual(
    resolveGasPayer({ isLive: true, isSessionOp: true, owner, relayer }),
    { from: RELAYER_ADDR, role: 'relayer' },
  );
  // Session-signed live op: falls back to owner if relayer not unlocked (backwards compat).
  assert.deepEqual(
    resolveGasPayer({ isLive: true, isSessionOp: true, owner, relayer: null }),
    { from: OWNER_ADDR, role: 'owner' },
  );
  // Owner-signed live op: defaults to owner when owner is unlocked (backwards compat).
  assert.deepEqual(
    resolveGasPayer({ isLive: true, isSessionOp: false, owner, relayer }),
    { from: OWNER_ADDR, role: 'owner' },
  );
  // Explicit gasPayer: 'relayer' refuses if relayer locked.
  assert.throws(
    () => resolveGasPayer({ isLive: true, isSessionOp: true, gasPayer: 'relayer', owner, relayer: null }),
    /Unlock the relayer keystore/,
  );
  // Mismatched eoa is refused.
  assert.throws(
    () => resolveGasPayer({ isLive: true, isSessionOp: true, eoa: DEST, owner: null, relayer }),
    /does not match/,
  );
});

test('relayer.keystore lifecycle with dedicated BLACKSMITH_RELAYER_PASS_FILE and keystore tool role', async (t) => {
  const { dir } = setupEnv(t);
  const relPass = join(dir, 'relayer-pass');
  writeFileSync(relPass, 'relayer-only-pass\n', { mode: 0o644 });
  chmodSync(relPass, 0o644);
  process.env.BLACKSMITH_RELAYER_PASS_FILE = relPass;

  writeRelayerKeystore(RELAYER_KEY, 'relayer-only-pass');
  assert.equal(statSync(process.env.BLACKSMITH_RELAYER_KEYSTORE).mode & 0o777, 0o600);
  assert.throws(() => relayerUnlock(), /mode 0600/);

  chmodSync(relPass, 0o600);
  const unlockText = await callTool('keystore', { action: 'unlock', role: 'relayer' });
  assert.match(unlockText, /Unlocked relayer 0x70997970/i);
  assert.doesNotMatch(unlockText, /59c6995e998f97a5/i);
  assert.equal(unlockedRelayer().address.toLowerCase(), RELAYER_ADDR);
  assert.equal(unlockedOwner(), null, 'unlocking relayer never unlocks owner');

  const statusText = await callTool('keystore', { action: 'status' });
  assert.match(statusText, /Relayer keystore on disk/);
  assert.match(statusText, /outer gas relay allowed/);
  assert.equal(relayerStatus().unlocked, true);

  await callTool('keystore', { action: 'lock', role: 'relayer' });
  assert.equal(unlockedRelayer(), null);
});

test('policy.json.sig verification: valid, whitespace-canonical, tamper rejection, wrong-signer rejection', (t) => {
  const { dir } = setupEnv(t);
  writeKeystore(OWNER_KEY, 'p1a-owner-pass');
  writeRelayerKeystore(RELAYER_KEY, 'p1a-owner-pass');

  const policyDoc = {
    allow_recipients: [DEST, USDC],
    max_native_wei: '500000000000000',
    max_erc20: { [USDC.toLowerCase()]: '10000000' },
    require_dry_run_first: true,
  };
  writeFileSync(process.env.BLACKSMITH_POLICY, JSON.stringify(policyDoc, null, 2) + '\n', { mode: 0o600 });
  const sigInfo = withPasswordFile((pw) => signPolicyFile({ keystoreFile: process.env.BLACKSMITH_KEYSTORE, passwordFile: pw }));
  assert.equal(sigInfo.signer, OWNER_ADDR);
  assert.equal(sigInfo.hash, policyCanonicalHash(policyDoc));

  // Valid signature loads cleanly.
  const loaded = loadPolicy({ requireSignedPolicy: true });
  assert.equal(loaded.signed, true);
  assert.equal(loaded.policySigner, OWNER_ADDR);

  // Reformatting key order / whitespace preserves canonical hash and stays valid.
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({
      require_dry_run_first: true,
      max_erc20: { [USDC.toLowerCase()]: '10000000' },
      max_native_wei: '500000000000000',
      allow_recipients: [DEST, USDC],
    }),
    { mode: 0o600 },
  );
  assert.equal(loadPolicy({ requireSignedPolicy: true }).signed, true);

  // Tampering with cap is rejected.
  writeFileSync(
    process.env.BLACKSMITH_POLICY,
    JSON.stringify({ ...policyDoc, max_native_wei: '9999999999999999999' }),
    { mode: 0o600 },
  );
  assert.throws(() => loadPolicy({ requireSignedPolicy: true }), /hash mismatch|signature verification failed/);

  // Re-signing with a non-owner (relayer) key is rejected against owner address.
  withPasswordFile((pw) =>
    signPolicyFile({
      keystoreFile: process.env.BLACKSMITH_RELAYER_KEYSTORE,
      passwordFile: pw,
      sigFile: process.env.BLACKSMITH_POLICY + '.sig',
    }),
  );
  assert.throws(
    () => loadPolicy({ requireSignedPolicy: true, expectedOwner: OWNER_ADDR }),
    /does not match expected owner|signature verification failed/,
  );

  // Missing policy.json.sig under requireSignedPolicy is rejected.
  unlinkSync(join(dir, 'policy.json.sig'));
  assert.throws(() => loadPolicy({ requireSignedPolicy: true }), /missing.*policy\.json\.sig/);
});

test('live session-key UserOp signs and broadcasts via relayer.keystore while owner.keystore is absent from disk', async (t) => {
  setupEnv(t);
  const rpc = await startMockRpc(t);

  writeKeystore(OWNER_KEY, 'p1a-owner-pass');
  writeRelayerKeystore(RELAYER_KEY, 'p1a-owner-pass');

  const policyDoc = {
    max_native_wei: '1000000000000000000',
    allow_recipients: [DEST, USDC],
    max_erc20: { [USDC.toLowerCase()]: '50000000' },
    require_dry_run_first: true,
  };
  writeFileSync(process.env.BLACKSMITH_POLICY, JSON.stringify(policyDoc, null, 2), { mode: 0o600 });
  withPasswordFile((pw) => signPolicyFile({ keystoreFile: process.env.BLACKSMITH_KEYSTORE, passwordFile: pw }));

  // Create session key, then remove owner keystore completely to simulate cold/offline owner.
  const sess = sessionCreate({ targets: [USDC], selectors: ['0xa9059cbb'] });
  keystoreLock();
  unlinkSync(process.env.BLACKSMITH_KEYSTORE);
  assert.equal(existsSync(process.env.BLACKSMITH_KEYSTORE), false);
  process.env.BLACKSMITH_POLICY_OWNER = OWNER_ADDR;
  process.env.BLACKSMITH_REQUIRE_SIGNED_POLICY = '1';

  // Unlock only session key + relayer keystore (owner stays absent).
  sessionUnlock(sess.address);
  relayerUnlock();

  const op = {
    sender: AA,
    nonce: 0n,
    initCode: '0x',
    callData: encodeExecute(USDC, 0n, encodeTransfer(DEST, 1_000_000n)),
    callGasLimit: 100000n,
    verificationGasLimit: 150000n,
    preVerificationGas: 50000n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
    paymasterAndData: '0x',
    signature: '0x',
  };

  const signText = await callTool('sign_userop', { userOp: op, chain: 1, rpc: rpc.url, signer: 'session' });
  assert.match(signText, /Signed with session/i);
  assert.doesNotMatch(signText, new RegExp(RELAYER_KEY.slice(2), 'i'));
  assert.doesNotMatch(signText, new RegExp(OWNER_KEY.slice(2), 'i'));

  // Dry run first (required by policy).
  const dryText = await callTool('submit_userop', { userOp: op, chain: 1, rpc: rpc.url });
  assert.match(dryText, /Dry-run submit/);
  assert.equal(rpc.seen.callFrom.at(-1), ENTRY_POINT.toLowerCase());

  // Live broadcast via relayer without owner keystore.
  const liveText = await callTool('submit_userop', { userOp: op, chain: 1, rpc: rpc.url, live: true });
  assert.match(liveText, /Live EntryPoint\.handleOps submitted \(gas payer: relayer 0x70997970/i);
  assert.equal(rpc.seen.txCountAddrs.at(-1), RELAYER_ADDR);
  assert.equal(rpc.seen.rawTxs.length, 1);
  assert.ok(rpc.seen.rawTxs[0].startsWith('0x02'), 'EIP-1559 raw tx broadcast by relayer');
});

test('signerd socket security: mode 0600, peerCredCheck rejection, token auth, secret arg refusal, fail-closed', async (t) => {
  const { dir } = setupEnv(t);
  const sockPath = join(dir, 'signerd.sock');
  const tokFile = join(dir, 'token');
  writeFileSync(tokFile, 'super-secret-ipc-token\n', { mode: 0o600 });
  chmodSync(tokFile, 0o600);

  let rejectPeer = false;
  const daemon = await startSignerd({
    socketPath: sockPath,
    tokenFile: tokFile,
    requireSignedPolicy: true,
    peerCredCheck: () => !rejectPeer,
  });
  t.after(() => daemon.close());

  assert.equal(statSync(sockPath).mode & 0o777, 0o600, 'signerd socket must be mode 0600');

  // Missing or wrong auth token is rejected.
  await assert.rejects(
    () => signerdCall('ping', {}, { socketPath: sockPath, authToken: '' }),
    /Unauthorized signerd client token/,
  );
  await assert.rejects(
    () => signerdCall('ping', {}, { socketPath: sockPath, authToken: 'wrong-token' }),
    /Unauthorized signerd client token/,
  );

  // Valid token succeeds.
  const pong = await signerdCall('ping', {}, { socketPath: sockPath, tokenFile: tokFile });
  assert.equal(pong.ok, true);
  assert.equal(pong.requireSignedPolicy, true);

  // Secret args rejected over IPC.
  await assert.rejects(
    () => signerdCall('keystore.unlock', { role: 'owner', passphrase: 'nope' }, { socketPath: sockPath, tokenFile: tokFile }),
    /Do not pass secrets/,
  );

  // Peer credential failure closes/rejects connection.
  rejectPeer = true;
  await assert.rejects(
    () => signerdCall('ping', {}, { socketPath: sockPath, tokenFile: tokFile }),
    /Unauthorized peer UID/,
  );
  rejectPeer = false;

  // Fail-closed when BLACKSMITH_SIGNERD_SOCK points to a missing socket.
  process.env.BLACKSMITH_SIGNERD_SOCK = join(dir, 'missing.sock');
  await assert.rejects(() => callTool('keystore', { action: 'status' }), /signerd is unreachable/);
});

test('end-to-end privilege separation: MCP stdio server talks to isolated signerd process without keystore or passphrase access', async (t) => {
  const daemonHome = mkdtempSync(join(tmpdir(), 'bs-daemon-home-'));
  const clientHome = mkdtempSync(join(tmpdir(), 'bs-client-home-'));
  const rpc = await startMockRpc(t);
  t.after(() => {
    rmSync(daemonHome, { recursive: true, force: true });
    rmSync(clientHome, { recursive: true, force: true });
  });

  const sockPath = join(daemonHome, 'signerd.sock');
  const ownerKs = join(daemonHome, 'keystore.json');
  const relayerKs = join(daemonHome, 'relayer.keystore.json');
  const policyFile = join(daemonHome, 'policy.json');
  const passFile = join(daemonHome, 'passphrase');
  writeFileSync(passFile, 'isolated-daemon-pass\n', { mode: 0o600 });
  chmodSync(passFile, 0o600);

  // Provision daemon home: owner keystore, relayer keystore, session key, and owner-signed policy.json.sig.
  const prevHome = process.env.BLACKSMITH_HOME;
  const prevKs = process.env.BLACKSMITH_KEYSTORE;
  const prevRel = process.env.BLACKSMITH_RELAYER_KEYSTORE;
  const prevSess = process.env.BLACKSMITH_SESSIONS;
  const prevPol = process.env.BLACKSMITH_POLICY;
  const prevPass = process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
  process.env.BLACKSMITH_HOME = daemonHome;
  process.env.BLACKSMITH_KEYSTORE = ownerKs;
  process.env.BLACKSMITH_RELAYER_KEYSTORE = relayerKs;
  process.env.BLACKSMITH_SESSIONS = join(daemonHome, 'sessions.json');
  process.env.BLACKSMITH_POLICY = policyFile;
  process.env.BLACKSMITH_KEYSTORE_PASS_FILE = passFile;
  let sessAddr;
  try {
    writeKeystore(OWNER_KEY, 'isolated-daemon-pass', ownerKs);
    writeRelayerKeystore(RELAYER_KEY, 'isolated-daemon-pass', relayerKs);
    writeFileSync(
      policyFile,
      JSON.stringify({
        max_native_wei: '1000000000000000000',
        allow_recipients: [DEST, USDC],
        max_erc20: { [USDC.toLowerCase()]: '50000000' },
        require_dry_run_first: true,
      }),
      { mode: 0o600 },
    );
    withPasswordFile((pw) => signPolicyFile({ policyFile, keystoreFile: ownerKs, passwordFile: pw }));
    sessAddr = sessionCreate({ targets: [USDC], selectors: ['0xa9059cbb'] }).address;
    // Remove owner keystore so even signerd runs without owner key on disk.
    unlinkSync(ownerKs);
  } finally {
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    if (prevKs === undefined) delete process.env.BLACKSMITH_KEYSTORE;
    else process.env.BLACKSMITH_KEYSTORE = prevKs;
    if (prevRel === undefined) delete process.env.BLACKSMITH_RELAYER_KEYSTORE;
    else process.env.BLACKSMITH_RELAYER_KEYSTORE = prevRel;
    if (prevSess === undefined) delete process.env.BLACKSMITH_SESSIONS;
    else process.env.BLACKSMITH_SESSIONS = prevSess;
    if (prevPol === undefined) delete process.env.BLACKSMITH_POLICY;
    else process.env.BLACKSMITH_POLICY = prevPol;
    if (prevPass === undefined) delete process.env.BLACKSMITH_KEYSTORE_PASS_FILE;
    else process.env.BLACKSMITH_KEYSTORE_PASS_FILE = prevPass;
  }

  // Spawn standalone signerd process.
  const daemonProc = spawn(
    process.execPath,
    [SIGNERD_PATH, '--socket', sockPath, '--owner', OWNER_ADDR],
    {
      env: {
        PATH: process.env.PATH,
        BLACKSMITH_HOME: daemonHome,
        BLACKSMITH_KEYSTORE_PASS_FILE: passFile,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  t.after(() => daemonProc.kill('SIGTERM'));

  await new Promise((resolveReady, rejectReady) => {
    let errBuf = '';
    const timer = setTimeout(() => rejectReady(new Error('signerd failed to start: ' + errBuf)), 8000);
    daemonProc.stderr.on('data', (d) => {
      errBuf += d.toString();
      if (errBuf.includes('signerd_listening')) {
        clearTimeout(timer);
        resolveReady();
      }
    });
    daemonProc.on('exit', (code) => {
      clearTimeout(timer);
      rejectReady(new Error(`signerd exited early (${code}): ${errBuf}`));
    });
  });

  // Spawn unprivileged MCP stdio server with empty clientHome and NO passphrase env vars.
  const mcpProc = spawn(process.execPath, [SERVER_PATH, '--signerd', sockPath], {
    env: {
      PATH: process.env.PATH,
      BLACKSMITH_HOME: clientHome,
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  t.after(() => mcpProc.kill('SIGTERM'));

  let outBuf = '';
  const pending = new Map();
  mcpProc.stdout.on('data', (d) => {
    outBuf += d.toString();
    for (;;) {
      const nl = outBuf.indexOf('\n');
      if (nl < 0) break;
      const line = outBuf.slice(0, nl).trim();
      outBuf = outBuf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id != null && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    }
  });
  let reqId = 1;
  const mcpCall = (name, args) =>
    new Promise((resolveCall) => {
      const id = reqId++;
      pending.set(id, resolveCall);
      mcpProc.stdin.write(
        JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }) + '\n',
      );
    });

  // 1. Check status via signerd.
  const st = await mcpCall('keystore', { action: 'status' });
  assert.ok(!st.result.isError, st.result.content[0].text);
  assert.match(st.result.content[0].text, /\(via signerd\)/);
  assert.match(st.result.content[0].text, /owner-signed by 0xf39fd6e5/i);

  // 2. Unlock relayer + session via signerd (owner keystore doesn't even exist on disk).
  const relUnlock = await mcpCall('keystore', { action: 'unlock', role: 'relayer' });
  assert.ok(!relUnlock.result.isError, relUnlock.result.content[0].text);
  assert.match(relUnlock.result.content[0].text, /Unlocked relayer 0x70997970/i);

  const sessUnlock = await mcpCall('session', { action: 'unlock', session: sessAddr });
  assert.ok(!sessUnlock.result.isError, sessUnlock.result.content[0].text);

  // 3. Sign + dry-run + live submit via signerd + relayer.
  const op = {
    sender: AA,
    nonce: '0x0',
    initCode: '0x',
    callData: encodeExecute(USDC, 0n, encodeTransfer(DEST, 2_000_000n)),
    callGasLimit: '0x186a0',
    verificationGasLimit: '0x249f0',
    preVerificationGas: '0xc350',
    maxFeePerGas: '0x77359400',
    maxPriorityFeePerGas: '0x3b9aca00',
    paymasterAndData: '0x',
    signature: '0x',
  };
  const signed = await mcpCall('sign_userop', { userOp: op, chain: 1, rpc: rpc.url, signer: 'session' });
  assert.ok(!signed.result.isError, signed.result.content[0].text);
  assert.match(signed.result.content[0].text, /Signed with session .* \(via signerd\)/i);
  assert.match(signed.result.content[0].text, /"signature": "0x"/, 'raw signature never crosses signerd boundary');

  const dry = await mcpCall('submit_userop', { userOp: op, chain: 1, rpc: rpc.url });
  assert.ok(!dry.result.isError, dry.result.content[0].text);
  assert.match(dry.result.content[0].text, /Dry-run submit/);

  const live = await mcpCall('submit_userop', { userOp: op, chain: 1, rpc: rpc.url, live: true });
  assert.ok(!live.result.isError, live.result.content[0].text);
  assert.match(live.result.content[0].text, /gas payer: relayer 0x70997970/i);
  assert.equal(rpc.seen.rawTxs.length, 1);

  // 4. Tamper with policy.json on disk and verify signerd immediately rejects next sign.
  const tampered = JSON.parse(readFileSync(policyFile, 'utf8'));
  tampered.max_native_wei = '9999999999999999999999';
  writeFileSync(policyFile, JSON.stringify(tampered), { mode: 0o600 });
  const op2 = { ...op, nonce: '0x1' };
  const blocked = await mcpCall('sign_userop', { userOp: op2, chain: 1, rpc: rpc.url, signer: 'session' });
  assert.equal(blocked.result.isError, true);
  assert.match(blocked.result.content[0].text, /hash mismatch|signature verification failed/);
});

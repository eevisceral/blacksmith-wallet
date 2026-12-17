import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  slhKeygen,
  slhSignExternal,
  slhSignInternal,
  slhVerifyExternal,
  slhVerifyInternal,
} from './slh-dsa-ref.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const KAT_PATH = join(here, '..', 'vectors', 'nist-fips205-slh-dsa-sha2-128s.json');
const kat = JSON.parse(readFileSync(KAT_PATH, 'utf8'));

const fromHex = (h) => new Uint8Array(Buffer.from(h.replace(/^0x/i, ''), 'hex'));
const toHex = (b) => '0x' + Buffer.from(b).toString('hex');

test('NIST ACVP FIPS 205 SLH-DSA-SHA2-128s keyGen KATs', () => {
  assert.equal(kat.provenance.parameterSet, 'SLH-DSA-SHA2-128s');
  assert.ok(kat.keyGen.length >= 3);
  for (const tc of kat.keyGen) {
    const seed = new Uint8Array(48);
    seed.set(fromHex(tc.skSeed), 0);
    seed.set(fromHex(tc.skPrf), 16);
    seed.set(fromHex(tc.pkSeed), 32);
    const kp = slhKeygen(seed);
    assert.equal(toHex(kp.pk), tc.pk, `keyGen pk mismatch tcId=${tc.tcId}`);
    assert.equal(toHex(kp.sk), tc.sk, `keyGen sk mismatch tcId=${tc.tcId}`);
  }
});

test('NIST ACVP FIPS 205 SLH-DSA-SHA2-128s sigGen KATs (deterministic + hedged, external + internal)', () => {
  assert.ok(kat.sigGen.length >= 5);
  for (const tc of kat.sigGen) {
    const sk = fromHex(tc.sk);
    const pk = fromHex(tc.pk);
    const msg = fromHex(tc.message);
    const optRand = tc.additionalRandomness ? fromHex(tc.additionalRandomness) : null;
    const sig =
      tc.signatureInterface === 'external'
        ? slhSignExternal(msg, sk, fromHex(tc.context), optRand)
        : slhSignInternal(msg, sk, optRand);
    assert.equal(toHex(sig), tc.signature, `sigGen mismatch tgId=${tc.tgId} tcId=${tc.tcId}`);

    const ok =
      tc.signatureInterface === 'external'
        ? slhVerifyExternal(msg, sig, pk, fromHex(tc.context))
        : slhVerifyInternal(msg, sig, pk);
    assert.equal(ok, true, `sigGen self-verify failed tcId=${tc.tcId}`);
  }
});

test('NIST ACVP FIPS 205 SLH-DSA-SHA2-128s sigVer KATs (valid + invalid/tampered)', () => {
  assert.ok(kat.sigVer.length >= 7);
  let validCount = 0;
  let invalidCount = 0;
  for (const tc of kat.sigVer) {
    const pk = fromHex(tc.pk);
    const msg = fromHex(tc.message);
    const sig = fromHex(tc.signature);
    const ok =
      tc.signatureInterface === 'external'
        ? slhVerifyExternal(msg, sig, pk, fromHex(tc.context))
        : slhVerifyInternal(msg, sig, pk);
    assert.equal(ok, tc.testPassed, `sigVer mismatch tgId=${tc.tgId} tcId=${tc.tcId}`);
    if (tc.testPassed) validCount++;
    else invalidCount++;
  }
  assert.ok(validCount >= 2);
  assert.ok(invalidCount >= 4);
});

test('NIST ACVP keypair Solidity empty-context vectors verify and reject tampering', () => {
  for (const tc of kat.solidityEmptyContext) {
    const pk = fromHex(tc.pk);
    const msg = fromHex(tc.message);
    const sig = fromHex(tc.signature);
    assert.equal(slhVerifyExternal(msg, sig, pk), true, `valid failed: ${tc.name}`);

    const badMsg = new Uint8Array(msg);
    badMsg[0] ^= 0x01;
    assert.equal(slhVerifyExternal(badMsg, sig, pk), false, `tampered msg accepted: ${tc.name}`);

    const badSig = new Uint8Array(sig);
    badSig[badSig.length - 1] ^= 0x01;
    assert.equal(slhVerifyExternal(msg, badSig, pk), false, `tampered sig accepted: ${tc.name}`);
  }
});

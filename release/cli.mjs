#!/usr/bin/env node
/**
 * CLI for generating, signing, and verifying TUF-style hash-anchored PQ release manifests
 * and dual-mirror quorum verification (W15–W17).
 *
 * Usage:
 *   node release/cli.mjs keygen --out <secret.json> --pub-out <public.json>
 *   node release/cli.mjs generate [--out <path>] [--version <n>] [--expires <iso>] [--threshold <n>] [--root-key <pub.json> ...]
 *   node release/cli.mjs sign --manifest <path> --key <secret.json> [--key <secret2.json> ...] --out <signed.json>
 *   node release/cli.mjs verify --manifest <path> [--anchor <0xsha256>] [--min-version <n>] [--root-key <pub.json> ...] [--threshold <trusted-count>] [--require-signatures]
 *   node release/cli.mjs verify-mirrors --mirror <path-or-url> --mirror <path-or-url> [--anchor <0xsha256>] [--min-version <n>] [--root-key <pub.json> ...] [--threshold <trusted-count>] [--require-signatures]
 */

import { closeSync, constants, fsyncSync, fstatSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildReleaseManifest,
  fetchAndVerifyDualMirrors,
  generateReleaseRootKey,
  signReleaseManifest,
  verifyReleaseManifest,
} from './manifest.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..');

function flagValue(args, name) {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function thresholdOption(args) {
  if (!args.includes('--threshold')) return undefined;
  const value = flagValue(args, '--threshold');
  if (!/^[1-9][0-9]*$/.test(value) || !Number.isSafeInteger(Number(value)) ||
      args.indexOf('--threshold') !== args.lastIndexOf('--threshold')) throw new Error('Invalid release threshold');
  return Number(value);
}

function flagValues(args, name) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === name && i + 1 < args.length) {
      out.push(args[i + 1]);
      i += 1;
    }
  }
  return out;
}

function hasFlag(args, name) {
  return args.includes(name);
}

function loadJsonKeys(paths) {
  return paths.map((p) => JSON.parse(readFileSync(resolve(p), 'utf8')));
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (cmd === 'keygen') {
    const outPath = flagValue(args, '--out');
    const pubOutPath = flagValue(args, '--pub-out');
    if (!outPath || !pubOutPath) {
      console.error('Missing required --out <secret.json> and --pub-out <public.json>');
      process.exit(1);
    }
    const kp = generateReleaseRootKey();
    const secretPayload = {
      keyId: kp.keyId,
      algorithm: kp.algorithm,
      publicKey: kp.publicKey,
      secretKey: kp.secretKey,
    };
    const absSecret = resolve(outPath);
    const fd = openSync(absSecret, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
    try {
      const meta = fstatSync(fd);
      if (!meta.isFile() || meta.nlink !== 1 || (process.geteuid &&
          (meta.uid !== process.geteuid() || (meta.mode & 0o777) !== 0o600))) {
        throw new Error('Root secret requires a new private regular file.');
      }
      writeFileSync(fd, JSON.stringify(secretPayload, null, 2) + '\n');
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    writeFileSync(resolve(pubOutPath), JSON.stringify(kp.publicBundle, null, 2) + '\n', { flag: 'wx' });
    console.log(JSON.stringify(kp.publicBundle, null, 2));
    return;
  }

  if (cmd === 'generate') {
    const versionStr = flagValue(args, '--version');
    const version = versionStr ? Number.parseInt(versionStr, 10) : 1;
    const threshold = thresholdOption(args);
    const expires = flagValue(args, '--expires') || undefined;
    const outPath = flagValue(args, '--out');
    const rootKeys = loadJsonKeys(flagValues(args, '--root-key'));
    const rootKeyIds = rootKeys.map((k) => k.keyId);

    const manifest = buildReleaseManifest(repoRoot, {
      version,
      expires,
      threshold,
      rootKeyIds,
    });
    const json = JSON.stringify(manifest, null, 2) + '\n';
    if (outPath) {
      writeFileSync(resolve(outPath), json, 'utf8');
      console.log(`Wrote release manifest to ${outPath}`);
      console.log(`manifestDigest: ${manifest.manifestDigest}`);
    } else {
      process.stdout.write(json);
    }
    return;
  }

  if (cmd === 'sign') {
    const manifestPath = flagValue(args, '--manifest');
    const keyPaths = flagValues(args, '--key');
    const outPath = flagValue(args, '--out');
    if (!manifestPath || keyPaths.length === 0 || !outPath) {
      console.error('Missing required --manifest <path>, --key <secret.json>, and --out <signed.json>');
      process.exit(1);
    }
    const manifest = JSON.parse(readFileSync(resolve(manifestPath), 'utf8'));
    const keys = loadJsonKeys(keyPaths);
    const signed = signReleaseManifest(manifest, keys);
    writeFileSync(resolve(outPath), JSON.stringify(signed, null, 2) + '\n', 'utf8');
    console.log(
      JSON.stringify(
        {
          status: 'signed',
          outPath,
          manifestDigest: signed.manifestDigest,
          signatureCount: signed.signatures.length,
          keyIds: signed.signatures.map((s) => s.keyId),
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'verify') {
    const manifestPath = flagValue(args, '--manifest');
    if (!manifestPath) {
      console.error('Missing required --manifest <path>');
      process.exit(1);
    }
    const anchor = flagValue(args, '--anchor') || undefined;
    const minVersionStr = flagValue(args, '--min-version');
    const minVersion = minVersionStr ? Number.parseInt(minVersionStr, 10) : 1;
    const rootKeyPaths = flagValues(args, '--root-key');
    const trustedRootKeys = rootKeyPaths.length > 0 ? loadJsonKeys(rootKeyPaths) : undefined;
    const requireSignatures = hasFlag(args, '--require-signatures');

    const manifest = JSON.parse(readFileSync(resolve(manifestPath), 'utf8'));
    const res = verifyReleaseManifest(manifest, repoRoot, {
      expectedManifestDigest: anchor,
      minVersion,
      trustedRootKeys,
      trustedThreshold: thresholdOption(args),
      requireSignatures,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  if (cmd === 'verify-mirrors') {
    const mirrorUrls = flagValues(args, '--mirror');
    if (mirrorUrls.length < 2) {
      console.error('Missing at least two --mirror <path-or-url> arguments');
      process.exit(1);
    }
    const anchor = flagValue(args, '--anchor') || undefined;
    const minVersionStr = flagValue(args, '--min-version');
    const minVersion = minVersionStr ? Number.parseInt(minVersionStr, 10) : 1;
    const rootKeyPaths = flagValues(args, '--root-key');
    const trustedRootKeys = rootKeyPaths.length > 0 ? loadJsonKeys(rootKeyPaths) : undefined;
    const requireSignatures = hasFlag(args, '--require-signatures');

    const res = await fetchAndVerifyDualMirrors(mirrorUrls, repoRoot, {
      expectedManifestDigest: anchor,
      minVersion,
      trustedRootKeys,
      trustedThreshold: thresholdOption(args),
      requireSignatures,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  console.error('Usage: node release/cli.mjs <keygen|generate|sign|verify|verify-mirrors> [options]');
  process.exit(1);
}

main().catch((err) => {
  console.error(err?.message || String(err));
  process.exit(1);
});

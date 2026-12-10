#!/usr/bin/env node
/**
 * CLI for generating and verifying TUF-style hash-anchored release manifests.
 *
 * Usage:
 *   node release/cli.mjs generate [--out <path>] [--version <n>] [--expires <iso>]
 *   node release/cli.mjs verify --manifest <path> [--anchor <0xsha256>] [--min-version <n>]
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildReleaseManifest,
  verifyReleaseManifest,
} from './manifest.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..');

function flagValue(args, name) {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (cmd === 'generate') {
    const versionStr = flagValue(args, '--version');
    const version = versionStr ? Number.parseInt(versionStr, 10) : 1;
    const expires = flagValue(args, '--expires') || undefined;
    const outPath = flagValue(args, '--out');

    const manifest = buildReleaseManifest(repoRoot, { version, expires });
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

  if (cmd === 'verify') {
    const manifestPath = flagValue(args, '--manifest');
    if (!manifestPath) {
      console.error('Missing required --manifest <path>');
      process.exit(1);
    }
    const anchor = flagValue(args, '--anchor') || undefined;
    const minVersionStr = flagValue(args, '--min-version');
    const minVersion = minVersionStr ? Number.parseInt(minVersionStr, 10) : 1;

    const manifest = JSON.parse(readFileSync(resolve(manifestPath), 'utf8'));
    const res = verifyReleaseManifest(manifest, repoRoot, {
      expectedManifestDigest: anchor,
      minVersion,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  console.error('Usage: node release/cli.mjs <generate|verify> [options]');
  process.exit(1);
}

main();

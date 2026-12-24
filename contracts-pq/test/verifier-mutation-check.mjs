#!/usr/bin/env node
/**
 * Repeatable mutation-testing gate for SLHDSASHA2128sOpt.sol and SLHDSASHA2128sSimple.sol.
 *
 * Runs in an isolated temp directory so `contracts-pq/src/` in the repository is never modified.
 * Each mutant introduces a single subtle defect into one verifier (length check, mask, loop bound,
 * WOTS+ checksum, unrolled branch, or final root comparison) and asserts that `forge test` fails
 * (i.e. kills the mutant).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contractsDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(contractsDir, "..");

const MUTANTS = [
  // Shared checks across both Simple and Opt
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: weaken SIG_LEN != to <",
    find: "signature.length != SIG_LEN",
    replace: "signature.length < SIG_LEN",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: weaken MAX_MSG_LEN bound",
    find: "message.length > MAX_MSG_LEN",
    replace: "message.length > 2048",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: corrupt idxTree 54-bit mask",
    find: "0x3fffffffffffff",
    replace: "0x1fffffffffffff",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: corrupt idxLeaf 9-bit mask",
    find: "let idxLeaf := and(shr(16, digest), 0x1ff)",
    replace: "let idxLeaf := and(shr(16, digest), 0xff)",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: drop last FORS tree (k=14 -> 13)",
    find: "for { let i := 0 } lt(i, 14)",
    replace: "for { let i := 0 } lt(i, 13)",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: drop last FORS auth height (a=12 -> 11)",
    find: "for { let j := 0 } lt(j, 12)",
    replace: "for { let j := 0 } lt(j, 11)",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: corrupt WOTS+ checksum formula",
    find: "csum := add(csum, sub(15, nib))",
    replace: "csum := add(csum, sub(14, nib))",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: drop last WOTS+ checksum chain (35 -> 34)",
    find: "for { let i := 0 } lt(i, 35)",
    replace: "for { let i := 0 } lt(i, 34)",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: skip 2-step WOTS+ unroll block",
    find: "if and(rem, 2)",
    replace: "if and(rem, 0)",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: drop last hypertree layer (d=7 -> 6)",
    find: "for { let layer := 0 } lt(layer, 7)",
    replace: "for { let layer := 0 } lt(layer, 6)",
  },
  {
    file: "SLHDSASHA2128sOpt.sol",
    name: "opt: bypass final pkRoot equality",
    find: "valid := eq(curNode, pkRoot)",
    replace: "valid := 1",
  },
  {
    file: "SLHDSASHA2128sSimple.sol",
    name: "simple: weaken SIG_LEN != to <",
    find: "signature.length != SIG_LEN",
    replace: "signature.length < SIG_LEN",
  },
  {
    file: "SLHDSASHA2128sSimple.sol",
    name: "simple: weaken MAX_MSG_LEN bound",
    find: "message.length > MAX_MSG_LEN",
    replace: "message.length > 2048",
  },
  {
    file: "SLHDSASHA2128sSimple.sol",
    name: "simple: corrupt WOTS+ checksum formula",
    find: "csum := add(csum, sub(15, nib))",
    replace: "csum := add(csum, sub(14, nib))",
  },
  {
    file: "SLHDSASHA2128sSimple.sol",
    name: "simple: drop last XMSS auth height (9 -> 8)",
    find: "for { let k := 0 } lt(k, 9)",
    replace: "for { let k := 0 } lt(k, 8)",
  },
  {
    file: "SLHDSASHA2128sSimple.sol",
    name: "simple: bypass final pkRoot equality",
    find: "valid := eq(curNode, pkRoot)",
    replace: "valid := 1",
  },
];

function copyDirSync(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirSync(s, d);
    } else {
      fs.copyFileSync(s, d);
    }
  }
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pq-verifier-mut-"));
const tmpContracts = path.join(tmpRoot, "contracts-pq");

try {
  fs.mkdirSync(tmpContracts, { recursive: true });
  fs.copyFileSync(path.join(contractsDir, "foundry.toml"), path.join(tmpContracts, "foundry.toml"));
  copyDirSync(path.join(contractsDir, "src"), path.join(tmpContracts, "src"));
  copyDirSync(path.join(contractsDir, "test"), path.join(tmpContracts, "test"));
  fs.symlinkSync(path.join(contractsDir, "lib"), path.join(tmpContracts, "lib"));
  fs.symlinkSync(path.join(contractsDir, "script"), path.join(tmpContracts, "script"));
  fs.symlinkSync(path.join(repoRoot, "pq-protocol"), path.join(tmpRoot, "pq-protocol"));

  const runSuite = () =>
    spawnSync(
      "forge",
      [
        "test",
        "--match-contract",
        "SLHDSANegativeVectorsTest|NistAcvpKatTest|SLHDSAVerifierTest",
      ],
      { cwd: tmpContracts, encoding: "utf8" }
    );

  // Baseline must pass
  const base = runSuite();
  if (base.status !== 0 || !base.stdout.includes("[PASS]")) {
    console.error("Baseline verifier test suite failed:\n", base.stdout, base.stderr);
    throw new Error("Verifier mutation gate failed");
  }

  let killed = 0;
  const survived = [];

  for (const m of MUTANTS) {
    const targetPath = path.join(tmpContracts, "src", m.file);
    const original = fs.readFileSync(targetPath, "utf8");
    if (!original.includes(m.find)) {
      console.error(`Mutant pattern not found in ${m.file}: ${m.name}`);
      throw new Error("Verifier mutation gate failed");
    }
    const mutated = original.replace(m.find, m.replace);
    fs.writeFileSync(targetPath, mutated, "utf8");

    const res = runSuite();
    fs.writeFileSync(targetPath, original, "utf8");

    if (res.error || res.signal || (res.status !== 0 && !res.stdout.includes("[FAIL"))) {
      throw new Error(`Verifier suite could not run for ${m.name}: ${res.error || res.signal || res.stderr || res.stdout}`);
    }
    if (res.status !== 0) {
      killed += 1;
      console.log(`KILLED   [${killed}/${MUTANTS.length}] ${m.name}`);
    } else {
      survived.push(m.name);
      console.error(`SURVIVED [${m.name}]`);
    }
  }

  console.log(`\nMutation summary: ${killed}/${MUTANTS.length} mutants killed.`);
  if (survived.length > 0) {
    console.error("Surviving mutants:", survived);
    throw new Error("Verifier mutation gate failed");
  }
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}

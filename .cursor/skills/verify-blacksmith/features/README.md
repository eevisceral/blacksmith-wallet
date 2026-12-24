# Blacksmith verification map

Read this index, then the feature file. A passing connect run does not verify send, activity, or the manual tab.

## Baseline preconditions

- Fork features use `http://127.0.0.1:8765/` from `node onchain-ui/dev/run.mjs`. Anvil on `http://127.0.0.1:8545` answers chain id `0x1`. The Base fork is `node onchain-ui/dev/run.mjs base` and answers `0x2105`. Run one at a time.
- Production pin checks `html()` on chain, then the landing at `https://0x7ef249f8F2260b75ad6fde3da7B210EB00B7D47a.w3eth.io/`. No Anvil. `host empty` from `pin-check --live` means this freeze is not deployed, and the command exits 1. Ethereum `*.1.w3link.io` also serves this host.
- Doctor in `../SKILL.md` passed for the path you are driving.
- Use only the Anvil and page started by this run. The launcher refuses an occupied fork port.

## Driving conventions

- Start from the disconnected landing unless the feature says otherwise.
- Use the element ids in each feature file.
- Run the connect proof with `node .cursor/skills/verify-blacksmith/drive-connect.mjs <evidence-dir>`.
- Run manual, Max, and Activity with `node .cursor/skills/verify-blacksmith/drive-rest.mjs <evidence-dir>`.
- Run the fork send with `node .cursor/skills/verify-blacksmith/drive-send.mjs <evidence-dir>`.
- Run the live pin with `node .cursor/skills/verify-blacksmith/drive-pin.mjs <evidence-dir>`.
- Keep proof files under `/tmp/blacksmith-verify-evidence/<run-id>/`.

## Features

- [Connect](./connect.md) shows the Kernel address after Connect wallet.
- [Send](./send.md) fills Max and refuses a send whose call would revert, and sends on the fork.
- [Activity](./activity.md) opens the activity list. The seeded fork shows rows.
- [Manual](./skill.md) opens the in-page SKILL.md tab.
- [Production pin](./pin.md) checks `html()` keccak on Ethereum and Base, then the `w3eth.io` landing. `host empty` means this freeze is not deployed.

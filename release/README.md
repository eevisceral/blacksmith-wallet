# Release root policy

Run `node release/cli.mjs keygen` with two unused paths in a private directory. Store the secret offline. If writing the public file fails, retain the secret and inspect the output paths before starting another ceremony.

Select trusted public keys independently of the manifest. Pass each with `--root-key` and specify `--threshold` for generation and both verification commands when fewer than all keys must sign. The verifier defaults to all supplied roots. Library callers set `trustedRootKeys` and optionally `trustedThreshold`. The root list and threshold must match the trusted policy exactly. Use `--require-signatures` for releases. Verification without trusted roots or a signature requirement checks artifact consistency only.

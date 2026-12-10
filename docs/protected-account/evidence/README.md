# Verifier feasibility measurements

These CSVs summarize standalone local Anvil transaction receipts using Anvil 1.10.1 with Osaka execution rules at Ethereum mainnet fork block 26,552,148. Local transaction hashes identify only the fork receipts. They cannot be looked up on Ethereum mainnet.

- [SHA2-128s paired receipts](sha2-paired-receipts.csv) compare a baseline verifier with a candidate that unrolls WOTS+ hash chains in 8/4/2/1 blocks. Each pair uses identical signed input. Tested messages were 97 or 320 bytes. Both rejected the corresponding altered messages. Solidity 0.8.30 was configured for Prague, via IR, with optimization enabled at 200 runs. Median receipt gas fell from 874,845 to 840,998. Runtime size grew from 1,317 to 1,695 bytes.
- [Alternate scheme receipts](alternate-scheme-receipts.csv) report comparative research measurements using the pinned upstream code and public vectors listed in §12 of the plan. These are standalone verifier receipts. See §11.3 for the independent qualification needed before custody use.

The data informs W03. Reproduce the comparison and measure the integrated candidate against the plan’s conformance, security and full lifecycle criteria. This dataset does not provide a release gas bound.

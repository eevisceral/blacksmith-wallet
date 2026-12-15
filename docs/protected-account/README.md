# Protected account engineering handoff

Use the [implementation plan](implementation-plan.md) as the delivery baseline and the [delivery register](delivery-register.md) for current W00–W17 status, locked decisions (`D1`–`D10`), measured gas receipts, and gate evidence. The initial protected profile is a native ETH vault on Ethereum L1 with pure external SLH-DSA-SHA2-128s authorization and an independent recovery signer. Follow the existing repository guidance in [AGENTS.md](../../AGENTS.md) for the V1 wallet and MCP.

## Start here

1. **W00** — Verify the current repository baseline and run the existing build and V1 tests. Assign accountable engineering owners, gate signers, an independent cryptography reviewer and an operations lead. Create work items for W00–W20 from §3.
2. **W01–W02** — Freeze the launch scope, authority model, ABI, versioned canonical bytes and golden vectors. Record decisions and secure G0 approval. Start independent chain-evidence qualification in accordance with W05 dependencies.
3. **W03** — Qualify the fixed-profile reference path and evaluate simpler and optimized verifier candidates. Use the [feasibility data](evidence/README.md) to guide the comparison. Record Q01 and G1 evidence before W04 and W06.
4. **W04–W17** — Follow the dependency table through contracts, signer, client, migration, submission, review and staging. Run the applicable T01–T24 checks. Mainnet deployment, real funds and enrollment require the separate approvals in §10.
5. **W18–W20** — Apply the plan’s separate qualification and release rules for later capabilities.

For each work item record the plan and requirement IDs, owner, dependencies, acceptance test IDs, decision and gate IDs, candidate commit and artifact hashes, test environment, result, reviewer and open blockers. Store results in the delivery board or its linked evidence package. Enter gate decisions with date, exact scope and accountable signers. Use the plan’s change control for any change to custody authority, supported scope or release assumptions.

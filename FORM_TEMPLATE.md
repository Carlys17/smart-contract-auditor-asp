# OKX.AI Genesis — Google Form Answer Template

Copy-paste this into the submission form (https://forms.gle/mddEUagmDbyV37ws8).
Replace https://smart-contract-auditor-asp.vercel.app with your deployed endpoint after `vercel --prod`.

---

## ASP Name
Smart Contract Auditor

## Short Description (use case)
A serverless security service that audits any EVM smart contract in one call:
it fetches the verified source from Blockscout, scans for 17 vulnerability
classes (reentrancy, overflow, access control, tx.origin, delegatecall, etc.),
analyzes token-holder centralization for rug-pull risk, and returns a
structured markdown report. Target users: DeFi builders, token launchers,
and auditors who need a fast first-pass security check before mainnet.

## Category
Software Utility  (+ eligible for Best Product / Creative Genius)

## How it works
- Endpoint: https://https://smart-contract-auditor-asp.vercel.app/api/audit
- POST { "address": "0x...", "chain": "ethereum" }
- Returns JSON with full report + markdown
- Free tier (returns result directly; x402 upgrade optional later)
- 10 chains: Ethereum, Base, Arbitrum, Optimism, Polygon, BNB, Gnosis,
  Avalanche, zkSync, Celo

## Demo / X post link
https://x.com/carlysipahutar1/status/<POST_ID>

## Author
Carly (@carlysipahutar1) — Blockchain Security & MEV researcher
Repo: https://github.com/Carlys17/mcp-contract-auditor

## Differentiator
Security is underserved in the agent marketplace. Most ASPs are lifestyle/finance
clones; this one delivers real, verifiable on-chain value (caught 1 Critical +
5 High issues on USDC's proxy in <1s during testing).

# 🔒 Smart Contract Auditor — OKX.AI ASP

**One-stop on-chain security audit for any EVM smart contract.** Fetch verified source, scan for 17 vulnerability classes, analyze token-holder centralization, and get a structured report — all via a single API call.

Built for the **OKX.AI Genesis Hackathon** (X Layer Build X Series) by [@carlysipahutar1](https://x.com/carlysipahutar1).

> 🟢 **LIVE ENDPOINT:** https://smart-contract-auditor-asp.vercel.app — verified auditing real mainnet contracts (USDC proxy: 14 findings, Critical, <1s).

> Ported & extended from [mcp-contract-auditor](https://github.com/Carlys17/mcp-contract-auditor) — now exposed as a serverless HTTP endpoint (A2MCP-style, free tier: returns result directly, no x402 required).

---

## ✨ What it does

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/api/audit` | POST | **Full audit** — fetch + vuln scan + holder analysis + report |
| `/api/scan` | POST | Scan raw Solidity source for vulnerability patterns |
| `/api/holders` | POST | Token holder distribution & rug-pull risk |
| `/api/chains` | GET | List 10 supported EVM chains |
| `/` | GET | Service metadata & health |

### Supported chains
Ethereum · Base · Arbitrum · Optimism · Polygon · BNB Chain · Gnosis · Avalanche · zkSync Era · Celo — all via public Blockscout API (no API key).

### Detection coverage (17 patterns)
Reentrancy (classic + cross-function), integer overflow (<0.8), unchecked arithmetic, missing access control, `tx.origin` auth, unchecked low-level calls, `delegatecall`, `selfdestruct`, unbounded loops (DoS), forced-ether DoS, timestamp dependence, uninitialized storage, floating pragma, inline assembly, ERC-20 missing return, approve race condition.

---

## 🚀 Deploy (Vercel, ~2 min)

```bash
# 1. clone / copy this folder
npm i -g vercel
vercel        # pick a project, accept defaults
vercel --prod
```

No build step needed — pure ESM serverless functions. The endpoint URL you get (e.g. `https://sc-auditor-asp.vercel.app`) **is your ASP service endpoint**.

---

## 🧪 Local test

```bash
node dev-server.mjs            # serves http://localhost:8787
# in another shell:
curl -X POST localhost:8787/api/audit \
  -H 'Content-Type: application/json' \
  -d '{"address":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","chain":"ethereum"}'
```

---

## 📥 Request / Response

**POST /api/audit**
```json
{ "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "chain": "ethereum", "include_holders": true }
```
→ `{ "ok": true, "report": {...}, "markdown": "# 🔒 Smart Contract Audit Report ..." }`

**POST /api/scan**
```json
{ "source_code": "pragma solidity ^0.7.0; contract R { ... }", "contract_name": "R" }
```

---

## ⚠️ Disclaimer
Automated pattern-matching analysis. **Not** a substitute for a professional manual audit. Always review before deploying real funds.

---

*Built by Carly (@carlysipahutar1) · Blockchain Security & MEV · OKX.AI Genesis 2026*

🛡️ Just shipped my ASP for #OKXAI Genesis — **Smart Contract Auditor**.

Drop any EVM contract address, get a full security audit in <1s:
🔒 17 vulnerability classes (reentrancy, overflow, tx.origin, delegatecall…)
👥 token-holder centralization / rug-pull risk
📄 structured markdown report
⛓️ 10 chains via public Blockscout API (no key needed)

Built for builders who need a fast first-pass security check before mainnet.

🔗 Live endpoint: https://smart-contract-auditor-asp.vercel.app
💻 Repo: https://github.com/Carlys17/smart-contract-auditor-asp

#OKXAI #BuildX #SmartContractSecurity #Web3 #Audit

🎥 Demo (≤90s):
1. Paste a contract address + chain
2. curl -X POST https://smart-contract-auditor-asp.vercel.app/api/audit \
     -H 'Content-Type: application/json' \
     -d '{"address":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eb48","chain":"ethereum"}'
3. Get Critical/High/Medium findings + holder risk — tested live on USDC proxy (14 findings, Critical)

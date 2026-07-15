🛡️ Just shipped my ASP for #OKXAI Genesis — **Smart Contract Auditor**.

Drop any EVM contract address, get a full security audit in <1s:
🔒 17 vulnerability classes (reentrancy, overflow, tx.origin, delegatecall…)
👥 token-holder centralization / rug-pull risk
📄 structured markdown report
⛓️ 10 chains via public Blockscout API

Built for builders who need a fast first-pass security check before mainnet.

Live endpoint: https://https://smart-contract-auditor-asp.vercel.app
Repo: github.com/Carlys17/mcp-contract-auditor

#OKXAI #BuildX #SmartContractSecurity #Web3

🎥 Demo (≤90s):
1. "Paste a contract address + chain"
2. curl -X POST https://https://smart-contract-auditor-asp.vercel.app/api/audit -d '{"address":"0xA0b8...EB48","chain":"ethereum"}'
3. Watch it return Critical/High/Medium findings + holder risk on USDC proxy

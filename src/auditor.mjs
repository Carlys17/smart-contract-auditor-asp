export const SERVICE_META = {
  name: "Smart Contract Auditor",
  tagline: "One-stop on-chain security audit ASP — fetch, scan, and rate any EVM contract.",
  author: "@carlysipahutar1",
  repo: "https://github.com/Carlys17/mcp-contract-auditor",
  complementaryTools: [
    {
      name: "Bug Bounty Intelligence",
      repo: "https://github.com/holistis/bug-bounty-intelligence-mcp",
      description: "MCP-native tool trained on 27K+ real accepted findings to reduce false positives."
    }
  ],
  supportedChains: Object.keys(SUPPORTED_CHAINS),
  endpoints: {
    audit: "POST /api/audit  { address, chain, include_holders? }",
    scan: "POST /api/scan   { source_code, contract_name? }",
    holders: "POST /api/holders { address, chain }",
    chains: "GET  /api/chains",
  },
};
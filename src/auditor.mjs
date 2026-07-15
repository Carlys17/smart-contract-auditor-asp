// ============================================================
// Smart Contract Auditor — Core (ported from mcp-contract-auditor)
// Plain ESM, zero-build. Reused logic: vuln detection, holder
// analysis, Blockscout client, report generation.
// ============================================================

export const SUPPORTED_CHAINS = {
  ethereum:  { name: "Ethereum",        chainId: 1,     blockscoutUrl: "https://eth.blockscout.com/api",     explorerUrl: "https://eth.blockscout.com",     nativeCurrency: "ETH"  },
  base:      { name: "Base",            chainId: 8453,  blockscoutUrl: "https://base.blockscout.com/api",    explorerUrl: "https://base.blockscout.com",    nativeCurrency: "ETH"  },
  arbitrum:  { name: "Arbitrum One",    chainId: 42161, blockscoutUrl: "https://arbitrum.blockscout.com/api",explorerUrl: "https://arbitrum.blockscout.com",nativeCurrency: "ETH" },
  optimism:  { name: "Optimism",        chainId: 10,    blockscoutUrl: "https://optimism.blockscout.com/api",explorerUrl: "https://optimism.blockscout.com",nativeCurrency: "ETH" },
  polygon:   { name: "Polygon",         chainId: 137,   blockscoutUrl: "https://polygon.blockscout.com/api", explorerUrl: "https://polygon.blockscout.com", nativeCurrency: "MATIC"},
  bsc:       { name: "BNB Smart Chain", chainId: 56,    blockscoutUrl: "https://bsc.blockscout.com/api",     explorerUrl: "https://bsc.blockscout.com",     nativeCurrency: "BNB"  },
  gnosis:    { name: "Gnosis Chain",    chainId: 100,   blockscoutUrl: "https://gnosis.blockscout.com/api",  explorerUrl: "https://gnosis.blockscout.com",  nativeCurrency: "xDAI" },
  avalanche: { name: "Avalanche C-Chain",chainId: 43114,blockscoutUrl: "https://avalanche.blockscout.com/api",explorerUrl:"https://avalanche.blockscout.com",nativeCurrency:"AVAX" },
  zksync:    { name: "zkSync Era",      chainId: 324,   blockscoutUrl: "https://zksync.blockscout.com/api",  explorerUrl: "https://zksync.blockscout.com",  nativeCurrency: "ETH"  },
  celo:      { name: "Celo",            chainId: 42220, blockscoutUrl: "https://celo.blockscout.com/api",   explorerUrl: "https://celo.blockscout.com",   nativeCurrency: "CELO" },
};

export function getChainConfig(chain) {
  const normalized = String(chain).toLowerCase().replace(/[\s-]/g, "");
  if (SUPPORTED_CHAINS[normalized]) return SUPPORTED_CHAINS[normalized];
  const asNumber = Number(chain);
  if (!isNaN(asNumber)) {
    return Object.values(SUPPORTED_CHAINS).find((c) => c.chainId === asNumber);
  }
  return undefined;
}

export class BlockscoutClient {
  constructor(chain) { this.chain = chain; }
  async fetchJson(path) {
    const url = `${this.chain.blockscoutUrl}${path}`;
    const res = await fetch(url, { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`Blockscout API error ${res.status}: ${url}`);
    return res.json();
  }
  async getContractSource(address) {
    let data;
    try {
      data = await this.fetchJson(`/v2/smart-contracts/${address.toLowerCase()}`);
    } catch (err) {
      // 404 = address has no verified smart contract on this explorer
      if (String(err.message).includes("404")) {
        return {
          address: address.toLowerCase(), chain: this.chain.name,
          sourceCode: "", contractName: "Unknown", compilerVersion: "unknown",
          optimizationUsed: false, abi: [], isVerified: false, notFound: true,
        };
      }
      throw err;
    }
    return {
      address: address.toLowerCase(),
      chain: this.chain.name,
      sourceCode: data.source_code || "",
      contractName: data.name || "Unknown",
      compilerVersion: data.compiler_version || "unknown",
      optimizationUsed: data.optimization_enabled ?? false,
      abi: data.abi ? JSON.parse(typeof data.abi === "string" ? data.abi : JSON.stringify(data.abi)) : [],
      isVerified: data.is_verified ?? false,
      implementationAddress: data.implementations?.[0]?.address,
    };
  }
  async getTokenHolders(address, limit = 50) {
    try {
      const data = await this.fetchJson(`/v2/tokens/${address.toLowerCase()}/holders?limit=${limit}`);
      const totalSupply = data.next_page_params?.total_supply || "0";
      const holders = (data.items || []).map((h) => ({
        address: h.address?.hash || h.address || "",
        balance: h.value || "0",
        percentage: totalSupply !== "0" ? (Number(h.value) / Number(totalSupply)) * 100 : 0,
      }));
      return { holders, totalSupply };
    } catch {
      return { holders: [], totalSupply: "0" };
    }
  }
}

// ─── Vulnerability detectors ───────────────────────────────
const DETECTORS = [
  { id: "REENTRANCY", title: "Potential Reentrancy Vulnerability", severity: "Critical", cweId: "CWE-841", category: "reentrancy",
    description: "External call detected before state update. Classic reentrancy pattern — attacker can recursively call back into the function before state is finalized.",
    recommendation: "Use ReentrancyGuard from OpenZeppelin, or follow Checks-Effects-Interactions pattern: update all state BEFORE making external calls.",
    patterns: [/\.call\{value:/gi, /\.call\.value\(/gi, /\.transfer\(/gi, /\.send\(/gi],
    excludePatterns: [/nonReentrant/i, /ReentrancyGuard/i] },
  { id: "REENTRANCY_CROSS", title: "Cross-Function Reentrancy Risk", severity: "High", cweId: "CWE-841", category: "reentrancy",
    description: "Multiple functions share state variables and make external calls. Reentrancy through one function can corrupt state used by another.",
    recommendation: "Apply ReentrancyGuard to all functions that share mutable state and make external calls.",
    patterns: [/function\s+\w+.*\{[\s\S]*?\.call/gi] },
  { id: "INT_OVERFLOW_PRE08", title: "Integer Overflow/Underflow (Solidity < 0.8)", severity: "High", cweId: "CWE-190", category: "overflow",
    description: "Arithmetic operations without SafeMath on Solidity < 0.8 can silently overflow/underflow.",
    recommendation: "Upgrade to Solidity >= 0.8.0 (built-in overflow checks) or use SafeMath library for all arithmetic.",
    patterns: [/pragma\s+solidity\s*\^?0\.[0-7]\./gi] },
  { id: "UNCHECKED_ARITHMETIC", title: "Unchecked Arithmetic Block", severity: "Medium", cweId: "CWE-190", category: "overflow",
    description: "unchecked { } block disables overflow protection. If not carefully reviewed, this can lead to overflow/underflow.",
    recommendation: "Audit all unchecked blocks. Only use unchecked when you can mathematically prove no overflow is possible.",
    patterns: [/unchecked\s*\{/gi] },
  { id: "MISSING_ACCESS_CONTROL", title: "Potentially Missing Access Control", severity: "High", cweId: "CWE-284", category: "access",
    description: "State-modifying function (writes to storage) may lack proper access control modifiers.",
    recommendation: "Add onlyOwner, AccessControl, or role-based modifiers to sensitive functions.",
    patterns: [/function\s+\w+\s*\([^)]*\)\s*(external|public)\s+(?!view|pure|only[A-Z]|require\s*\(|modifier)/gi] },
  { id: "TX_ORIGIN_AUTH", title: "tx.origin Used for Authorization", severity: "High", cweId: "CWE-477", category: "tx",
    description: "tx.origin for authentication is vulnerable to phishing attacks via malicious intermediary contracts.",
    recommendation: "Use msg.sender instead of tx.origin for authentication. tx.origin should never be used for authorization decisions.",
    patterns: [/tx\.origin/gi] },
  { id: "LOW_LEVEL_CALL", title: "Low-Level Call Without Return Check", severity: "Medium", cweId: "CWE-252", category: "call",
    description: "Low-level .call() return value not checked. Failed calls will silently succeed.",
    recommendation: "Always check the return value: (bool success, ) = addr.call(...); require(success, 'Call failed');",
    patterns: [/\.call\(/gi, /\.call\{/gi],
    excludePatterns: [/require\s*\(/i, /bool\s+\w+\s*[=,]/i, /success/i] },
  { id: "DELEGATECALL", title: "delegatecall Usage — High Risk", severity: "High", cweId: "CWE-829", category: "call",
    description: "delegatecall executes code in the caller's context. If target is controllable, attacker can drain all funds and storage.",
    recommendation: "Only delegatecall to trusted, immutable contracts. Never use delegatecall with user-controllable addresses.",
    patterns: [/\.delegatecall\(/gi] },
  { id: "SELFDESTRUCT", title: "selfdestruct Usage", severity: "High", cweId: "CWE-672", category: "call",
    description: "selfdestruct destroys the contract and forces remaining ETH to a target address. Can break contract invariants and permanently lock funds.",
    recommendation: "Avoid selfdestruct unless absolutely necessary. If used, add strict access control and consider EIP-6049 deprecation.",
    patterns: [/selfdestruct\(/gi, /suicide\(/gi] },
  { id: "UNBOUNDED_LOOP", title: "Unbounded Loop — DoS Risk", severity: "Medium", cweId: "CWE-400", category: "dos",
    description: "Loop iterates over dynamic array/mapping with no bound. If array grows large, function may exceed block gas limit.",
    recommendation: "Add a maximum iteration limit, use pagination, or process items in batches.",
    patterns: [/for\s*\(\s*(uint|int|uint256|int256)\s+\w+\s*=\s*0\s*;\s*\w+\s*<\s*\w+\.length/gi] },
  { id: "DOS_ETHER", title: "Potential DoS via Forced Ether", severity: "Low", cweId: "CWE-400", category: "dos",
    description: "Contract can receive ETH via selfdestruct or coinbase, which may break balance-dependent logic.",
    recommendation: "Don't rely on address(this).balance for critical logic. Track deposits internally.",
    patterns: [/address\s*\(\s*this\s*\)\s*\.balance/gi] },
  { id: "TIMESTAMP_DEPENDENCE", title: "Block Timestamp Dependence", severity: "Low", cweId: "CWE-829", category: "tx",
    description: "block.timestamp can be manipulated by miners within ~15 seconds. Don't use for critical timing or randomness.",
    recommendation: "Avoid block.timestamp for random number generation or precise time-sensitive logic.",
    patterns: [/block\.timestamp/gi] },
  { id: "UNINITIALIZED_STORAGE", title: "Uninitialized Storage Pointer", severity: "High", cweId: "CWE-457", category: "logic",
    description: "Local struct/array variable pointing to storage without initialization can overwrite existing storage slots.",
    recommendation: "Always initialize storage references explicitly: MyStruct storage s = myStructs[index];",
    patterns: [/^\s*(struct\s+\w+|[A-Z]\w+)\s+(?!memory|calldata|storage)\w+\s*;/gm] },
  { id: "FLOATING_PRAGMA", title: "Floating Pragma Version", severity: "Info", category: "logic",
    description: "Floating pragma (^0.x.y) allows compilation with different compiler versions, which may introduce unexpected behavior.",
    recommendation: "Lock pragma to a specific version: pragma solidity 0.8.24;",
    patterns: [/pragma\s+solidity\s*\^/gi] },
  { id: "INLINE_ASSEMBLY", title: "Inline Assembly Usage", severity: "Info", cweId: "CWE-119", category: "gas",
    description: "Inline assembly bypasses Solidity safety checks. Manual review required for memory safety and correctness.",
    recommendation: "Document all assembly blocks. Ensure memory safety — use free memory pointer correctly.",
    patterns: [/assembly\s*\{/gi] },
  { id: "MISSING_RETURN_ERC20", title: "Missing Return Value in ERC20 Transfer", severity: "Medium", cweId: "CWE-252", category: "logic",
    description: "Some ERC20 tokens don't return a bool on transfer(). Calling these will silently fail.",
    recommendation: "Use SafeERC20.safeTransfer() from OpenZeppelin instead of direct transfer() calls.",
    patterns: [/\.transfer\s*\(/gi, /\.transferFrom\s*\(/gi],
    excludePatterns: [/SafeERC20/i, /safeTransfer/i] },
  { id: "APPROVE_RACE", title: "ERC20 Approve Race Condition", severity: "Medium", cweId: "CWE-362", category: "logic",
    description: "approve() is vulnerable to front-running. Attacker can spend old + new allowance in a sandwich attack.",
    recommendation: "Use increaseAllowance()/decreaseAllowance() or require approval to be 0 before setting a new value.",
    patterns: [/\.approve\s*\(/gi],
    excludePatterns: [/increaseAllowance/i, /safeIncreaseAllowance/i] },
];

export function analyzeVulnerabilities(sourceCode, contractName) {
  const findings = [];
  const lines = sourceCode.split("\n");
  for (const detector of DETECTORS) {
    for (const pattern of detector.patterns) {
      pattern.lastIndex = 0;
      let match;
      while ((match = pattern.exec(sourceCode)) !== null) {
        const beforeMatch = sourceCode.substring(0, match.index);
        const lineNum = beforeMatch.split("\n").length;
        const startLine = Math.max(0, lineNum - 2);
        const endLine = Math.min(lines.length, lineNum + 2);
        const snippet = lines.slice(startLine, endLine).map((l, i) => `${startLine + i + 1}| ${l}`).join("\n");
        if (detector.excludePatterns) {
          const ctxStart = Math.max(0, match.index - 200);
          const ctxEnd = Math.min(sourceCode.length, match.index + match[0].length + 200);
          const context = sourceCode.substring(ctxStart, ctxEnd);
          const isExcluded = detector.excludePatterns.some((ep) => { ep.lastIndex = 0; return ep.test(context); });
          if (isExcluded) continue;
        }
        const dedupeKey = `${detector.id}-${lineNum}`;
        if (findings.some((f) => `${f.id}-${f.location.line}` === dedupeKey)) continue;
        findings.push({
          id: detector.id, severity: detector.severity, title: detector.title,
          description: detector.description, location: { line: lineNum, snippet },
          recommendation: detector.recommendation, cweId: detector.cweId,
        });
      }
    }
  }
  const severityOrder = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  findings.sort((a, b) => (severityOrder[a.severity] ?? 5) - (severityOrder[b.severity] ?? 5));
  return findings;
}

export async function analyzeHolders(client, contractAddress) {
  const { holders } = await client.getTokenHolders(contractAddress, 50);
  if (holders.length === 0) {
    return { totalHolders: 0, topHolders: [], giniCoefficient: 0, whaleConcentration: 0, isCentralized: false, riskLevel: "Low" };
  }
  const top10 = holders.slice(0, 10);
  const whaleConcentration = top10.reduce((s, h) => s + h.percentage, 0);
  const giniCoefficient = calculateGini(holders.map((h) => h.percentage));
  const isCentralized = whaleConcentration > 50 || giniCoefficient > 0.8;
  let riskLevel;
  if (whaleConcentration > 80 || giniCoefficient > 0.95) riskLevel = "High";
  else if (whaleConcentration > 50 || giniCoefficient > 0.8) riskLevel = "Medium";
  else riskLevel = "Low";
  return {
    totalHolders: holders.length,
    topHolders: top10.map((h) => ({ address: h.address, balance: h.balance, percentage: h.percentage })),
    giniCoefficient: Math.round(giniCoefficient * 1000) / 1000,
    whaleConcentration: Math.round(whaleConcentration * 100) / 100,
    isCentralized, riskLevel,
  };
}

function calculateGini(values) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const mean = sorted.reduce((s, v) => s + v, 0) / n;
  if (mean === 0) return 0;
  let sumDiffs = 0;
  for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) sumDiffs += Math.abs(sorted[i] - sorted[j]);
  return sumDiffs / (2 * n * n * mean);
}

// ─── Report generator ──────────────────────────────────────
const SEVERITY_EMOJI = { Critical: "🔴", High: "🟠", Medium: "🟡", Low: "🔵", Info: "⚪" };
const RISK_EMOJI = { Critical: "🚨", High: "⚠️", Medium: "⚡", Low: "✅", Pass: "🟢" };

export function generateAuditReport(report) {
  const { summary, vulnerabilities, holderAnalysis } = report;
  const lines = [];
  lines.push(`# 🔒 Smart Contract Audit Report`);
  lines.push("");
  lines.push(`| Field | Value |`);
  lines.push(`|-------|-------|`);
  lines.push(`| **Contract** | \`${report.contractAddress}\` |`);
  lines.push(`| **Chain** | ${report.chain} |`);
  lines.push(`| **Name** | ${report.contractName} |`);
  lines.push(`| **Date** | ${report.auditDate} |`);
  lines.push(`| **Overall Risk** | ${RISK_EMOJI[summary.overallRisk]} **${summary.overallRisk}** |`);
  lines.push("");
  lines.push(`## 📊 Executive Summary`);
  lines.push("");
  lines.push(`Found **${summary.totalFindings}** issues across ${vulnerabilities.length} unique patterns:`);
  lines.push("");
  lines.push(`| Severity | Count |`);
  lines.push(`|----------|-------|`);
  if (summary.critical > 0) lines.push(`| 🔴 Critical | **${summary.critical}** |`);
  if (summary.high > 0) lines.push(`| 🟠 High | **${summary.high}** |`);
  if (summary.medium > 0) lines.push(`| 🟡 Medium | **${summary.medium}** |`);
  if (summary.low > 0) lines.push(`| 🔵 Low | **${summary.low}** |`);
  if (summary.info > 0) lines.push(`| ⚪ Info | **${summary.info}** |`);
  lines.push("");
  if (vulnerabilities.length > 0) {
    lines.push(`## 🔍 Findings`);
    lines.push("");
    for (let i = 0; i < vulnerabilities.length; i++) {
      const v = vulnerabilities[i];
      lines.push(`### ${i + 1}. ${SEVERITY_EMOJI[v.severity]} [${v.severity}] ${v.title}`);
      lines.push("");
      if (v.cweId) lines.push(`**CWE:** ${v.cweId}  `);
      lines.push(`**Description:** ${v.description}`);
      lines.push("");
      lines.push(`**Location:** Line ${v.location.line}`);
      lines.push("```solidity");
      lines.push(v.location.snippet);
      lines.push("```");
      lines.push("");
      lines.push(`**Recommendation:** ${v.recommendation}`);
      lines.push("");
      lines.push("---");
      lines.push("");
    }
  } else {
    lines.push(`## ✅ No Vulnerabilities Detected`);
    lines.push("");
    lines.push("The automated scan did not detect any known vulnerability patterns. This does NOT guarantee the contract is safe — manual review is still recommended.");
    lines.push("");
  }
  if (holderAnalysis && holderAnalysis.totalHolders > 0) {
    lines.push(`## 👥 Token Holder Analysis`);
    lines.push("");
    lines.push(`| Metric | Value |`);
    lines.push(`|--------|-------|`);
    lines.push(`| Total Holders (sampled) | ${holderAnalysis.totalHolders} |`);
    lines.push(`| Top 10 Concentration | ${holderAnalysis.whaleConcentration}% |`);
    lines.push(`| Gini Coefficient | ${holderAnalysis.giniCoefficient} |`);
    lines.push(`| Centralization Risk | ${holderAnalysis.isCentralized ? "⚠️ HIGH" : "✅ LOW"} |`);
    lines.push("");
    if (holderAnalysis.topHolders.length > 0) {
      lines.push(`### Top Holders`);
      lines.push("");
      lines.push(`| # | Address | Balance | % Supply |`);
      lines.push(`|---|---------|---------|----------|`);
      for (let i = 0; i < Math.min(10, holderAnalysis.topHolders.length); i++) {
        const h = holderAnalysis.topHolders[i];
        lines.push(`| ${i + 1} | \`${h.address.slice(0, 6)}...${h.address.slice(-4)}\` | ${formatBalance(h.balance)} | ${h.percentage.toFixed(2)}% |`);
      }
      lines.push("");
    }
    if (holderAnalysis.riskLevel === "High") {
      lines.push(`> ⚠️ **WARNING:** High token concentration detected. Top 10 holders control ${holderAnalysis.whaleConcentration}% of supply. This creates significant rug-pull and manipulation risk.`);
      lines.push("");
    }
  }
  if (report.recommendations.length > 0) {
    lines.push(`## 💡 Recommendations`);
    lines.push("");
    for (const rec of report.recommendations) lines.push(`- ${rec}`);
    lines.push("");
  }
  lines.push(`---`);
  lines.push("");
  lines.push(`> **Disclaimer:** This is an automated analysis using pattern matching. It is NOT a substitute for a professional manual audit. Always conduct thorough manual review before deploying contracts with real funds.`);
  lines.push("");
  lines.push(`*Generated by Smart Contract Auditor ASP (OKX.AI Genesis) — by [@carlysipahutar1](https://x.com/carlysipahutar1)*`);
  return lines.join("\n");
}

function formatBalance(balance) {
  const num = Number(balance);
  if (num === 0) return "0";
  if (num > 1e18) return `${(num / 1e18).toFixed(2)} tokens`;
  if (num > 1e6) return `${(num / 1e6).toFixed(2)}M`;
  if (num > 1e3) return `${(num / 1e3).toFixed(2)}K`;
  return num.toString();
}

// ─── Orchestrator (full audit) ─────────────────────────────
export async function auditContract({ address, chain, includeHolderAnalysis = true }) {
  const chainConfig = getChainConfig(chain);
  if (!chainConfig) {
    return { ok: false, error: `Unsupported chain: "${chain}". Supported: ${Object.keys(SUPPORTED_CHAINS).join(", ")}` };
  }
  const client = new BlockscoutClient(chainConfig);
  let source;
  try {
    source = await client.getContractSource(address);
  } catch (err) {
    return { ok: false, error: `Cannot fetch contract: ${err.message}` };
  }
  if (source.notFound) {
    return { ok: false, verified: false, error: `No verified smart contract found at ${address} on ${chainConfig.name}. It may be an EOA, unverified, or not indexed by this explorer.` };
  }
  if (!source.isVerified) {
    return { ok: false, verified: false, error: `Contract ${address} is NOT verified on ${chainConfig.name}. Source code unavailable.` };
  }
  const vulnerabilities = analyzeVulnerabilities(source.sourceCode, source.contractName);
  let holderAnalysis;
  const errors = [];
  if (includeHolderAnalysis) {
    try { holderAnalysis = await analyzeHolders(client, address); }
    catch (err) { errors.push(`Holder analysis failed: ${err.message}`); }
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const v of vulnerabilities) counts[v.severity.toLowerCase()]++;
  let overallRisk;
  if (counts.critical > 0) overallRisk = "Critical";
  else if (counts.high > 0) overallRisk = "High";
  else if (counts.medium > 0) overallRisk = "Medium";
  else if (counts.low > 0) overallRisk = "Low";
  else overallRisk = "Pass";
  if (holderAnalysis?.riskLevel === "High" && overallRisk === "Pass") overallRisk = "Medium";

  const recommendations = [];
  if (counts.critical > 0) recommendations.push("🚨 **CRITICAL issues found — DO NOT DEPLOY** without fixing all critical vulnerabilities.");
  if (counts.high > 0) recommendations.push("🟠 Fix all High severity issues before deployment.");
  if (holderAnalysis?.riskLevel === "High") recommendations.push("⚠️ High token concentration — significant rug-pull risk for holders.");
  if (!source.sourceCode.includes("ReentrancyGuard") && vulnerabilities.some((v) => v.id.startsWith("REENTRANCY"))) recommendations.push("Add OpenZeppelin ReentrancyGuard to all external-facing functions.");
  if (!source.sourceCode.includes("SafeERC20") && vulnerabilities.some((v) => v.id === "MISSING_RETURN_ERC20")) recommendations.push("Use SafeERC20 for all token transfers.");
  recommendations.push("Commission a professional manual audit before mainnet deployment with real funds.");

  const report = {
    contractAddress: address,
    chain: chainConfig.name,
    contractName: source.contractName,
    auditDate: new Date().toISOString().split("T")[0],
    summary: { totalFindings: vulnerabilities.length, ...counts, overallRisk },
    vulnerabilities,
    holderAnalysis: holderAnalysis?.totalHolders ? holderAnalysis : undefined,
    recommendations,
  };
  const markdown = generateAuditReport(report);
  return { ok: true, report, markdown, warnings: errors };
}

export const SERVICE_META = {
  name: "Smart Contract Auditor",
  tagline: "One-stop on-chain security audit ASP — fetch, scan, and rate any EVM contract.",
  author: "@carlysipahutar1",
  repo: "https://github.com/Carlys17/mcp-contract-auditor",
  supportedChains: Object.keys(SUPPORTED_CHAINS),
  endpoints: {
    audit: "POST /api/audit  { address, chain, include_holders? }",
    scan: "POST /api/scan   { source_code, contract_name? }",
    holders: "POST /api/holders { address, chain }",
    chains: "GET  /api/chains",
  },
};

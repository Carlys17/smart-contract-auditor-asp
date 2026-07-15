#!/usr/bin/env node
// Demo harness for the OKX.AI Genesis pitch video (<=90s walkthrough).
// Run: node demo.mjs  -> prints a copy-paste curl + sample output summary.
import { auditContract } from "./src/auditor.mjs";

const DEMO = {
  address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eb48", // USDC on Ethereum
  chain: "ethereum",
  includeHolderAnalysis: true,
};

async function main() {
  console.log("🔒 Smart Contract Auditor — live demo");
  console.log(`Auditing ${DEMO.address} on ${DEMO.chain}...\n`);
  const t = Date.now();
  const r = await auditContract(DEMO);
  if (!r.ok) { console.log("Error:", r.error); return; }
  const s = r.report.summary;
  console.log("✅ Audit complete in", Date.now() - t, "ms");
  console.log("Contract:", r.report.contractName);
  console.log("Overall risk:", s.overallRisk);
  console.log(`Findings -> Critical:${s.critical} High:${s.high} Medium:${s.medium} Low:${s.low} Info:${s.info}`);
  if (r.report.holderAnalysis?.totalHolders) {
    const h = r.report.holderAnalysis;
    console.log(`Holders: ${h.totalHolders} | Top10 concentration: ${h.whaleConcentration}% | Risk: ${h.riskLevel}`);
  }
  console.log("\nOne-liner for users:");
  console.log('  POST /api/audit { "address": "<contract>", "chain": "ethereum" }');
}

main();

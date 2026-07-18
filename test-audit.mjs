// End-to-end audit test against a real verified contract on Ethereum mainnet
// Using WETH (Wrapped Ether) on Ethereum — well-known, verified contract
import { auditContract } from "./src/auditor.mjs";

const result = await auditContract({
  address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
  chain: "ethereum",
  includeHolderAnalysis: false,
});

if (!result.ok) {
  console.log("Audit returned not-ok:", JSON.stringify(result, null, 2));
} else {
  console.log("OK:", result.report.summary);
}
// Vercel serverless handler — Smart Contract Auditor ASP
// Free A2MCP-style endpoint: returns result directly (no x402).
import { auditContract, analyzeVulnerabilities, analyzeHolders, getChainConfig, BlockscoutClient, SUPPORTED_CHAINS, SERVICE_META } from "../src/auditor.mjs";

export const config = { api: { bodyParser: { sizeLimit: "2mb" } } };

function json(status, body) {
  return { statusCode: status, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }, body: JSON.stringify(body) };
}

function readBody(req) {
  return new Promise((res) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => {
      try { res(data ? JSON.parse(data) : {}); } catch { res({}); }
    });
  });
}

export default async function handler(req, res) {
  const url = req.url.split("?")[0];
  const method = req.method.toUpperCase();

  // CORS preflight
  if (method === "OPTIONS") return res.status(204).end();

  try {
    if (url === "/api/chains" && method === "GET") {
      return res.status(200).json({ ok: true, chains: Object.entries(SUPPORTED_CHAINS).map(([k, c]) => ({ key: k, ...c })) });
    }

    if (url === "/api/audit" && method === "POST") {
      const b = await readBody(req);
      const address = (b.address || "").trim();
      const chain = (b.chain || "").trim();
      const includeHolders = b.include_holders !== false;
      if (!address || !/^0x[a-fA-F0-9]{40}$/.test(address)) return res.status(400).json({ ok: false, error: "Invalid or missing 'address' (expected 0x... 20 bytes)." });
      if (!chain) return res.status(400).json({ ok: false, error: "Missing 'chain' (e.g. ethereum, base, bsc)." });
      const result = await auditContract({ address, chain, includeHolderAnalysis: includeHolders });
      return res.status(result.ok ? 200 : (result.verified === false ? 422 : 400)).json(result);
    }

    if (url === "/api/scan" && method === "POST") {
      const b = await readBody(req);
      const source = b.source_code || b.source;
      if (!source || source.length < 10) return res.status(400).json({ ok: false, error: "Missing or too-short 'source_code'." });
      const findings = analyzeVulnerabilities(source, b.contract_name || "Unknown");
      return res.status(200).json({ ok: true, findings, count: findings.length });
    }

    if (url === "/api/holders" && method === "POST") {
      const b = await readBody(req);
      const address = (b.address || "").trim();
      const chain = (b.chain || "").trim();
      const cc = getChainConfig(chain);
      if (!cc) return res.status(400).json({ ok: false, error: `Unsupported chain: ${chain}` });
      if (!/^0x[a-fA-F0-9]{40}$/.test(address)) return res.status(400).json({ ok: false, error: "Invalid 'address'." });
      const client = new BlockscoutClient(cc);
      const holders = await analyzeHolders(client, address);
      return res.status(200).json({ ok: true, holderAnalysis: holders });
    }

    if (url === "/" && method === "GET") {
      return res.status(200).json({ ok: true, service: SERVICE_META, status: "live" });
    }

    return res.status(404).json({ ok: false, error: "Not found. Try /api/audit, /api/scan, /api/holders, /api/chains." });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
}

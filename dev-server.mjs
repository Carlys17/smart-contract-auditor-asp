import http from "http";
import handler from "./api/index.mjs";

// Vercel-style res shim for local testing
function makeRes(nativeRes) {
  let statusCode = 200;
  const headers = {};
  return {
    status(code) { statusCode = code; return this; },
    setHeader(k, v) { headers[k] = v; },
    json(body) {
      nativeRes.writeHead(statusCode, { "Content-Type": "application/json", ...headers });
      nativeRes.end(typeof body === "string" ? body : JSON.stringify(body));
      return this;
    },
    end() { nativeRes.writeHead(statusCode, headers); nativeRes.end(); },
  };
}

const server = http.createServer((req, res) => handler(req, makeRes(res)));
server.listen(8787, () => console.log("TEST SERVER on http://localhost:8787"));

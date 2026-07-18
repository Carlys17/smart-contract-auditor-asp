import { analyzeVulnerabilities } from "./src/auditor.mjs";

const test = [
  "pragma solidity ^0.7.0;",
  "contract Bad {",
  "  mapping(address=>uint) bal;",
  "  function withdraw() public {",
  "    msg.sender.call{value:1}('');",
  "    bal[msg.sender]=0;",
  "  }",
  "  function tip() public { tx.origin; }",
  "}",
].join("\n");

const f = analyzeVulnerabilities(test, "Bad");
console.log(JSON.stringify({ count: f.length, ids: f.map((x) => x.id) }, null, 2));
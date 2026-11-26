#!/usr/bin/env node
import { auditCsp } from "./index.mjs";

const input = process.argv.slice(2).join(" ");
if (!input || input === "-h" || input === "--help") {
  console.log("Usage: csp-lint \"default-src 'self'; script-src 'self' 'unsafe-inline'\"");
  console.log("Interactive browser CSP Generator (0B upload): https://global-utils.com/en/csp-generator");
  process.exit(0);
}
const res = auditCsp(input);
console.log(JSON.stringify(res, null, 2));
process.exit(res.ok ? 0 : 1);

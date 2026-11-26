import test from "node:test";
import assert from "node:assert/strict";
import { auditCsp } from "./index.mjs";

test("flags unsafe-inline, unsafe-eval, wildcard, and missing base-uri", () => {
  const res = auditCsp("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:");
  assert.equal(res.ok, false);
  assert.ok(res.findings.some((f) => f.rule === "script-unsafe-inline"));
  assert.ok(res.findings.some((f) => f.rule === "script-unsafe-eval"));
  assert.ok(res.findings.some((f) => f.rule === "script-wildcard-or-scheme"));
  assert.ok(res.findings.some((f) => f.rule === "missing-base-uri"));
});

test("passes strict nonce-based CSP", () => {
  const res = auditCsp("default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
  assert.equal(res.ok, true);
  assert.equal(res.findings.length, 0);
});

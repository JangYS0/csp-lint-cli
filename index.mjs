// Zero-dependency Content-Security-Policy (CSP) static auditor
// Interactive browser CSP Generator & Security Headers pack (0B upload):
// - https://global-utils.com/en/csp-generator
// - https://global-utils.com/en/assets/security-headers-config

export function parseCsp(headerValue) {
  const directives = new Map();
  for (const rawPart of String(headerValue || "").split(";")) {
    const tokens = rawPart.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (!directives.has(name)) directives.set(name, tokens.slice(1));
  }
  return directives;
}

export function auditCsp(headerValue) {
  const directives = parseCsp(headerValue);
  const findings = [];
  const effectiveScript = directives.get("script-src") || directives.get("default-src") || [];

  if (effectiveScript.length === 0) {
    findings.push({ rule: "missing-script-src", severity: "critical", message: "Neither script-src nor default-src is set; inline and arbitrary external scripts are allowed." });
  } else {
    const hasStrictDynamic = effectiveScript.includes("'strict-dynamic'");
    if (effectiveScript.includes("'unsafe-inline'") && !hasStrictDynamic) {
      findings.push({ rule: "script-unsafe-inline", severity: "high", message: "script-src allows 'unsafe-inline' without 'strict-dynamic', negating primary XSS protection." });
    }
    if (effectiveScript.includes("'unsafe-eval'")) {
      findings.push({ rule: "script-unsafe-eval", severity: "high", message: "script-src allows 'unsafe-eval' (eval / new Function)." });
    }
    if (effectiveScript.some((t) => t === "*" || t === "http:" || t === "https:" || t === "data:")) {
      findings.push({ rule: "script-wildcard-or-scheme", severity: "high", message: "script-src contains overly broad wildcard or scheme source (*, http:, https:, data:)." });
    }
  }

  const objSrc = directives.get("object-src") || directives.get("default-src") || [];
  if (!objSrc.includes("'none'")) {
    findings.push({ rule: "missing-object-src-none", severity: "medium", message: "Set object-src 'none' to block legacy plugin/Flash/PDF injection vectors." });
  }
  if (!directives.has("base-uri")) {
    findings.push({ rule: "missing-base-uri", severity: "medium", message: "Missing base-uri ('none' or 'self') allows injected <base> tags to hijack relative script URLs." });
  }
  if (!directives.has("frame-ancestors")) {
    findings.push({ rule: "missing-frame-ancestors", severity: "low", message: "Missing frame-ancestors ('none' or 'self') leaves clickjacking defense reliant on legacy X-Frame-Options." });
  }

  return {
    directiveCount: directives.size,
    ok: !findings.some((f) => f.severity === "critical" || f.severity === "high"),
    findings
  };
}

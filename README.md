# csp-lint-cli

[![CI](https://github.com/JangYS0/csp-lint-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/JangYS0/csp-lint-cli/actions/workflows/ci.yml) ![Node >=18](https://img.shields.io/badge/node-%3E%3D18-339933?style=flat-square) ![Zero Dependencies](https://img.shields.io/badge/dependencies-0-0f172a?style=flat-square) ![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

Zero-dependency Node.js (`>=18`) CLI and module that audits **Content-Security-Policy (CSP)** headers for common XSS bypasses before deploying to production.

## What It Flags

- `'unsafe-inline'` without `'strict-dynamic'` and `'unsafe-eval'` in `script-src`
- Broad wildcards or scheme sources (`*`, `http:`, `https:`, `data:`) in `script-src`
- Missing `object-src 'none'`, `base-uri`, and `frame-ancestors`

## Quick Start

```bash
node cli.mjs "default-src 'self'; script-src 'self' 'unsafe-inline'"
npm test
```

## Interactive Browser Tools (0B Upload)

- **CSP Header Generator:** https://global-utils.com/en/csp-generator
- **Production Security Headers Config Pack:** https://global-utils.com/en/assets/security-headers-config

## License

MIT

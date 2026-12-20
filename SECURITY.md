# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `alchesec` (such as secret leakage in reporter output, command injection, or parser crashes on untrusted code), please report it privately via GitHub Security Advisories or email `security@noru.tech`.

## Security Design Guarantees

- **Zero Secret Echo:** `alchesec` never prints raw secret values from `.alchemy/state/*.json` in terminal output, PR comments, SARIF, or JSON reports.
- **No Cloud Credentials Required:** Static and state scans run 100% locally offline without calling cloud provider APIs.
- **Syntax-Verified Autofixes:** Every `--fix` edit is re-parsed by `oxc-parser` before writing to disk.

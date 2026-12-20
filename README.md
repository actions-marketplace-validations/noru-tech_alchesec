# alchesec

**The open-source security scanner, blast-radius analyzer, Effect policy guardrail, and MCP server for [Alchemy](https://alchemy.run) TypeScript IaC stacks.**

> Traditional HCL/YAML scanners (`tfsec`, `trivy config`, `checkov`) cannot parse TypeScript Effect stacks, code-to-infra bindings, or `.alchemy/state/` snapshots. **alchesec** understands Alchemy v2 (Effect-TS) and Alchemy v1 natively — in under 200ms.

---

## Why `alchesec`?

- **Alchemy-Native Security Moat:**
  - **Code-to-Infra Privilege Audit (`ALC-IAM-001`):** Catches `ReadWriteBucketBinding` / broad bindings when your Worker or Lambda handler only invokes read operations — and auto-narrows to `ReadOnly`.
  - **Public-to-Data Attack Paths (`ALC-PATH-001`):** Traces unauthenticated Workers, Lambda Function URLs, and Cloud Functions wired directly to D1, R2, DynamoDB, or Firestore without auth/Access guards.
  - **Secrets & `.alchemy/state/` Hygiene (`ALC-SEC-*`, `ALC-STATE-*`):** Detects hardcoded literals, unredacted `process.env.*` secrets, untracked `.gitignore` for `.alchemy/`, and plaintext secrets leaking outside Alchemy's `{"@secret": ...}` ciphertext envelope.
  - **Blast-Radius & PR Diff Analysis (`alchesec diff` / `analyze-plan`):** Flags destructive deletes/replaces on stateful databases/buckets and PR privilege escalations.
- **46 Built-in Rules Across 4 Packs:**
  - **Alchemy Core (12 rules)** · **Cloudflare (12 rules)** · **AWS (12 rules)** · **GCP (10 rules)**
  - Every rule maps to **SOC 2 (TSC)**, **ISO/IEC 27001:2022 (Annex A)**, and **CWE**.
- **Safe AST Autofixing (`--fix`):** Byte-span edits via Rust-powered `oxc-parser`, syntax-verified before writing.
- **Effect Deploy-Time Guardrails (`@alchesec/policy`):** Block insecure stacks in TypeScript before `alchemy deploy` touches any cloud API.
- **Built-in MCP Server (`alchesec mcp`):** Let Claude Code, Cursor, Codex, and Antigravity harden `alchemy.run.ts` while writing code.
- **Zero Lock-In, 100% MIT:** Zero telemetry, zero credentials required for static/state scans, native **SARIF 2.1.0** for GitHub Code Scanning, and optional `--format noru` compliance evidence export.

---

## Quick Start

```bash
# Scan your Alchemy repository in <200ms
bunx alchesec

# Deep cross-file binding & privilege analysis + SOC 2 compliance breakdown
bunx alchesec scan . --deep --compliance

# Preview & apply safe auto-hardening fixes
bunx alchesec scan . --fix-dry-run
bunx alchesec scan . --fix

# Check blast-radius & privilege escalation against main
bunx alchesec diff --base origin/main

# Pipe `alchemy plan` output for destructive change detection
alchemy plan | bunx alchesec analyze-plan
```

---

## Comparison with Traditional IaC Scanners

| Capability | `alchesec` | `tfsec` / `trivy config` | `checkov` |
| :--- | :---: | :---: | :---: |
| Alchemy v2 (Effect-TS) & v1 TypeScript AST | **Yes** | No | No |
| Code-to-Infra Binding Privilege Audit (`ReadWrite` -> `ReadOnly`) | **Yes** | No | No |
| `.alchemy/state/*.json` Secret & Encryption Hygiene | **Yes** | No | No |
| Cloudflare + AWS + GCP + Alchemy Core Rules | **Yes (46 rules)** | HCL/TF only | HCL/CFN/K8s |
| Deploy-Time TypeScript / Effect Policy Guardrails | **Yes (`@alchesec/policy`)** | No | No |
| Built-in MCP Server for AI Coding Agents | **Yes (`alchesec mcp`)** | No | No |
| SARIF 2.1.0 + SOC 2 / ISO 27001 Control Mapping | **Yes** | Partial | Yes |

---

## GitHub Action (PR Comments + GitHub Code Scanning)

```yaml
name: Alchemy Security
on: [pull_request]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  alchesec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: noru-tech/alchesec/action@v1
        with:
          deep: true
          preset: soc2
          fail-on: high
          comment-pr: true
          upload-sarif: true
```

---

## MCP Server for AI Coding Agents

Prevent AI coding assistants from introducing public buckets, plaintext secrets, or over-privileged bindings:

```json
{
  "mcpServers": {
    "alchesec": {
      "command": "bunx",
      "args": ["alchesec", "mcp"]
    }
  }
}
```

Tools exposed: `scan_alchemy_project`, `analyze_alchemy_snippet`, `explain_rule`, `suggest_hardening_fix`, and `check_compliance_posture`.

---

## Deploy-Time Effect Policy Guardrails (`@alchesec/policy`)

```ts
import { Alchesec, definePolicy, presets } from "@alchesec/policy";

const requireOwnerTag = definePolicy({
  id: "ORG-TAG-001",
  severity: "high",
  title: "Production resources require an owner tag",
  check: (resource, ctx) =>
    ctx.stage === "prod" && !resource.properties.tags
      ? { message: `Resource "${resource.id}" is missing tags.owner` }
      : undefined,
});

Alchesec.guard(stackManifest, {
  presets: [presets.soc2],
  customPolicies: [requireOwnerTag],
  failOn: "high",
});
```

---

## Inline Suppressions (Auditor-Friendly)

Suppress an intentional exception with a mandatory audit rationale:

```ts
// alchesec-ignore CF-R2-001: Public marketing brand assets bucket
export const BrandAssets = Cloudflare.R2.Bucket("BrandAssets", {
  publicAccess: true,
});
```

---

## Contributing a Rule in 15 Minutes

```bash
bun install
bun run new-rule cloudflare CF-QUE-001 "Queue missing dead-letter queue"
bun test
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the full rule authoring guide.

---

## License & Stewardship

MIT License — see [LICENSE](./LICENSE).

Built and maintained by **[Noru](https://noru.tech)** — continuous compliance automation for modern engineering teams. Export `--format noru` to map your Alchemy security posture directly to SOC 2 & ISO 27001 evidence.

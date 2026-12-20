# Contributing to alchesec

Thank you for helping secure the Alchemy ecosystem!

## Local Setup

```bash
bun install
bun run typecheck
bun test
bun run bench
```

## Adding a New Security Rule

1. Scaffold rule docs:
   ```bash
   bun run new-rule <alchemy|cloudflare|aws|gcp> <RULE-ID> "<Short Title>"
   ```
2. Implement the rule using `defineRule(...)` in `packages/rules/src/packs/<provider>.ts`.
   - Include accurate `compliance` mappings (`soc2`, `iso27001`, `cwe`).
   - Add a safe byte-span autofix via `buildInsertPropertyFix` when the hardening change is deterministic.
   - Keep false positives near zero: prefer checking explicit unsafe settings or missing critical production protections.
3. Add tests in `packages/rules/test/` covering:
   - Vulnerable positive case(s)
   - Hardened negative case(s) (zero false positives)
   - Inline suppression (`// alchesec-ignore <ID>: reason`)
   - Autofix round-trip (if fixable)
4. Run `bun run typecheck && bun test && bun run bench` before opening a PR.

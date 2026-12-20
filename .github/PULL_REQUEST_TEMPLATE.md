## What

<!-- One or two sentences describing the change. -->

## Why

<!-- The problem, security rule, false positive, or issue it relates to. -->

## Checks

- [ ] `bun run typecheck && bun test && bun run docs:check && bun run bench`
- [ ] `bun run build && bun run build:playground`
- [ ] Rule or AST changes include both vulnerable (positive) and hardened (negative) fixtures
- [ ] Rule changes regenerated docs (`bun run docs:generate`) and updated `CHANGELOG.md`
- [ ] No real credentials, secrets, or private code in fixtures or examples

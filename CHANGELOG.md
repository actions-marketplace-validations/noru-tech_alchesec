# Changelog

All notable changes to `alchesec` are documented in this file.

## [0.1.4] - 2026-12-20

### Added
- Exported Effect-compatible deploy-time policy guardrails directly as `alchesec/policy` from the published `alchesec` package.
- Added root `action.yml` (`uses: noru-tech/alchesec@v1`) for GitHub Marketplace compatibility alongside `action/action.yml`.
- Added 1280×640 OpenGraph / Social Preview card (`docs/assets/social-card.png`) and OG/Twitter metadata on the browser playground.
- Aligned repository with `noru-tech` open-source standards: OpenSSF Scorecard workflow, SHA-pinned workflow actions, Dependabot, `KNOWN-LIMITATIONS.md`, `llms.txt`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`, issue/PR templates, and release checksums + CycloneDX SBOM + GitHub artifact attestations.

## [0.1.3] - 2026-12-20

### Changed
- Enabled tokenless npm OIDC Trusted Publishing with Sigstore provenance in `.github/workflows/release.yml`.

## [0.1.2] - 2026-12-20

### Fixed
- Used absolute raw GitHub URL for `docs/assets/demo.svg` and rewrote relative `README.md` links to absolute GitHub URLs during CLI bundling so images and links render cleanly on npmjs.com.

## [0.1.1] - 2026-12-20

### Added
- Support for curried Alchemy v2 class declarations (`class Api extends Cloudflare.Worker<Api>()(...)`).
- Expanded `RESOURCE_CATALOG` for `Cloudflare.DurableObject`, `Cloudflare.Queues.Queue`, `Cloudflare.Hyperdrive.Connection`, `Cloudflare.Website.*`, `AWS.RDS.Aurora`, `AWS.ECS.Task`, `AWS.Website.*`, and `GCP.BigQuery.*`.
- Real Alchemy v2 binding helpers (`D1.QueryDatabase`, `KV.ReadWriteNamespace`, `Firestore.ReadWriteDatabase`, `Queues.WriteQueue`, `PubSub.WriteTopic`).
- `forceDestroy: true` detection on stateful resources in `ALC-RES-001`.

### Fixed
- Recognized nested `compatibility: { date }` in `CF-WKR-002` and conditional dev-local/prod-remote `stateStore` callbacks in `ALC-STATE-003`.
- Coalesced multi-property safe AST autofixes targeting the same object literal.

## [0.1.0] - 2026-12-20

### Added
- Initial release with 46 security & compliance rules across Alchemy Core, Cloudflare, AWS, and GCP mapped to SOC 2, ISO/IEC 27001:2022, and CWE.
- Tier 1 `oxc-parser` AST extractor, Tier 2 `--deep` TypeScript Compiler API binding analyzer, `.alchemy/state/*.json` secret hygiene scanner, and blast-radius diff engine.
- Built-in stdio MCP server (`alchesec mcp`), SARIF 2.1.0 / Noru compliance evidence / Markdown PR reporters, and 100% client-side browser playground.

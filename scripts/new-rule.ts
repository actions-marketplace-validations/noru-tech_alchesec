#!/usr/bin/env bun
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const [provider, ruleId, ...titleParts] = process.argv.slice(2);
if (!provider || !ruleId) {
  console.error("Usage: bun run new-rule <alchemy|cloudflare|aws|gcp> <RULE-ID> [Title]");
  process.exit(1);
}

const title = titleParts.join(" ") || `Security check for ${ruleId}`;
const upperId = ruleId.toUpperCase();
const root = resolve(import.meta.dir, "..");
const docsDir = resolve(root, "docs/rules");
mkdirSync(docsDir, { recursive: true });

const docPath = resolve(docsDir, `${upperId.toLowerCase()}.md`);
writeFileSync(
  docPath,
  `# ${upperId}: ${title}

- **Provider:** \`${provider}\`
- **Severity:** \`high\`
- **Compliance:** SOC 2 \`CC6.1\` · ISO 27001 \`A.5.15\`

## Why This Matters

Explain the concrete attack scenario and blast radius in an Alchemy stack.

## Vulnerable Example

\`\`\`ts
// Add a minimal vulnerable Alchemy v2/v1 example here
\`\`\`

## Hardened Example

\`\`\`ts
// Add the secure Alchemy v2/v1 equivalent here
\`\`\`
`,
  "utf8",
);

console.log(`Scaffolded rule documentation at ${docPath}`);
console.log(
  `Next step: add the defineRule({ id: "${upperId}", ... }) entry in packages/rules/src/packs/${provider === "alchemy" ? "alchemy-core" : provider}.ts and add positive/negative tests in packages/rules/test/.`,
);

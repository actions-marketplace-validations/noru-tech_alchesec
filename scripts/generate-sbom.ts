#!/usr/bin/env bun
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const cliPkg = JSON.parse(
  readFileSync(resolve(root, "packages/cli/package.json"), "utf8"),
) as {
  name: string;
  version: string;
  license: string;
  dependencies?: Record<string, string>;
};

const outPath =
  process.argv[2] ?? resolve(root, `packages/cli/dist/${cliPkg.name}-${cliPkg.version}.cdx.json`);

const components = Object.entries(cliPkg.dependencies ?? {}).map(([name, range]) => {
  let version = range.replace(/^[\^~]/, "");
  try {
    const depPkg = JSON.parse(
      readFileSync(resolve(root, "node_modules", name, "package.json"), "utf8"),
    ) as { version?: string };
    if (depPkg.version) version = depPkg.version;
  } catch {
    // Fallback to declared range if isolated
  }
  return {
    type: "library",
    name,
    version,
    purl: `pkg:npm/${encodeURIComponent(name)}@${version}`,
  };
});

const sbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    component: {
      type: "application",
      name: cliPkg.name,
      version: cliPkg.version,
      licenses: [{ license: { id: cliPkg.license } }],
      purl: `pkg:npm/${cliPkg.name}@${cliPkg.version}`,
    },
  },
  components,
};

writeFileSync(outPath, `${JSON.stringify(sbom, null, 2)}\n`, "utf8");
console.log(`Generated CycloneDX 1.5 SBOM -> ${outPath}`);

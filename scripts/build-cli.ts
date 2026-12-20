#!/usr/bin/env bun
import { chmodSync, copyFileSync, mkdirSync, rmSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const cliDir = resolve(root, "packages/cli");
const outDir = resolve(cliDir, "dist");

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

const buildResult = await Bun.build({
  entrypoints: [
    resolve(cliDir, "src/bin.ts"),
    resolve(cliDir, "src/index.ts"),
  ],
  outdir: outDir,
  target: "node",
  format: "esm",
  splitting: true,
  sourcemap: "linked",
  minify: false,
  external: ["oxc-parser", "typescript"],
});

if (!buildResult.success) {
  for (const log of buildResult.logs) {
    console.error(log);
  }
  process.exit(1);
}

chmodSync(resolve(outDir, "bin.js"), 0o755);
copyFileSync(resolve(root, "README.md"), resolve(cliDir, "README.md"));
copyFileSync(resolve(root, "LICENSE"), resolve(cliDir, "LICENSE"));

console.log(
  `Built alchesec CLI bundle (${buildResult.outputs.length} artifact(s)) -> ${outDir}`,
);

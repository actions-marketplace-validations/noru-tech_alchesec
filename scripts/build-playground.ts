#!/usr/bin/env bun
import { copyFileSync, mkdirSync, rmSync, statSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const playgroundDir = resolve(root, "apps/playground");
const outDir = resolve(playgroundDir, "dist");

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

const buildResult = await Bun.build({
  entrypoints: [resolve(playgroundDir, "src/main.ts")],
  outdir: outDir,
  naming: "app.js",
  target: "browser",
  format: "esm",
  minify: true,
  sourcemap: "external",
});

if (!buildResult.success) {
  for (const log of buildResult.logs) {
    console.error(log);
  }
  process.exit(1);
}

copyFileSync(resolve(playgroundDir, "index.html"), resolve(outDir, "index.html"));
copyFileSync(resolve(playgroundDir, "src/styles.css"), resolve(outDir, "styles.css"));
copyFileSync(resolve(root, "docs/assets/social-card.png"), resolve(outDir, "social-card.png"));

const bundleSizeKb = (statSync(resolve(outDir, "app.js")).size / 1024).toFixed(1);
console.log(`Built alchesec browser playground -> ${outDir} (app.js: ${bundleSizeKb} kB)`);

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { CloudProvider, Severity } from "./ir.ts";

export type PresetName = "default" | "strict" | "soc2" | "iso27001";

export interface RuleOverride {
  enabled?: boolean;
  severity?: Severity;
  options?: Record<string, unknown>;
}

export interface IgnoreEntry {
  ruleId: string;
  resourceId?: string;
  file?: string;
  reason: string;
}

export interface AlchesecConfig {
  preset?: PresetName;
  providers?: CloudProvider[];
  stage?: string;
  failOn?: Severity;
  deep?: boolean;
  include?: string[];
  exclude?: string[];
  rules?: Record<string, RuleOverride>;
  ignore?: IgnoreEntry[];
}

export function defineConfig(config: AlchesecConfig): AlchesecConfig {
  return config;
}

export async function loadConfig(rootDir: string): Promise<AlchesecConfig> {
  const candidates = [
    "alchesec.config.ts",
    "alchesec.config.js",
    "alchesec.config.mjs",
    ".alchesecrc.json",
  ];

  for (const filename of candidates) {
    const fullPath = resolve(rootDir, filename);
    if (!existsSync(fullPath)) continue;

    if (filename.endsWith(".json")) {
      const text = readFileSync(fullPath, "utf8");
      return JSON.parse(text) as AlchesecConfig;
    }

    const mod = (await import(fullPath)) as { default?: AlchesecConfig };
    if (mod.default && typeof mod.default === "object") {
      return mod.default;
    }
  }

  return {};
}

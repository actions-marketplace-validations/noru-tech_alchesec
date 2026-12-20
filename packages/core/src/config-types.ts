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

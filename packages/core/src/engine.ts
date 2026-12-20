import { parseSync } from "oxc-parser";
import type { AlchesecConfig } from "./config-types.ts";
import {
  evaluateRulesWithParser,
  type ScanResult,
  type ScanSummary,
} from "./engine-core.ts";
import type { AlchemyGraph } from "./ir.ts";
import type { SecurityRule } from "./rule.ts";

export {
  evaluateRulesWithParser,
  type ScanResult,
  type ScanSummary,
} from "./engine-core.ts";

export function evaluateRules(
  graph: AlchemyGraph,
  rules: SecurityRule[],
  config: AlchesecConfig = {},
  startedAtMs: number = performance.now(),
): ScanResult {
  return evaluateRulesWithParser(
    graph,
    rules,
    (filePath, source) => parseSync(filePath, source),
    config,
    startedAtMs,
  );
}

import { parseSync } from "oxc-parser";
import {
  extractFileSuppressionsWithParser,
  findMatchingSuppression,
} from "./portable.ts";
import type { SuppressionRecord } from "./rule.ts";

export {
  extractFileSuppressionsWithParser,
  findMatchingSuppression,
} from "./portable.ts";

export function extractFileSuppressions(
  filePath: string,
  source: string,
): SuppressionRecord[] {
  return extractFileSuppressionsWithParser(
    filePath,
    source,
    (fp, src) => parseSync(fp, src),
  );
}

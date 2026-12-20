import { writeFileSync } from "node:fs";
import { parseSync } from "oxc-parser";
import {
  computeAutofixesInMemory,
  type AppliedFileFix,
  type AutofixResult,
} from "./portable.ts";
import type { Finding } from "./rule.ts";

export {
  computeAutofixesInMemory,
  type AppliedFileFix,
  type AutofixResult,
} from "./portable.ts";

export function applyAutofixes(
  findings: Finding[],
  fileContents: Record<string, string>,
  options: { dryRun?: boolean; includeUnsafe?: boolean } = {},
): AutofixResult {
  const result = computeAutofixesInMemory(
    findings,
    fileContents,
    (filePath, source) => parseSync(filePath, source),
    { includeUnsafe: options.includeUnsafe },
  );

  if (!options.dryRun) {
    for (const file of result.appliedFiles) {
      writeFileSync(file.filePath, file.after, "utf8");
    }
  }

  return result;
}

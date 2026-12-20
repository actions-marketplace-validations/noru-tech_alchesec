import { writeFileSync } from "node:fs";
import { parseSync } from "oxc-parser";
import type { Finding, TextEdit } from "./rule.ts";

export interface AppliedFileFix {
  filePath: string;
  appliedCount: number;
  before: string;
  after: string;
}

export interface AutofixResult {
  appliedFiles: AppliedFileFix[];
  totalFixesApplied: number;
  skippedUnsafe: number;
  skippedOverlapOrInvalid: number;
}

export function applyAutofixes(
  findings: Finding[],
  fileContents: Record<string, string>,
  options: { dryRun?: boolean; includeUnsafe?: boolean } = {},
): AutofixResult {
  const editsByFile = new Map<string, TextEdit[]>();
  let skippedUnsafe = 0;
  let skippedOverlapOrInvalid = 0;

  for (const finding of findings) {
    if (finding.suppressed || !finding.fix) continue;
    if (!finding.fix.safe && !options.includeUnsafe) {
      skippedUnsafe++;
      continue;
    }

    for (const edit of finding.fix.edits) {
      const list = editsByFile.get(edit.filePath) ?? [];
      list.push(edit);
      editsByFile.set(edit.filePath, list);
    }
  }

  const appliedFiles: AppliedFileFix[] = [];
  let totalFixesApplied = 0;

  for (const [filePath, edits] of editsByFile.entries()) {
    const before = fileContents[filePath];
    if (before === undefined) continue;

    // Sort descending by startOffset so earlier offsets stay valid
    const sorted = [...edits].sort((a, b) => b.startOffset - a.startOffset);
    let current = before;
    let lastStart = Number.POSITIVE_INFINITY;
    let appliedInFile = 0;

    for (const edit of sorted) {
      if (
        edit.startOffset < 0 ||
        edit.endOffset > before.length ||
        edit.endOffset > lastStart
      ) {
        skippedOverlapOrInvalid++;
        continue;
      }

      current =
        current.slice(0, edit.startOffset) +
        edit.replacement +
        current.slice(edit.endOffset);
      lastStart = edit.startOffset;
      appliedInFile++;
    }

    if (appliedInFile === 0) continue;

    // Validate TypeScript syntax via oxc-parser before committing TS edits
    if (/\.(ts|tsx|mts|js|mjs)$/.test(filePath)) {
      const check = parseSync(filePath, current);
      if (check.errors.length > 0) {
        skippedOverlapOrInvalid += appliedInFile;
        continue;
      }
    }

    if (!options.dryRun) {
      writeFileSync(filePath, current, "utf8");
    }

    appliedFiles.push({
      filePath,
      appliedCount: appliedInFile,
      before,
      after: current,
    });
    totalFixesApplied += appliedInFile;
  }

  return {
    appliedFiles,
    totalFixesApplied,
    skippedUnsafe,
    skippedOverlapOrInvalid,
  };
}

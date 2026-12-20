import { parseSync } from "oxc-parser";
import { offsetToLineColumn } from "./ir.ts";
import type { SuppressionRecord } from "./rule.ts";

const IGNORE_PATTERN =
  /alchesec-ignore(?:-next-line)?\s+([A-Z]{2,6}-[A-Z0-9]{2,8}-\d{3}|\*)(?:\s*:\s*(.*))?$/i;

export function extractFileSuppressions(
  filePath: string,
  source: string,
): SuppressionRecord[] {
  const parsed = parseSync(filePath, source);
  const records: SuppressionRecord[] = [];

  for (const comment of parsed.comments) {
    const text = comment.value.trim();
    const match = IGNORE_PATTERN.exec(text);
    if (!match) continue;

    const ruleId = (match[1] ?? "*").toUpperCase();
    const rawReason = (match[2] ?? "").trim();
    const { line } = offsetToLineColumn(source, comment.start);

    records.push({
      ruleId,
      reason: rawReason || "(no audit reason provided)",
      line,
      filePath,
      missingReason: rawReason.length === 0,
    });
  }

  return records;
}

export function findMatchingSuppression(
  suppressions: SuppressionRecord[],
  filePath: string,
  ruleId: string,
  targetLine: number,
): SuppressionRecord | undefined {
  return suppressions.find(
    (s) =>
      s.filePath === filePath &&
      (s.ruleId === "*" || s.ruleId === ruleId.toUpperCase()) &&
      (s.line === targetLine || s.line === targetLine - 1),
  );
}

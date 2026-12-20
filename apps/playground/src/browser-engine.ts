import { parse as babelParse } from "@babel/parser";
import { analyzeSnippetWithParser } from "@alchesec/analyzer-ast/browser";
import {
  computeAutofixesInMemory,
  evaluateRulesWithParser,
  type AutofixResult,
  type PresetName,
  type ScanResult,
  type SourceParserFn,
} from "@alchesec/core/browser";
import {
  formatJson,
  formatMarkdownPrComment,
  formatNoruEvidence,
  formatSarif,
} from "@alchesec/reporters";
import { ALL_RULES } from "@alchesec/rules";

export const browserParseTypeScript: SourceParserFn = (_filePath, source) => {
  try {
    const file = babelParse(source, {
      sourceType: "unambiguous",
      allowAwaitOutsideFunction: true,
      allowReturnOutsideFunction: true,
      errorRecovery: true,
      plugins: ["typescript", "jsx", "estree", "decorators-legacy"],
    });

    const comments = (file.comments ?? []).map((c) => ({
      value: c.value,
      start: c.start ?? 0,
      end: c.end ?? 0,
    }));

    return {
      program: file.program,
      comments,
      errors: file.errors ?? [],
    };
  } catch (err) {
    return {
      program: { type: "Program", body: [] },
      comments: [],
      errors: [err],
    };
  }
};

export interface BrowserScanOptions {
  stage: string;
  preset: PresetName;
}

export interface BrowserScanOutput {
  result: ScanResult;
  parseError?: string;
}

export function runBrowserScan(
  code: string,
  options: BrowserScanOptions,
): BrowserScanOutput {
  const started = performance.now();
  const parsed = browserParseTypeScript("alchemy.run.ts", code);
  const parseError =
    parsed.errors.length > 0
      ? String((parsed.errors[0] as { message?: string })?.message ?? parsed.errors[0])
      : undefined;

  const graph = analyzeSnippetWithParser(code, browserParseTypeScript, "alchemy.run.ts");
  const result = evaluateRulesWithParser(
    graph,
    ALL_RULES,
    browserParseTypeScript,
    {
      deep: true,
      stage: options.stage,
      preset: options.preset,
    },
    started,
  );

  return { result, parseError };
}

export function runBrowserAutofix(
  code: string,
  result: ScanResult,
): { code: string; fixResult: AutofixResult } {
  const fixResult = computeAutofixesInMemory(
    result.activeFindings,
    { "alchemy.run.ts": code },
    browserParseTypeScript,
    { includeUnsafe: false },
  );
  const patched = fixResult.appliedFiles[0]?.after ?? code;
  return { code: patched, fixResult };
}

export function renderExport(
  result: ScanResult,
  format: "sarif" | "noru" | "markdown" | "json",
): string {
  switch (format) {
    case "sarif":
      return formatSarif(result);
    case "noru":
      return formatNoruEvidence(result);
    case "markdown":
      return formatMarkdownPrComment(result);
    case "json":
      return formatJson(result);
  }
}

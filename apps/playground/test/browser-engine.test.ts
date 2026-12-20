import { describe, expect, test } from "bun:test";
import {
  renderExport,
  runBrowserAutofix,
  runBrowserScan,
} from "../src/browser-engine.ts";
import { PLAYGROUND_PRESETS } from "../src/presets.ts";

describe("Browser Playground Engine (@babel/parser + @alchesec/core/browser)", () => {
  test("scans Cloudflare v2 preset and detects ALC-SEC-001, ALC-IAM-001, ALC-PATH-001, CF-R2-001", () => {
    const cf = PLAYGROUND_PRESETS.find((p) => p.id === "cloudflare-v2")!;
    const { result, parseError } = runBrowserScan(cf.code, {
      stage: "prod",
      preset: "default",
    });

    expect(parseError).toBeUndefined();
    const ids = new Set(result.activeFindings.map((f) => f.ruleId));
    expect(ids.has("ALC-SEC-001")).toBe(true);
    expect(ids.has("ALC-IAM-001")).toBe(true);
    expect(ids.has("ALC-PATH-001")).toBe(true);
    expect(ids.has("CF-R2-001")).toBe(true);
    expect(ids.has("CF-ACC-001")).toBe(true);
  });

  test("auto-hardens safe findings in browser and improves security score", () => {
    const cf = PLAYGROUND_PRESETS.find((p) => p.id === "cloudflare-v2")!;
    const before = runBrowserScan(cf.code, { stage: "prod", preset: "default" }).result;
    const { code: patched, fixResult } = runBrowserAutofix(cf.code, before);

    expect(fixResult.totalFixesApplied).toBeGreaterThanOrEqual(5);
    const after = runBrowserScan(patched, { stage: "prod", preset: "default" });
    expect(after.parseError).toBeUndefined();
    expect(after.result.activeFindings.length).toBeLessThan(before.activeFindings.length);
    // ALC-IAM-001 ReadWriteBucketBinding -> ReadOnlyBucketBinding should be fixed!
    expect(after.result.activeFindings.some((f) => f.ruleId === "ALC-IAM-001")).toBe(false);
  });

  test("hardened preset scores 100/100 with zero active findings", () => {
    const hardened = PLAYGROUND_PRESETS.find((p) => p.id === "hardened")!;
    const { result, parseError } = runBrowserScan(hardened.code, {
      stage: "prod",
      preset: "default",
    });

    expect(parseError).toBeUndefined();
    expect(result.activeFindings).toEqual([]);
    expect(result.summary.securityScore).toBe(100);
    expect(result.summary.compliance.soc2.scorePercent).toBe(100);
    expect(result.summary.compliance.iso27001.scorePercent).toBe(100);
  });

  test("renders SARIF 2.1.0, Noru evidence, Markdown, and JSON in browser", () => {
    const awsGcp = PLAYGROUND_PRESETS.find((p) => p.id === "aws-gcp-v2")!;
    const { result } = runBrowserScan(awsGcp.code, { stage: "prod", preset: "default" });

    expect(JSON.parse(renderExport(result, "sarif")).version).toBe("2.1.0");
    expect(JSON.parse(renderExport(result, "noru")).evidenceType).toBe("iac_security_scan");
    expect(renderExport(result, "markdown")).toContain("<!-- alchesec-pr-comment -->");
    expect(JSON.parse(renderExport(result, "json")).tool).toBe("alchesec");
  });
});

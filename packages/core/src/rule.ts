import type {
  AlchemyGraph,
  CloudProvider,
  Severity,
  SourceSpan,
} from "./ir.ts";

export interface ComplianceMapping {
  soc2?: string[];
  iso27001?: string[];
  cwe?: string[];
  cis?: string[];
}

export interface TextEdit {
  filePath: string;
  startOffset: number;
  endOffset: number;
  replacement: string;
}

export interface FindingFix {
  description: string;
  safe: boolean;
  edits: TextEdit[];
}

export interface SuppressionRecord {
  ruleId: string;
  reason: string;
  line: number;
  filePath: string;
  missingReason?: boolean;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  provider: CloudProvider;
  resourceId?: string;
  message: string;
  remediation: string;
  docsUrl: string;
  compliance: ComplianceMapping;
  span?: SourceSpan;
  fix?: FindingFix;
  suppressed?: SuppressionRecord;
}

export interface RuleRuntimeConfig {
  stage?: string;
  options?: Record<string, unknown>;
}

export interface SecurityRule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  provider: CloudProvider;
  compliance: ComplianceMapping;
  requiresDeep?: boolean;
  vulnerableExample?: string;
  hardenedExample?: string;
  evaluate(graph: AlchemyGraph, config: RuleRuntimeConfig): Finding[];
}

export function defineRule(rule: SecurityRule): SecurityRule {
  return rule;
}

export function ruleDocsUrl(ruleId: string): string {
  return `https://github.com/noru-tech/alchesec/blob/main/docs/rules/${ruleId.toLowerCase()}.md`;
}

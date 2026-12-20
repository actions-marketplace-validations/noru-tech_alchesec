import {
  defineRule,
  ruleDocsUrl,
  type Finding,
  type SecurityRule,
} from "@alchesec/core/rule";
import {
  buildInsertPropertyFix,
  getBoolProp,
  getStringProp,
  isProdContext,
} from "../helpers.ts";

export const GCP_RULES: SecurityRule[] = [
  defineRule({
    id: "GCP-IAM-001",
    title: "GCP IAM binding grants public access (allUsers / allAuthenticatedUsers)",
    description:
      "Granting IAM roles to allUsers or allAuthenticatedUsers exposes GCP resources to anyone on the internet.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:binding") continue;
        const memberRaw =
          res.properties.member?.raw ?? res.properties.members?.raw ?? "";
        if (!/\ballUsers\b|\ballAuthenticatedUsers\b/.test(memberRaw)) continue;

        findings.push({
          ruleId: "GCP-IAM-001",
          title: "GCP IAM binding grants public access (allUsers / allAuthenticatedUsers)",
          severity: "critical",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP IAM binding "${res.id}" grants permissions to \`allUsers\` or \`allAuthenticatedUsers\`.`,
          remediation: "Replace public IAM principals with specific service accounts, Google Groups, or Workload Identity pools.",
          docsUrl: ruleDocsUrl("GCP-IAM-001"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-IAM-002",
    title: "GCP IAM binding assigns primitive role (roles/owner or roles/editor)",
    description:
      "Primitive roles grant thousands of permissions across all GCP services and violate least privilege.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:binding") continue;
        const role = getStringProp(res.properties, "role") ?? "";
        if (role !== "roles/owner" && role !== "roles/editor") continue;

        findings.push({
          ruleId: "GCP-IAM-002",
          title: "GCP IAM binding assigns primitive role (roles/owner or roles/editor)",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP IAM binding "${res.id}" assigns primitive role "${role}".`,
          remediation: "Use predefined least-privilege roles (e.g., `roles/storage.objectViewer`, `roles/datastore.user`) or custom IAM roles.",
          docsUrl: ruleDocsUrl("GCP-IAM-002"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: res.properties.role?.span ?? res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-GCS-001",
    title: "GCP Cloud Storage Bucket missing Uniform Bucket-Level Access or Public Access Prevention",
    description:
      "Cloud Storage buckets should enforce uniformBucketLevelAccess and publicAccessPrevention to prevent legacy ACL leaks.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:gcs:bucket") continue;
        const ubla = getBoolProp(res.properties, "uniformBucketLevelAccess");
        const pap = getStringProp(res.properties, "publicAccessPrevention")?.toLowerCase();
        if (ubla === true && pap === "enforced") continue;

        findings.push({
          ruleId: "GCP-GCS-001",
          title: "GCP Cloud Storage Bucket missing Uniform Bucket-Level Access or Public Access Prevention",
          severity: "critical",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Storage Bucket "${res.id}" does not enable both \`uniformBucketLevelAccess: true\` and \`publicAccessPrevention: "enforced"\`.`,
          remediation: 'Add `uniformBucketLevelAccess: true, publicAccessPrevention: "enforced"`.',
          docsUrl: ruleDocsUrl("GCP-GCS-001"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
          span: res.source,
          fix: buildInsertPropertyFix(
            res,
            graph,
            'Enforce uniformBucketLevelAccess and publicAccessPrevention',
            'uniformBucketLevelAccess: true, publicAccessPrevention: "enforced"',
            true,
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-GCS-002",
    title: "Production GCP Cloud Storage Bucket missing object versioning",
    description:
      "Production buckets should enable object versioning or a retention policy to guard against accidental overwrite or deletion.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["A1.2", "CC6.1"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:gcs:bucket") continue;
        if (!isProdContext(res, graph, config)) continue;
        const versioning =
          getBoolProp(res.properties, "versioning") === true ||
          Boolean(res.properties.retentionPolicy);
        if (versioning) continue;

        findings.push({
          ruleId: "GCP-GCS-002",
          title: "Production GCP Cloud Storage Bucket missing object versioning",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Storage Bucket "${res.id}" does not enable object versioning or a retention policy.`,
          remediation: "Set `versioning: true` (or configure `retentionPolicy`) on production buckets.",
          docsUrl: ruleDocsUrl("GCP-GCS-002"),
          compliance: { soc2: ["A1.2", "CC6.1"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
          span: res.source,
          fix: buildInsertPropertyFix(res, graph, "Enable versioning: true", "versioning: true", true),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-FN-001",
    title: "GCP Cloud Function / Cloud Run allows unauthenticated invocation",
    description:
      "Exposing Cloud Functions or Cloud Run services with allowUnauthenticated: true bypasses GCP IAM invocation controls.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:function" && res.resourceType !== "gcp:cloudrun:service") {
          continue;
        }
        const allowUnauth = getBoolProp(res.properties, "allowUnauthenticated", "public");
        if (allowUnauth !== true) continue;
        if (res.handlerSignals?.hasAuthGuard) continue;

        findings.push({
          ruleId: "GCP-FN-001",
          title: "GCP Cloud Function / Cloud Run allows unauthenticated invocation",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP compute resource "${res.id}" enables \`allowUnauthenticated: true\` with no detected application auth guard.`,
          remediation: "Set `allowUnauthenticated: false` and invoke via IAM/OIDC, or add explicit auth middleware and document with `// alchesec-ignore GCP-FN-001: <reason>`.",
          docsUrl: ruleDocsUrl("GCP-FN-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-FN-002",
    title: "GCP Cloud Function / Cloud Run uses default Compute Engine service account",
    description:
      "Default Compute Engine service accounts carry broad Editor privileges; every service should run under a dedicated least-privilege service account.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:function" && res.resourceType !== "gcp:cloudrun:service") {
          continue;
        }
        const sa = getStringProp(res.properties, "serviceAccount", "serviceAccountEmail");
        const isMissingOrDefault = !sa || /developer\.gserviceaccount\.com$/i.test(sa);
        if (!isMissingOrDefault) continue;

        findings.push({
          ruleId: "GCP-FN-002",
          title: "GCP Cloud Function / Cloud Run uses default Compute Engine service account",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP service "${res.id}" does not bind a dedicated least-privilege service account.`,
          remediation: "Create a dedicated service account with minimal IAM roles and pass it via `serviceAccountEmail`.",
          docsUrl: ruleDocsUrl("GCP-FN-002"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-FS-001",
    title: "GCP Firestore Database missing Point-in-Time Recovery or delete protection",
    description:
      "Production Firestore databases should enable PITR and delete protection to prevent irreversible data loss.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:firestore:database") continue;
        if (!isProdContext(res, graph, config)) continue;
        const pitr = getBoolProp(res.properties, "pointInTimeRecovery", "pitr");
        const delProt = getBoolProp(res.properties, "deleteProtection", "deletionProtection");
        if (pitr === true && delProt === true) continue;

        findings.push({
          ruleId: "GCP-FS-001",
          title: "GCP Firestore Database missing Point-in-Time Recovery or delete protection",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Firestore Database "${res.id}" is missing \`pointInTimeRecovery: true\` and/or \`deleteProtection: true\`.`,
          remediation: "Set `pointInTimeRecovery: true, deleteProtection: true` on production Firestore databases.",
          docsUrl: ruleDocsUrl("GCP-FS-001"),
          compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
          span: res.source,
          fix: buildInsertPropertyFix(
            res,
            graph,
            "Enable PITR and deleteProtection",
            "pointInTimeRecovery: true, deleteProtection: true",
            true,
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-SQL-001",
    title: "GCP Cloud SQL allows 0.0.0.0/0, disables SSL, or lacks backups",
    description:
      "Cloud SQL instances must restrict authorized networks, require SSL/TLS connections, and enable automated backups.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.6", "CC6.7", "A1.2"], iso27001: ["A.8.20", "A.8.24"], cwe: ["CWE-319"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:sql:instance") continue;
        const rawAll = JSON.stringify(res.properties);
        const issues: string[] = [];
        if (/0\.0\.0\.0\/0/.test(rawAll)) {
          issues.push("authorizedNetworks includes 0.0.0.0/0");
        }
        if (getBoolProp(res.properties, "requireSsl") !== true && !/"requireSsl":\{"kind":"literal","value":true/.test(rawAll)) {
          issues.push("requireSsl is not enabled");
        }
        if (getBoolProp(res.properties, "backupsEnabled", "automatedBackups") === false) {
          issues.push("automated backups disabled");
        }
        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-SQL-001",
          title: "GCP Cloud SQL allows 0.0.0.0/0, disables SSL, or lacks backups",
          severity: "critical",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud SQL instance "${res.id}" has hardening gaps: ${issues.join("; ")}.`,
          remediation: "Use Private IP / Cloud SQL Auth Proxy, remove `0.0.0.0/0`, set `requireSsl: true`, and enable automated backups.",
          docsUrl: ruleDocsUrl("GCP-SQL-001"),
          compliance: { soc2: ["CC6.6", "CC6.7", "A1.2"], iso27001: ["A.8.20", "A.8.24"], cwe: ["CWE-319"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-PS-001",
    title: "GCP Pub/Sub Subscription missing dead-letter policy",
    description:
      "Pub/Sub subscriptions without a dead-letter topic risk silent message loss or infinite retry loops.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["A1.2"], iso27001: ["A.8.15"], cwe: ["CWE-755"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:pubsub:subscription") continue;
        if (res.properties.deadLetterPolicy || res.properties.deadLetterTopic) continue;

        findings.push({
          ruleId: "GCP-PS-001",
          title: "GCP Pub/Sub Subscription missing dead-letter policy",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Pub/Sub subscription "${res.id}" does not configure a \`deadLetterPolicy\`.`,
          remediation: "Attach a `deadLetterPolicy` with a bounded `maxDeliveryAttempts` and dead-letter topic.",
          docsUrl: ruleDocsUrl("GCP-PS-001"),
          compliance: { soc2: ["A1.2"], iso27001: ["A.8.15"], cwe: ["CWE-755"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-LOG-001",
    title: "Production GCP Project missing Data Access Audit Logs",
    description:
      "Production GCP projects should explicitly enable Data Access audit logs for compliance traceability.",
    severity: "low",
    provider: "gcp",
    compliance: { soc2: ["CC7.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:project") continue;
        if (!isProdContext(res, graph, config)) continue;
        const hasAudit =
          getBoolProp(res.properties, "auditLogs", "dataAccessAuditLogs") === true ||
          Boolean(res.properties.auditConfig);
        if (hasAudit) continue;

        findings.push({
          ruleId: "GCP-LOG-001",
          title: "Production GCP Project missing Data Access Audit Logs",
          severity: "low",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP project "${res.id}" does not declare Data Access audit logging configuration.`,
          remediation: "Enable `auditConfig` / `dataAccessAuditLogs: true` for Admin Read, Data Read, and Data Write events.",
          docsUrl: ruleDocsUrl("GCP-LOG-001"),
          compliance: { soc2: ["CC7.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),
];

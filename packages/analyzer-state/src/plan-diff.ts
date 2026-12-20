import type {
  AlchemyGraph,
  PlanDiffSummary,
  PlanResourceChange,
  PrivilegeEscalationChange,
  PrivilegeLevel,
} from "@alchesec/core";

const PRIVILEGE_RANK: Record<PrivilegeLevel, number> = {
  unknown: 0,
  invoke: 1,
  read: 1,
  write: 2,
  "read-write": 3,
  admin: 4,
};

function computeBlastRadius(
  changes: PlanResourceChange[],
  escalations: PrivilegeEscalationChange[],
  newlyPublic: string[],
): PlanDiffSummary["blastRadius"] {
  const destructiveStateful = changes.some(
    (c) => c.isStateful && (c.action === "delete" || c.action === "replace"),
  );
  if (destructiveStateful) return "critical";
  if (escalations.length > 0 || newlyPublic.length > 0) return "high";
  if (changes.some((c) => c.action === "delete" || c.action === "replace")) return "medium";
  return "low";
}

/**
 * Compares desired AST resources against existing `.alchemy/state/*.json` snapshot
 * to surface destructive deletions of stateful resources without needing cloud credentials.
 */
export function computeStateVsAstDiff(graph: AlchemyGraph): PlanDiffSummary {
  const desiredIds = new Set(graph.resources.map((r) => r.id));
  const stateById = new Map(graph.stateContext.stateResources.map((s) => [s.id, s]));

  const changes: PlanResourceChange[] = [];

  for (const res of graph.resources) {
    if (!stateById.has(res.id)) {
      changes.push({
        resourceId: res.id,
        resourceType: res.resourceType,
        provider: res.provider,
        action: "create",
        isStateful: res.isStateful,
      });
    } else {
      changes.push({
        resourceId: res.id,
        resourceType: res.resourceType,
        provider: res.provider,
        action: "update",
        isStateful: res.isStateful,
      });
    }
  }

  for (const stateRes of graph.stateContext.stateResources) {
    if (!desiredIds.has(stateRes.id)) {
      changes.push({
        resourceId: stateRes.id,
        resourceType: stateRes.resourceType,
        provider: stateRes.provider,
        action: "delete",
        isStateful: stateRes.isStateful,
        details: `Present in ${stateRes.stateFile} but removed from Alchemy source`,
      });
    }
  }

  const newlyPublicResources = graph.resources
    .filter((r) => r.isPublicEntrypoint && !stateById.has(r.id))
    .map((r) => r.id);

  return {
    source: "state-vs-ast",
    changes,
    privilegeEscalations: [],
    newlyPublicResources,
    blastRadius: computeBlastRadius(changes, [], newlyPublicResources),
  };
}

/**
 * Compares a base AlchemyGraph (e.g. from origin/main) against a head AlchemyGraph
 * to flag destructive removals, binding privilege escalations, and newly public endpoints.
 */
export function compareGraphs(
  baseGraph: AlchemyGraph,
  headGraph: AlchemyGraph,
): PlanDiffSummary {
  const baseById = new Map(baseGraph.resources.map((r) => [r.id, r]));
  const headById = new Map(headGraph.resources.map((r) => [r.id, r]));
  const changes: PlanResourceChange[] = [];

  for (const headRes of headGraph.resources) {
    const prev = baseById.get(headRes.id);
    if (!prev) {
      changes.push({
        resourceId: headRes.id,
        resourceType: headRes.resourceType,
        provider: headRes.provider,
        action: "create",
        isStateful: headRes.isStateful,
      });
    } else if (prev.resourceType !== headRes.resourceType) {
      changes.push({
        resourceId: headRes.id,
        resourceType: headRes.resourceType,
        provider: headRes.provider,
        action: "replace",
        isStateful: headRes.isStateful || prev.isStateful,
        details: `Resource type changed from ${prev.resourceType} to ${headRes.resourceType}`,
      });
    }
  }

  for (const baseRes of baseGraph.resources) {
    if (!headById.has(baseRes.id)) {
      changes.push({
        resourceId: baseRes.id,
        resourceType: baseRes.resourceType,
        provider: baseRes.provider,
        action: "delete",
        isStateful: baseRes.isStateful,
        details: "Resource removed compared to base revision",
      });
    }
  }

  // Binding privilege escalations
  const baseBindingMap = new Map(
    baseGraph.bindings.map((b) => [`${b.fromResourceId}->${b.toResourceId}`, b]),
  );
  const privilegeEscalations: PrivilegeEscalationChange[] = [];

  for (const headBinding of headGraph.bindings) {
    const key = `${headBinding.fromResourceId}->${headBinding.toResourceId}`;
    const prev = baseBindingMap.get(key);
    if (!prev) {
      if (PRIVILEGE_RANK[headBinding.grantedPrivilege] >= PRIVILEGE_RANK.write) {
        privilegeEscalations.push({
          fromResourceId: headBinding.fromResourceId,
          toResourceId: headBinding.toResourceId,
          newPrivilege: headBinding.grantedPrivilege,
          reason: `New ${headBinding.grantedPrivilege} binding added to ${headBinding.toResourceId}`,
        });
      }
    } else if (
      PRIVILEGE_RANK[headBinding.grantedPrivilege] > PRIVILEGE_RANK[prev.grantedPrivilege]
    ) {
      privilegeEscalations.push({
        fromResourceId: headBinding.fromResourceId,
        toResourceId: headBinding.toResourceId,
        previousPrivilege: prev.grantedPrivilege,
        newPrivilege: headBinding.grantedPrivilege,
        reason: `Privilege escalated from ${prev.grantedPrivilege} to ${headBinding.grantedPrivilege}`,
      });
    }
  }

  const newlyPublicResources = headGraph.resources
    .filter((r) => {
      const prev = baseById.get(r.id);
      const isPublicNow =
        r.isPublicEntrypoint ||
        r.properties.publicAccess?.value === true ||
        r.properties.authType?.value === "NONE";
      const wasPublicBefore =
        prev &&
        (prev.isPublicEntrypoint ||
          prev.properties.publicAccess?.value === true ||
          prev.properties.authType?.value === "NONE");
      return isPublicNow && !wasPublicBefore;
    })
    .map((r) => r.id);

  return {
    source: "git-diff",
    changes,
    privilegeEscalations,
    newlyPublicResources,
    blastRadius: computeBlastRadius(changes, privilegeEscalations, newlyPublicResources),
  };
}

/**
 * Parses `alchemy plan` stdout lines (e.g. "+ create ...", "- delete ...", "~ replace ...")
 * into a structured PlanDiffSummary.
 */
export function parseAlchemyPlanOutput(stdout: string): PlanDiffSummary {
  const changes: PlanResourceChange[] = [];
  const lineRegex =
    /^\s*(?:([+\-~!])|\[(create|update|replace|delete|destroy)\])\s*(create|update|replace|delete|destroy)?\s+([A-Za-z0-9_.:/-]+)(?:\s+\(([^)]+)\))?/i;

  for (const rawLine of stdout.split(/\r?\n/)) {
    const match = lineRegex.exec(rawLine.trim());
    if (!match) continue;

    const symbol = match[1];
    const word = (match[2] ?? match[3] ?? "").toLowerCase();
    let action: PlanResourceChange["action"] = "update";
    if (symbol === "+" || word === "create") action = "create";
    else if (symbol === "-" || word === "delete" || word === "destroy") action = "delete";
    else if (symbol === "!" || word === "replace") action = "replace";
    else if (symbol === "~" || word === "update") action = "update";

    const resourceId = match[4] ?? "unknown";
    const resourceType = match[5] ?? resourceId;
    const isStateful =
      /(bucket|database|d1|r2|s3|dynamo|rds|firestore|sql|storage|table|queue)/i.test(
        `${resourceId} ${resourceType}`,
      );
    const provider = /cloudflare|r2|d1|worker|kv/i.test(resourceType)
      ? "cloudflare"
      : /aws|s3|lambda|dynamo|rds|iam|vpc/i.test(resourceType)
        ? "aws"
        : /gcp|gcs|firestore|cloudrun|pubsub/i.test(resourceType)
          ? "gcp"
          : "alchemy";

    changes.push({
      resourceId,
      resourceType,
      provider,
      action,
      isStateful,
      details: rawLine.trim(),
    });
  }

  return {
    source: "alchemy-plan",
    changes,
    privilegeEscalations: [],
    newlyPublicResources: [],
    blastRadius: computeBlastRadius(changes, [], []),
  };
}

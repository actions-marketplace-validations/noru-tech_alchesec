import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import type {
  AlchemyGraph,
  CloudProvider,
  UnencryptedStateSecret,
} from "@alchesec/core";

const SENSITIVE_KEY_PATTERN =
  /(secret|password|passwd|token|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?token|connection[_-]?string|database[_-]?url|db[_-]?url|webhook[_-]?secret|jwt|signing[_-]?key)/i;

const SECRET_VALUE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "Private key PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { label: "GitHub token", regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b/ },
  { label: "Stripe secret key", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { label: "Postgres/DB URL with credentials", regex: /\bpostgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@/i },
  { label: "OpenAI / Anthropic API key", regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b/ },
];

function maskValue(raw: string): string {
  if (raw.length <= 6) return "***";
  return `${raw.slice(0, 2)}${"*".repeat(Math.min(12, raw.length - 4))}${raw.slice(-2)}`;
}

function isEncryptedEnvelope(obj: Record<string, unknown>): boolean {
  return (
    "@secret" in obj ||
    "__alchemy_secret__" in obj ||
    ("ciphertext" in obj && "iv" in obj) ||
    ("encrypted" in obj && obj.encrypted === true)
  );
}

function inferProviderFromStateType(typeStr: string): {
  provider: CloudProvider;
  isStateful: boolean;
} {
  const t = typeStr.toLowerCase();
  const isStateful =
    /(bucket|database|d1|r2|kv|s3|dynamodb|rds|firestore|sql|storage|queue|pubsub|table)/i.test(
      t,
    );
  if (t.includes("cloudflare") || t.includes("r2") || t.includes("d1") || t.includes("worker")) {
    return { provider: "cloudflare", isStateful };
  }
  if (t.includes("aws") || t.includes("s3") || t.includes("lambda") || t.includes("dynamo")) {
    return { provider: "aws", isStateful };
  }
  if (t.includes("gcp") || t.includes("google") || t.includes("firestore") || t.includes("gcs")) {
    return { provider: "gcp", isStateful };
  }
  if (t.includes("docker")) {
    return { provider: "docker", isStateful };
  }
  return { provider: "alchemy", isStateful };
}

function walkStateObject(
  value: unknown,
  pathParts: string[],
  stateFile: string,
  resourceId: string,
  findings: UnencryptedStateSecret[],
): void {
  if (value === null || value === undefined) return;

  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length < 8) return;
    if (/^(?:\$\{|env:|redacted|\[redacted\])/i.test(trimmed)) return;

    const keyName = pathParts[pathParts.length - 1] ?? "";
    for (const pat of SECRET_VALUE_PATTERNS) {
      if (pat.regex.test(trimmed)) {
        findings.push({
          stateFile,
          resourceId,
          keyPath: pathParts.join("."),
          maskedPreview: maskValue(trimmed),
          reason: `Plaintext ${pat.label} stored outside encrypted secret envelope`,
        });
        return;
      }
    }

    if (SENSITIVE_KEY_PATTERN.test(keyName) && !/^(true|false|none|null|undefined|placeholder|example)$/i.test(trimmed)) {
      findings.push({
        stateFile,
        resourceId,
        keyPath: pathParts.join("."),
        maskedPreview: maskValue(trimmed),
        reason: `Sensitive key "${keyName}" stored as plaintext string instead of {"@secret": ...}`,
      });
    }
    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item, idx) =>
      walkStateObject(item, [...pathParts, `[${idx}]`], stateFile, resourceId, findings),
    );
    return;
  }

  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (isEncryptedEnvelope(record)) {
      // Encrypted secret envelope — safe!
      return;
    }
    for (const [k, v] of Object.entries(record)) {
      walkStateObject(v, [...pathParts, k], stateFile, resourceId, findings);
    }
  }
}

function collectJsonFiles(dir: string): string[] {
  const out: string[] = [];
  function walk(curr: string): void {
    let entries: string[];
    try {
      entries = readdirSync(curr);
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(curr, entry);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) walk(full);
      else if (st.isFile() && entry.endsWith(".json")) out.push(full);
    }
  }
  walk(dir);
  return out;
}

function checkGitTrackedAlchemyFiles(rootDir: string): string[] {
  if (!existsSync(join(rootDir, ".git"))) return [];
  try {
    const proc = spawnSync("git", ["ls-files", ".alchemy"], {
      cwd: rootDir,
      encoding: "utf8",
    });
    if (proc.status !== 0) return [];
    const output = (proc.stdout ?? "").trim();
    return output ? output.split("\n").map((l) => l.trim()).filter(Boolean) : [];
  } catch {
    return [];
  }
}

export function enrichGraphWithState(graph: AlchemyGraph): void {
  const rootDir = resolve(graph.rootDir);
  const alchemyDir = join(rootDir, ".alchemy");
  const gitignorePath = join(rootDir, ".gitignore");

  const alchemyDirExists = existsSync(alchemyDir);
  let alchemyDirGitIgnored = false;

  if (existsSync(gitignorePath)) {
    const gitignoreText = readFileSync(gitignorePath, "utf8");
    graph.fileContents[gitignorePath] = gitignoreText;
    const lines = gitignoreText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    alchemyDirGitIgnored = lines.some(
      (l) => l === ".alchemy" || l === ".alchemy/" || l === "/.alchemy" || l === "/.alchemy/" || l === ".alchemy/**",
    );
  }

  const trackedStateFiles = checkGitTrackedAlchemyFiles(rootDir);
  const stateFiles = alchemyDirExists ? collectJsonFiles(alchemyDir) : [];
  const unencryptedSecrets: UnencryptedStateSecret[] = [];
  const stateResources: AlchemyGraph["stateContext"]["stateResources"] = [];

  for (const stateFile of stateFiles) {
    let parsed: unknown;
    try {
      const raw = readFileSync(stateFile, "utf8");
      parsed = JSON.parse(raw);
    } catch {
      continue;
    }

    if (typeof parsed !== "object" || parsed === null) continue;
    const obj = parsed as Record<string, unknown>;
    const relFile = relative(rootDir, stateFile);

    // Alchemy state files may represent a single resource ({ id, kind/type, props, output })
    // or a map of resources ({ resources: { ... } })
    const resourceId =
      typeof obj.id === "string"
        ? obj.id
        : typeof obj.fqn === "string"
          ? obj.fqn
          : relFile.replace(/\.json$/, "");

    const typeStr =
      typeof obj.kind === "string"
        ? obj.kind
        : typeof obj.type === "string"
          ? obj.type
          : typeof obj.resourceType === "string"
            ? obj.resourceType
            : "alchemy:resource";

    const inferred = inferProviderFromStateType(typeStr);
    stateResources.push({
      id: resourceId,
      resourceType: typeStr,
      provider: inferred.provider,
      isStateful: inferred.isStateful,
      stateFile: relFile,
    });

    walkStateObject(obj, [], stateFile, resourceId, unencryptedSecrets);
  }

  graph.stateContext = {
    alchemyDirExists,
    alchemyDirGitIgnored,
    gitignorePath: existsSync(gitignorePath) ? gitignorePath : undefined,
    trackedStateFiles,
    stateFiles,
    unencryptedSecrets,
    stateResources,
  };
}

import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type { AlchemyGraph } from "@alchesec/core";
import ts from "typescript";

/**
 * Tier 2 Deep Analyzer (--deep):
 * Uses the TypeScript Compiler API scoped to discovered Alchemy files to resolve:
 *  1. Cross-file handler entrypoints referenced via `entrypoint` / `main` properties
 *  2. Cross-file binding usage (read vs write operations across imported modules)
 *  3. Auth guard presence in imported middleware/handler modules
 */
export function enrichGraphDeep(graph: AlchemyGraph): void {
  const rootFiles = [...graph.filesScanned];

  // Discover referenced handler entrypoints (e.g. Worker("Api", { entrypoint: "./src/api.ts" }))
  const resourceEntrypointFiles = new Map<string, string>();
  for (const res of graph.resources) {
    const entryProp = res.properties.entrypoint ?? res.properties.main ?? res.properties.handler;
    if (
      entryProp?.kind === "literal" &&
      typeof entryProp.value === "string" &&
      res.source?.filePath
    ) {
      const candidate = resolve(dirname(res.source.filePath), entryProp.value);
      const withTs = existsSync(candidate)
        ? candidate
        : existsSync(`${candidate}.ts`)
          ? `${candidate}.ts`
          : undefined;
      if (withTs) {
        resourceEntrypointFiles.set(res.id, withTs);
        if (!rootFiles.includes(withTs)) {
          rootFiles.push(withTs);
        }
      }
    }
  }

  if (rootFiles.length === 0) return;

  const program = ts.createProgram({
    rootNames: rootFiles,
    options: {
      allowJs: true,
      target: ts.ScriptTarget.ESNext,
      module: ts.ModuleKind.ESNext,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      noEmit: true,
      skipLibCheck: true,
    },
  });

  // Enrich resources whose handlers live in external files
  for (const res of graph.resources) {
    const handlerFile = resourceEntrypointFiles.get(res.id);
    if (!handlerFile) continue;

    const sf = program.getSourceFile(handlerFile);
    const text = sf ? sf.getFullText() : readFileSync(handlerFile, "utf8");
    graph.fileContents[handlerFile] = text;
    if (!graph.filesScanned.includes(handlerFile)) {
      graph.filesScanned.push(handlerFile);
    }

    res.handlerSignals = res.handlerSignals ?? {};

    if (/Cloudflare\.Access|verifyJwt|requireAuth|authMiddleware|authenticate|CF-Access-Jwt-Assertion|withAuth|authorize\(/i.test(text)) {
      res.handlerSignals.hasAuthGuard = true;
    }
    if (/Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']/i.test(text)) {
      res.handlerSignals.hasWildcardCors = true;
    }
    if (/Access-Control-Allow-Credentials["']?\s*[:=,]\s*["']true["']/i.test(text) || /Authorization/i.test(text)) {
      res.handlerSignals.hasCorsCredentials = true;
    }
    if (/text\/html|<html/i.test(text)) {
      res.handlerSignals.servesHtml = true;
    }
    if (/Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options/i.test(text)) {
      res.handlerSignals.setsSecurityHeaders = true;
    }

    // Collect method invocations on env.<BINDING>.<method>() via TS AST
    if (sf) {
      const opsByBinding = new Map<string, Set<string>>();
      const visit = (node: ts.Node): void => {
        if (
          ts.isCallExpression(node) &&
          ts.isPropertyAccessExpression(node.expression)
        ) {
          const method = node.expression.name.text;
          const receiver = node.expression.expression.getText(sf);
          // Matches env.UPLOADS.get(...) or bindings.UPLOADS.get(...)
          const match = /(?:env|bindings)\.([A-Za-z0-9_]+)$/.exec(receiver);
          if (match?.[1]) {
            const key = match[1];
            const set = opsByBinding.get(key) ?? new Set<string>();
            set.add(method);
            opsByBinding.set(key, set);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);

      for (const edge of graph.bindings) {
        if (edge.fromResourceId !== res.id) continue;
        if (res.handlerSignals.hasAuthGuard) {
          edge.hasAuthGuard = true;
        }
        if (edge.bindingSymbol && opsByBinding.has(edge.bindingSymbol)) {
          edge.observedOperations = [
            ...new Set([
              ...(edge.observedOperations ?? []),
              ...opsByBinding.get(edge.bindingSymbol)!,
            ]),
          ];
        }
      }
    }
  }
}

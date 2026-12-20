import type { AlchemyGraph } from "@alchesec/core";
import { enrichGraphDeep } from "./deep-analyzer.ts";
import {
  analyzeDirectoryFast,
  createEmptyGraph,
  extractFileToGraph,
} from "./oxc-extractor.ts";

export interface AstAnalyzeOptions {
  deep?: boolean;
}

export function analyzeAlchemyProject(
  rootDir: string,
  options: AstAnalyzeOptions = {},
): AlchemyGraph {
  const graph = analyzeDirectoryFast(rootDir);
  if (options.deep) {
    enrichGraphDeep(graph);
  }
  return graph;
}

export function analyzeAlchemySnippet(
  code: string,
  filePath = "alchemy.run.ts",
): AlchemyGraph {
  const graph = createEmptyGraph(".");
  graph.filesScanned.push(filePath);
  graph.fileContents[filePath] = code;
  extractFileToGraph(filePath, code, graph);
  return graph;
}

export { lookupResourceCatalog, RESOURCE_CATALOG } from "./catalog.ts";
export { enrichGraphDeep } from "./deep-analyzer.ts";
export { analyzeDirectoryFast, createEmptyGraph, extractFileToGraph } from "./oxc-extractor.ts";

import type {
  AlchemyGraph,
  FindingFix,
  PropertyValue,
  ResourceNode,
  RuleRuntimeConfig,
} from "@alchesec/core";

export function isProdContext(
  resource: ResourceNode,
  graph: AlchemyGraph,
  config: RuleRuntimeConfig,
): boolean {
  const stage = (config.stage ?? resource.stage ?? graph.stacks[0]?.stage ?? "prod").toLowerCase();
  return stage === "prod" || stage === "production" || stage === "live";
}

export function getBoolProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): boolean | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "boolean") {
      return p.value;
    }
  }
  return undefined;
}

export function getStringProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "string") {
      return p.value;
    }
  }
  return undefined;
}

export function getNumberProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): number | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "number") {
      return p.value;
    }
  }
  return undefined;
}

export function getObjectProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): Record<string, PropertyValue> | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "object" && p.properties) {
      return p.properties;
    }
  }
  return undefined;
}

export function walkProperties(
  props: Record<string, PropertyValue>,
  visitor: (key: string, val: PropertyValue, path: string[]) => void,
  prefix: string[] = [],
): void {
  for (const [k, v] of Object.entries(props)) {
    const path = [...prefix, k];
    visitor(k, v, path);
    if (v.kind === "object" && v.properties) {
      walkProperties(v.properties, visitor, path);
    } else if (v.kind === "array" && v.items) {
      v.items.forEach((item, idx) => {
        if (item.kind === "object" && item.properties) {
          walkProperties(item.properties, visitor, [...path, `[${idx}]`]);
        }
      });
    }
  }
}

/**
 * Builds a syntax-safe byte-span edit that injects a property into a resource's
 * config object (or adds a config object if the constructor only has an ID argument).
 */
export function buildInsertPropertyFix(
  resource: ResourceNode,
  graph: AlchemyGraph,
  description: string,
  propertySnippet: string,
  safe = true,
): FindingFix | undefined {
  const cfgSpan = resource.configObjectSpan;
  if (cfgSpan) {
    const src = graph.fileContents[cfgSpan.filePath];
    if (!src) return undefined;
    const rawObj = src.slice(cfgSpan.startOffset, cfgSpan.endOffset);
    if (!rawObj.startsWith("{") || !rawObj.endsWith("}")) return undefined;

    const inner = rawObj.slice(1, -1).trim();
    const insertPos = cfgSpan.endOffset - 1;
    const prefix =
      inner.length === 0
        ? ` ${propertySnippet} `
        : inner.endsWith(",")
          ? ` ${propertySnippet} `
          : `, ${propertySnippet} `;

    return {
      description,
      safe,
      edits: [
        {
          filePath: cfgSpan.filePath,
          startOffset: insertPos,
          endOffset: insertPos,
          replacement: prefix,
        },
      ],
    };
  }

  const callSpan = resource.callSpan;
  if (callSpan) {
    const src = graph.fileContents[callSpan.filePath];
    if (!src) return undefined;
    const rawCall = src.slice(callSpan.startOffset, callSpan.endOffset);
    if (!rawCall.endsWith(")")) return undefined;
    const insertPos = callSpan.endOffset - 1;
    return {
      description,
      safe,
      edits: [
        {
          filePath: callSpan.filePath,
          startOffset: insertPos,
          endOffset: insertPos,
          replacement: `, { ${propertySnippet} }`,
        },
      ],
    };
  }

  return undefined;
}

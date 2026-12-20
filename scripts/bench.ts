#!/usr/bin/env bun
import { analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { evaluateRules } from "@alchesec/core";
import { ALL_RULES } from "@alchesec/rules";

// Synthesize a 200-resource multi-cloud Alchemy v2 stack
const blocks: string[] = [
  `import * as Alchemy from "alchemy";`,
  `import * as Cloudflare from "@alchemy.run/cloudflare";`,
  `import * as AWS from "@alchemy.run/aws";`,
  `import * as GCP from "@alchemy.run/gcp";`,
  `import * as Effect from "effect/Effect";`,
  `export default Alchemy.Stack("bench-stack", { stage: "prod" }, Effect.gen(function* () {`,
];

for (let i = 0; i < 67; i++) {
  blocks.push(`  const r2_${i} = yield* Cloudflare.R2.Bucket("R2_${i}", { publicAccess: false, removalPolicy: "retain" });`);
  blocks.push(`  const s3_${i} = yield* AWS.S3.Bucket("S3_${i}", { publicAccessBlock: { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true }, encryption: { algorithm: "AES256" }, versioning: true, removalPolicy: "retain" });`);
  blocks.push(`  const gcs_${i} = yield* GCP.Storage.Bucket("GCS_${i}", { uniformBucketLevelAccess: true, publicAccessPrevention: "enforced", versioning: true, removalPolicy: "retain" });`);
}

blocks.push(`  return {};`);
blocks.push(`}));`);

const code = blocks.join("\n");

// Warm-up parse
analyzeAlchemySnippet(code);

const runs = 5;
const durations: number[] = [];
let resourceCount = 0;
let findingCount = 0;

for (let i = 0; i < runs; i++) {
  const start = performance.now();
  const graph = analyzeAlchemySnippet(code);
  const res = evaluateRules(graph, ALL_RULES, { stage: "prod" }, start);
  const elapsed = performance.now() - start;
  durations.push(elapsed);
  resourceCount = graph.resources.length;
  findingCount = res.activeFindings.length;
}

const medianMs = durations.sort((a, b) => a - b)[Math.floor(runs / 2)]!;
console.log(
  `Benchmark (201 resources, ${ALL_RULES.length} rules): median ${medianMs.toFixed(1)}ms (${resourceCount} resources parsed, ${findingCount} findings)`,
);

if (medianMs > 300) {
  console.error(`FAILED performance budget: ${medianMs.toFixed(1)}ms > 300ms`);
  process.exit(1);
}
console.log("PASSED <300ms performance budget.");

import type { CloudProvider } from "@alchesec/core";

export interface ResourceCatalogEntry {
  provider: CloudProvider;
  resourceType: string;
  isStateful: boolean;
  isPublicEntrypoint: boolean;
}

/**
 * Maps Alchemy v2 member paths (e.g. "Cloudflare.R2.Bucket") and v1 named constructors
 * (e.g. "R2Bucket", "Worker") to canonical IR resource metadata.
 */
export const RESOURCE_CATALOG: Record<string, ResourceCatalogEntry> = {
  // Cloudflare v2
  "cloudflare.worker": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.r2.bucket": {
    provider: "cloudflare",
    resourceType: "cloudflare:r2:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.d1.database": {
    provider: "cloudflare",
    resourceType: "cloudflare:d1:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.kv.namespace": {
    provider: "cloudflare",
    resourceType: "cloudflare:kv:namespace",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.access.policy": {
    provider: "cloudflare",
    resourceType: "cloudflare:access:policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "cloudflare.dns.record": {
    provider: "cloudflare",
    resourceType: "cloudflare:dns:record",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.container": {
    provider: "cloudflare",
    resourceType: "cloudflare:container",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.durableobject": {
    provider: "cloudflare",
    resourceType: "cloudflare:durable-object",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.queues.queue": {
    provider: "cloudflare",
    resourceType: "cloudflare:queues:queue",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.hyperdrive.connection": {
    provider: "cloudflare",
    resourceType: "cloudflare:hyperdrive",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.website.vite": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.nextjs": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.staticsite": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.astro": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.nuxt": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.sveltekit": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.reactrouter": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.tanstackstart": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.foldkit": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  // Cloudflare v1
  worker: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  nextjs: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  vite: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  astro: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  sveltekit: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  nuxt: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  r2bucket: {
    provider: "cloudflare",
    resourceType: "cloudflare:r2:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  d1database: {
    provider: "cloudflare",
    resourceType: "cloudflare:d1:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  kvnamespace: {
    provider: "cloudflare",
    resourceType: "cloudflare:kv:namespace",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  dnsrecord: {
    provider: "cloudflare",
    resourceType: "cloudflare:dns:record",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  accesspolicy: {
    provider: "cloudflare",
    resourceType: "cloudflare:access:policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },

  // AWS v2 & v1
  "aws.s3.bucket": {
    provider: "aws",
    resourceType: "aws:s3:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  s3bucket: {
    provider: "aws",
    resourceType: "aws:s3:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.iam.policy": {
    provider: "aws",
    resourceType: "aws:iam:policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.iam.role": {
    provider: "aws",
    resourceType: "aws:iam:role",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.lambda.function": {
    provider: "aws",
    resourceType: "aws:lambda:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.dynamodb.table": {
    provider: "aws",
    resourceType: "aws:dynamodb:table",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.vpc.securitygroup": {
    provider: "aws",
    resourceType: "aws:vpc:security-group",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.ec2.securitygroup": {
    provider: "aws",
    resourceType: "aws:vpc:security-group",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.rds.instance": {
    provider: "aws",
    resourceType: "aws:rds:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.rds.cluster": {
    provider: "aws",
    resourceType: "aws:rds:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.rds.aurora": {
    provider: "aws",
    resourceType: "aws:rds:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.sqs.queue": {
    provider: "aws",
    resourceType: "aws:sqs:queue",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.sns.topic": {
    provider: "aws",
    resourceType: "aws:sns:topic",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.ecs.service": {
    provider: "aws",
    resourceType: "aws:ecs:service",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.ecs.task": {
    provider: "aws",
    resourceType: "aws:ecs:task-definition",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.ecs.taskdefinition": {
    provider: "aws",
    resourceType: "aws:ecs:task-definition",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.website.vite": {
    provider: "aws",
    resourceType: "aws:s3:bucket",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.website.nextjs": {
    provider: "aws",
    resourceType: "aws:lambda:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.website.nuxt": {
    provider: "aws",
    resourceType: "aws:lambda:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },

  // GCP v2 & v1
  "gcp.iam.binding": {
    provider: "gcp",
    resourceType: "gcp:iam:binding",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.iam.member": {
    provider: "gcp",
    resourceType: "gcp:iam:binding",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.storage.bucket": {
    provider: "gcp",
    resourceType: "gcp:gcs:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.gcs.bucket": {
    provider: "gcp",
    resourceType: "gcp:gcs:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.function": {
    provider: "gcp",
    resourceType: "gcp:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.cloudfunction": {
    provider: "gcp",
    resourceType: "gcp:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.cloudrun.service": {
    provider: "gcp",
    resourceType: "gcp:cloudrun:service",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.firestore.database": {
    provider: "gcp",
    resourceType: "gcp:firestore:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.sql.instance": {
    provider: "gcp",
    resourceType: "gcp:sql:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.cloudsql.instance": {
    provider: "gcp",
    resourceType: "gcp:sql:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.pubsub.topic": {
    provider: "gcp",
    resourceType: "gcp:pubsub:topic",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.pubsub.subscription": {
    provider: "gcp",
    resourceType: "gcp:pubsub:subscription",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.project": {
    provider: "gcp",
    resourceType: "gcp:project",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.bigquery.dataset": {
    provider: "gcp",
    resourceType: "gcp:bigquery:dataset",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.bigquery.table": {
    provider: "gcp",
    resourceType: "gcp:bigquery:table",
    isStateful: true,
    isPublicEntrypoint: false,
  },

  // Docker / Containers
  "docker.container": {
    provider: "docker",
    resourceType: "docker:container",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "docker.image": {
    provider: "docker",
    resourceType: "docker:image",
    isStateful: false,
    isPublicEntrypoint: false,
  },
};

export function lookupResourceCatalog(
  canonicalCallPath: string,
): ResourceCatalogEntry | undefined {
  const normalized = canonicalCallPath.toLowerCase();
  if (RESOURCE_CATALOG[normalized]) {
    return RESOURCE_CATALOG[normalized];
  }
  // Fallback for bare v1 or aliased constructors like Bucket/Database when qualified by provider
  const parts = normalized.split(".");
  if (parts.length >= 2) {
    const joined2 = `${parts[0]}.${parts[parts.length - 1]}`;
    if (RESOURCE_CATALOG[joined2]) return RESOURCE_CATALOG[joined2];
  }
  return undefined;
}

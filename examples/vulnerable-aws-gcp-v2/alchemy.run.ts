import * as Alchemy from "alchemy";
import * as AWS from "@alchemy.run/aws";
import * as GCP from "@alchemy.run/gcp";
import * as Docker from "@alchemy.run/docker";
import * as Effect from "effect/Effect";

// Intentionally vulnerable multi-cloud AWS + GCP Alchemy v2 stack
export default Alchemy.Stack(
  "vulnerable-multicloud",
  { stage: "prod" },
  Effect.gen(function* () {
    const dataLake = yield* AWS.S3.Bucket("DataLake", {});

    const broadPolicy = yield* AWS.IAM.Policy("BroadPolicy", {
      policy: {
        Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }],
      },
    });

    const publicLambda = yield* AWS.Lambda.Function("PublicApi", {
      authType: "NONE",
    });

    const dbSg = yield* AWS.VPC.SecurityGroup("DbSecurityGroup", {
      ingress: [{ fromPort: 5432, toPort: 5432, cidrBlocks: ["0.0.0.0/0"] }],
    });

    const prodDb = yield* AWS.RDS.Instance("ProdPostgres", {
      publiclyAccessible: true,
      storageEncrypted: false,
      backupRetentionPeriod: 1,
    });

    const gcsBucket = yield* GCP.Storage.Bucket("ModelArtifacts", {});

    const gcpIam = yield* GCP.IAM.Binding("PublicBucketViewer", {
      role: "roles/editor",
      members: ["allUsers"],
    });

    const gcpSql = yield* GCP.SQL.Instance("AnalyticsSql", {
      authorizedNetworks: ["0.0.0.0/0"],
      requireSsl: false,
    });

    const sidecar = yield* Docker.Container("Sidecar", {
      image: "redis:latest",
    });

    return {
      dataLake,
      broadPolicy,
      publicLambda,
      dbSg,
      prodDb,
      gcsBucket,
      gcpIam,
      gcpSql,
      sidecar,
    };
  }),
);

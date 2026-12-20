import alchemy from "alchemy";
import { R2Bucket, Worker } from "alchemy/cloudflare";

const app = await alchemy("legacy-v1-app", { stage: "prod" });

const uploads = await R2Bucket("customer-uploads", {
  publicAccess: true,
});

export const api = await Worker("public-api", {
  entrypoint: "./src/worker.ts",
  bindings: {
    UPLOADS: uploads,
    DATABASE_URL: process.env.DATABASE_URL,
  },
});

await app.finalize();

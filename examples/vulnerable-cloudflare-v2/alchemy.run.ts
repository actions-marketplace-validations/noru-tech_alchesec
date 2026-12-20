import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

// Intentionally vulnerable Cloudflare Alchemy v2 stack for demo & testing
export const Uploads = Cloudflare.R2.Bucket("Uploads", {
  publicAccess: true,
  cors: [{ allowedOrigins: ["*"], allowedMethods: ["GET", "PUT", "DELETE"] }],
});

export const PrimaryDb = Cloudflare.D1.Database("PrimaryDb", {});

export const AdminAccess = Cloudflare.Access.Policy("AdminAccess", {
  include: [{ everyone: true }],
});

export const ApiDns = Cloudflare.DNS.Record("ApiDns", {
  type: "A",
  proxied: false,
});

export default Alchemy.Stack(
  "vulnerable-cf-saas",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "AuthGateway",
      {
        domains: ["api.example.com"],
        env: {
          STRIPE_SECRET_KEY: "hardcoded_prod_secret_value_do_not_commit",
          JWT_SECRET: process.env.JWT_SECRET,
        },
      },
      Effect.gen(function* () {
        const bucket = yield* Cloudflare.R2.ReadWriteBucket(Uploads);
        return {
          fetch: Effect.gen(function* () {
            // Only reads from the bucket, yet ReadWriteBucketBinding was granted!
            const obj = yield* bucket.get("public-readme.txt");
            return new Response(obj ? "<html>ok</html>" : "missing", {
              headers: {
                "Content-Type": "text/html",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
              },
            });
          }),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadWriteBucketBinding)),
    );

    return { url: api.url };
  }),
);

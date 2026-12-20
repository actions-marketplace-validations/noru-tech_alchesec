export default {
  async fetch(_req: Request, env: { UPLOADS: { get: (k: string) => Promise<unknown> } }) {
    const item = await env.UPLOADS.get("latest.json");
    return new Response(JSON.stringify({ ok: Boolean(item) }));
  },
};

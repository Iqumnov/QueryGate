import { handleApiRequest, withSecurityHeaders } from "./shared.js";

export default {
  async fetch(request, env) {
    const apiRes = await handleApiRequest(request, env);
    if (apiRes) return apiRes;
    if (env.ASSETS) {
      const assetRes = await env.ASSETS.fetch(request);
      return withSecurityHeaders(assetRes);
    }
    return new Response("Not found", { status: 404 });
  },
};


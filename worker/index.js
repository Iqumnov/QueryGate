import { handleApiRequest } from "./shared.js";

export default {
  async fetch(request, env) {
    const apiRes = await handleApiRequest(request, env);
    if (apiRes) return apiRes;
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response("Not found", { status: 404 });
  },
};


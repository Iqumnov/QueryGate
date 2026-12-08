import { handleApiRequest, withSecurityHeaders } from "../worker/shared.js";

export async function onRequest(context) {
  const apiRes = await handleApiRequest(context.request, context.env);
  if (apiRes) return apiRes;
  return withSecurityHeaders(await context.next());
}


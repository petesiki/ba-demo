import { ZuploContext, ZuploRequest } from "@zuplo/runtime";

type SessionResponsePolicyOptionsType = {
  cookieName?: string;
};

export default async function policy(
  response: Response,
  request: ZuploRequest,
  context: ZuploContext,
  options: SessionResponsePolicyOptionsType,
  policyName: string
) {
  const sessionCookieHeader = request.headers.get("X-Session-Cookie");
  
  if (sessionCookieHeader) {
    const newHeaders = new Headers(response.headers);
    newHeaders.append("Set-Cookie", sessionCookieHeader);
    
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: newHeaders,
    });
  }
  
  return response;
}

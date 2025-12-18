import { ZuploContext, ZuploRequest } from "@zuplo/runtime";
import { verifySignedSessionId } from "./session-crypto";
import { isSessionBlacklisted } from "./cache-storage";

type ProtectedRouteAuthOptions = {
  cookieName?: string;
};

const DEFAULT_COOKIE_NAME = "BA_SessionCookie";

/**
 * Extract a cookie value from the request
 */
function getCookie(request: ZuploRequest, cookieName: string): string | null {
  const cookieHeader = request.headers.get("cookie");
  if (!cookieHeader) {
    return null;
  }

  const cookies = cookieHeader.split(";").map((c) => c.trim());
  for (const cookie of cookies) {
    const [name, ...valueParts] = cookie.split("=");
    if (name === cookieName) {
      return decodeURIComponent(valueParts.join("="));
    }
  }

  return null;
}

export default async function policy(
  request: ZuploRequest,
  context: ZuploContext,
  options: ProtectedRouteAuthOptions,
  policyName: string
): Promise<ZuploRequest | Response> {
  const cookieName = options.cookieName || DEFAULT_COOKIE_NAME;

  // Step 1: Verify request.user exists and has sid (populated by OpenID JWT policy)
  if (!request.user || !request.user.data) {
    context.log.warn("No valid JWT token found", { policyName });
    return new Response(
      JSON.stringify({ error: "Unauthorized: No valid JWT token found" }),
      {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  const tokenSessionId = request.user.data.sid as string | undefined;
  if (!tokenSessionId) {
    context.log.warn("No session ID (sid) in token", { policyName });
    return new Response(
      JSON.stringify({ error: "Unauthorized: No session ID (sid) in token" }),
      {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  // Step 2: Extract session cookie from request
  const sessionCookie = getCookie(request, cookieName);
  if (!sessionCookie) {
    context.log.warn("Missing session cookie", { policyName, cookieName });
    return new Response(
      JSON.stringify({ error: "Unauthorized: Missing session cookie" }),
      {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  // Step 3: Verify session cookie JWT signature (RS512)
  const cookieSessionId = await verifySignedSessionId(sessionCookie);
  if (!cookieSessionId) {
    context.log.warn("Invalid session cookie signature", { policyName });
    return new Response(
      JSON.stringify({ error: "Forbidden: Invalid session cookie signature" }),
      {
        status: 403,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  // Step 4: Match session IDs between token and cookie
  if (tokenSessionId !== cookieSessionId) {
    context.log.warn("Session ID mismatch", {
      policyName,
      tokenSid: tokenSessionId,
      cookieSid: cookieSessionId,
    });
    return new Response(
      JSON.stringify({
        error: "Forbidden: Session ID mismatch between token and cookie",
      }),
      {
        status: 403,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  // Step 5: Check session blacklist
  const blacklisted = await isSessionBlacklisted(context, cookieSessionId);
  if (blacklisted) {
    context.log.info("Blocked blacklisted session", {
      policyName,
      sessionId: cookieSessionId,
    });
    return new Response(
      JSON.stringify({ error: "Forbidden: Session has been revoked" }),
      {
        status: 403,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  // Step 6: All validations passed - forward request unchanged
  context.log.info("Protected route access granted", {
    policyName,
    sessionId: cookieSessionId,
  });

  return request;
}

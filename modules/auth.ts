import { ZuploContext, ZuploRequest } from "@zuplo/runtime";
import { signSessionId, verifySignedSessionId } from "./session-crypto";
import { sessionStorage, createSimpleHash } from "./session-storage";

type SessionPolicyOptionsType = {
  cookieName?: string;
  cookieMaxAge?: number;
};

const COOKIE_NAME = "BA_SessionCookie";
const COOKIE_MAX_AGE = 3600;

export default async function policy(
  request: ZuploRequest,
  context: ZuploContext,
  options: SessionPolicyOptionsType,
  policyName: string
) {
  const cookieName = options.cookieName || COOKIE_NAME;
  const cookieMaxAge = options.cookieMaxAge || COOKIE_MAX_AGE;

  if (!request.user || !request.user.data) {
    return new Response("Unauthorized: No valid JWT token found", { status: 401 });
  }

  const sessionIdFromToken = request.user.data.sid;
  if (!sessionIdFromToken) {
    return new Response("Unauthorized: No session ID (sid) in token", { status: 401 });
  }

  const existingCookie = getCookie(request, cookieName);
  const tokenString = JSON.stringify(request.user.data);
  const tokenHash = await createSimpleHash(tokenString);

  if (existingCookie) {
    const verifiedSessionId = await verifySignedSessionId(existingCookie);
    
    if (!verifiedSessionId) {
      // TODO: Add logic for anonymous JWT token workflow
      return new Response("Forbidden: Invalid session cookie signature", { status: 403 });
    }

    if (verifiedSessionId !== sessionIdFromToken) {
      return new Response("Forbidden: Session ID mismatch between token and cookie", { status: 403 });
    }

    const isBlacklisted = await sessionStorage.isBlacklisted(verifiedSessionId);
    if (isBlacklisted) {
      return new Response("Forbidden: Session has been blacklisted (logged out)", { status: 403 });
    }

    const isValidMapping = await sessionStorage.validateTokenSessionMapping(
      verifiedSessionId,
      tokenHash
    );
    if (!isValidMapping) {
      return new Response("Forbidden: Invalid token/session mapping", { status: 403 });
    }

    context.log.info("Session validated successfully", {
      sessionId: verifiedSessionId,
      policyName,
    });

    // TODO: Handle token refresh - re-issue cookie with new expiry when JWT is refreshed
    
    return request;
  }

  // No cookie exists - this is the first request after authentication
  // Extract session ID from token, sign it, and set cookie
  const signedSessionId = await signSessionId(sessionIdFromToken);

  // Store the token/session mapping in distributed storage
  await sessionStorage.storeSession(sessionIdFromToken, tokenHash);

  context.log.info("New session created, setting cookie", {
    sessionId: sessionIdFromToken,
    policyName,
  });

  // Set the cookie in the response by adding a custom header that will be processed
  // Note: In Zuplo, we need to use response modification or context to set cookies
  request.headers.set("X-Session-Cookie", buildCookie(cookieName, signedSessionId, cookieMaxAge));

  return request;
}

function getCookie(request: ZuploRequest, cookieName: string): string | null {
  const cookieHeader = request.headers.get("cookie");
  if (!cookieHeader) {
    return null;
  }

  const cookies = cookieHeader.split(";").map(c => c.trim());
  for (const cookie of cookies) {
    const [name, value] = cookie.split("=");
    if (name === cookieName) {
      return decodeURIComponent(value);
    }
  }

  return null;
}

function buildCookie(name: string, value: string, maxAge: number): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Max-Age=${maxAge}`,
    "HttpOnly",
    "Secure",
    "SameSite=Strict",
    "Path=/",
  ];
  return parts.join("; ");
}

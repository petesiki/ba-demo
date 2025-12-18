import { ZuploContext, ZuploRequest } from "@zuplo/runtime";
import { getAnonymousToken, cacheAnonymousToken } from "./cache-storage";

type PublicRouteAuthOptions = {
  keycloakTokenEndpoint: string;
  clientId: string;
  clientSecret: string;
  scope: string;
};

interface TokenResponse {
  access_token: string;
  expires_in: number;
  token_type: string;
}

/**
 * Decode JWT payload without verification (for extracting exp claim)
 */
function decodeJwtPayload(token: string): { exp?: number; iat?: number } {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) {
      return {};
    }
    const payload = JSON.parse(atob(parts[1]));
    return payload;
  } catch {
    return {};
  }
}

/**
 * Fetch anonymous token from Keycloak using client credentials flow
 */
async function fetchAnonymousToken(
  context: ZuploContext,
  options: PublicRouteAuthOptions
): Promise<TokenResponse> {
  const response = await fetch(options.keycloakTokenEndpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: options.clientId,
      client_secret: options.clientSecret,
      scope: options.scope,
    }),
  });

  if (!response.ok) {
    const errorText = await response.text();
    context.log.error("Failed to fetch anonymous token", {
      status: response.status,
      error: errorText,
    });
    throw new Error(`Token fetch failed: ${response.status}`);
  }

  const tokenData = await response.json();

  if (!tokenData.access_token) {
    context.log.error("Invalid token response", { tokenData });
    throw new Error("Invalid token response: missing access_token");
  }

  return tokenData as TokenResponse;
}

export default async function policy(
  request: ZuploRequest,
  context: ZuploContext,
  options: PublicRouteAuthOptions,
  policyName: string
): Promise<ZuploRequest | Response> {
  // Step 1: Check for existing Authorization Bearer header
  const existingAuth = request.headers.get("Authorization");
  if (existingAuth && existingAuth.startsWith("Bearer ")) {
    context.log.info("Forwarding existing Bearer token", { policyName });
    return request;
  }

  // Step 2: Try to get cached anonymous token
  let anonymousToken = await getAnonymousToken(context);

  // Step 3: Fetch new token if cache miss or expired
  if (!anonymousToken) {
    try {
      context.log.info("Fetching new anonymous token", { policyName });

      const tokenResponse = await fetchAnonymousToken(context, options);
      anonymousToken = tokenResponse.access_token;

      // Decode JWT to extract exp claim for accurate caching
      const payload = decodeJwtPayload(anonymousToken);
      const expiresAt = payload.exp || Math.floor(Date.now() / 1000) + tokenResponse.expires_in;

      // Cache with 60-second buffer before expiry
      const cacheExpiresAt = expiresAt - 60;
      await cacheAnonymousToken(context, anonymousToken, cacheExpiresAt);

      context.log.info("Cached new anonymous token", {
        policyName,
        expiresAt,
        cacheExpiresAt,
      });
    } catch (error) {
      context.log.error("Failed to fetch anonymous token", {
        policyName,
        error: error instanceof Error ? error.message : String(error),
      });

      return new Response(
        JSON.stringify({ error: "Service temporarily unavailable" }),
        {
          status: 502,
          headers: { "Content-Type": "application/json" },
        }
      );
    }
  }

  // Step 4: Inject Authorization header for upstream request
  // Note: Anonymous token is only for upstream - never returned to client
  const newHeaders = new Headers(request.headers);
  newHeaders.set("Authorization", `Bearer ${anonymousToken}`);

  context.log.info("Injected anonymous token for upstream", { policyName });

  return new ZuploRequest(request, { headers: newHeaders });
}

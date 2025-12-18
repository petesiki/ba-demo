import { ZoneCache, ZuploContext } from "@zuplo/runtime";

interface CachedToken {
  accessToken: string;
  expiresAt: number;
}

const ANONYMOUS_TOKEN_CACHE_KEY = "anonymous_jwt";

/**
 * Get cached anonymous token if valid
 */
export async function getAnonymousToken(
  context: ZuploContext
): Promise<string | null> {
  const cache = new ZoneCache<CachedToken>("anonymous_token_cache", context);
  const cached = await cache.get(ANONYMOUS_TOKEN_CACHE_KEY);

  if (cached && cached.expiresAt > Date.now() / 1000) {
    return cached.accessToken;
  }

  return null;
}

/**
 * Cache anonymous token with TTL based on expiration time
 */
export async function cacheAnonymousToken(
  context: ZuploContext,
  token: string,
  expiresAt: number
): Promise<void> {
  const cache = new ZoneCache<CachedToken>("anonymous_token_cache", context);
  const ttlSeconds = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));

  await cache.put(
    ANONYMOUS_TOKEN_CACHE_KEY,
    { accessToken: token, expiresAt },
    { expirationSecondsTtl: ttlSeconds }
  );
}

/**
 * Check if a session ID is blacklisted (logged out)
 */
export async function isSessionBlacklisted(
  context: ZuploContext,
  sessionId: string
): Promise<boolean> {
  const blacklist = new ZoneCache<boolean>("session_blacklist", context);
  return (await blacklist.get(sessionId)) === true;
}

/**
 * Add a session ID to the blacklist
 */
export async function blacklistSession(
  context: ZuploContext,
  sessionId: string,
  ttlSeconds: number
): Promise<void> {
  const blacklist = new ZoneCache<boolean>("session_blacklist", context);
  await blacklist.put(sessionId, true, { expirationSecondsTtl: ttlSeconds });
}

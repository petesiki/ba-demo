# BA Demo - Route-Level Authorization

## Overview

This implementation provides route-level authorization for the API Gateway with two distinct workflows:

- **Public Routes**: Anonymous token injection via OAuth client credentials flow
- **Protected Routes**: User authentication with session cookie validation

## Architecture

### Route Types

#### Public Routes (`/sample/api/public`)
- Validates API key
- If client provides Bearer token, forwards as-is
- Otherwise, fetches anonymous token via client credentials and injects it
- Anonymous token is never returned to the client

#### Protected Routes (`/sample/api/protected`)
- Validates API key
- Requires valid user JWT with session ID (`sid`)
- Requires valid session cookie (`BA_SessionCookie`)
- Validates session ID match between token and cookie
- Checks session blacklist for revoked sessions

### Components

#### `modules/public-route-auth.ts` (Inbound Policy)
Handles public route authorization:
- Checks for existing Bearer token and forwards as-is
- Fetches anonymous token via Keycloak client credentials flow
- Caches anonymous token using ZoneCache
- Injects Authorization header for upstream requests

#### `modules/protected-route-auth.ts` (Inbound Policy)
Handles protected route authorization:
- Validates `request.user.data.sid` from JWT (via OpenID policy)
- Extracts and validates session cookie signature (RS512)
- Matches session IDs between token and cookie
- Checks session blacklist via ZoneCache

#### `modules/cache-storage.ts`
ZoneCache abstraction for:
- Anonymous token caching (`anonymous_token_cache`)
- Session blacklist (`session_blacklist`)

#### `modules/session-crypto.ts`
Cryptographic functions for:
- Signing session IDs using RS512 algorithm
- Verifying signed session IDs
- Keys loaded from environment variables

#### `modules/session-response.ts` (Outbound Policy)
Response policy that:
- Reads `X-Session-Cookie` header set by inbound policy
- Sets the `Set-Cookie` header in the response

#### `modules/auth.ts` (Legacy)
Original session management policy - can be used for routes requiring session cookie creation.

## Setup

### Environment Variables

Copy `.env.example` to `.env` and configure:

```bash
# Session Cookie Signing Keys (RS512)
SESSION_PRIVATE_KEY_PEM=<your-private-key-pem-with-escaped-newlines>
SESSION_PUBLIC_KEY_PEM=<your-public-key-pem-with-escaped-newlines>

# Keycloak Configuration
KEYCLOAK_TOKEN_ENDPOINT=https://ingress.traffic-test.opcm.stackit.cloud.arbeitsagentur.de/login/realms/OPCM/protocol/openid-connect/token
KEYCLOAK_LOGOUT_ENDPOINT=https://ingress.traffic-test.opcm.stackit.cloud.arbeitsagentur.de/login/realms/OPCM/protocol/openid-connect/logout
KEYCLOAK_CLIENT_ID=api-gw
KEYCLOAK_CLIENT_SECRET=<your-client-secret>
```

### Key Generation

See `KEYS.md` for detailed instructions:

```bash
openssl genrsa -out private_key.pem 2048
openssl rsa -in private_key.pem -pubout -out public_key.pem
openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt -in private_key.pem -out private_key_pkcs8.pem
```

### Zuplo Deployment

Add environment variables in Zuplo Portal (Settings → Environment Variables):

| Variable | Type | Description |
|----------|------|-------------|
| `SESSION_PRIVATE_KEY_PEM` | Secret | RS512 private key (PKCS8 format, escaped newlines) |
| `SESSION_PUBLIC_KEY_PEM` | Regular | RS512 public key (escaped newlines) |
| `KEYCLOAK_TOKEN_ENDPOINT` | Regular | Keycloak token endpoint URL |
| `KEYCLOAK_LOGOUT_ENDPOINT` | Regular | Keycloak logout endpoint URL |
| `KEYCLOAK_CLIENT_ID` | Regular | OAuth client ID for anonymous tokens |
| `KEYCLOAK_CLIENT_SECRET` | Secret | OAuth client secret |

## Configuration

### Routes

**Public Route** (`config/routes.oas.json`):
```json
{
  "policies": {
    "inbound": ["api-key-inbound", "public-route-auth-inbound"],
    "outbound": []
  }
}
```

**Protected Route** (`config/routes.oas.json`):
```json
{
  "policies": {
    "inbound": ["api-key-inbound", "open-id-jwt-auth-inbound", "protected-route-auth-inbound"],
    "outbound": ["session-response-outbound"]
  }
}
```

### Cookie Parameters

- **Name:** `BA_SessionCookie`
- **Max-Age:** 3600 seconds (1 hour)
- **Attributes:** HttpOnly, Secure, SameSite=Strict, Path=/

## Workflows

### Public Route Flow

```
Request with x-api-key header
    ↓
[api-key-inbound] Validate API key
    ↓
[public-route-auth-inbound]
    ├─ If Authorization Bearer exists → Forward as-is
    └─ Else → Fetch/cache anonymous token → Inject Authorization header
    ↓
[Upstream API]
```

### Protected Route Flow

```
Request with x-api-key, Authorization Bearer, BA_SessionCookie
    ↓
[api-key-inbound] Validate API key
    ↓
[open-id-jwt-auth-inbound] Validate JWT, populate request.user
    ↓
[protected-route-auth-inbound]
    ├─ Extract sid from request.user.data
    ├─ Validate session cookie signature (RS512)
    ├─ Match session IDs (token.sid === cookie.sid)
    └─ Check session blacklist
    ↓
[Upstream API]
    ↓
[session-response-outbound] Set/refresh session cookie
```

## Error Responses

### Public Routes
| Status | Condition |
|--------|-----------|
| 401 | Missing or invalid API key |
| 502 | Failed to fetch anonymous token from Keycloak |

### Protected Routes
| Status | Condition |
|--------|-----------|
| 401 | Missing API key, JWT, session ID, or session cookie |
| 403 | Invalid cookie signature, session ID mismatch, or blacklisted session |

## Security Notes

- Anonymous tokens are only injected for upstream requests, never returned to clients
- Session cookies are signed with RS512 (asymmetric) for tamper protection
- Session blacklist allows immediate session revocation
- All cookies are HttpOnly, Secure, and SameSite=Strict
- Private keys must be stored in environment variables or secrets manager

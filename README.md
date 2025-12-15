# BA Demo - Session Management Implementation

## Overview
This implementation handles session management for the API Gateway, including:
- Extracting session ID from JWT tokens
- Signing session IDs using RS512 algorithm
- Setting secure cookies with signed session IDs
- Validating session IDs on subsequent requests
- Checking session blacklist status

## Architecture

### Components

#### 1. `modules/auth.ts` (Inbound Policy)
Main authentication policy that:
- Extracts `sid` (session ID) from JWT token in `request.user.data`
- Validates existing session cookies
- Signs new session IDs when no cookie exists
- Stores token/session mappings
- Checks blacklist status

**Assumptions:**
- JWT token is already validated by Zuplo's authentication
- Token is available in `request.user.data`
- Token contains `sid` field (as per BA specification)

#### 2. `modules/session-response.ts` (Outbound Policy)
Response policy that:
- Reads `X-Session-Cookie` header set by inbound policy
- Sets the `Set-Cookie` header in the response

#### 3. `modules/session-crypto.ts`
Cryptographic functions for:
- Signing session IDs using RS512 algorithm
- Verifying signed session IDs
- Uses self-signed RSA key pair (for PoC)

**Production Note:** Keys should be stored in a secure key management service (e.g., AWS KMS, Azure Key Vault, or Zuplo's key management)

#### 4. `modules/session-storage.ts`
**MOCK IMPLEMENTATION** - Storage interface for:
- Storing token/session ID mappings
- Checking blacklist status
- Validating token/session relationships

**Production Note:** Replace with actual distributed storage:
- Zuplo KV Storage
- Redis
- DynamoDB
- Other distributed cache/database

## Setup

### Key Management (IMPORTANT - Security)

**Private keys are NOT stored in the code.** You must set them up via environment variables:

1. **Generate keys** (see `KEYS.md` for detailed instructions):
   ```bash
   openssl genrsa -out private_key.pem 2048
   openssl rsa -in private_key.pem -pubout -out public_key.pem
   openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt -in private_key.pem -out private_key_pkcs8.pem
   ```

2. **For local development**: Copy `.env.example` to `.env` and add your keys

3. **For Zuplo deployment**: Add environment variables in Zuplo dashboard:
   - `SESSION_PRIVATE_KEY_PEM` - Contents of `private_key_pkcs8.pem`
   - `SESSION_PUBLIC_KEY_PEM` - Contents of `public_key.pem`

See `KEYS.md` for complete key management guide.

## Configuration

### Cookie Parameters
- **Name:** `BA_SessionCookie` (configurable)
- **Max-Age:** 3600 seconds (1 hour, configurable)
- **Attributes:** HttpOnly, Secure, SameSite=Strict, Path=/

### Policy Options

**Inbound Policy (`auth.ts`):**
```typescript
{
  cookieName?: string;      // Default: "BA_SessionCookie"
  cookieMaxAge?: number;    // Default: 3600 (1 hour)
}
```

**Outbound Policy (`session-response.ts`):**
```typescript
{
  cookieName?: string;      // Default: "BA_SessionCookie"
}
```

## Workflow

### Initial Request (No Cookie)
1. JWT token validated by Zuplo (handled separately)
2. Policy extracts `sid` from `request.user.data.sid`
3. Session ID is signed using RS512
4. Token/session mapping stored in distributed storage
5. Cookie set in response with signed session ID

### Subsequent Requests (With Cookie)
1. JWT token validated by Zuplo
2. Policy extracts cookie and verifies signature
3. Validates session ID matches token's `sid`
4. Checks blacklist status in distributed storage
5. Validates token/session mapping
6. Request forwarded if all checks pass

### Validation Failures
- **401:** No JWT token or no `sid` in token
- **403:** Invalid cookie signature, session mismatch, blacklisted session, or invalid mapping

## TODO Items

1. **Token Refresh Logic**
   - Re-issue cookie with new expiry when JWT is refreshed
   - Currently marked as TODO in code

2. **Production Storage**
   - Replace mock storage with actual distributed storage
   - Implement proper key management for RSA keys

3. **Monitoring & Logging**
   - Add metrics for session validation success/failure
   - Track blacklist operations

## Testing

To test the implementation:

1. Send request with valid JWT token (no cookie)
   - Should receive `Set-Cookie` header in response
   
2. Send request with JWT token and valid cookie
   - Should pass validation
   
3. Send request with JWT token and invalid/mismatched cookie
   - Should receive 403 Forbidden

## Security Notes

- RSA keys are embedded for PoC only
- Cookie is HttpOnly, Secure, and SameSite=Strict
- Session IDs are signed, not encrypted (session ID itself is not sensitive)
- Token/session mapping prevents session hijacking
- Blacklist functionality allows immediate session termination

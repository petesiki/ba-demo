# Key Management Guide

## Current Setup

✅ **Keys are already configured in Zuplo environment variables:**
- `SESSION_PRIVATE_KEY_PEM` 
- `SESSION_PUBLIC_KEY_PEM`

The session management system uses these RSA keys for signing session IDs with RS512 algorithm.

## Key Rotation (When Needed)

To rotate keys in the future:

### 1. Generate New Keys

```bash
# Generate private key
openssl genrsa -out private_key.pem 2048

# Generate public key
openssl rsa -in private_key.pem -pubout -out public_key.pem

# Convert private key to PKCS8 format (required by jose library)
openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt -in private_key.pem -out private_key_pkcs8.pem
```

### 2. Update Zuplo Environment Variables

1. Go to Zuplo Dashboard → Settings → Environment Variables
2. Update `SESSION_PRIVATE_KEY_PEM` with contents of `private_key_pkcs8.pem`
3. Update `SESSION_PUBLIC_KEY_PEM` with contents of `public_key.pem`
4. Deploy changes

**Note:** Rotating keys will invalidate all existing sessions. Users will need to re-authenticate.

## Future: Advanced Key Management

For production at scale, consider:

- **Cloud KMS:** AWS KMS, Azure Key Vault, Google Cloud KMS
- **HashiCorp Vault:** Enterprise secret management
- **Zero-downtime rotation:** Support multiple public keys for verification

## Security Best Practices

- ✅ Never commit `.env` or `*.pem` files to git
- ✅ Use different keys for dev/staging/production
- ✅ Rotate keys periodically (e.g., every 90 days)
- ✅ Store keys in secure key management service for production
- ✅ Limit access to keys (principle of least privilege)
- ✅ Monitor key usage and audit access logs
- ❌ Never hardcode keys in source code
- ❌ Never share keys via email or chat
- ❌ Never reuse keys across different environments

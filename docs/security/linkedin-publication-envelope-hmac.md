# LinkedIn publication envelope HMAC contract

**Status:** implemented in backend PR #93; OPEN + DRAFT. No production secret, deployment, migration or automatic publishing is enabled by this change.

## Security model

The Android app MUST NOT hold or derive the backend HMAC key. A client-side HMAC using a shared server secret would expose that secret to APK extraction and would not establish trustworthy client identity.

Instead, the authenticated API issues a **server-side HMAC attestation** after the existing one-use editorial approval ticket is created. Android receives only the opaque signature and relays it unchanged with the exact envelope when enqueueing. The API independently reconstructs the canonical envelope and verifies the signature before invoking the existing session/tenant-bound SQL capability. The database approval ticket remains the authoritative one-use authorization boundary; HMAC does not replace Bearer authentication, tenant membership, approval, idempotency, or SQL capability checks.

## Canonical envelope v1

UTF-8 JSON, sorted keys, compact separators (, and :), no NaN/Infinity, no Unicode escaping. Exactly these fields are signed:

- schema_version: integer 1
- tenant_id, client_post_id, approval_id: canonical UUID strings
- post_number: positive integer or null
- title: normalized trimmed string or null
- content: normalized trimmed text, 10–3000 characters
- visibility: exactly PUBLIC
- scheduled_for: normalized timezone-aware UTC ISO-8601 timestamp

The signature is v1:<lowercase-hex-HMAC-SHA256>. Verification uses constant-time hmac.compare_digest. Unknown fields, schema versions, malformed signatures and missing keys fail closed.

## API sequence

1. Android calls POST /api/v1/linkedin/publications/approvals with authenticated Bearer session, X-Tenant-ID, and the exact intended post fields.
2. Backend creates/reuses the existing 15-minute, one-use approval ticket and returns approval_id, envelope_version=1, and envelope_signature.
3. Android stores the opaque signature with that exact approved snapshot. Any change to tenant, post ID, approval ID, number, title, content, visibility or schedule requires a new approval/signature.
4. Android calls POST /api/v1/linkedin/publications with the same fields, approval_id, and envelope_signature.
5. Backend verifies HMAC before the existing SQL capability consumes the ticket and inserts the tenant-scoped queue row. Invalid/mismatched signatures return 403; unavailable server key returns 503.

## Backend key provisioning

- Environment variable: LINKEDIN_ENVELOPE_HMAC_KEY.
- Value: URL-safe Base64 encoding of exactly 32 cryptographically random bytes.
- Generate offline with Python: python -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('='))"
- Store only in the backend secret manager (e.g. Render environment); never in Android, repository, logs, API responses or Notion.
- PR #93 does not set or rotate production secrets. Until the key is provisioned in a controlled staging environment, the approval/enqueue endpoints fail closed with HTTP 503.

## Automatic publishing

The existing worker entrypoint already requires LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED=true; its default is false and the PR preserves this. No environment variable is changed and no scheduled job, OAuth connection, publication, migration or deployment is activated by this PR. Individual editorial approval remains mandatory even after a separately authorized rollout.

## Validation

Run the full backend unittest/PostgreSQL workflow. New unit tests cover deterministic canonicalization, UTF-8, key format/length, signature version, tampering of bound fields, wrong keys, malformed signatures and fail-closed schema handling. Existing API integration tests must additionally exercise approval-signature issuance, exact-envelope enqueue, tampering rejection and replay behavior.

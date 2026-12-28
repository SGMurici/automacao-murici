# Customer-owned Gmail OAuth Flask adapter

**Status:** Draft / fail-closed proposal. Do not deploy or grant runtime role membership from this change.

## Routes

- `POST /api/v1/gmail/oauth/start`: requires `Authorization: Bearer <session>` and `X-Tenant-ID`. The tenant is only a selector; migration 0038 derives user and active membership from the SHA-256 session digest and enforces recent authentication. Request body identity fields are not accepted.
- `GET /api/v1/gmail/oauth/callback`: public Google redirect endpoint. The only authorization correlation is a 256-bit random state whose SHA-256 digest is stored in the session-bound state table. The callback reads only encrypted PKCE verifier material, exchanges the code with PKCE, verifies the exact Gmail readonly scope, calls Gmail `users.getProfile` to obtain the account email, encrypts both tokens, then invokes atomic completion 0040. The state is consumed in the same transaction as connection upsert and ticket creation.
- `POST /api/v1/gmail/oauth/complete`: requires the same active Bearer session and tenant selector; consumes the one-time completion ticket through 0039.
- `GET /api/v1/gmail/connections`: lists only metadata returned by 0041; token ciphertext is never returned.
- `POST /api/v1/gmail/connections/{connection_id}/revoke`: performs local per-connection revocation through 0041.

## Token handling

Access and refresh tokens are encrypted using the existing `TOKEN_ENCRYPTION_KEY` and passed as bytea ciphertext to SQL. No token, authorization code or PKCE verifier is returned to the UI or logged. Responses containing the one-time completion ticket use `Cache-Control: no-store`.

Google can omit `refresh_token` on reauthorization. Migration 0040 now preserves the existing encrypted refresh token only when the same user/tenant/account already has one. A new connection without a refresh token is rejected atomically. The adapter accepts a missing refresh token only for this SQL preservation path.

## Required configuration and gates

- Add the exact HTTPS callback URI `GOOGLE_GMAIL_REDIRECT_URI` to Google OAuth client configuration and environment only after the security review.
- The Google OAuth client must be configured for the Gmail readonly scope. This adapter does not request Gmail send or Drive scopes.
- The deployed database login does not yet have an approved membership in `kappa_api_oauth_executor`. Until the DB role ownership/ACL and runtime-principal mapping are reconciled, all database calls fail closed. Do not grant membership ad hoc.
- Local revocation in 0041 clears stored ciphertext but does not call Google's remote token-revocation endpoint. Remote revocation remains a separate service operation.
- The legacy `/google/login` and `/google/callback` routes remain untouched for the existing Drive workflow. The new Gmail customer flow has separate versioned routes and does not reuse fixed SG/Drive1 labels.
- This is not a worker implementation. Token retrieval, refresh concurrency, event lease binding, reauthorization-required transition and Gmail triage isolation remain out of scope.

## Validation

Unit tests mock Google and PostgreSQL boundaries. The disposable PostgreSQL integration suite covers the real SQL roles and verifies that reauthorization without a new refresh token preserves the existing ciphertext, while a first-time connection without one is rejected and rolled back. CI on this branch must pass before the adapter is considered validated.

No Neon migration, secret, role membership, Render configuration, Google Console configuration, production route or deployment is changed by this proposal.

# LinkedIn text publication queue API

## Scope
This increment implements the authenticated, tenant-scoped text queue used by the Android client. Image upload, image generation, analytics, and live publishing are explicitly out of scope for the initial release.

## Client contract
- `POST /api/v1/linkedin/publications`
- `GET /api/v1/linkedin/publications`
- Authentication: `Authorization: Bearer <session>`
- Tenant selection: `X-Tenant-ID: <tenant UUID>`
- The POST body must repeat the same `tenant_id` and include `client_post_id`, `title`, `content`, and timezone-aware `scheduled_for`. `post_number` is optional.

The API validates the session, active user, and active tenant membership in the SQL statement that inserts or reads queue data. New client rows remain in `aguardando_conexao`; they are not represented as externally scheduled or published. It does not trust a user ID supplied by the client.

## Idempotency
The pair `tenant_id + client_post_id` is the idempotency key. A canonical SHA-256 payload hash covers post number, title, text, and normalized scheduled time. Repeating the same request returns the original queue item; reusing the key with changed content or schedule returns HTTP 409.

## Dispatch isolation
The existing legacy scheduler is global and uses a singleton LinkedIn account token. It must never pick up tenant-scoped rows. This change:
- limits legacy lease recovery to `tenant_id IS NULL`;
- limits legacy dispatch selection to `tenant_id IS NULL`;
- updates the legacy scheduler schema check to the legacy-only partial unique index created by migration 0022.

Tenant-scoped rows can now be created and listed, but they are intentionally not published by the legacy worker. A separate tenant-aware text worker, using the active LinkedIn connection belonging to the same tenant, is the next backend increment. No live LinkedIn account is connected and no publication is sent.

## Validation
GitHub Actions CI is required before this branch is considered validated. No production deploy, migration execution, OAuth consent, live publication, image provider, or paid service is part of this change.

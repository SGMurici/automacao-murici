# LinkedIn-only bootstrap profile — dependency design

Status: **design proposal; no schema, runtime, or infrastructure changes authorized by this document.** This profile is intended to remove unrelated Google/Gmail and editorial-analytics prerequisites from the LinkedIn text publisher without weakening tenant isolation or changing the existing production schema.

## Executive decision

A LinkedIn-only bootstrap profile is technically viable, but it is **not** safe to obtain it by simply skipping migrations or replaying the current 0050–0061 test fixture. The profile must provide the exact logical contracts expected by the LinkedIn capability sequence through provider-scoped, versioned foundation migrations and an explicit migration manifest.

The current 0050–0061 implementation can remain the capability layer. Its prerequisites must be supplied by a deliberately designed LinkedIn-only foundation rather than by fabricating Google tables or a placeholder editorial schema.

## Evidence from the current branch

1. `0002_identity_core.sql` creates the core principal, tenant, membership, session, and `external_connections` tables. The resolver added in 0038 also requires `auth_sessions.authenticated_at`, introduced by the identity/session freshness sequence (0006).
2. `0015_operational_scheduler_analytics_schema.sql` creates both analytics tables and the publication queue, but explicitly requires a pre-existing `editorial_posts` table. It creates foreign keys from `linkedin_post_metrics.editorial_post_id` and `linkedin_publish_queue.editorial_post_id` to that editorial table. The repository's operational migration test supplies only a synthetic `editorial_posts(id BIGSERIAL PRIMARY KEY)`; this is a test stub, not the canonical editorial schema.
3. The implementation contract identifies `0022_linkedin_tenant_queue.sql` as the tenant queue extension and `0023_client_linkedin_oauth.sql` as the LinkedIn state/ticket table source.
4. The implementation contract identifies `0028_oauth_ticket_tenant_provider_fks.sql` as a composite ticket-to-connection ownership/provider constraint migration. It also changes Google and Microsoft OAuth ticket structures, so it is not a provider-isolated prerequisite.
5. `0038_google_gmail_session_bound_oauth_capability.sql` creates the trusted session-to-tenant resolver used by LinkedIn, but it also creates a Gmail state-creation function and grants INSERT on `client_google_oauth_states`. That migration therefore couples the resolver to an unrecovered Google table source.
6. `0050_linkedin_session_bound_oauth_capabilities.sql` checks for LinkedIn OAuth state/ticket tables, `external_connections`, the session resolver, and capability roles. Its callback completion relies on the partial unique index for non-Gmail external connections and the `connection_purpose` column. The migration header documents 0023, 0028 and 0038 as prerequisites.
7. The LinkedIn PostgreSQL harness manually creates roles, identity tables, LinkedIn OAuth tables, `external_connections`, the queue and the session resolver, then applies 0050–0061. It does not replay the identity, relational, queue or resolver foundation from an empty database. Its passing result proves capability behavior against the fixture, not clean-bootstrap correctness.
8. The worker is already a separate process: `linkedin_publish_worker.py` uses the narrow SQL adapter `linkedin_publish_capabilities.py` and does not import the Flask app or Gmail modules. The HTTP API is hosted through `app.py`, which currently imports and registers Gmail-related modules as part of the shared application. Whether those imports can run without Google credentials must be verified before claiming a fully isolated LinkedIn web profile.

## Proposed profile boundaries

### A. Keep the identity and session contract

Retain the reviewed identity/session foundation needed by the LinkedIn API:
- `0001_oauth_states.sql`, `0002_identity_core.sql`, `0003_account_deletion.sql`, `0005_otp_request_limits.sql`, `0006_session_authentication_freshness.sql`, and the specifically reviewed identity hardening migrations from the existing identity test manifest.
- Preserve active user, non-deleted account, unexpired/non-revoked session, active tenant membership, and recent-authentication checks for OAuth initiation.
- Do not apply the blocked GUC-trusting 0033–0035 capability path as a shortcut. The LinkedIn profile must use the session-bound resolver and fixed-purpose SQL capabilities.

The exact minimum identity manifest still requires dependency review; this list is a candidate based on the current identity test manifest, not an execution instruction.

### B. Replace the broad operational prerequisite with a LinkedIn publication foundation

Do not require `0015` merely to obtain a queue. Define a versioned LinkedIn-only foundation contract that:
- creates the queue columns and indexes required by 0051–0061 and the tenant-scoped API;
- preserves the legacy scheduler compatibility fields only where runtime inspection proves they are still required;
- does not create analytics snapshots or collection-run tables;
- does not create a fake `editorial_posts` table or a misleading `editorial_post_id` foreign key;
- includes the server-side approval identifier/hash relationship and all queue columns used by the worker, recovery, reconciliation and account-deletion gates;
- documents how existing installations using 0015 retain their current schema and how the new profile differs.

Before defining the DDL, inventory every SQL reference to `linkedin_publish_queue` across the legacy scheduler, current API, worker, account-deletion code and tests. The profile must not break legacy rows or silently route tenant rows into the legacy scheduler.

### C. Supply LinkedIn-only OAuth relational contracts

Create the LinkedIn state and one-time ticket tables with the exact constraints required by 0050, 0060 and the callback adapter:
- state hash primary key, user and tenant ownership, expiry and single-use consumption;
- ticket hash primary key, user and tenant ownership, exact external connection binding, expiry and single-use consumption;
- provider fixed to LinkedIn and composite ownership/provider foreign keys;
- external connection uniqueness for LinkedIn member identity within a tenant, while preventing one user's callback from overwriting another user's connection.

The LinkedIn profile should not create placeholder Google or Microsoft OAuth tables just to satisfy 0028. Instead, provide the exact LinkedIn-specific equivalent of the required composite ownership/provider constraints. This must be compared against the recovered 0023/0028 contracts and existing homologation catalog before adoption.

### D. Decouple the trusted session resolver from Gmail

The resolver logic in 0038 is useful and should be retained, but it must not require the Google state table or grant Google-specific privileges in the LinkedIn-only profile.

Preferred design:
- extract the resolver into a narrowly scoped, provider-neutral foundation migration;
- grant its capability owner only the SELECT columns needed from `auth_sessions`, `app_users` and `tenant_memberships`;
- keep the resolver non-executable by runtime roles; only fixed-purpose wrappers may invoke it;
- pin `search_path=pg_catalog`, use SECURITY DEFINER with a NOLOGIN/NOINHERIT owner, and validate ownership/ACL invariants;
- test expired/revoked sessions, inactive/deleted users, inactive memberships, cross-tenant selectors and recent-authentication boundaries.

Do not edit already-versioned migrations 0038 or 0050 in place. Implement the provider-neutral foundation as a new forward-only profile migration and keep the original full-KAPPA path intact. The exact migration number and whether the same resolver object can be shared by both profiles must be settled after checking the complete migration inventory.

### E. Retain the LinkedIn capability sequence

Once the profile foundation satisfies the logical contracts, apply 0050–0061 in strict order, with roles provisioned through reviewed scripts. Preserve:
- one-time OAuth state and ticket semantics;
- tenant/member-scoped queue creation and listing;
- dispatch-intent serialization against revocation;
- manual reconciliation for ambiguous outcomes;
- pre-dispatch lease recovery and no blind retry after an ambiguous provider request;
- per-post server-side approval;
- active-account and membership gates;
- OAuth denial-state consumption;
- column-scoped queue UPDATE privileges.

No runtime login membership should be activated until the exact role graph, ACLs and database identity checks are validated.


## Runtime queue inventory — confirmed from current backend source

The runtime inspection narrows the profile boundary further:

- The tenant-scoped publication API (`linkedin_publications_api.py`) uses the session-bound SQL capabilities for approval issuance, queue creation/listing and uncertain-outcome reconciliation. It does not issue direct SQL against `linkedin_publish_queue`.
- The dedicated publisher worker (`linkedin_publish_worker.py`) calls only the narrow functions in `linkedin_publish_capabilities.py`; it does not directly select or update the queue and does not import `app.py` or Gmail modules.
- The legacy scheduler in `app.py` explicitly selects only rows with `tenant_id IS NULL`. Its lease recovery and finalization update the legacy queue directly. On success it inserts a row into `editorial_posts` and stores the resulting `editorial_post_id` back on the queue row. This path therefore genuinely requires the canonical editorial schema and the legacy queue contract.
- The legacy enqueue route checks `editorial_posts` for an existing `post_number` before inserting an unscoped queue row. It also depends on the legacy editorial schema.
- `require_scheduler_schema()` checks the legacy queue shape, including `editorial_post_id`, and requires the legacy reservation index. Scheduler endpoints call this check before operating.
- Analytics routes call `require_analytics_schema()`, which validates `linkedin_post_metrics`, `linkedin_metrics_collection_runs` and the metrics index. These objects are not required by the tenant worker's publication adapter.
- `account_deletion_core.py` checks for the queue and the `requested_by_user_id` / `dispatch_intent_at` columns. It fails closed when an old queue cannot attribute in-flight work; it does not require `editorial_posts` for the LinkedIn dispatch safety check.

### Runtime decision

A LinkedIn-only profile must not run the legacy scheduler, legacy unscoped enqueue path, or analytics endpoints against a reduced schema. The cleanest isolation is a dedicated LinkedIn HTTP entrypoint that exposes only the authenticated LinkedIn OAuth and tenant publication blueprints while reusing the existing identity/session tables and SQL capabilities. The existing full KAPPA `app.py` and legacy scheduler remain unchanged for installations that use the editorial schema.

Before implementation, verify the required Bearer-session issuance/login routes remain available to the Android app, or keep identity/authentication on the existing API and route only LinkedIn-specific endpoints through the dedicated publisher entrypoint. Also test module startup with Google/Gmail credentials absent. Do not simply point the current Render web service at a new entrypoint: that would remove unrelated KAPPA routes unless routing is deliberately preserved.


## HTTP runtime and readiness profile — follow-up inspection

A second runtime pass found that a separate HTTP service is not yet justified:

- `app.py` registers `gmail_oauth_bp`, but `gmail_oauth.py` validates Google client ID/secret/redirect URI inside request-time configuration helpers. The inspected module has no import-time Google credential failure. The Gmail workflow module also showed no import-time environment validation in the inspected source.
- The existing identity endpoints live in `app.py`: signup/login OTP request and verify, `/api/v1/me`, session rotation and logout. A standalone LinkedIn-only app would need to preserve or proxy these routes, otherwise the Android client could lose the session-issuance path.
- The current `/readiness` endpoint unconditionally includes `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in its required settings. Thus a LinkedIn-only configuration can start the process but will fail the current readiness check without Google credentials.
- The auth-route readiness gate is separate and requires `AUTH_ROUTES_ENABLED`, independent identity/OTP/rate-limit peppers, a valid identity encryption key distinct from the token key and peppers, outbox key validation, terms/privacy policy versions, and trusted proxy configuration. SMTP is documented in the code as belonging to the isolated delivery worker, not the HTTP API.
- The legacy scheduler and analytics functions are defined in the same module and remain routable. Their use must be explicitly disabled in a reduced profile; relying on them to fail later due to missing schema is not an acceptable deployment boundary.

### Updated runtime recommendation

Prefer keeping the existing Flask application and its identity/session endpoints, but add a tested deployment-profile switch (for example, `KAPPA_DEPLOYMENT_PROFILE=linkedin_publisher`) that:
1. makes `/readiness` validate only the configuration required by the selected profile, while retaining the independent auth-route readiness checks;
2. disables Google/Gmail and legacy single-account LinkedIn routes when their providers are not configured;
3. disables the legacy unscoped scheduler/enqueue and analytics endpoints for the LinkedIn-only profile;
4. leaves the tenant-scoped LinkedIn OAuth/publication endpoints and existing identity/session endpoints enabled;
5. keeps the dedicated `linkedin_publish_worker.py` process separate and subject to its own database-login, role-membership, encryption-key and API-version preflight.

This avoids a second web service and preserves the Android login/session contract, reducing infrastructure cost and route duplication. Do not implement the profile switch until endpoint-level feature gates and route tests prove that no legacy endpoint can dispatch tenant rows or require the editorial/analytics schema. The full KAPPA profile remains the default and unchanged.

## Required implementation work before calling this profile supported

1. Produce a machine-readable, ordered migration manifest for the LinkedIn-only profile. Every migration must be named; no glob application.
2. Compare the logical schema produced by the new foundation with the relevant objects in the existing 0022/0023/0028/0015 path.
3. Inventory every production reference to the queue and identify legacy-only columns/behaviors.
4. Inspect all 0038 resolver dependencies and prove the provider-neutral migration has no Google table, Google ticket or Gmail-specific privilege dependency.
5. Verify the 0050 external-connection conflict target and required partial unique index against the new foundation.
6. Verify the exact queue columns used by 0051–0061, including approval, dispatch intent, lease, retry, reconciliation and deletion coordination.
7. Create a separate clean-bootstrap harness starting from an empty PostgreSQL 16 database and repeat on 18.7. The harness must apply only the profile manifest and must not hand-create any application table or resolver.
8. Validate roles, ownership, SECURITY DEFINER/search_path, PUBLIC ACLs, direct runtime table access, constraints, indexes, FK behavior and sequence privileges after each migration.
9. Exercise OAuth start/callback/ticket/revocation and publication approval/create/claim/token-read/finalize/reconcile flows using real NOLOGIN executor roles.
10. Run the full backend regression suite and worker provider tests on the exact candidate SHA.
11. Verify the Flask API app starts and serves LinkedIn endpoints with Google/Gmail credentials absent; if it does not, isolate the LinkedIn HTTP entrypoint without changing the existing full KAPPA app.
12. Reconcile existing Neon catalog/ledger state separately. A clean-bootstrap profile does not authorize applying migrations to any shared or production branch.

## Explicitly out of scope

- Applying any migration to Neon or another shared database.
- Creating LOGIN roles, passwords, runtime memberships or database URLs.
- Changing Render services, cron schedules, secrets or deployments.
- Registering LinkedIn OAuth credentials or initiating real OAuth.
- Publishing a real post or bypassing the per-post editorial approval ticket.
- Removing or rewriting the existing full KAPPA/Google path.

## Recommendation

Adopt a **separate LinkedIn-only bootstrap profile** rather than forcing the full KAPPA migration chain to serve a narrow publisher deployment. This reduces unrelated schema and operational coupling while preserving the same identity, authorization, approval and worker security contracts. Keep the existing full KAPPA path unchanged. Implement the profile in an isolated branch with a clean PostgreSQL 16/18.7 harness before considering any shared-database or Render action.

The design is not yet a release artifact. It becomes supportable only when the queue runtime inventory, exact migration manifest and empty-database harness are complete.


## Follow-up dependency trace — generic OAuth state and global administrator

A direct call-site pass in `app.py` resolves two earlier candidate questions:

- The generic `oauth_states` table is read/written by `create_server_oauth_state` / `consume_server_oauth_state`. The only production call sites found in the inspected `app.py` are the legacy browser `/linkedin/callback` flow and the legacy Google browser OAuth start/callback flow. The tenant-scoped LinkedIn mobile/API flow uses `client_linkedin_oauth_states` and `client_linkedin_oauth_tickets` instead. Therefore `0001_oauth_states.sql` is a viable exclusion candidate for the LinkedIn publisher profile only if both generic browser OAuth flows are explicitly disabled and route tests prove they cannot be reached. Keep 0001 in the full KAPPA profile.
- `global_admin_core` is used by `/api/v1/admin/session` and by account-deletion protection. The deletion route explicitly handles `GlobalAdministratorMustBeRevoked`; the global-admin guard prevents an active platform administrator from deleting their own account without a separate revocation process. Consequently `0012_global_administrators.sql` cannot be excluded while these routes and the current account-deletion contract remain enabled. Retain 0012 in the LinkedIn profile unless a future, separately reviewed profile deliberately disables/replaces those endpoints.

The dependency trace narrows the candidate manifest but does not yet authorize migration exclusion. The profile implementation must use explicit route gates and tests, not rely on missing tables to make disabled features fail at runtime.


## Identity foundation — exact existing test manifest reviewed

The canonical identity PostgreSQL test harness explicitly applies this ordered subset:

1. `0001_oauth_states.sql`
2. `0002_identity_core.sql`
3. `0003_account_deletion.sql`
4. `0005_otp_request_limits.sql`
5. `0006_session_authentication_freshness.sql`
6. `0009_identity_otp_hardening.sql`
7. `0010_otp_signup_policy_versions.sql`
8. `0011_otp_email_transactional_outbox.sql`
9. `0012_global_administrators.sql`
10. `0013_otp_delivery_uncertainty.sql`
11. `0014_identity_hash_format_constraints.sql`

This is the identity regression baseline, not yet the LinkedIn-only minimum. The Android signup/login routes use the shared identity/OTP flow. The OTP email outbox is a separate delivery process and must remain available while that onboarding contract is retained.

### Initial classification

| Migration | Evidence and treatment |
|---|---|
| 0001 | Generic browser OAuth state. Candidate exclusion only when legacy Google and browser LinkedIn OAuth routes are explicitly disabled; keep in full KAPPA. |
| 0002 | Users, identities, tenants, memberships, sessions, external connections. Required. |
| 0003 | Account-deletion request/step ledger and user deletion state. Retain. |
| 0005 | OTP rate-limit ledger. Required while current OTP routes remain enabled. |
| 0006 | Adds `auth_sessions.authenticated_at`, required by recent-authentication resolver. Required. |
| 0009 | OTP ownership and delivery lifecycle. Required for current onboarding flow. |
| 0010 | Signup terms/privacy policy versions. Required for current consent contract. |
| 0011 | Transactional OTP email outbox. Retain while current onboarding/delivery worker is used. |
| 0012 | Global administrator table. Required by `/api/v1/admin/session` and account-deletion protection. |
| 0013 | Uncertain OTP delivery and lease semantics. Retain while current outbox worker is used. |
| 0014 | Hash-format integrity for identity, OTP, session and generic OAuth state. Retain identity/session checks; if 0001 is excluded, move its OAuth-state hash check into a new profile migration, never rewrite history. |

The exact executable manifest still requires route/startup and worker contract tests. Do not exclude a migration solely because the publisher's narrow worker does not call it.

## CI evidence — PR #72 documentation revision

GitHub Actions Backend regression tests Run #1812 (`49048816587`) completed with SUCCESS on the exact documentation HEAD `4e0fd4dec14fea645e381acaee017b7f62da3d4a`. Both PostgreSQL 16 and PostgreSQL 18.7 jobs completed successfully, including application compilation and backend regression/PostgreSQL integration tests. This validates the existing suite on that SHA, not the LinkedIn-only clean bootstrap.


## Relational migration dependencies — 0017, 0024 and 0029

A targeted pass through the relational migrations established additional exact contracts for the new foundation:

- `0017_scope_connection_purpose_to_gmail.sql` makes `external_connections.connection_purpose` nullable for non-Gmail providers and creates the partial unique index `uq_external_connections_non_gmail` on `(tenant_id, provider, external_account_id)` where `provider <> 'google_gmail'`. The LinkedIn OAuth callback in 0050 uses that exact conflict target. A LinkedIn-only foundation must supply a compatible partial unique index and the `connection_purpose` column with LinkedIn constrained to NULL; it must not import Gmail-specific purpose rows or create a fake Gmail schema.
- `0024_linkedin_tenant_publication_result.sql` adds `linkedin_publish_queue.external_connection_id` and `linkedin_post_url`, plus the tenant due index. Both are part of the publication result/provenance contract used by the later worker/API capabilities.
- `0029_linkedin_queue_snapshot_tenant_fks.sql` adds the composite queue-to-connection tenant FK and the unique `(id, tenant_id)` indexes. Its analytics-snapshot FK changes are analytics-only and need not be part of the publisher profile, but the queue-side composite FK and supporting indexes must be reproduced in the new foundation.
- `0027_linkedin_analytics_composite_tenant_fks.sql` is tied to LinkedIn analytics connection/ticket tables and is not a direct prerequisite for text publication. Do not include its analytics-only tables in the reduced profile.

The new foundation therefore needs to reproduce the logical contracts of 0017's non-Gmail uniqueness, 0024's publication provenance columns, and 0029's queue tenant-bound connection relationship without applying those mixed-purpose migrations wholesale. Existing versioned migrations remain untouched. This is a design finding only; no DDL has been written or applied.


## Exact clean-bootstrap gap — current PostgreSQL harness uses hand-built fixtures

The setup in `tests/test_linkedin_session_bound_oauth_postgres.py` was inspected directly. Before it applies the later capability migrations, it manually creates the following objects inside a test schema:

- `auth_sessions` with `authenticated_at`;
- `client_linkedin_oauth_states`;
- `external_connections`, including `connection_purpose`, provider/user/tenant ownership and a partial unique non-Gmail index;
- `linkedin_publish_queue` with the pre-capability publication columns;
- `client_linkedin_oauth_tickets`, including provider-bound composite ownership FK;
- `kappa_resolve_session_tenant_context(...)`, including its SECURITY DEFINER body and session/tenant checks.

The fixture's queue baseline includes `id`, `tenant_id`, `client_post_id`, `content_hash`, `post_number`, `external_connection_id`, `title`, `content`, `scheduled_for`, `status`, `attempts`, `locked_at`, `reconciliation_required_at`, `published_at`, `linkedin_post_id`, `linkedin_post_url`, `error_message`, `created_at` and `updated_at`. Later migrations add the worker lease/requester fields, dispatch intent, approval ticket and ACL restrictions.

This is a valuable capability integration test, but it is not a migration bootstrap test: it manually supplies the very tables, columns, indexes, provider ticket constraints and resolver whose historical migration sources are incomplete or coupled to other providers. It also does not prove that the composite queue-to-connection tenant FK from 0029 is present in a truly clean reduced profile.

### Newly confirmed source gap: connection_purpose

The identity core migration 0002 creates `external_connections` without a `connection_purpose` column. Migration 0017 alters that column but does not add it. The LinkedIn OAuth capability 0050 and its callback use the column, while the existing LinkedIn test fixture creates it manually. The original migration that first adds this column has not been identified in the versioned migration tree. This is a concrete clean-bootstrap gap, not an assumption to paper over.

The LinkedIn-only foundation must create `connection_purpose` explicitly with a provider-aware constraint: LinkedIn uses NULL; Gmail-specific values and rows are absent from this profile. It must create the exact partial unique non-Gmail index used by the 0050 `ON CONFLICT` target. The profile must not silently apply 0017 before its column exists.

### Proposed migration layers for the reduced profile

The executable manifest should be explicit and profile-specific, with these ordered layers:

1. **Identity/account lifecycle:** retain the required identity, tenant, membership, session freshness, OTP, consent-version, outbox, global-admin and account-deletion contracts. The existing 0002/0003/0005/0006/0009/0010/0011/0012/0013/0014 sources may be reused only after checking each migration's assumptions. Generic browser OAuth state (0001) can be omitted only with explicit route gates and a profile-specific replacement for the relevant identity/hash checks in 0014.
2. **LinkedIn connection and OAuth foundation:** create `external_connections.connection_purpose`, its LinkedIn-safe constraint and non-Gmail partial unique index; create only `client_linkedin_oauth_states` and provider/owner/tenant-bound `client_linkedin_oauth_tickets`; include the exact composite unique keys/FKs required by callback completion. Do not create Google/Microsoft OAuth state/ticket tables.
3. **Publisher queue foundation:** create a new tenant-only queue baseline from the fields above, with `requested_by_user_id` ownership, `external_connection_id`, the queue-to-connection composite tenant FK, tenant/client-post uniqueness, safe reserved-post-number uniqueness and dispatch indexes. Do not include `editorial_post_id`, any FK to `editorial_posts`, analytics snapshots, metrics tables or legacy global scheduler indexes.
4. **Provider-neutral session resolver:** implement the 0038 session/tenant resolver contract in a new migration without copying the Gmail state-creation function or any reference to Google tables. Require a live non-revoked session, active user, active tenant membership and optional recent-authentication window; bind SECURITY DEFINER owner, fixed search_path, grants and negative ACL assertions.
5. **LinkedIn capability layer:** apply/adapt the LinkedIn OAuth, worker, API, dispatch-intent, uncertain-reconciliation, lease recovery, approval, active-account, denial-consumption and column-scoped ACL contracts represented by 0050–0061. Any migration that assumes an earlier mixed-purpose object must be adjusted in a new profile-specific migration, never by editing historical files.
6. **Runtime roles:** provision NOLOGIN capability owner and API/worker executor roles as a separate controlled database bootstrap step. The current runtime LOGIN script deliberately creates no memberships, passwords or direct grants; 0050/0051 fail closed when required NOLOGIN roles are absent. Do not combine role creation, credentials and workload memberships into the schema manifest.

### Clean-bootstrap acceptance criteria

The new harness must start from a genuinely empty PostgreSQL database, apply the declared profile manifest and create no application table, index, ticket constraint, role or resolver by hand in test setup. It must then run:
- migration-order/idempotency and catalog assertions;
- negative ACL tests for PUBLIC, API executor and worker executor;
- cross-tenant and cross-user OAuth ticket and queue FK rejection;
- approval payload/hash binding and one-time consumption;
- lease claim, token read, dispatch intent, retry, uncertain result, recovery and manual reconciliation;
- account deletion while a publication is queued, processing or uncertain;
- full regression tests in PostgreSQL 16 and 18.7.

Until this exists, the existing PostgreSQL capability tests must be described as fixture-backed integration tests, not clean-bootstrap evidence.


## HTTP route registration audit — full KAPPA app needs explicit profile gates

A direct registration and route audit of `app.py` confirms that the existing Flask app currently imports and registers both provider families unconditionally:

- Imports `gmail_workflow`, `gmail_oauth_bp`, `linkedin_oauth_bp`, and `create_linkedin_publications_blueprint`.
- Registers `gmail_oauth_bp` and the legacy browser `linkedin_oauth_bp` near app construction.
- Registers the tenant-scoped LinkedIn publication API blueprint separately.
- Defines legacy `/linkedin/login`, `/linkedin/callback`, `/linkedin/publish` and scheduler endpoints in the same module.
- Defines analytics endpoints and guards their schema at request time with `require_analytics_schema()`.
- Scheduler routes guard the legacy queue with `require_scheduler_schema()`.
- `/readiness` is implemented in the same app and currently performs full-profile configuration checks.

This makes a missing Google credential an insufficient feature gate: the Google and legacy browser LinkedIn blueprints are still registered. The deployment profile must conditionally register the tenant-scoped publisher blueprint and the identity/session routes, while not registering Google/Gmail and legacy browser OAuth blueprints or exposing legacy publish/scheduler/analytics endpoints. The profile must also avoid imports whose module-level behavior could initialize provider-specific services; import/registration should be tested with Google/Gmail credentials absent.

### Required route-level regression assertions

For `KAPPA_DEPLOYMENT_PROFILE=linkedin_publisher`:
- Tenant-scoped LinkedIn OAuth/publication routes and Android identity/session routes are present.
- Google/Gmail blueprints and their OAuth endpoints are absent (404), not merely returning “credentials missing”.
- Legacy browser LinkedIn login/callback/publish and legacy scheduler routes are absent or explicitly return a stable disabled response before touching the database.
- Analytics endpoints are absent/disabled and never call `require_analytics_schema()`.
- Readiness validates only the selected profile's required config while retaining the identity/auth readiness gate.
- The full/default KAPPA profile retains current blueprint registration and route behavior.

The preferred implementation remains a profile switch in the existing web service, not a second service. It must be tested with a route map assertion and HTTP tests under both profiles. No runtime code was changed in this documentation PR.


## Correction — LinkedIn OAuth blueprint ownership and route split

A second source-level inspection corrected the earlier route-registration note: `linkedin_oauth_bp` is **not** the legacy browser OAuth integration. It is the customer-owned, tenant-scoped LinkedIn OAuth blueprint in `linkedin_oauth.py`, and it must remain registered in the `linkedin_publisher` profile. It serves the mobile/session-bound OAuth flow and App Links callback/return routes.

The Google/Gmail OAuth blueprint `gmail_oauth_bp` must be omitted in the LinkedIn publisher profile. Separately, legacy single-account browser LinkedIn endpoints are defined directly in `app.py` (`/linkedin/login`, `/linkedin/callback`, and legacy `/linkedin/publish`) and must be disabled. Do not confuse these with the tenant-scoped `linkedin_oauth_bp` routes or the `linkedin_publications` API blueprint; both tenant-scoped blueprints are required.

The previous sentence implying that `linkedin_oauth_bp` is legacy is superseded by this correction. Route tests must assert that the tenant-scoped LinkedIn OAuth and publication routes remain available while the legacy single-account routes and Gmail blueprint are absent/disabled.

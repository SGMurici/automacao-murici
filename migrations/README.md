# Migration inventory and execution policy

Do not apply every SQL file by glob. The project contains migrations for different subsystems and a preserved legacy migration.

## Identity / OTP baseline used by the isolated PostgreSQL integration suite

Apply in this order to a disposable PostgreSQL schema:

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

The explicit list in `tests/test_identity_migrations_postgres.py` is the test harness source of truth for this subset. This is not blanket authorization to apply the migrations to any shared database.

## Operational scheduler and analytics schema

- `0015_operational_scheduler_analytics_schema.sql` creates the LinkedIn publishing queue, analytics snapshots, collection-run ledger, and required indexes. It requires the existing `editorial_posts` table.
- The migration is additive and idempotent. On an existing queue it adds `reconciliation_required_at` when missing and preserves legacy columns such as historical Drive/media metadata.
- The active backend validates the required schema at runtime but performs no DDL in HTTP or scheduler requests. Apply this migration in a disposable environment and verify it before deploying that code.
- When `0015` is applied, the older `0008_scheduler_lease_recovery.sql` is redundant. Keep `0008` only as a targeted upgrade for legacy databases that already have the queue table and are not applying `0015`.

## Conditional legacy application migrations

- `0007_observation_editorial_post_fk.sql` requires the existing editorial tables and a preflight for orphan observations. Validate independently against a disposable copy of the editorial schema.
- `0008_scheduler_lease_recovery.sql` requires the existing LinkedIn scheduler queue schema. Validate independently against a disposable copy of the scheduler schema when `0015` is not being applied.
- Neither migration is part of the isolated identity-only test subset above.

## Archived / excluded migration

- `legacy/0004_customer_drive_oauth.sql` is preserved for historical traceability only. Customer Google Drive backup is out of product scope. Do not apply this migration to new or existing environments as part of the approved product path.
- The corresponding customer Drive backup modules and tests have been removed from the active integration branch. The historical design note is under `docs/archive/`.

## Recovered KAPPA / OTP source files 0016–0035 — versioned, execution gate open

The 20 recovered SQL sources are now present in this canonical directory, byte-for-byte, with SHA-256 values recorded in `SHA256SUMS.kappa-otp-0016-0035`. Each destination Git blob ID was compared with the corresponding source blob ID in the verified recovery repository; all 20 are identical.

This confirms source-byte identity during transfer; it does **not** prove historical execution or that every file should be applied to every environment.

### Provenance and observed homologation ledger

- 0017–0019 and 0021–0029: source SHA-256 matches the ledger on the queried Neon homologation branch; ledger status `reconciled`, mode `manual_equivalent_sql`.
- 0030–0034: source SHA-256 matches the ledger; status `applied`, mode `segmented_sql_transaction`.
- 0016, 0020 and 0035: no row in the queried ledger table on that branch; execution/provenance remains unconfirmed.
- A missing ledger row is not proof that a migration was never applied. Inspect actual schema and data before any attempt to apply.

### Current homologation catalog check (read-only, 2026-11-26)

Target checked: Neon project `sweet-dust-48417314`, disposable branch `br-delicate-snow-b6qpdscm`, PostgreSQL 18.7.

| Migration(s) | Observed state on this branch | Operational decision |
|---|---|---|
| 0016 | No ledger row. Both `kappa_domain_events` and `kappa_event_deliveries` already exist and contain rows (8 and 9 respectively). | Do not reapply. Reconcile its provenance/DDL against catalog. |
| 0017–0019 | Ledger `reconciled / manual_equivalent_sql`; corresponding constraints/columns are present. | Do not reapply. |
| 0020 | No ledger row. `consent_events_decision_check` still excludes `acknowledged`; current table has no rows. | Candidate for the disposable branch only after explicit approval; not yet applied. |
| 0021–0029 | Ledger `reconciled / manual_equivalent_sql`; catalog reflects the corresponding tables/columns/constraints. | Do not reapply. |
| 0030–0034 | Ledger `applied / segmented_sql_transaction`; 23 capability functions are present. | Do not reapply on this branch. |
| 0035 | No ledger row; its 15 external-connection capability functions are absent. Required OAuth owner/executor roles exist, but the migration's context validator trusts caller-set `app.user_id`, `app.tenant_id` and `app.actor_role` GUCs. | BLOCKED. Do not apply until a trusted server-side session capability prevents valid-user GUC impersonation and independent QA passes. |

The read-only check also found the current `consent_events_decision_check` allows only `granted`, `denied`, and `revoked`; no `acknowledged` rows currently exist. This supports 0020 as the only obvious unapplied schema candidate in this disposable branch, but it does not authorize its application.

### Dependency and execution constraints

- Do not apply all SQL files by glob and do not use the recovery sequence as an execution plan.
- 0027–0029 validate composite foreign keys and require data preflight for tenant/provider mismatches before any fresh environment application.
- 0030–0032 require the OAuth, event and OTP outbox capability roles, owners, executors, protected tables and grants. They are already represented in this homologation branch's catalog/ledger.
- 0033–0035 contain API-facing SECURITY DEFINER capabilities that consume caller-set `app.user_id`, `app.tenant_id` and/or `app.actor_role` GUCs. The inspected backend does not demonstrate a trusted bridge from `auth_sessions` to these GUCs or calls to these wrappers. Do not grant these capabilities to a runtime or apply 0035 until each wrapper derives identity from a validated session (or an equally strong unforgeable context) and independent spoofing tests pass.
- The Python OTP worker still performs direct DML in `otp_email_outbox.py` and does not call the six wrappers from 0032. The least-privilege OTP worker login has EXECUTE on those wrappers but no direct table DML; do not configure the current worker to use that login until its adapter is refactored and integration-tested.
- The production/default Neon branch is a separate environment and currently does not contain this KAPPA schema/ledger. Do not target production with this recovery package.
- The historical ledger records 0030–0034 as segmented SQL transactions, not checksum-aware migration-runner executions.

This directory is now the canonical source location. It is **not yet a blanket approval to apply 0016–0035**. The exact target branch, existing schema, role memberships, ownership, ACLs, RLS/context model, and rollback plan must be validated first.

## Forward security correction 0038 — Gmail session-bound state creation (Draft)

`0038_google_gmail_session_bound_oauth_capability.sql` is a new forward-only capability proposal. It does not rewrite recovered migrations 0030, 0034 or 0035.

- It resolves the user and active tenant membership from `auth_sessions.token_hash`, `app_users`, and `tenant_memberships`; the tenant argument is only a selector.
- It requires an active, non-deleted user, non-revoked/unexpired session, active membership, and `authenticated_at` within 15 minutes.
- The runtime executor receives only the fixed-purpose `gmail_read` state-creation wrapper. The internal resolver and protected tables are not directly accessible to that executor.
- It revokes the legacy GUC-authorized `kappa_create_google_oauth_state` function from the API executor.
- `0039_google_gmail_session_bound_ticket_consumption.sql` adds a session-bound, single-use ticket consumer that derives the principal from the Bearer hash and requires an active `gmail_read` connection; it revokes the old consumer that accepted caller-supplied user/tenant IDs.
- `0040_google_gmail_oauth_callback_completion.sql` provides PKCE-ciphertext-only state read and an atomic callback completion capability: it consumes the state, revalidates active user/membership, upserts the encrypted Gmail-read connection, and creates the one-time app ticket in the same transaction. It revokes the old state consumer that exposed user/tenant and PKCE in separate steps.
- It depends on the existing OAuth owner/executor roles and the client-scoped Google OAuth state table from the recovered schema.
- PostgreSQL integration tests apply the migration in a disposable schema and SET ROLE to real NOLOGIN executor/owner roles.

**Schema provenance note:** the recovered migration directory references `client_google_oauth_states` and `client_google_oauth_tickets` in 0030/0034/0028, but their original `CREATE TABLE` source was not found in the recovered migration files or repository tree. A read-only catalog inspection of homologation branch `br-delicate-snow-b6qpdscm` in project `sweet-dust-48417314` retrieved the current columns, indexes and constraints for both tables and `external_connections`; the 0038 test fixture now mirrors the observed Google state table columns, membership/provider checks, foreign keys and expiry constraint. On that branch, these tables are owned by `neondb_owner`, RLS and FORCE RLS are disabled, and ACLs show owner-only table access. This catalog observation is branch-specific and does not restore missing source provenance or prove production equivalence. Before any application, compare the exact target branch's catalog, ownership, grants and RLS. Do not infer production state from the disposable homologation branch.

**Important limitation:** 0038–0040 implement the database capabilities for Gmail state creation, PKCE read, atomic callback completion and ticket consumption. They do not yet replace the GUC-based Gmail connection status/token read, refresh, reauthorization or revocation capabilities, and they are not integrated into the Flask callback or Gmail worker. Do not cut over runtime or merge/deploy as a complete feature. Therefore it is not safe to cut over Gmail runtime or merge/deploy as a complete feature. PR #41 remains Draft and no target database has been changed.

## Mandatory preflight before any database write

1. Confirm the target project and branch by ID and name.
2. Confirm the migration has not already been applied; inspect schema and data first.
3. Take/verify a restorable snapshot and test restoration.
4. Inspect dependencies, constraints, row counts, locks, and orphan records.
5. Run the migration in an isolated disposable PostgreSQL database and the relevant integration tests.
6. Prepare rollback/recovery steps and expected downtime/lock impact.
7. Obtain explicit authorization for the exact target branch. Production always requires a separate explicit authorization.


## Forward security correction 0041 — Gmail connection status and revocation (Draft)

`0041_google_gmail_session_bound_connection_management.sql` adds two session-bound API capabilities:

- `kappa_read_google_gmail_connection_status_for_session` derives the user and active tenant from the Bearer-session digest, returning only Gmail-read connection metadata. Access and refresh token ciphertext are not returned.
- `kappa_revoke_google_gmail_connection_for_session` revokes only the caller's Gmail-read connection in the selected active tenant, clears local access/refresh ciphertext, records `revoked_at`, and is idempotent.

The API executor receives EXECUTE only on these fixed-purpose wrappers. The NOLOGIN capability owner receives only the additional metadata SELECT columns required by the status view; existing 0040 column grants cover the revocation update. This does not call Google's remote token-revocation endpoint; remote revocation handling remains part of the Flask/service integration slice.

The migration is included in the session-bound Gmail PostgreSQL integration test. It remains a forward-only Draft proposal; do not apply to Neon until exact target catalog, role ownership, ACL/RLS, migration provenance, and rollback are reconciled.


## Gmail callback refresh-token preservation (Draft adapter follow-up)

The customer OAuth Flask adapter in `gmail_oauth.py` uses the existing 0038–0041 capabilities. Google may omit `refresh_token` when a user reauthorizes an account that has already granted offline access. Migration 0040 now accepts a missing refresh-token ciphertext only when the same user/tenant/Google account already has a stored refresh token; the upsert preserves that ciphertext. A first-time connection without a refresh token is rejected and the transaction rolls back, including the OAuth state consumption. This prevents replacing a usable refresh token with NULL or creating a connection that cannot refresh.

The adapter uses separate `/api/v1/gmail/oauth/*` routes and leaves the legacy Google Drive OAuth routes untouched. It requires `GOOGLE_GMAIL_REDIRECT_URI`, exact `gmail.readonly` scope, and approved database runtime membership in `kappa_api_oauth_executor`. No runtime membership or Google Console configuration is included in this Draft.


## 0042 — Gmail worker token retrieval bound to an event lease (Draft)

Migration `0042_google_gmail_worker_lease_token_capability.sql` adds a fixed-purpose token-read capability for the `gmail_integrations` consumer. It returns encrypted token bytes only when a live, unexpired delivery lease, exact Gmail event type, event payload connection ID, event tenant, connection owner scope, active status and exact `gmail.readonly` grant all match. The API OAuth executor and generic event worker executor are denied EXECUTE; only the dedicated `kappa_event_gmail_integrations_executor` role receives it. That role receives no direct table SELECT.

The event contract is `gmail.connection.sync.requested` with a version-1 payload containing only `schema_version` and `external_connection_id`. Migration 0044 adds a session-bound producer at OAuth ticket completion; no dispatcher or worker loop is included. This capability does not decrypt or refresh tokens and does not perform Gmail API work. It depends on the fixed Gmail consumer claim/ack/retry wrappers from PR #39 and a separately reviewed runtime role mapping. Do not apply or grant memberships until those prerequisites and the target catalog are reconciled.


## 0043 — Gmail refresh lease and conditional token rotation (Draft)

`0043_google_gmail_refresh_lease_capability.sql` adds one expiring refresh lease per Gmail connection, acquired only through a live `gmail_integrations` event delivery. The dedicated consumer can retrieve the encrypted refresh-token ciphertext, complete a conditional token rotation while preserving an omitted refresh token, or mark the connection `reauthorization_required` only for exact `invalid_grant`. API and generic worker roles are denied the functions and direct lease-table access. The capability requires the proposed `gmail.connection.sync.requested` event contract from 0042 and does not implement the dispatcher, token decryption, HTTP call to Google, or retry policy. Keep Draft; do not apply or grant memberships before target catalog/ACL review and runtime integration.


## 0044 — Atomic Gmail OAuth completion event enqueue (Draft)

`0044_google_gmail_oauth_completion_event_outbox.sql` replaces the session-bound Gmail ticket consumer with an equivalent fixed-purpose wrapper that also creates the initial sync event and its `gmail_integrations` delivery in the same database transaction.

- The function derives user and tenant from the active Bearer session and consumes only the matching, unexpired, unused Gmail-read ticket.
- It requires the owned connection to remain active, Gmail-read, and to have the exact `gmail.readonly` scope and an encrypted refresh token.
- It emits only `gmail.connection.sync.requested`, schema version 1, with `external_connection_id`; no email, message body, or token is placed in the event.
- The idempotency key is derived from the one-time ticket hash. A conflicting event payload/type or missing/duplicate consumer delivery fails closed.
- The OAuth capability owner receives only column-level SELECT/INSERT rights for the event ledger and delivery row. The API executor and Gmail worker do not receive direct event-table DML.
- If event or delivery insertion fails, the SQL statement rolls back ticket consumption as well as the event; the caller can safely retry only while the ticket remains valid.

This is a producer capability only. No dispatcher, worker loop, token decryption, Gmail API call, mailbox query policy, message persistence, runtime membership, migration application, or deployment is included. PostgreSQL role-based CI must pass on the exact PR HEAD before the slice is considered validated. Keep Draft pending independent security review and target-catalog reconciliation.


## 0045 — Append-only consent event ledger (Draft)

`0045_consent_events_append_only.sql` prevents direct UPDATE, DELETE, or TRUNCATE of consent decision history. A new decision, including `denied` or `revoked`, must be inserted as a new event. The trigger also protects against a runtime role that still has broad table DML grants; PUBLIC receives no UPDATE/DELETE/TRUNCATE privileges.

The existing `ON DELETE CASCADE` from `app_users` is intentionally preserved: account deletion may erase that user's consent events as personal data. The trigger allows only the nested FK-driven DELETE generated by parent user deletion. This does not implement a consent API, active-consent resolver, or enforcement gate for Gmail/AI processing. Those require explicit purpose, policy-version, retention, and revocation semantics before any processing is enabled.


## 0050 — LinkedIn session-bound customer OAuth capabilities (Draft)

`0050_linkedin_session_bound_oauth_capabilities.sql` adds five database capabilities for the customer LinkedIn publishing connection:

- OAuth state creation derives the user and active tenant from a live Bearer-session hash and requires recent authentication.
- Callback completion consumes the one-time state, revalidates membership, stores only encrypted access-token bytes, and creates the owner/tenant/provider-bound completion ticket atomically.
- Ticket consumption derives the caller from the live session and requires the exact active LinkedIn connection.
- Connection status returns metadata only; it does not expose token ciphertext.
- Revocation is session/tenant/connection scoped and clears local access-token ciphertext.

The migration revokes legacy LinkedIn GUC/caller-identity functions from the API executor when those functions exist. It does not implement the provider HTTP adapter, token encryption/decryption, real LinkedIn callback route, publishing worker, or remote token revocation. It does not assume a refresh-token grant.

A static contract test is included at `tests/test_linkedin_session_bound_oauth_migration_contract.py`. This is not a substitute for the real-role PostgreSQL 16/18.7 integration test. The migration remains Draft and must not be applied to a shared/production database until a disposable PostgreSQL test fixture validates schema compatibility, grants, ownership, function behavior, cross-tenant denial, callback concurrency and one-time ticket semantics.


## LinkedIn customer OAuth adapter (Draft runtime integration)

`linkedin_oauth.py` exposes the customer-owned OAuth endpoints under `/api/v1/linkedin/oauth/*`, registered as a separate Flask blueprint. It is isolated from the legacy single-account `/linkedin/login` and `/linkedin/callback` flow.

Required server environment:
- `LINKEDIN_CLIENT_ID`
- `LINKEDIN_CLIENT_SECRET`
- `LINKEDIN_CUSTOMER_REDIRECT_URI` — exact HTTPS callback URL registered in the LinkedIn Developer Portal
- `TOKEN_ENCRYPTION_KEY`
- `DATABASE_URL`

Routes:
- `POST /start`: Bearer session + `X-Tenant-ID`; creates database-bound state and redirects to LinkedIn.
- `GET /callback`: validates state before code exchange; exchanges code, introspects token and requires the exact approved scope set, verifies stable OIDC `sub`, encrypts the access token, then atomically completes state/connection/ticket.
- `POST /complete`: consumes the short-lived one-time completion ticket with the same Bearer session and tenant.
- `GET /status`: returns connection metadata only.
- `POST /revoke`: revokes only the caller's LinkedIn connection and clears local access-token ciphertext.

Token scopes are checked through LinkedIn's token-introspection endpoint, not inferred from the authorization URL or a client-supplied scope list. LinkedIn documents the introspection response's `active` flag and granted `scope` field. Programmatic refresh is not assumed or requested by this adapter; once the access token expires, the connection must be reauthorized unless a separately approved refresh-token capability is designed and tested.

The callback completion ticket is a short-lived bearer value returned once to the app; only its SHA-256 hash is stored. The app must send it immediately to `/complete` over TLS and must not log or persist it beyond completion.

The adapter has unit tests for auth guards, HTTPS callback configuration, token-introspection scope allowlisting and rejection of inactive/escalated grants. The PostgreSQL migration integration test remains a separate required gate. No Render environment variables have been changed and no live LinkedIn authorization has been initiated.


## 0051 — Tenant-scoped LinkedIn publication worker (Draft)

`0051_linkedin_tenant_publication_worker.sql` adds:
- `requested_by_user_id` to tenant queue rows so each scheduled post is bound to the member who created it;
- queue lease token/expiry and bounded attempt/error metadata;
- claim capability using `FOR UPDATE SKIP LOCKED`, restricted to due tenant rows and the exact creator's active LinkedIn connection;
- token-read capability requiring the current queue lease and matching tenant, creator, provider, connection and exact publishing scopes;
- lease-bound success, definite-failure, bounded-retry, reauthorization and ambiguous-outcome finalizers;
- expired processing leases transition to `incerto`, never back to an automatic retry;
- a dedicated NOLOGIN role `kappa_linkedin_publish_worker_executor` with function EXECUTE grants only and no direct table grants.

When a queue row has no selected connection, claim succeeds only if exactly one active LinkedIn connection exists for that creator/tenant. After the first claim, the row remains bound to that connection ID; reconnecting the same LinkedIn member restores it. Multiple active accounts fail closed instead of choosing one arbitrarily.

`linkedin_publish_capabilities.py` is the narrow SQL adapter. `linkedin_publish_worker.py` performs text-only Posts API dispatch. Run command for a separately provisioned background worker: `python linkedin_publish_worker.py`. The worker must use a dedicated `LINKEDIN_WORKER_DATABASE_URL` login explicitly granted membership in `kappa_linkedin_publish_worker_executor`; do not reuse the web app's `DATABASE_URL` and do not grant the worker login direct queue or token table access.

The worker retries only explicit HTTP 429 responses with bounded backoff. Network timeouts, provider 5xx, missing post IDs, and unexpected post-call failures are marked `incerto`; no blind duplicate post is attempted. HTTP 401/403 or expired/mismatched grants require reauthorization. This worker does not support media.

**Deployment gates:** provision the NOLOGIN worker executor role with the approved migration principal; configure its runtime membership; set `LINKEDIN_CUSTOMER_REDIRECT_URI` to the exact HTTPS callback registered in the LinkedIn Developer Portal; run disposable PostgreSQL 16/18.7 integration tests and worker provider tests. No Render environment, DB role membership, migration, or worker service has been changed.


## 0052 — Session-bound LinkedIn publication API capabilities (Draft)

`0052_linkedin_publication_api_capabilities.sql` moves tenant queue create/list operations behind two SQL capabilities:
- create derives user and tenant from the hashed active Bearer session; it persists the creator, enforces idempotency by tenant + client post ID + same creator + same content hash, and returns a conflict for mismatched replay or reserved post number;
- list derives the same active session/tenant and returns only that tenant's queue rows, with an explicit authorization result for empty queues;
- both functions are `SECURITY DEFINER`, owned by `kappa_oauth_capability_owner`, pin `search_path=pg_catalog`, and are executable only by `kappa_api_oauth_executor`;
- the capability owner receives only the required queue column privileges and sequence usage; the API executor receives no direct queue/table privileges, and the worker executor cannot call these API capabilities.

`linkedin_publications_api.py` now calls these functions instead of directly querying `auth_sessions`, `tenant_memberships`, or `linkedin_publish_queue`. The Flask adapter supports a fixed, code-configured capability schema for isolated tests; production defaults to `public`.

The PostgreSQL harness applies 0050, 0051 and 0052 and tests idempotent creation, same-tenant cross-member replay denial, cross-tenant session denial, tenant-scoped listing, API/worker function separation, SECURITY DEFINER ownership and absence of direct table privileges. No runtime role membership or production migration is provisioned by this migration.


## 0053 — LinkedIn dispatch-intent serialization against revocation (Draft)

`0053_linkedin_dispatch_intent_revocation_serialization.sql` closes the race between worker token retrieval and a concurrent session-bound connection revocation:

- Token retrieval now locks the exact active LinkedIn connection row, validates the live queue lease and exact tenant/member/provider/scope binding, then records `dispatch_intent_at` before returning ciphertext.
- The OAuth revocation capability updates that same connection row. PostgreSQL row-lock ordering therefore defines a clear boundary: revocation committed first means no token/intent is issued; dispatch intent committed first means that already-authorized request may finish.
- The worker commits the token-read/intent transaction before making the provider HTTP request. It does not hold a database transaction or row lock across the network call.
- A later revocation still clears the stored ciphertext and prevents future dispatch intents. It cannot reliably cancel a request whose dispatch intent was already committed or whose HTTP request is in flight; this is the explicit revocation semantic.
- A new claim and a proven retryable 429 clear the previous intent marker so the next attempt must acquire a fresh one. Ambiguous outcomes retain the marker for reconciliation/audit.
- The migration preserves the worker-only EXECUTE boundary and grants the capability owner only the additional queue-column SELECT/UPDATE needed for the marker.

The PostgreSQL harness now applies 0053 after 0050–0052 and includes a regression case for revocation after dispatch intent, in addition to the existing case where revocation before token read blocks retrieval. CI must validate both PostgreSQL 16 and 18.7 before this change is considered proven. No shared database was modified.


## 0054 — Manual resolution of ambiguous LinkedIn publication outcomes (Draft)

`0054_linkedin_publication_uncertain_reconciliation.sql` adds a session-bound capability to resolve only queue rows in `incerto`. The caller's user and tenant are derived from the active Bearer-session hash; the queue row is locked and must belong to that same user and tenant. Concurrent or replayed resolutions cannot both succeed.

The only terminal decisions are:

- `confirm_published`: requires the LinkedIn post identifier, an HTTPS URL on the official `linkedin.com` host, and an evidence note; marks the queue row `publicado`.
- `close_not_published`: requires an evidence note and closes the queue row as `falhou`; it does not requeue or retry the original POST.

Both outcomes append exactly one audit record with queue, tenant, actor, decision, evidence and timestamp. The audit table rejects UPDATE, DELETE and TRUNCATE; runtime roles receive no direct table access. The API executor receives EXECUTE only on the fixed-purpose capability. The worker executor cannot resolve uncertain posts.

The Flask route is `POST /api/v1/linkedin/publications/{queue_id}/reconciliation`. It validates the decision, evidence and LinkedIn URL before calling the capability. A repeated or non-uncertain resolution returns conflict. This is a manual evidence-based resolution, not automated proof from LinkedIn's API and not a retry mechanism.

The migration is included in the disposable PostgreSQL 16/18.7 integration harness. Keep this slice Draft until both PostgreSQL jobs pass. No shared database, production role, LinkedIn account, worker service, or post has been changed.

## LinkedIn tenant OAuth / worker — forward migrations 0050–0061 (Draft)

These migrations are a forward-only implementation sequence for the customer-owned LinkedIn OAuth and tenant-scoped text publication worker. They are not approved for a shared or production database.

- `0050_linkedin_session_bound_oauth_capabilities.sql`: session-bound OAuth state, callback completion, one-time ticket, status and revocation capabilities.
- `0051_linkedin_tenant_publication_worker.sql`: least-privilege worker capabilities, leases, bounded retry and uncertain-outcome handling.
- `0052_linkedin_publication_api_capabilities.sql`: tenant/member-scoped queue creation and listing.
- `0053_linkedin_dispatch_intent_revocation_serialization.sql`: durable dispatch-intent marker serialized against connection revocation.
- `0054_linkedin_publication_uncertain_reconciliation.sql`: append-only manual resolution audit and session-bound terminal reconciliation.
- `0055_linkedin_pre_dispatch_lease_recovery.sql`: expired leases before dispatch intent are safely requeued with the unstarted claim attempt refunded; leases after dispatch intent remain `incerto` and require reconciliation.
- `0056_linkedin_uncertain_requires_dispatch_intent.sql`: the worker uncertainty capability can quarantine a live lease only when `dispatch_intent_at` is already durable, leaving pre-dispatch failures eligible for safe lease recovery.
- `0057_linkedin_server_side_editorial_approval.sql`: authenticated, session-bound, short-lived editorial approval ticket bound to tenant, post ID and canonical content/schedule hash.
- `0058_linkedin_worker_requires_server_approval.sql`: worker claim requires a consumed, matching, non-revoked server-side approval ticket; legacy rows without approval remain non-dispatchable.
- `0059_linkedin_dispatch_requires_active_account.sql`: claim and token-read capabilities require an active account and active tenant membership. Token read locks those identity rows before recording dispatch intent, serializing against account deletion. The primary deletion worker locks the same account row and refuses to purge while a LinkedIn publication is processing or has an uncertain provider outcome.
- `0060_linkedin_oauth_denial_state_consumption.sql`: provider-denial callbacks atomically consume the pending OAuth state without creating a connection or completion ticket; replay, expired state and unknown state fail closed.
- `0061_linkedin_capability_owner_column_update_scope.sql`: revokes table-wide queue UPDATE from the NOLOGIN capability owner and verifies that only the queue columns used by the SECURITY DEFINER capabilities retain UPDATE; runtime executors remain without direct queue UPDATE.

The isolated PostgreSQL harness `tests/test_linkedin_session_bound_oauth_postgres.py` applies 0050–0061 in order. Run the complete backend regression workflow on PostgreSQL 16 and 18.7 before considering the Draft PR for review. Do not glob-apply these files or infer that a source migration is already installed on any Neon branch.


## LinkedIn server-side editorial approval gate (Draft ? 10/12/2026)

- `0057_linkedin_server_side_editorial_approval.sql` adds an opaque, short-lived approval ticket bound to the authenticated session principal, tenant, stable client post ID and server-computed canonical content/schedule hash. Queue insertion requires the ticket and consumes it atomically with the insert; the previous eight-argument queue capability is revoked.
- `0058_linkedin_worker_requires_server_approval.sql` replaces the worker claim capability so it can claim only rows whose consumed ticket still matches user, tenant, post ID and content hash and has not been revoked. Legacy tenant rows with no ticket remain non-dispatchable.
- The API issues tickets only through the explicit authenticated approval endpoint. The Android client persists the returned ticket in encrypted local storage, sends it only when scheduling the exact approved version, and clears it when the post is edited/re-submitted for review.
- PostgreSQL integration harnesses cover ticket absence, payload mismatch, cross-member replay, expiration, idempotent replay, concurrency and legacy-row blocking. The disposable PostgreSQL tests require `TEST_DATABASE_URL`; the session-bound worker harness also requires `KAPPA_LINKEDIN_PG_TESTS=1`.
- These migrations are Draft and have not been applied to any shared database. Do not run them on production or homologation until PostgreSQL 16/18.7 CI passes on the exact candidate SHA and the role/ACL review is complete.


## Experimental LinkedIn publisher clean-bootstrap profile

The profile-specific manifest is `profiles/linkedin_publisher/manifest.json`. It declares the ordered identity baseline, generic consent-ledger compatibility migrations, OTP capabilities, the LinkedIn-only foundation, API identity capabilities, and LinkedIn capability migrations 0050–0061 followed by the minimal-scope hardening migration 0064.

The profile manifest applies this ordered sequence:
1. Identity baseline through `0014_identity_hash_format_constraints.sql`.
2. `0020_consent_acknowledgement.sql` and `0045_consent_events_append_only.sql` — support the Android privacy-notice acknowledgement and protect the consent ledger as append-only.
3. OTP worker capabilities `0032_otp_outbox_worker_capabilities.sql` and `0036_otp_consumed_challenge_outbox_cleanup.sql`.
4. `profiles/linkedin_publisher/0001_foundation.sql` — LinkedIn-only connection/OAuth/queue schema.
5. `0062_account_deletion_global_admin_capability.sql` — narrow SECURITY DEFINER row-lock capability for global-admin account-deletion checks.
6. `0063_android_consent_sync_capabilities.sql` — idempotent, session/tenant-bound consent sync and server-side LinkedIn publication-consent check.
7. `profiles/linkedin_publisher/0002_api_identity_runtime_grants.sql` — column-scoped direct SQL privileges for the HTTP identity/OTP/consent/audit/account-request routes.
8. LinkedIn capability migrations `0050`–`0061`, followed by `0064_linkedin_minimal_oauth_scopes.sql` to remove unused profile and email access without rewriting historical migrations.

The `0001_foundation.sql` migration creates only:
- the LinkedIn-compatible `external_connections.connection_purpose` constraint and non-Gmail uniqueness contract;
- tenant/user-bound LinkedIn OAuth state and one-time tickets;
- the tenant-scoped publication queue and composite queue-to-connection tenant FK;
- the provider-neutral session/tenant resolver with a fixed `pg_catalog` search path and explicit column grants.

It deliberately does not create `editorial_posts`, analytics tables/snapshots, Google/Microsoft OAuth state or ticket tables, or the legacy global scheduler schema.

### Validation

`tests/test_linkedin_publisher_clean_bootstrap_postgres.py` creates temporary NOLOGIN capability roles, a disposable LOGIN test principal, and a new empty schema in the disposable PostgreSQL CI database. It then applies the exact manifest in order and validates the resulting schema and ACLs. The harness executes both the API and OTP membership activation scripts, then performs positive/negative SQL operations as the web and OTP worker LOGINs. CI enables it with `KAPPA_LINKEDIN_CLEAN_BOOTSTRAP=1` and runs it against PostgreSQL 16 and 18.7. CI #1973 passed 654 tests on PostgreSQL 16 and 654 tests on PostgreSQL 18.7 at current PR HEAD `e0d2278b14180e65a67da8560b99ef903dbd8588`. This run includes the forward minimal-scope migration, pseudonymous subject storage, and negative regression tests proving that profile scopes are rejected before OAuth state consumption and legacy profile-scoped connections cannot reach the worker dispatch-intent boundary.

This is an experimental bootstrap test, not a production migration approval. Do not apply the profile manifest to Neon, a shared database, or an existing KAPPA environment. The HTTP route/profile switch and draft API identity grants are included and CI-validated, but the LinkedIn-only runtime is not yet deployable until OTP delivery, Android App Links, LinkedIn terms, independent security review, and runtime credential/membership provisioning are cleared. No production LOGIN, membership, or secret has been provisioned.




### OTP delivery capability roles

The profile includes `kappa_otp_outbox_capability_owner` and `kappa_otp_outbox_worker_executor` as separate NOLOGIN/NOINHERIT roles. Migration 0032 creates the six OTP outbox SECURITY DEFINER functions; migration 0036 applies the consumed-challenge cleanup correction. The worker executor receives function EXECUTE only, not direct table or sequence privileges. The runtime login `kappa_otp_worker_runtime_login` is activated separately through `ops/homologation/activate_otp_outbox_worker_executor_membership.sql`, with INHERIT=true, SET=false, ADMIN=false. The profile does not use the combined Gmail/OTP membership script.

### API identity role and account-deletion capability

- `0062_account_deletion_global_admin_capability.sql` creates `kappa_is_global_admin_revoked_for_account_deletion(uuid)` as SECURITY DEFINER with fixed `pg_catalog` search path. Its NOLOGIN owner alone receives the UPDATE-column privilege needed for `SELECT ... FOR UPDATE` on `global_administrators`; PUBLIC execution is revoked.
- `0002_api_identity_runtime_grants.sql` grants column-scoped privileges to `kappa_api_identity_executor` for the Android identity/session, OTP, consent/audit, and account-deletion request/status routes. It does not grant access to LinkedIn queue, OAuth state/ticket, external-connection, or token tables. Outbox payloads are INSERT-only; identity ciphertext is INSERT-only; audit/consent are INSERT-only; global-admin rows are SELECT-only.
- Concurrent signup cleanup now tombstones the losing pending user rather than requiring DELETE on `app_users`.
- `activate_linkedin_api_oauth_executor_membership.sql` grants the web LOGIN exactly two NOLOGIN memberships: `kappa_api_oauth_executor` and `kappa_api_identity_executor`, with INHERIT/SET enabled and ADMIN disabled. The LOGIN receives no direct table/column/sequence ACLs. The identity capability owner is never granted to a runtime login.
- The clean-bootstrap harness validates the dual membership, identity/OTP/audit/account-request DML, global-admin check/lock behavior, and denial of ciphertext reads, outbox reads, LinkedIn table access, global-admin UPDATE, and DDL.





### Minimal LinkedIn OAuth scope — forward-only migration 0064

The current publisher OAuth adapter requests exactly `openid w_member_social`. KAPPA derives a one-way SHA-256 pseudonym from the OIDC subject as the connection identifier and displays a generic account label; the raw subject is not persisted. It does not request profile or email scopes, and does not request headline, photo, contacts, or posts.

Migration 0064 redefines only the latest OAuth completion and worker token-read SECURITY DEFINER functions. It preserves their existing owner, pinned search_path, EXECUTE ACLs, and historical migrations. The OAuth callback validates the exact scope set in Python; the SQL callback capability rejects scopes outside the reduced allowlist; the worker token-read capability requires the exact reduced array. Existing full-profile accounts with the old four-scope token set must not be silently migrated; reconnect them under the new consent flow if/when the new profile is approved.

### Android consent synchronization and LinkedIn OAuth gate

- Android's `KappaConsentRepository` posts pending consent decisions to `POST /api/v1/consents/sync`. The backend now implements that route; it validates the Bearer session and `X-Tenant-ID`, then calls `kappa_sync_consent_events_for_session`.
- Migration 0063 stores client event UUIDs as consent-event primary keys, making retries idempotent. It preserves the client decision timestamp so an older offline batch arriving later cannot override a newer grant/revocation. The capability accepts only known consent document IDs/current versions and rejects cross-tenant or expired-session submissions.
- `kappa_api_identity_executor` and `kappa_api_oauth_executor` receive EXECUTE only; the SECURITY DEFINER owner performs ledger reads/inserts. The web runtime does not receive SELECT on the consent ledger.
- LinkedIn OAuth start now calls `kappa_linkedin_publish_consent_is_granted_for_session`; no OAuth state is created unless the latest server-recorded `linkedin-publish` decision is affirmative for the active user and tenant.
- The profile harness verifies append-only consent migration, cross-tenant rejection, idempotent replay, ordering of offline batches, and that a newer denial disables the LinkedIn OAuth consent gate.

### HTTP deployment profile gate

The same Draft PR now adds `KAPPA_DEPLOYMENT_PROFILE` to `app.py`:
- `full` (default) preserves existing Gmail, tenant LinkedIn OAuth, legacy single-account LinkedIn, scheduler and analytics route registration.
- `linkedin_publisher` preserves Android identity/session routes, tenant-scoped `linkedin_oauth_bp` (including App Links), and tenant-scoped `linkedin_publications`; it does not register the Gmail OAuth blueprint.
- A request guard returns 404 before handler execution for legacy Google/Drive, Gmail triage, single-account LinkedIn, scheduler, analytics and debug/test routes.
- Profile readiness excludes Google/Gmail and `PUBLISH_SECRET`, and instead requires LinkedIn OAuth settings, token encryption, Android App Links fingerprint configuration, and the existing identity/auth readiness gate.

Important naming correction: `linkedin_oauth_bp` is the customer-owned tenant-scoped OAuth flow and must remain enabled. The legacy single-account browser endpoints are direct routes in `app.py` (`/linkedin/login`, `/linkedin/callback`, `/linkedin/publish`).

`tests/test_deployment_profile_routes.py` runs isolated subprocess imports to prove both the reduced route surface and unchanged default full profile. The route gate is not a substitute for the deployment's independent worker preflight or role/secret provisioning.

The publisher readiness check also rejects any `LINKEDIN_CUSTOMER_REDIRECT_URI` override that differs byte-for-byte from the canonical callback URI declared by `linkedin_oauth.py`.

The worker preflight contract remains independent: `python linkedin_publish_worker.py --check` validates only `LINKEDIN_WORKER_DATABASE_URL`, `LINKEDIN_WORKER_EXPECTED_LOGIN`, the actual session login, and the dedicated executor membership. It must not claim, decrypt, or publish a queue item and does not require `TOKEN_ENCRYPTION_KEY` or `LINKEDIN_API_VERSION`; those are required only for publishing modes.

Operational deployment and release gates are maintained in [`docs/security/linkedin-publisher-deployment-matrix.md`](../docs/security/linkedin-publisher-deployment-matrix.md). It documents the current Render resources, API/worker/OTP environment boundaries, OAuth/App Links, role contracts, and the coordinated scheduler cutover. It is a planning artifact, not deployment authorization.


## Android offline-first synchronization inbox — 0067 (Draft)

- `0067_android_encrypted_sync_inbox.sql` adds a tenant/user-scoped inbox with a unique tenant/idempotency key and operation identity. The server stores only Fernet ciphertext, a plaintext SHA-256 digest, and bounded metadata; it never stores the submitted JSON payload in plaintext.
- The API encrypts payloads with a tenant-derived Fernet key from the separate `KAPPA_SYNC_ENCRYPTION_KEY`; key version 1 is explicit. The feature flag `KAPPA_SYNC_API_ENABLED` defaults off.
- The SECURITY DEFINER enqueue capability derives user and tenant from the existing session/tenant resolver. The API executor receives EXECUTE only; it receives no direct DML on the inbox table. The capability owner receives only the table privileges needed to insert and compare idempotency records.
- `GET /api/v1/sync/capabilities` reports enabled only when the feature flag, encryption key, key version, table, capability and current executor permission are all present.
- `POST /api/v1/sync/operations` validates the exact v1 envelope, active Bearer session, selected tenant, allowed aggregate/action, bounded JSON payload and matching request/idempotency headers. Exact replay returns REPLAYED; reuse with a different operation or digest returns a conflict.
- This inbox is a durable encrypted receipt, not yet a domain mutation processor. No worker applies the received profile/application changes in this slice. A separate consumer must be designed with per-aggregate authorization, revision checks and explicit conflict resolution before any domain state is changed.
- The migration is forward-only and was not applied to Neon or any shared database. Validate in disposable PostgreSQL 16 and 18.7 with the actual capability roles before considering deployment.


## AdMob SSV paid AI credits — migration 0071

- `0071_admob_ssv_paid_ai_credit_ledger.sql` creates one-time reward intents, tenant/user credit balances, and an append-only credit ledger.
- The raw AdMob `custom_data` token is not persisted; only its SHA-256 digest is stored. The API derives the token using a server-only HMAC key and binds it to tenant, session hash, and client request UUID.
- Credit is applied only after the backend verifies Google's ECDSA/SHA-256 signature and matches ad unit, reward item, amount, one-time intent, and unique transaction ID.
- Reward credits and document-extraction debits are atomic and idempotent. The debit function is session/tenant-bound and rejects negative balances.
- Tables are owned by `kappa_oauth_capability_owner`; the API executor receives EXECUTE only. No direct table access is granted to the runtime executor or publisher worker.
- This migration is additive, OPEN/DRAFT only, and has not been applied to any shared database.


### AdMob configuration contract

- `ADMOB_REWARDED_AD_UNIT_ID` must be the complete AdMob unit identifier (`ca-app-pub-<16-digit-publisher>/<10-digit-unit>`). The backend persists only the 10-digit unit suffix because Google's signed SSV `ad_unit` parameter contains that suffix, not the full publisher-prefixed identifier.
- Reward intents default to a one-hour lifetime. Keep the TTL short to avoid accumulating abandoned pending intents after ad-load or display failures.
- Android release uses a separate Gradle property/environment variable `ADMOB_REWARDED_UNIT_ID`; it must refer to the same full unit identifier. Debug builds always use Google's official rewarded test unit.


### Paid extraction failure handling

- `kappa_refund_paid_ai_credit_for_session` devolves only a matching, previously committed `ai_debit`, validates the same authenticated session and tenant, and uses a unique refund idempotency key. Repeated refunds do not increase the balance again.
- The provider-neutral extraction core lives in `document_extraction_service.py`; it calls `document_pii_sanitizer.py` before invoking any provider, and it refunds the same request ID when provider output or validation fails.
- No HTTP extraction route is registered yet. Provider selection (OpenAI versus Gemini) remains a product-owner decision; no provider key is required for the sanitizer/orchestration core.

- Reutilizar o mesmo request UUID retorna `already_debited`; o serviço bloqueia nova chamada ao provedor para não duplicar custo. Uma nova tentativa após refund deve usar um novo UUID. O resultado extraído ainda não é persistido/replayable nesta etapa.


## 0073 — LinkedIn immediate publish capability (Draft)

- `0073_kappa_linkedin_immediate_publish_capability.sql` adds an additive, tenant/user-scoped immediate-publication ledger. It consumes the 0057 approval ticket atomically, binds the request to one OAuth connection and a caller idempotency UUID, and stores the provider post URN.
- The API executor receives EXECUTE only on session-bound SECURITY DEFINER functions. The NOLOGIN capability owner is the only role with direct ledger access; runtime executors receive no direct table privileges.
- The dispatch-intent capability follows the account → membership → approval/connection lock order used by 0059/0065. A revocation or account-deletion transaction that wins before the durable intent blocks the Posts API call; after intent commits, any ambiguous provider outcome is non-retryable and must be reconciled. A `BEFORE DELETE` guard prevents account purge while an immediate post is `publishing` or `uncertain` after dispatch intent.
- Backend route: `POST /api/v1/linkedin/publish-approved` (profile `full`). The companion `POST /api/v1/linkedin/immediate-approvals` issues the v2 HMAC envelope bound to tenant, client post, approval ticket, exact OAuth connection, content and optional PNG SHA-256.
- PNG uploads are limited to 1080×1350 and validated by signature/IHDR before LinkedIn Images API upload. The Posts API is called only after a durable dispatch intent. The raw token is decrypted in memory and never returned or logged.
- The disposable PostgreSQL contract suite applies 0073 after 0065 and verifies cross-tenant/connection denial, one-time approval, dispatch/revocation ordering, post-result persistence, and EXECUTE-only ACLs. The HTTP adapter suite covers text-only, PNG upload order, replay and uncertain outcomes.
- This source migration is not evidence of execution on any shared database. Do not apply it to production or deploy the endpoint until PostgreSQL 16/18.7 CI, secret provisioning, LinkedIn application access, client integration and legal/privacy review are approved.


## 0074 — Gmail recruitment read + draft-only capability

Migration `0074_gmail_recruitment_compose_capability.sql` creates a separate user/tenant-bound Google Gmail connection with the exact `gmail.readonly` + `gmail.compose` scope set. It does not widen the existing `gmail_read` connection or change the aggregate-only Gmail worker.

The OAuth flow uses PKCE, one-time state, Fernet-encrypted access/refresh tokens, a separate `GOOGLE_GMAIL_RECRUITMENT_REDIRECT_URI`, and `TOKEN_ENCRYPTION_KEY`. Runtime access is through SECURITY DEFINER functions owned by the NOLOGIN capability owner; the API executor has EXECUTE-only access and no direct token/state table grants.

This capability requires a separate, explicit `gmail_recruitment_draft` consent (`gmail-recruitment-draft-v1`). The prior Gmail read-only consent is not reused because draft creation changes the mailbox. Revoking/denying this consent wipes the stored encrypted tokens and blocks further token retrieval. The client creates Gmail drafts only; it never calls `messages.send`.

Routes: `POST /api/v1/gmail/recruitment/consent`, `POST /api/v1/gmail/recruitment/oauth/start`, Google callback `GET /api/v1/gmail/recruitment/oauth/callback`, `GET /api/v1/gmail/recruitment-messages`, and `POST /api/v1/gmail/create-reply-draft`. Message bodies are not persisted and are reduced to sanitized summaries in the response. Automated/no-reply/ATS senders are marked `NO_REPLY`; human senders are marked `REPLYABLE`.

Google OAuth production activation requires a verified consent screen and authorized redirect URI for `GOOGLE_GMAIL_RECRUITMENT_REDIRECT_URI`. The `gmail.compose` scope may trigger Google restricted/sensitive-scope verification and legal/privacy review; no production activation is implied by this migration.



## 0075 — Tenant/session cost telemetry

Migration `0075_kappa_cost_telemetry.sql` adds an append-only aggregate event table keyed by tenant and SHA-256 session hash. It records operation class, provider-reported token counts, SSV credit counts, estimated BRL cost and timestamp only. It must not receive prompts, document text, email content, names, addresses or other PII.

The API reads the aggregate for the authenticated session and obtains SSV balance/reward totals through a SECURITY DEFINER capability function with a fixed `pg_catalog` search path. The LinkedIn publisher worker receives no access. Gemini usage metadata is captured for paid extraction, free editorial planning and free assistant chat; Visual Kit generation records one image operation per successful output.

Estimated prices are configured separately through `KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION`, `KAPPA_GEMINI_PAID_OUTPUT_BRL_PER_MILLION`, `KAPPA_GEMINI_FREE_INPUT_BRL_PER_MILLION`, `KAPPA_GEMINI_FREE_OUTPUT_BRL_PER_MILLION`, and `KAPPA_IMAGEN_COST_PER_IMAGE_BRL`. Defaults are zero and mean unconfigured estimates, not free provider usage. This migration is additive and has not been applied to any shared database. PostgreSQL 16/18.7 contract execution remains a required CI gate.

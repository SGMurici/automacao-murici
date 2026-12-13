# LinkedIn tenant OAuth and text publication worker — implementation contract

Status: implementation contract with executable backend components under review in backend PR #66 and Android PR #40; both remain Draft and are not production-enabled. This document records the design and release gates. The code and migrations are versioned separately; no production schema or account is changed by this document.

## Confirmed product acceptance

- Text-only publication has already passed the user's end-to-end test. Do not repeat it as an unvalidated acceptance item.
- The only failed media test used an image in Google Drive rather than device-internal storage. Image handling is out of the critical path.
- This work is limited to customer-owned LinkedIn OAuth and automatic dispatch of already-approved text posts.
- Never connect a real account, publish a real post, apply migrations, merge, deploy, or incur paid usage without explicit authorization.

## Existing backend assets inspected

- `migrations/0022_linkedin_tenant_queue.sql`: tenant-scoped queue and tenant-local idempotency.
- `migrations/0023_client_linkedin_oauth.sql`: per-user/tenant state and one-time ticket tables.
- `migrations/0028_oauth_ticket_tenant_provider_fks.sql`: ticket-to-connection ownership/provider FK.
- `migrations/0030_oauth_one_time_capabilities.sql`: legacy LinkedIn state/ticket consumption functions trust caller-supplied identity for ticket consumption and are not acceptable as authorization boundaries.
- `migrations/0034_oauth_state_creation_capabilities.sql` and `0035_external_connection_capabilities.sql`: LinkedIn connection functions use caller-controlled GUC context. They must not be wired directly to authenticated routes.
- `migrations/0038_google_gmail_session_bound_oauth_capability.sql` and `0039_google_gmail_session_bound_ticket_consumption.sql`: established pattern for deriving principal from a hashed Bearer session and tenant selector inside a restricted SQL capability.
- `linkedin_publications_api.py`: authenticated tenant-scoped text queue API. New rows remain `aguardando_conexao`; the legacy scheduler intentionally does not dispatch them.

## Required implementation sequence

### 1. Session-bound LinkedIn OAuth capabilities

Create new forward-only SQL migration(s); do not rewrite historical migrations.

- Start capability accepts only SHA-256 Bearer-session digest, tenant selector, state hash and bounded TTL. It derives user and tenant through the same database-side session resolver used by migrations 0038/0039; require recent authentication for connection initiation.
- State is random, high entropy, stored only as a hash, expires quickly, and is single-use.
- Callback consumes state and creates/replaces the LinkedIn connection plus a short-lived one-time completion ticket atomically. The state row is locked during completion. User and tenant come only from the stored state; callback parameters cannot select identity or tenant.
- Validate the exact approved publishing scope set. Require `w_member_social`; reject unexpected scopes. Obtain stable member identity from LinkedIn userinfo and bind connection to that identity.
- Encrypt access token before persistence. Never return tokens to Android, logs, errors, or queue responses.
- Completion ticket is bound to user, tenant, provider, and exact connection. Ticket consumption must derive the caller from a live Bearer session, not caller-supplied user/tenant IDs.
- Disable runtime execution of legacy GUC-based LinkedIn state creation, connection upsert, and caller-identity ticket consumption. Retain them only if a documented non-runtime migration/compatibility use requires it.
- LinkedIn access-token refresh must not be assumed. If the granted product does not provide a usable refresh token, model expiry as `reauthorization_required` and stop dispatch until reconnect.

### 2. Connection status and revocation

- Status endpoint returns only connection metadata: provider, account label, granted scopes, status and expiry. No credential material.
- Revocation is authenticated and scoped to the same user/tenant. Mark connection non-active before any remote revocation attempt; clear local token ciphertext only according to a safe, auditable revocation flow.
- Worker must re-check connection status and token expiry immediately before every provider request. A revoked or reauthorization-required connection is never dispatched.

### 3. Tenant-aware text worker

- Separate worker from the legacy scheduler. It may claim only tenant-scoped queue rows in the approved dispatchable state whose `scheduled_for <= now()`, with an active LinkedIn connection belonging to the same tenant and authorized owner/membership.
- Claim uses row locking with `FOR UPDATE SKIP LOCKED`, a random lease token, bounded lease expiry, attempt counter, and a finite retry policy. A stale worker cannot finalize after its lease is lost.
- Worker loads encrypted token only through a narrow DB capability requiring the delivery ID, lease token, connection ID, active status, matching tenant/provider, and current lease.
- Text payload sent to LinkedIn is exactly the approved version. If future media is attached to an approved version, do not silently omit it; require explicit media removal and re-approval.
- Store LinkedIn response identifier and canonical post URL where returned. A successful provider response is finalized idempotently under the lease token.

### 4. Ambiguous outcomes and duplicate prevention

- Distinguish definite pre-request failures, definite provider rejection, confirmed success, and ambiguous network timeout/connection loss after request transmission.
- Ambiguous outcomes move the row to `incerto`; do not automatically retry.
- Reconciliation must query/verify the remote result when supported, or require an explicit safe resolution path. Never blindly repost an ambiguous publication.
- Retry only failures proven to have occurred before provider acceptance or provider responses documented as retry-safe. Backoff and maximum attempts are bounded.

### 5. Server-side editorial approval gate

Migrations `0057_linkedin_server_side_editorial_approval.sql` and `0058_linkedin_worker_requires_server_approval.sql` close the client-only approval gap:

- The authenticated endpoint `POST /api/v1/linkedin/publications/approvals` issues an opaque, one-use ticket bound to the session-derived user, tenant, stable `client_post_id`, and server-computed canonical hash of the exact post payload and `scheduled_for`. Tickets expire after 15 minutes if they have not been consumed.
- Queue creation now requires `approval_id`. The SQL capability locks the ticket, verifies user/tenant/post/hash/expiry/revocation, inserts the queue row, and consumes the ticket in the same transaction. Replays can return only the existing row for the same consumed ticket and exact payload. The former eight-argument queue capability without a ticket is revoked from PUBLIC and both runtime executors.
- Worker claim requires a non-null queue approval ID that matches the ticket's user, tenant, client post ID and content hash; the ticket must already be consumed and not revoked. Legacy rows without a ticket are never dispatched. Expiry is checked before enqueue, not after a ticket has been consumed for a future scheduled publication.
- Android stores the ticket in the encrypted editorial store, attaches it only to the exact approved snapshot, and sends it when scheduling. Editing the text or schedule invalidates the ticket. An asynchronous approval response is attached only if the persisted post still matches the original approved snapshot; the local read/compare/write is atomic under the queue-store lock.
- Standing SOP preferences cannot bypass per-post approval. Legacy `AUTO_PUBLISH_EXPIRED` preferences are ignored and persisted as `BLOCK_FLOW`; every publication requires a preview and an individual server-side ticket.
- The worker fails closed if more than one eligible active LinkedIn connection exists for the user/tenant when no explicit connection is bound; after claim, the queue row is bound to the selected connection.
- The homologation activation script now requires both ticketed API capabilities and rejects direct table/column grants to the web runtime on the approval ledger as well as queue and token tables.

Approval-gate regression coverage includes missing ticket, changed payload/hash, wrong user/tenant, expiry before enqueue, replay/idempotency, concurrent ticket issuance/queue insertion, revoked ticket, worker hash mismatch, legacy null-ticket rows, and the valid case where a consumed ticket remains usable after its original short expiry for the scheduled dispatch.

## Required automated tests

1. Session missing, expired, revoked, inactive user and inactive membership are rejected.
2. Cross-tenant session cannot create state, complete callback, consume ticket, read token or revoke connection.
3. State expires, is consumed once, and concurrent callback attempts yield at most one connection/ticket.
4. Callback cannot choose a different user/tenant; scope escalation and malformed userinfo are rejected.
5. Connection upsert cannot overwrite another user's connection for the same tenant/provider/member.
6. Ticket is single-use and bound to the exact active LinkedIn connection.
7. Token ciphertext is never present in API response, logs, queue rows or Android payload.
8. Worker claims only due tenant rows and cannot claim legacy/null-tenant rows.
9. Concurrent workers cannot claim the same queue row; expired lease cannot be finalized by stale worker.
10. Revocation between claim and provider call prevents dispatch.
11. Cross-tenant connection mismatch prevents token read and dispatch.
12. Confirmed provider success is persisted once; retry/finalization is idempotent.
13. Definite rejection follows bounded retry policy; ambiguous timeout becomes `incerto` and is not blindly resent.
14. Expired token transitions to reauthorization-required; no assumed refresh path.
15. Queue creation without a one-use server ticket is rejected; ticket is bound to user, tenant, post ID, canonical payload/schedule hash and expiry.
16. Ticket consumption and queue insertion are atomic; replay, concurrent insertion, changed payload, cross-member use and expired ticket fail closed.
17. Worker cannot claim a legacy row, revoked ticket, unconsumed ticket or ticket whose user/tenant/post/hash differs from the queue row.
18. A consumed ticket remains valid for its already-approved scheduled queue row after the original ticket expiry; edits require a new ticket.
19. Web runtime activation requires ticketed approval/enqueue capabilities and rejects direct access to the approval ledger.

## Release gates

- Run migrations against disposable PostgreSQL 16 and 18.7 databases with the actual capability roles and least-privilege grants.
- Run full backend suite plus new integration/concurrency tests.
- Review SQL function ownership, EXECUTE grants, RLS interaction, and absence of public/runtime access to legacy GUC capabilities.
- Keep PR draft until tests and security review pass.
- No production migration, real OAuth authorization, publication, merge, or deploy without separate explicit approval.


## Implementation progress — 08/12/2026

### OAuth/session-bound connection
- Implemented in `migrations/0050_linkedin_session_bound_oauth_capabilities.sql` and `linkedin_oauth.py`.
- Six SQL capabilities: create state from recent authenticated session; preflight state validity; atomic callback completion; one-time ticket consumption from session; metadata-only status; session-scoped revocation.
- Flask routes registered in `app.py`: `/api/v1/linkedin/oauth/start`, `callback`, `complete`, `status`, `revoke`.
- Callback uses LinkedIn token introspection for active status and exact scope allowlist, then verifies stable OIDC subject before storing encrypted token.
- No programmatic refresh is assumed; expired access tokens require member reauthorization.

### Tenant-aware text dispatch
- Added `migrations/0051_linkedin_tenant_publication_worker.sql`, `linkedin_publish_capabilities.py`, and `linkedin_publish_worker.py`.
- Queue records are bound to `requested_by_user_id`; a tenant worker can claim only due rows belonging to that member and an active LinkedIn connection in the same tenant.
- Claim uses row locking with `SKIP LOCKED`; token read is a narrow capability bound to queue ID + lease token + exact connection.
- Success/failure/retry/reauthorization finalizers require the current lease. Attempts are bounded at five.
- Expired leases, network timeouts, provider 5xx, and success responses without a post ID become `incerto`; no automatic duplicate retry.
- 429 is the only automatic provider retry path and uses bounded backoff.
- Multiple active LinkedIn connections for a creator/tenant fail closed until a specific connection can be selected; after first claim, queue row stays bound to that connection.

### CI concurrency correction — 08/12/2026

The backend workflow previously keyed concurrency only by repository and branch. Since the workflow listens to both `push` and `pull_request`, those event types shared one concurrency group and `cancel-in-progress: true` allowed one event to cancel the other. This explained the repeated cancelled runs; they were not test failures.

Updated `.github/workflows/backend-tests.yml` so the concurrency key includes `github.event_name`. Push and PR validation now occupy separate groups; newer pushes can supersede older pushes without cancelling the PR gate. On HEAD `64a55fc0ede9c1318433f8efd23fa542a7d7e097`, both push run #48152562386 and PR run #48152578635 were observed queued simultaneously, with both PostgreSQL 16 and 18.7 jobs queued in each. This confirms the event groups no longer cancel each other at dispatch time; CI completion is still pending.

### Read-only Neon runtime/ACL inspection — 08/12/2026

Identified the connected Neon project `Automação Murici` (`sweet-dust-48417314`) and inspected the production branch `br-young-field-b65u7hwg`, homologation branch `br-young-mountain-b64f99o8`, and grants-test branch `br-delicate-snow-b6qpdscm`. All queries were read-only.

Observed facts:
- Production branch currently exposes `linkedin_publish_queue` among the inspected LinkedIn tables; `external_connections`, OAuth state/ticket tables, and the capability roles queried were absent. The new OAuth/worker migrations are not installed there.
- Homologation and grants-test branches contain the existing queue, connection, OAuth state, and ticket tables, but migrations 0050/0051 are not present. Existing tables have RLS disabled and zero policies.
- On the grants-test branch, direct table privilege checks for `kappa_web_runtime_login`, `kappa_scheduler_runtime_login`, `kappa_api_oauth_executor`, and `kappa_oauth_capability_owner` returned false for SELECT/INSERT/UPDATE on the queue and SELECT/UPDATE on external connections. Table ACLs showed ownership-level privileges only.
- `kappa_api_oauth_executor` and `kappa_oauth_capability_owner` exist as NOLOGIN, NOINHERIT, non-superuser, non-BYPASSRLS roles; their existing LinkedIn functions are SECURITY DEFINER, owned by the capability owner, pinned to `search_path=pg_catalog`, and executable only by the API executor/owner as applicable.
- The grants-test branch has no `kappa_linkedin_publish_worker_executor` role. The web runtime login is not a member of `kappa_api_oauth_executor`; the scheduler runtime login is not a member either. This means the API runtime-role membership and dedicated worker executor/login must be provisioned and validated before the new endpoints/worker can run under least privilege.
- RLS is currently off on these tables. Because runtime roles have no direct table grants and the design uses narrow SECURITY DEFINER capabilities, do not enable RLS mechanically: first design/test policies compatible with the capability owner, otherwise the capabilities themselves may lose access. Keep direct table grants absent.

Deployment gates:
1. Provision the dedicated NOLOGIN worker executor and a separate LOGIN principal with membership only in that executor; no web app credential reuse.
2. Ensure the actual web runtime LOGIN role has membership in `kappa_api_oauth_executor` (and no direct table grants), then test function EXECUTE and direct table denial.
3. Apply 0050/0051/0052/0053 only on an approved homologation branch after CI passes; verify role ownership, function ACLs, runtime membership, table ACLs, and resulting queue behavior before any production migration.
4. Decide whether RLS is required as additional defense-in-depth only after policy design and a test branch exercise.

No Neon writes, branch creation, role changes, migration application, or production changes were made.

### Session-bound publication queue API — 08/12/2026

A real runtime-role inspection showed that the queue API still performed direct SQL against `linkedin_publish_queue` and `auth_sessions`, while the grants-test branch intentionally denied direct table access to runtime roles. To keep least privilege consistent, added `migrations/0052_linkedin_publication_api_capabilities.sql`:
- `kappa_create_linkedin_publication_for_session` derives the user/tenant from the active hashed session, persists `requested_by_user_id`, enforces idempotency for the same creator and payload, and returns conflicts for changed replay/colliding reserved post numbers.
- `kappa_list_linkedin_publications_for_session` derives the same principal and limits results to the resolved tenant.
- Both are SECURITY DEFINER, owned by `kappa_oauth_capability_owner`, pin `search_path=pg_catalog`, and grant EXECUTE only to `kappa_api_oauth_executor`. The capability owner gets only the required queue column privileges and sequence usage; API and worker executor roles have direct table/sequence privileges revoked, with migration-time assertions against table-level and column-level grants.
- `linkedin_publications_api.py` now calls these capabilities rather than directly querying `auth_sessions`, `tenant_memberships` or `linkedin_publish_queue`.
- The PostgreSQL harness now applies 0050, 0051, 0052 and 0053 and adds session-bound create/list, same-tenant cross-member idempotency denial, cross-tenant denial, role separation, owner/search_path and direct-table-denial assertions. The API route integration fixture uses a restricted API executor role and a schema-scoped copy of 0052.

This closes the mismatch between the queue API's SQL access pattern and the intended least-privilege runtime roles. CI must still confirm the new migration and tests on PostgreSQL 16 and 18.7.

### Validation and deployment status
- Static SQL contract tests and adapter/provider unit tests added.
- All credential-bearing LinkedIn OAuth, introspection, userinfo, and publication HTTP requests reject redirects; this prevents forwarding bearer tokens, authorization codes, or client secrets to redirect targets. Dedicated redirect-policy, OAuth adapter, worker-provider, and static contract regression tests cover the fail-closed behavior.
- Disposable PostgreSQL integration test now applies migrations 0050, 0051 and 0052 and covers OAuth, tenant queue create/list capabilities, worker claim/token read/finalize/expired lease recovery, role separation and direct-table denial. CI run(s) have been queued; the PostgreSQL integration gate is not yet confirmed green.
- API queue writes now persist the creating user ID and idempotency replay is restricted to that same creator.
- No Render environment variables, runtime DB role membership, production migration, OAuth account, real post, merge, or deployment changed.
- Required deployment inputs to collect later: provision the NOLOGIN role `kappa_linkedin_publish_worker_executor`; grant a dedicated `LINKEDIN_WORKER_DATABASE_URL` login membership in that role only (never reuse the web app `DATABASE_URL`); register the canonical HTTPS callback `https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback` in LinkedIn Developer Portal. The backend uses this exact URI by default; `LINKEDIN_CUSTOMER_REDIRECT_URI` is optional and, if supplied, must match byte-for-byte. Configure the Android App Link certificate fingerprint separately and a dedicated background worker running `python linkedin_publish_worker.py`.


### Dispatch intent and revocation ordering — 08/12/2026

The revocation/read-token race is now addressed at the database authorization boundary by forward-only migration `0053_linkedin_dispatch_intent_revocation_serialization.sql`:

- `kappa_read_linkedin_token_for_publication` locks the exact LinkedIn connection row, revalidates the active connection, tenant/member/provider/scope binding and live lease, then records `dispatch_intent_at` before returning encrypted token bytes.
- The session-bound OAuth revocation function updates the same connection row. PostgreSQL row-lock ordering makes the result deterministic: if revocation commits first, the worker cannot obtain token material or dispatch intent; if the worker obtains and commits intent first, that already-authorized request may finish.
- The worker commits the capability transaction before decrypting and making the HTTP request. No database lock is held across the provider call. Lease validity is checked with `clock_timestamp()` after any row-lock wait, avoiding stale transaction-time checks.
- A new claim or a proven retryable 429 clears the old marker and requires a fresh intent. An ambiguous provider outcome preserves the marker for reconciliation.
- The capability owner receives only SELECT/UPDATE on the new marker column. The worker remains EXECUTE-only; no direct runtime table grants are added.

The documented product/security semantic is that revocation blocks new dispatch intents and future token reads; it does not guarantee cancellation of a publication whose dispatch intent was already committed or whose HTTP request is already in flight. If absolute cancellation is later required, that needs a stronger provider-side protocol and a separate product decision.

A PostgreSQL regression case now covers revocation after intent acquisition; the existing case still covers revocation before token read. CI on PostgreSQL 16 and 18.7 is pending. No shared database or live LinkedIn connection was changed.


### Worker database identity enforcement — 08/12/2026

The worker entrypoint now requires LINKEDIN_WORKER_EXPECTED_LOGIN in addition to LINKEDIN_WORKER_DATABASE_URL and TOKEN_ENCRYPTION_KEY.

Every newly opened worker connection:
- explicitly executes SET ROLE kappa_linkedin_publish_worker_executor;
- verifies session_user equals the configured expected LOGIN and current_user equals the dedicated NOLOGIN executor;
- rejects LOGIN roles with SUPERUSER, CREATEDB, CREATEROLE, REPLICATION, or BYPASSRLS;
- verifies the executor itself is NOLOGIN and has none of those administrative attributes;
- requires a direct membership row with SET enabled and ADMIN disabled.

Any missing membership, role mismatch, or unsafe role attribute fails closed before worker capabilities are called. The LOGIN receives no direct table or sequence grants; SQL capabilities remain the only data-access path.

Added tests/test_linkedin_worker_database_identity.py for valid identity, wrong LOGIN, privileged LOGIN, unsafe executor, missing SET option, ADMIN membership, and missing expected LOGIN.

Runtime provisioning remains a separate release gate: the actual LOGIN name must be supplied by the operator and granted direct membership in the NOLOGIN executor. No credentials, role membership, environment variables, Render service, or live database were changed. CI must validate this implementation on PostgreSQL 16 and 18.7 before the Draft PR can advance.


## 0054 — Reconciliação manual e auditável de publicação incerta (Draft)

A migration `0054_linkedin_publication_uncertain_reconciliation.sql` e o endpoint `POST /api/v1/linkedin/publications/{queue_id}/reconciliation` implementam a resolução manual sem retry automático.

- A capability recebe apenas o hash da sessão Bearer, tenant selecionado, ID da fila, decisão e evidência. Usuário e tenant são derivados pelo resolver de sessão; a linha deve pertencer ao mesmo usuário/tenant e estar em `incerto`.
- A linha da fila é bloqueada com `FOR UPDATE`. Resoluções concorrentes são serializadas; apenas a primeira transição pode vencer.
- `confirm_published` exige post ID e URL HTTPS em `linkedin.com`, além de nota de evidência; a fila passa a `publicado`.
- `close_not_published` exige nota de evidência e passa a `falhou`. A publicação ambígua não é reaberta nem reenviada.
- Uma tabela de auditoria registra queue, tenant, ator, decisão, dados do post quando confirmado, evidência e timestamp. A tabela bloqueia UPDATE, DELETE e TRUNCATE; os executores de API e worker não recebem acesso direto.
- O adapter Flask valida formato da evidência e domínio da URL, usa a capability SQL e retorna conflito para linha já resolvida ou não incerta.

Limites e gates:
- A confirmação depende de evidência fornecida pelo usuário/operador; não é uma consulta automática ou garantia independente da API LinkedIn.
- O encerramento sem publicação não dispara nova tentativa. Um novo post exige nova criação e aprovação explícita.
- Definir política de retenção/eliminação de dados de auditoria antes de release, considerando LGPD e necessidade de trilha probatória.
- CI PostgreSQL 16/18.7 do HEAD `477f0c17f89c6f8ed0d8d17d5f07e3aced159429` ainda está pendente. Manter Draft até aprovação.

### Intent-aware expired lease recovery — 08/12/2026

Migration `0055_linkedin_pre_dispatch_lease_recovery.sql` corrects the expired-lease boundary using the durable `dispatch_intent_at` marker introduced in 0053:

- If a lease expires while `dispatch_intent_at IS NULL`, the worker has not passed the durable authorization point for provider HTTP. The queue returns to `agendado`, the claim attempt is refunded (bounded at zero), the next attempt is delayed by 30 seconds, and the state does not require manual reconciliation.
- If a lease expires after `dispatch_intent_at` is set, provider acceptance may be unknown. The queue remains quarantined as `incerto`; no automatic retry occurs.
- The recovery function remains SECURITY DEFINER, owned by `kappa_oauth_capability_owner`, pinned to `search_path=pg_catalog`, and executable only by the worker executor.
- The PostgreSQL harness now tests both sides of the boundary with separate expired leases. Static contract tests verify the recovery policy and grants.

This avoids unnecessary manual reconciliation for a worker crash before dispatch while preserving the no-duplicate guarantee after dispatch intent. It does not claim that every intent-marked task reached LinkedIn; those still require reconciliation.
### Worker configuration fail-fast before queue claim — 08/12/2026

The worker now validates the Fernet encryption key and the LinkedIn API version (`YYYYMM`) before running lease recovery or claiming a publication. Invalid local configuration therefore stops the worker before it can consume an attempt or create a dispatch-intent marker. Orchestration tests prove both invalid-key and invalid-version cases do not call lease recovery or queue claim.

### Render worker deployment readiness — 08/12/2026

A read-only inspection of the connected Render workspace found three existing resources:
- `automacao-murici`: public Flask web service, currently tracking `main`, start command `gunicorn app:app`.
- `automacao-murici-scheduler`: Cron Job on `main`, every 15 minutes, invoking the legacy HTTP route `POST /scheduler/run` with `PUBLISH_SECRET`.
- `automacao-murici-testes-controlados`: separate web service tracking `drive5-art-upload-test`, with auto-deploy disabled.

There is currently **no Render Background Worker** running `python linkedin_publish_worker.py`. The existing 15-minute cron job is not a substitute: it invokes the legacy scheduler endpoint, does not establish the dedicated worker database identity, and does not claim the new tenant-scoped queue through the worker capabilities.

Deployment gate before any real tenant publication:
1. Keep the current legacy scheduler unchanged; do not repoint it to the new worker.
2. After CI is green and homologation roles/migrations are validated, create a separate Render Background Worker for `python linkedin_publish_worker.py`, using the feature/release branch selected for homologation.
3. Supply only dedicated worker configuration: `LINKEDIN_WORKER_DATABASE_URL`, `LINKEDIN_WORKER_EXPECTED_LOGIN`, `TOKEN_ENCRYPTION_KEY`, and `LINKEDIN_API_VERSION`. Do not reuse the web service's `DATABASE_URL`.
4. Review the Render plan and recurring cost before creating the service. No worker service, environment variables, deployment, or billing change was made during this inspection.
5. Keep publication dispatch disabled until the first controlled end-to-end test confirms account ownership, schedule timing, text payload, post ID persistence, and duplicate prevention.

This is an operational deployment dependency, not a code defect. The worker implementation can pass code tests while automatic tenant posting remains unavailable until this dedicated service is deployed and provisioned.


### Shared session resolver prerequisite — 08/12/2026

Migration `0050_linkedin_session_bound_oauth_capabilities.sql` declares migration 0038 as a prerequisite. The relevant dependency is not the Gmail-specific OAuth state table or the Gmail state-creation wrapper: migration 0038 also introduces `kappa_resolve_session_tenant_context(text, uuid, boolean)`, a SECURITY DEFINER helper that derives the active user, selected tenant, membership role, session validity, and optional recent-auth requirement from the Bearer-session digest and database records. The LinkedIn capabilities in 0050 reuse this exact resolver.

Migration 0038 also establishes the `kappa_oauth_capability_owner` ownership/grant pattern and column-level access to the session, user, and membership tables. Therefore, simply omitting PR #41 / migration 0038 from the current stack would leave 0050 without its declared helper and privilege foundation. The LinkedIn feature has a real dependency on a component introduced inside a Gmail-scoped migration, even though it does not need the Gmail-specific state table or wrapper.

A future decoupling is technically possible, but it is a refactor, not a safe base-branch retarget: extract the generic session resolver and its minimum grants/ownership setup into a provider-neutral migration, update 0038 and 0050 to consume that shared foundation without duplicate definitions or privilege drift, then run the complete disposable PostgreSQL 16/18.7 migration harness and all API/worker regressions on a clean branch. Do not cherry-pick or rebase the current LinkedIn PR stack until that extraction is independently validated.

Decision for this delivery: retain the existing dependency chain. The expected savings from shortening the PR stack do not currently justify the migration/ACL refactor risk while the text-publishing MVP is awaiting CI and runtime homologation.


### Calendar-aware LinkedIn API version validation — 08/12/2026

The worker validates `LINKEDIN_API_VERSION` before lease recovery or queue claim. Validation now requires the exact `YYYYMM` shape **and** a calendar month from `01` through `12`; values such as `202600` and `202613` fail closed before any queue attempt is consumed. Regression coverage includes malformed strings, invalid months, and a valid month.


### Explicit LinkedIn API version required at worker startup — 08/12/2026

The worker no longer silently falls back to a hard-coded `202608` API version when `LINKEDIN_API_VERSION` is missing. Startup now requires the environment variable and validates the exact `YYYYMM` shape with month 01–12 before entering the polling loop. Direct `process_one` calls also fail before lease recovery or queue claim when neither an explicit argument nor the environment variable is supplied.

This prevents a deployment with incomplete configuration from appearing healthy while using an implicit API version. Orchestration, startup identity, and static contract tests cover missing values, malformed values, invalid calendar months, and a valid explicit version.


### CI trigger deduplication — 08/12/2026

The backend regression workflow now uses pull-request updates as the single authoritative trigger for proposed feature branches. The redundant `push` trigger was removed from this workflow because every push to a branch with an open PR already generates a pull-request synchronization event; running both events duplicated the PostgreSQL 16/18.7 matrix and the shared concurrency group could cancel runs before jobs started. The PR-scoped concurrency group now cancels obsolete runs for the same source branch, retaining validation for the latest PR HEAD. A static regression test enforces the PR-only trigger and concurrency contract.


### Uncertain quarantine requires committed dispatch intent — 08/12/2026

Migration `0056_linkedin_uncertain_requires_dispatch_intent.sql` tightens the worker-only capability `kappa_mark_linkedin_publication_uncertain`: it now updates a queue row only when the current lease is valid and `dispatch_intent_at IS NOT NULL`. A generic worker exception before token-read/dispatch-intent commit can no longer move a definitely pre-dispatch item into manual reconciliation. The lease remains active until expiry; migration 0055 then safely requeues it and refunds the unstarted claim attempt.

Once dispatch intent is durable, ambiguous network/provider outcomes remain eligible for immediate quarantine as `incerto`, preserving the no-blind-retry rule. The capability remains SECURITY DEFINER with pinned `search_path=pg_catalog`, owned by `kappa_oauth_capability_owner`, executable only by the worker executor, and inaccessible to PUBLIC/API executor.

The disposable PostgreSQL harness now applies migrations 0050–0056 and tests both sides of the boundary: pre-intent quarantine is rejected without mutating the queue; after setting dispatch intent, quarantine succeeds. A static security-contract test also asserts the SQL guard. No shared database has been migrated.


The generic worker exception path reports `recovery_pending` when the guarded uncertainty capability declines the transition (for example, an exception before dispatch intent). It does not schedule an immediate retry; the existing lease expiry recovery makes the state transition based on the durable marker. The orchestration suite covers this pre-dispatch case.


### Queue API integer-bound validation — 08/12/2026

The publication creation route now bounds optional `post_number` to PostgreSQL's signed 32-bit integer range (1–2,147,483,647), while continuing to reject booleans, strings, zero and negative values. This converts oversized client input into a deterministic HTTP 400 instead of allowing a database integer-overflow exception to surface as a generic server error. Route integration coverage checks invalid values and the maximum accepted boundary.




### Account deletion and LinkedIn dispatch serialization — 10/12/2026

A lifecycle review identified that the account-deletion endpoint immediately marks the user `deletion_pending` and revokes sessions, but previously the background publisher did not independently check that account state before claiming or reading a LinkedIn token.

Migration `0059_linkedin_dispatch_requires_active_account.sql` closes that gap:

- Worker claim requires `app_users.status='active'`, `deleted_at IS NULL`, and an active tenant membership.
- Token read takes row-share locks on the same user and membership rows before locking the LinkedIn connection and writing the durable `dispatch_intent_at`. The account-deletion request/purge takes an exclusive lock on the user row, establishing a deterministic order: deletion first means no token is returned; token-read first means the purge sees the durable in-flight state.
- The primary account-deletion purge locks the account row and checks the user's LinkedIn queue. A processing row with durable dispatch intent or any `incerto` row blocks physical deletion until the provider outcome is reconciled. A pre-dispatch lease can be removed safely because the account lock prevents it from obtaining token material.
- The capability owner receives only the `updated_at` column UPDATE privileges needed for PostgreSQL row locks on `app_users` and `tenant_memberships`; the web and worker executors receive no direct identity-table grants.
- The account-deletion workflow still requires evidence for provider, app-storage, backup and legal-retention steps before primary-database purge. The account-deletion receipt remains with `user_id=NULL`; shared tenants are preserved for their remaining members.

The PostgreSQL harness now applies migrations 0050–0059. Run 1727 (`48654744599`) validated the exact HEAD `2d02c1caa7f7b9ff5424704967a4e1462f383bb8`: 620 tests passed on PostgreSQL 16 and 620 on PostgreSQL 18.7. This does not authorize a shared migration, OAuth activation, worker deployment or publication.

The earlier `ON DELETE CASCADE` references in migrations 0051 and 0057 are intentional parts of the final user-data purge after all external deletion gates are evidenced; they are not an automatic response to merely requesting account deletion. The request first locks access and revokes sessions. The cascades occur only when the gated primary-database purge physically deletes the user.

### Server-side approval implementation status ? 10/12/2026

- Backend PR #66 HEAD: `0b84ad7639159bf0e69a79b802a0a232e3380ede` (Draft). Android PR #40 HEAD: `27ab90858d560f9fed65979a3bce33d1a20927c5` (Draft).
- Backend local regression without TEST_DATABASE_URL: 603 tests, 393 passed and 210 PostgreSQL-dependent tests skipped; static approval contract: 6 tests passed. PostgreSQL 16/18.7 CI run #1689 (`48599821117`) is in progress; setup and compile steps have succeeded, integration suite has not yet concluded.
- Android local validation: 51 suites, 293 unit tests passed, zero failures/skips; Debug and instrumented APKs assembled. The instrumented tests have not executed. GitHub Actions runs on the private Android repo repeatedly fail before any job step/log is created; cause remains unconfirmed. A local API 35 emulator image was installed, but the host lacks the Android Emulator Hypervisor Driver; software CPU emulation was not started because of the machine's 8 GB RAM constraint.
- The generated APK identifies as `com.murici.careerintelligence`, version `0.1.1-prototype` (versionCode 3), minSdk 26, targetSdk 36. No phone was connected or used.
- No migration has been applied to a shared database; no runtime role membership, secrets, OAuth authorization, worker service, real publication, merge, or deployment has been changed. Both PRs remain Draft until exact-SHA PostgreSQL 16/18.7 and Android build/instrumented validation pass.


### One-time OAuth denial callback — 13/12/2026

A provider `access_denied` callback now consumes the pending OAuth state through migration `0060_linkedin_oauth_denial_state_consumption.sql`. The SECURITY DEFINER capability is owned by the NOLOGIN OAuth capability owner, pins `search_path=pg_catalog`, and is executable only by the API OAuth executor. It atomically updates only a matching, unconsumed, unexpired state. The callback redirects to the app's denied result only after a successful consume; expired/unknown/replayed states return 403, and capability failures fail closed. No connection or completion ticket is created. Adapter and disposable PostgreSQL tests cover consume-once and replay rejection. This migration remains Draft pending exact-HEAD PostgreSQL 16/18.7 CI and is not approved for shared database application.


### Capability-owner queue UPDATE scope — 13/12/2026

Migration `0061_linkedin_capability_owner_column_update_scope.sql` removes the table-wide UPDATE grant introduced by the editorial-approval migration 0057. The capability owner retains column-level UPDATE only for fields used by the worker lease, dispatch-intent, retry/recovery, success/failure, and reconciliation SECURITY DEFINER functions. The PostgreSQL harness asserts both sides of the contract: required operational columns remain writable, while identity/content/approval columns and table-wide UPDATE are denied. This is a forward-only correction; do not edit or re-run historical migrations on an already-migrated database.

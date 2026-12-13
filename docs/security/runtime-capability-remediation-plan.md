# Runtime capability remediation plan

**Status:** design proposal / draft  
**Date:** 2026-12-06  
**Scope:** backend identity, OTP outbox, event workers, OAuth/calendar capabilities, and consent-event semantics.  
**Non-goals:** applying migrations, changing roles/passwords/grants, enabling RLS, changing Render/Neon configuration, or deploying runtime code.

This document translates approved product/architecture decisions into implementation contracts. It is not evidence that the proposed controls are implemented.

## 1. Security invariants

1. A caller-supplied `user_id`, `tenant_id`, `actor_role`, or custom PostgreSQL GUC is never proof of identity.
2. Every protected database capability derives the principal from a validated session credential and checks the requested tenant membership in the same transaction as the protected operation.
3. Runtime logins receive only explicit EXECUTE grants for the capabilities of their workload. They do not receive direct DML on protected tables.
4. Worker capabilities are scoped to one consumer. A worker cannot select another consumer's queue by changing a function argument.
5. OTP state transitions are atomic, lease-aware, and conservative about ambiguous SMTP outcomes.
6. Consent acknowledgement and affirmative consent are distinct event semantics. Acknowledgement alone never authorizes processing.
7. No runtime role is activated while its credential provenance remains unresolved.

## 2. Database identity contract

### 2.1 Trusted input

The application may pass the SHA-256 bearer-token hash already used by the session subsystem. The raw bearer token must not be stored in the database or logs. A requested tenant identifier may be passed as a selector, but is not trusted until membership is checked.

Do not accept a caller-supplied user identifier or role as an authorization input.

### 2.2 Resolution and authorization

Within the same transaction as the protected operation, the capability must:

1. Resolve the session by token hash.
2. Require an active user, non-revoked session, and unexpired session.
3. Resolve an active membership for the requested tenant.
4. Derive the effective role from the database membership.
5. Enforce the minimum role and operation-specific ownership rules.
6. Perform the mutation/read under the same validated principal and tenant context.

An internal helper may centralize this logic, but it must not be directly executable by runtime logins as a generic identity oracle. Protected wrappers should invoke it internally and consume its result without depending on mutable caller-controlled state.

### 2.2.1 Application-layer resolver status

PR #40 adds `identity_core.resolve_session_tenant_context` as a read-only application-layer resolver. It hashes the raw Bearer token, derives the user and role from `auth_sessions` + `app_users` + `tenant_memberships`, checks active/unexpired/non-revoked state, and supports the approved 15-minute recent-authentication gate. The tenant input remains a selector only.

This helper is intentionally **not** treated as the final authorization boundary. It does not replace the database capability's own validation, and its result must not be used to authorize a later independent SQL operation. Every SECURITY DEFINER wrapper must validate the bearer hash and membership internally in the same transaction as its protected read/write. This keeps runtime grants read-only and avoids granting table UPDATE solely to support row-locking from Python.

### 2.3 GUC and SECURITY DEFINER rules

Custom GUCs such as `app.user_id`, `app.tenant_id`, and `app.actor_role` must not be authorization sources. A caller can set or overwrite custom GUC values; setting them transaction-locally does not make them an identity boundary.

For SECURITY DEFINER functions:

- Fix `search_path` to `pg_catalog` and schema-qualify application objects.
- Revoke EXECUTE from PUBLIC.
- Assign ownership to dedicated NOLOGIN roles.
- Grant only the specific wrapper functions needed by each runtime workload.
- Keep internal principal-resolution helpers inaccessible directly to runtime logins.
- Avoid generic setters that accept arbitrary principal/tenant/role values.

If the existing HTTP contract cannot pass a session credential hash to every protected operation, do not release the capability until a non-forgeable workload identity contract is designed. Do not substitute custom GUCs.

### 2.4 Required negative tests

| Case | Expected result |
|---|---|
| Valid session A + active membership in tenant A | Allowed only for the derived role and requested capability |
| Valid session A + tenant B without membership | Denied; no side effects |
| Session A with GUC values claiming user/tenant/role B | Principal remains A; GUC values have no effect |
| Missing, malformed, unknown, expired, or revoked session | Denied without disclosing account existence |
| Inactive user | Denied |
| Membership removed concurrently | Operation follows explicitly tested transaction semantics; no stale authorization beyond the transaction boundary |
| Connection pool reuse after commit, rollback, or exception | No principal or tenant leaks between requests |

## 3. OTP outbox adapter contract

The Python adapter currently performs direct DML against OTP outbox/challenge tables. The target adapter must call the six OTP outbox capabilities introduced by the relevant SQL migration. The migration source must be revalidated against the target branch before implementation; this document does not authorize applying it.

| Adapter operation | Target capability | Required contract |
|---|---|---|
| Expire due items | `kappa_otp_outbox_expire_due()` | Return and aggregate uncertain/failed counts |
| Claim next item | `kappa_otp_outbox_claim_one()` | Claim one leased item; loop in Python up to configured execution limit |
| Mark dispatching | `kappa_otp_outbox_mark_dispatching(challenge_id, lease_token, attempts)` | Commit before SMTP begins |
| Mark sent | `kappa_otp_outbox_mark_sent(challenge_id, lease_token, attempts, provider_reference)` | Atomically finalize outbox and challenge |
| Mark failure | `kappa_otp_outbox_mark_failure(challenge_id, lease_token, attempts, terminal, error_code)` | Preserve retry/terminal classification and validate error codes |
| Mark uncertain | `kappa_otp_outbox_mark_uncertain(challenge_id, lease_token, attempts)` | Never automatically retry an ambiguous send |

The reviewed migration 0032 defines these exact signatures and results:

- `kappa_otp_outbox_expire_due()` → table `(uncertain integer, failed integer)`.
- `kappa_otp_outbox_claim_one()` → zero or one row `(challenge_id uuid, payload_ciphertext text, lease_token uuid, attempts integer)`.
- `kappa_otp_outbox_mark_dispatching(uuid, uuid, integer)` → boolean.
- `kappa_otp_outbox_mark_sent(uuid, uuid, integer, text)` → boolean.
- `kappa_otp_outbox_mark_failure(uuid, uuid, integer, boolean, text)` → boolean.
- `kappa_otp_outbox_mark_uncertain(uuid, uuid, integer)` → boolean.

The Python adapter must pass the attempt count returned by claim to every state transition. The SQL functions update the outbox and challenge together; the worker must not call `otp_core.mark_otp_delivery` a second time. Claim is deliberately one item per invocation because the lease is 240 seconds and SMTP operations are sequential.

A concurrency gap remains in the current migration source: if a challenge is consumed while its outbox row is pending/processing, claim excludes it, but expiry cleanup does not immediately clear its ciphertext; cleanup waits until challenge expiry. If consumption occurs after dispatch authorization, sent finalization fails closed and the dispatch lease later becomes uncertain. A forward, reconciled SQL cleanup rule and two-session PostgreSQL tests are required before activation. Do not rewrite or apply historical migration 0032 before migration-ledger reconciliation.

### 3.1 State transition rules

1. Claim a single item and commit the lease.
2. Decrypt and validate payload before SMTP dispatch.
3. If payload/configuration fails before SMTP, use the capability's explicitly defined safe retry/terminal semantics.
4. Mark dispatching and commit before calling SMTP.
5. A definitive pre-DATA transient failure or explicit recipient refusal may be retried according to policy.
6. A timeout, unknown exception during send, or ambiguous provider response becomes `uncertain`; do not automatically resend.
7. If SMTP succeeds but database finalization fails, do not schedule a retry. Allow lease recovery to mark the item uncertain.
8. No direct DML is granted to the worker login.

### 3.2 Adapter test matrix

- Exact function name, argument order/types, and result decoding for all six wrappers.
- No direct DML statements in the worker adapter.
- Claim loop stops on no work and respects a bounded per-run limit.
- Lease token mismatch cannot transition another worker's item.
- SMTP success + DB finalization failure becomes uncertain, not retry.
- Ambiguous SMTP failure never triggers automatic resend.
- Concurrent workers cannot dispatch the same lease.
- Challenge and outbox transitions remain atomic where the SQL contract requires it.

## 4. OTP dispatch trigger and recovery

The existing design has a 10-minute OTP TTL and a 15-minute recovery schedule. A request created just after a scheduled run can wait longer than its TTL before first dispatch.

Target flow:

1. Create challenge and outbox item in one transaction.
2. Commit before acknowledging request acceptance.
3. Emit an authenticated, idempotent signal for immediate worker wake-up after commit.
4. Signal carries only an opaque work identifier; the worker performs its own database claim.
5. If the signal fails, the existing scheduled worker recovers eligible work.
6. Keep the current schedule as watchdog/recovery until immediate dispatch is implemented and proven.

The immediate trigger must not be a public unauthenticated worker endpoint. Evaluate replay protection, request authentication, rate limits, concurrency, timeouts, and cost before changing infrastructure. Do not create another service or change the schedule as part of this design-only phase.

## 5. Event worker isolation

A shared executor that accepts a consumer key as a caller argument is not isolated merely because the key is allowlisted. A principal able to call it can select every allowed consumer.

Target design:

- Migration 0031 currently exposes `kappa_claim_event_delivery(text, integer)`, `kappa_ack_event_delivery(bigint, uuid)`, `kappa_retry_event_delivery(bigint, uuid, integer, text)`, and `kappa_recover_exhausted_event_leases(text)`. The first and fourth accept a caller-selected consumer key.
- Replace the caller-selected key with one fixed-consumer wrapper set per workload. Claim, acknowledge, retry, and recovery must all bind to the same consumer.
- Use a distinct runtime login/workload principal per consumer, or an equivalent non-forgeable workload identity checked inside each wrapper. Granting one login all five wrapper sets does not provide isolation.
- Revoke the generic executor's broad function surface once consumer-specific role/wrapper grants have been validated. Do not grant a runtime login a generic executor that accepts arbitrary consumer keys.
- Ensure ownership, `search_path`, PUBLIC grants, and table access are least-privilege.
- Add a negative test where consumer A attempts claim/ack/retry/recovery for consumer B; the operation must fail with no side effects.

The five consumer keys in migration 0031 are `push_notifications`, `calendar_sync`, `gmail_integrations`, `analytics`, and `lyla_assistant`. A static scan of `app.py` in the reviewed PR #34 snapshot did not find an event-bus worker adapter invoking these capabilities. Therefore, migration 0031 is not by itself evidence of an integrated runtime worker; locate or implement the actual consumer dispatch path before creating runtime memberships.

## 6. OAuth and calendar capabilities

Apply the same database-derived identity contract to OAuth state/ticket creation and consumption, external connection lifecycle (connect, token update, refresh, revoke), and calendar sync enqueue.

For every wrapper:

- Resolve session and active membership inside the protected transaction.
- Derive user and role from the database.
- Scope every read/write to the validated tenant and ownership rules.
- Do not trust matching caller-supplied GUC and parameter values as identity proof.
- Grant only the specific wrapper to the corresponding API workload.
- Test tenant A/B access, state replay, expiry, revocation, token ownership, and pool reuse.


### 6.1 Legacy route-to-capability gap (PR #34 reviewed snapshot)

Static review of `app.py` in the PR #34 snapshot found that the current legacy route path is not wired to the recovered OAuth/external-connection capabilities:

- `create_server_oauth_state` deletes expired rows and inserts directly into `oauth_states`; `consume_server_oauth_state` consumes that same table with direct SQL. The LinkedIn login/callback and Google authorization flows call these generic helpers. The four migration 0034 creators target client-specific Google Gmail, Microsoft, LinkedIn, and LinkedIn Analytics OAuth state tables, not this generic `oauth_states` path.
- `google_tokens_from_database` reads `google_accounts`; the refresh and callback persistence paths update/upsert `google_accounts` directly. The legacy account labels include `SG`, `Drive1`, and `Drive5` (plus the separate Gmail monitored-account allowlist); these labels are not validated user or tenant identities. Migration 0035 capabilities operate on `external_connections` and are not a drop-in replacement for the legacy account table without a deliberate ownership, data, and route migration.
- A static scan of the reviewed `app.py` did not find calls to the migration 0033 calendar enqueue capability or the migration 0034/0035 OAuth/external-connection wrappers.
- Consequently, creating grants or changing runtime connection strings would not complete the cutover. The API layer needs explicit adapters and a controlled transition for legacy state/token storage, with backward-compatibility, ownership, tenant-binding, token encryption, refresh, revocation, and replay tests.

Do not simply point the existing routes at the new wrappers or map a legacy account name to a tenant/user without an approved ownership model. Preserve the existing provider callback contracts while designing a tenant-bound migration path; no data migration or route switch is authorized by this finding.

### 6.2 Authentication and ownership boundary in legacy routes

The route guards are not interchangeable with bearer-session authentication:

- `require_session_secret()` only verifies that `FLASK_SECRET_KEY` is configured. It does not authenticate an application user. The LinkedIn OAuth login/callback use this guard and a browser-session identifier; no `Authorization: Bearer` session is validated.
- Google OAuth login additionally requires `PUBLISH_SECRET`, then the Flask session-secret check. This is a server secret plus browser continuity, not a user/tenant identity.
- `/internal/gmail/triage/run` uses `GMAIL_MONITOR_SECRET` and the reviewed snapshot reads accounts labelled `SG` and `Drive1`. The user clarified that these are email accounts they intended to connect for their own personal automation, not platform-owned service accounts. The current fixed-account implementation therefore does not match the intended product ownership model.

- Gmail/Google account ownership is user-supplied: each KAPPA customer connects their own account(s), including the project owner's own `SG` / `Drive1` addresses when setting up personal use. Each connection must be scoped to the authenticated user and active tenant, with independent consent, token storage, refresh, status and revocation. No global shared mailbox or platform-wide Gmail account is implied.
- `/analytics/prepare`, `/analytics/record`, and `/analytics/collect` use `PUBLISH_SECRET`; the automatic collector is feature-flagged off in the reviewed snapshot. These paths are not bearer-session/tenant scoped.
- The new `/api/v1` authentication flow does validate Bearer sessions in Python, but that context is not propagated to the legacy OAuth or analytics routes.

The correct Gmail/Google model for these accounts is user/tenant-owned, not platform-owned. Do not map `SG`, `Drive1`, or `Drive5` to a tenant by their labels; bind them only when their owner explicitly connects them through an authenticated account flow.

Require a validated Bearer session, derive the user and active tenant membership from the session hash inside the SQL capability, and store each encrypted token in `external_connections` under that derived principal. Each customer can connect their own account(s); the project owner's personal accounts follow the same flow. Connections need independent scopes, status, refresh, reauthorization and revocation. No global shared mailbox is part of the target design.

The legacy fixed-account monitor must be replaced by a tenant-scoped adapter that selects only connections belonging to the authenticated workload/user context. Its current `GMAIL_MONITOR_SECRET` must not authorize access to arbitrary customer mailboxes by itself. No route cutover, token migration, or role grant is authorized by this inventory.
### 6.4 Approved product contracts — customer-connected Gmail and event consumers

The product owner approved the following direction on 2026-12-06:

- **Gmail ownership:** customer-provided accounts only. Every customer explicitly connects their own Google/Gmail account(s); the project owner's `SG` and `Drive1` addresses are personal accounts to be connected through the same customer OAuth flow. They are not platform service accounts. The old fixed-account monitor is legacy behavior to replace, not a target architecture.
- **Mailbox authorization:** Bearer session is validated; user and active tenant are derived from `auth_sessions` and `tenant_memberships` inside the SQL capability. Email/account labels and caller-supplied user/tenant/role IDs are not authorization. Tokens are encrypted and independently scoped, refreshed, reauthorized and revoked per connection. `GMAIL_MONITOR_SECRET` alone cannot authorize mailbox access.
- **Gmail scopes:** read-only for the initial release. `gmail_send` remains out of scope until a separate product requirement and security/privacy review.
- **Push:** start with local/in-app notifications; evaluate FCM only when background/external delivery is justified.
- **Calendar:** preserve the internal KAPPA local-first calendar; do not infer Google Calendar integration.
- **Analytics:** keep LinkedIn post metrics separate from KAPPA product telemetry. Telemetry remains inactive until purpose, minimization, retention and legal basis are documented.
- **Lyla:** initially only user-initiated events and minimum KAPPA context; no automatic Gmail/document access without explicit scope and authorization.
- **Event dispatch:** authenticated, idempotent wake-up after commit plus periodic recovery; polling is not the only delivery mechanism.
- **Event retention:** minimum payload, no tokens or unnecessary raw email content; define deletion/retention periods with legal review before collection is activated.
- **LinkedIn Analytics:** separate read-only connection from publishing credentials; do not reuse a publishing token as an analytics token.
- **Sensitive provider changes:** require recent authentication (15-minute window) for connect, replace and revoke; revalidate session and membership inside the capability at operation time.

These are approved product/architecture contracts, not authorization to apply migrations, grant runtime roles, migrate tokens, activate workers, change secrets, or deploy. Each implementation still requires static review, disposable PostgreSQL tests, negative role/tenant tests, target-schema reconciliation and release approval.

### 6.2.2 Gmail session-bound database capability slice (PR #41)

PR #41 adds forward-only migrations 0038–0040:

- **0038:** session-bound `gmail_read` OAuth state creation; validates bearer-session hash, active user, active membership, unexpired/non-revoked session and recent authentication (15 minutes). Revokes the old GUC-based state creator from PUBLIC/API executor.
- **0039:** session-bound, single-use Gmail completion-ticket consumption; derives user/tenant from session, requires matching active `gmail_read` connection and revokes the old ticket consumer that accepted caller-supplied user/tenant IDs.
- **0040:** PKCE-only state read (ciphertext only) and atomic callback completion. The callback completion consumes state, checks active owner/membership, enforces exactly `gmail.readonly`, requires encrypted access/refresh tokens, upserts the Gmail connection and creates the one-time ticket in one transaction. Revokes the old state consumer that returned user/tenant/PKCE in separate steps.

GitHub Actions run `47665391854` passed on exact code HEAD `044bfa28add61a654f03c884c035dcca79701259`: Python compile and **301 tests** passed, including real-role PostgreSQL integration for forged GUCs, tenant isolation, session freshness/revocation/expiry, PKCE read, atomic completion, replay and ticket consumption.

**Not a release-ready integration:** Flask/Google OAuth route does not yet call these capabilities; Google PKCE challenge/exchange adapter is not implemented; Gmail connection status/token read, refresh, reauthorization, revocation and worker access remain. No migration was applied to Neon. Original CREATE TABLE sources for Google state/ticket tables are absent from recovered migration files; homologation catalog was inspected read-only and the test fixture mirrors its observed schema, but the exact target branch must be reconciled before application.

### 6.3 OAuth lifecycle capability gaps (migrations 0030–0035)

Further static review of the recovered SQL sources found that the tenant OAuth lifecycle is not yet a complete, session-authenticated path:

- Migration 0030 provides one-time state and ticket **consumption** functions. Migration 0034 provides state **creation** functions, but those creators still compare caller-supplied `p_user_id`/`p_tenant_id` and custom GUCs; no bearer-session hash is validated.
- The ticket tables exist for Google, Microsoft, LinkedIn, and LinkedIn Analytics, and migration 0030 can consume their hashes. The reviewed migrations do not expose matching ticket-creation capabilities.
- Google OAuth state creation accepts both `gmail_read` and `gmail_send`, but migration 0035 only provides a Google Gmail connection upsert for the read-only `gmail.readonly` scope and `gmail_read` purpose. No corresponding `gmail_send` connection capability is present.
- LinkedIn Analytics has separate state/ticket/connection tables and state-consumption support, but migration 0035 does not expose the matching analytics connection upsert/read/refresh/revoke lifecycle.
- Migration 0035 upsert/read/refresh functions accept caller-supplied user/tenant IDs and call `kappa_oauth_connection_context_valid`, which trusts `app.user_id`, `app.tenant_id`, and `app.actor_role` GUCs. This is not an authorization boundary.
- Migration 0035 defines reauthorization and revocation functions, but its explicit EXECUTE grants to `kappa_api_oauth_executor` cover upsert, status/token reads, and refresh—not the reauthorization/revocation functions. Those operations are not part of the current API executor contract.
- The legacy application still writes to `oauth_states` and `google_accounts`; it does not use the client-scoped state/ticket tables or `external_connections` capabilities.

Recommended forward design: one internal resolver validates the SHA-256 session hash against `auth_sessions` (active user, non-revoked, unexpired), derives the user and active tenant membership in the same transaction, and is not directly executable by runtime logins. State-creation wrappers accept the session hash and tenant selector, never caller-supplied user/role. Callback completion should use an opaque one-time ticket bound to the state-derived user/tenant/provider and atomically consume the ticket while persisting the encrypted tokens. Avoid a separate caller-controlled `user_id`/`tenant_id` hop between ticket consumption and token upsert. Reauthorization/revocation need explicit least-privilege wrappers and grants after tests.

Required negative tests: forged GUCs have no effect; session A cannot create/complete/revoke a connection for tenant B; revoked/expired sessions fail; a state/ticket can be consumed once only; provider/tenant/user mismatches have no side effects; refresh compare-and-swap and revocation races are tested. No OAuth state, ticket, token, route, role, or database changes are authorized by this review.
## 7. Consent-event semantics

The schema value `acknowledged` represents receipt/awareness, not affirmative consent. Do not map it to `granted` or use it as authorization for processing.

Before changing schema, copy, UX, or processing behavior, obtain legal review covering:

- The purpose and legal basis for each processing activity.
- Whether consent is actually the applicable legal basis.
- Exact notice/policy version and scope shown to the user.
- Evidence of an affirmative, specific, informed, unambiguous action where consent is required.
- Timestamp, source, version, withdrawal, retention, and audit requirements.
- Distinction between notice delivery/acknowledgement and consent granted/denied/withdrawn.

Until legal review, this remains a modeling rule only; do not activate new collection or processing based on acknowledgement.

## 8. Migration and credential gates

- Reconcile migration source hashes, execution ledger, and actual target schema before any application.
- Do not replay migrations solely because source files are present or hashes match.
- Run upgrade tests against snapshots of each known legacy schema variant.
- Preflight duplicate data before adding unique indexes and return controlled diagnostics.
- Reconcile provenance of non-null password verifiers on runtime LOGIN roles before authenticating, rotating, or configuring them.
- Test grants using the actual runtime roles in an isolated disposable database.
- Validate RLS/FORCE RLS, owner bypass, tenant A/B, and connection pool reuse before release.

## 9. Implementation order and release gates

1. Build OTP adapter against the exact six-function contract; add unit/contract tests.
2. Build per-consumer event wrappers and role/grant matrix.
3. Implement database-derived identity and apply it to OAuth/calendar wrappers.
4. Implement authenticated immediate OTP wake-up with scheduled recovery fallback.
5. Complete consent legal review before any consent schema/UX activation.
6. Reconcile migrations and credential provenance.
7. Run integration tests in disposable PostgreSQL with real runtime roles, negative authorization tests, concurrency/replay tests, and rollback tests.
8. Run the integrated Android/backend build and QA batch; perform device validation where relevant.

**Release remains blocked** until all security gates pass. This document does not authorize migration execution, role or credential changes, grants, service configuration, or deployment.

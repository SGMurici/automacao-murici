# LinkedIn Publisher — deployment and operations matrix

**Status:** implementation-ready for isolated homologation; NOT approved for production deployment.  
**Code reference:** Draft PR #73, branch `feat/linkedin-publisher-clean-bootstrap-2026-12-13`.  
**Validated HEAD:** `5c091d95d4e21ec93bd6036d0206b0544f58bc5b`.  
**CI:** run #1829 SUCCESS — 638 tests on PostgreSQL 16 and 638 on PostgreSQL 18.7.

This document defines the service boundaries and release gates. It is not authorization to run migrations, set secrets, provision database roles, change Render resources, or publish a LinkedIn post.

## 1. Render resources observed (read-only audit, 13 Dec 2026)

| Resource | Current configuration | Consequence |
|---|---|---|
| `automacao-murici` web service | Free plan; repo `SGMurici/automacao-murici`; branch `main`; `gunicorn app:app`; URL `https://automacao-murici.onrender.com` | Candidate API service; keep as the only web service. |
| `automacao-murici-scheduler` | Cron, 0.5 CPU / 512 MB; branch `main`; `*/15 * * * *`; POSTs `/scheduler/run` with `PUBLISH_SECRET` | This legacy endpoint is deliberately 404 in `linkedin_publisher`. The cron must be retired or repurposed in the same cutover; otherwise it will fail every run. |
| `automacao-murici-testes-controlados` | Free web service; branch `drive5-art-upload-test`; auto deploy off | Separate test resource; no change planned. |

Current environment **key names only** on `automacao-murici`: `DATABASE_URL`, `FLASK_SECRET_KEY`, Google credentials/folder, LinkedIn client credentials, `TOKEN_ENCRYPTION_KEY`, `PUBLISH_SECRET`, analytics flag, and OpenAI key. No secret values were read.

Current scheduler environment key names: Google credentials and `PUBLISH_SECRET`. It does not yet have the LinkedIn worker DSN/login, token key, or API version.

The following publisher/authentication keys are not present in the current web service's listed environment key names: `KAPPA_DEPLOYMENT_PROFILE`, `ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS`, `AUTH_ROUTES_ENABLED`, the three identity/OTP peppers, `IDENTITY_ENCRYPTION_KEY`, `OTP_DELIVERY_ENCRYPTION_KEY`, `TERMS_POLICY_VERSION`, `PRIVACY_NOTICE_VERSION`, `TRUSTED_PROXY_HOPS`, and `TRUSTED_PROXY_CIDRS`. `LINKEDIN_CUSTOMER_REDIRECT_URI` is intentionally optional because code supplies a canonical constant. No secret values were read.

No dedicated OTP outbox worker service appears in the current Render workspace resource list. This is a material check because Android signup/login commits delivery intents asynchronously and does not send the email in the HTTP request. The OTP worker must be located in another system or deployed before the publisher profile can preserve signup/login.

## 2. HTTP API service — `automacao-murici`

Set `KAPPA_DEPLOYMENT_PROFILE=linkedin_publisher` only after the database, auth, App Links, worker, and OTP-delivery gates below are satisfied.

### Required configuration

| Variable | Purpose / rule |
|---|---|
| `KAPPA_DEPLOYMENT_PROFILE` | Exact value `linkedin_publisher`. Default `full` preserves the existing application. |
| `FLASK_SECRET_KEY` | Flask session/signing key; keep secret and stable across deploys. |
| `DATABASE_URL` | API database connection. Must use a dedicated, least-privilege web identity, not a superuser/owner connection. The exact identity/OTP privilege contract still needs a final live negative-privilege test. |

**API database privilege finding:** the current HTTP identity and account lifecycle code still performs direct SQL (not only SECURITY DEFINER calls). Signup/login and session paths touch `app_users`, `user_identities`, `auth_sessions`, `tenant_memberships`, `tenants`, `otp_challenges`, `otp_request_limits`, `otp_email_outbox`, `consent_events`, and `audit_events`; account-deletion request/status paths touch `account_deletion_requests`, `account_deletion_steps`, `global_administrators`, and related user/session rows. The tenant LinkedIn endpoints use the dedicated `kappa_api_oauth_executor` capabilities. Therefore, membership in that executor alone is NOT sufficient for the complete HTTP API, and broad table-owner credentials are not an acceptable workaround. A separate API-role grant contract plus positive/negative integration tests is a hard release blocker. The current homologation role script creates `kappa_web_runtime_login` without memberships or direct grants; a separate `activate_linkedin_api_oauth_executor_membership.sql` can grant only the LinkedIn API capability role, but it deliberately grants no identity/OTP/audit table access. It is therefore not yet ready to be used as the production `DATABASE_URL` identity.

Current route-to-table dependency map (not yet a grant script):

| HTTP function | Directly touched tables | Operations observed |
|---|---|---|
| OTP signup/login request | `app_users`, `user_identities`, `otp_request_limits`, `otp_challenges`, `otp_email_outbox` | SELECT/INSERT/UPDATE; a losing concurrent signup now tombstones its new `app_users` row as `deleted`, avoiding broad DELETE privilege. |
| OTP signup/login verify | `otp_challenges`, `app_users`, `user_identities`, `tenants`, `tenant_memberships`, `auth_sessions`, `consent_events`, `audit_events` | SELECT/INSERT/UPDATE; consent and audit rows are append-only INSERTs. |
| `/api/v1/me`, session rotation/logout | `auth_sessions`, `app_users`, `tenant_memberships` | SELECT/INSERT/UPDATE. |
| `/api/v1/admin/session` | `global_administrators`, `app_users`, `auth_sessions`, `audit_events` | SELECT plus append-only audit INSERT. |
| Account deletion request/status | `app_users`, `global_administrators`, `account_deletion_requests`, `account_deletion_steps`, `auth_sessions` | SELECT/INSERT/UPDATE. |

The deletion purge worker has a wider table footprint and must not be implicitly included in the web API grant set. Build a separate least-privilege SQL role for the HTTP identity/account routes, test every supported route under that login, and add negative tests for unrelated tables, other tenants, DDL, role changes, and direct access to LinkedIn queue/token tables. Do not grant the web login direct access to LinkedIn queue or encrypted token tables; those remain behind the capability functions.

**Additional privilege trap found:** `account_deletion_core.request_account_deletion()` executes `SELECT status, revoked_at FROM global_administrators ... FOR UPDATE`. PostgreSQL requires UPDATE privilege for a row-locking SELECT. Granting UPDATE on `global_administrators` to the web runtime would let the application alter global-admin grants and is not acceptable. Do not grant that privilege as a shortcut. Refactor this check into a narrowly scoped SECURITY DEFINER capability (or another atomic database contract) that can lock/check the grant while the web role receives only SELECT, then test the concurrent revoke/deletion race. Until that is done, the proposed API identity role cannot be finalized.
| `LINKEDIN_CLIENT_ID`, `LINKEDIN_CLIENT_SECRET` | Customer-owned LinkedIn OAuth application credentials. |
| `TOKEN_ENCRYPTION_KEY` | Fernet key used to encrypt LinkedIn tokens. Must be byte-for-byte identical in the API and LinkedIn worker, and independent from identity/outbox keys and peppers. |
| `ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS` | SHA-256 signing certificate fingerprint(s), colon-delimited or contiguous hex; endpoint validates 64 hex characters. Include the certificate used by the APK being tested and the release certificate before release. |
| `AUTH_ROUTES_ENABLED` | Must be `true` to enable Android identity/OTP routes. |
| `IDENTITY_LOOKUP_PEPPER`, `OTP_PEPPER`, `OTP_RATE_LIMIT_PEPPER` | Three distinct, high-entropy secrets. |
| `IDENTITY_ENCRYPTION_KEY` | Valid Fernet key, independent from `TOKEN_ENCRYPTION_KEY` and all peppers. |
| `OTP_DELIVERY_ENCRYPTION_KEY` | Valid Fernet key for encrypted outbox payloads; independent from identity/token keys and all peppers. |
| `TERMS_POLICY_VERSION`, `PRIVACY_NOTICE_VERSION` | Non-empty version identifiers recorded at signup. |
| `TRUSTED_PROXY_HOPS` | Integer from 1 to 5, matching the actual trusted proxy chain. |
| `TRUSTED_PROXY_CIDRS` | Explicit comma-separated proxy CIDR allowlist; do not use `0.0.0.0/0` or trust arbitrary forwarded headers. |

`LINKEDIN_CUSTOMER_REDIRECT_URI` is optional. If supplied, it must equal exactly:
`https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback`.
Safer default: omit the override and use the canonical constant in code.

### Not required by this profile

Google/Gmail credentials, `PUBLISH_SECRET`, Gmail monitor settings, and the legacy analytics/scheduler settings are not prerequisites for the reduced HTTP profile. `LINKEDIN_API_VERSION` and worker-specific DB credentials belong to the worker, not the API.

### Route contract

Keep:
- Android identity/session endpoints;
- tenant-scoped LinkedIn OAuth and App Links;
- tenant-scoped publication approvals, queue, status, and reconciliation APIs.
- readiness explicitly reports `scheduled_dispatch_enabled=false` and `scheduled_dispatch_authorization_required=true` while the legal gate remains unresolved.

Disable (404 before handler execution):
- Google/Drive and Gmail OAuth/triage;
- legacy single-account browser LinkedIn login/callback/publish;
- global legacy scheduler/enqueue/recovery;
- analytics and debug/test endpoints.

The `linkedin_oauth_bp` is the customer-owned tenant-scoped OAuth flow and must remain enabled. It is not the legacy single-account integration.

## 3. LinkedIn publication worker

The worker is a separate process; it must not share the API's database login.

| Variable | Purpose / rule |
|---|---|
| `LINKEDIN_WORKER_DATABASE_URL` | Dedicated PostgreSQL connection string for the worker LOGIN. Do not reuse API `DATABASE_URL`. |
| `LINKEDIN_WORKER_EXPECTED_LOGIN` | Must equal the actual PostgreSQL `session_user`, recommended role name `kappa_linkedin_publish_worker_runtime_login`. |
| `TOKEN_ENCRYPTION_KEY` | Exact same key value as the API service. |
| `LINKEDIN_API_VERSION` | Required in publishing mode; format `YYYYMM`. Candidate version from the current API-version review: `202611`; confirm active support before activation. |
| `LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED` | Must remain unset/false while LinkedIn's terms gate is unresolved. The worker refuses `--once` and continuous publishing unless explicitly set true after written authorization and a separate release approval. `--check` remains available without this flag. |
| `LOG_LEVEL` | Optional operational logging level. Never log DSNs, OAuth tokens, or decrypted payloads. |

The runtime LOGIN must be non-admin, `NOINHERIT`, and have exactly one direct membership in `kappa_linkedin_publish_worker_executor` with `INHERIT FALSE`, `SET TRUE`, `ADMIN FALSE`. It must not own objects, have other memberships, or receive direct table/sequence/function grants. The worker validates this contract on every connection before touching the queue.

Preflight:
`python linkedin_publish_worker.py --check`

This checks database identity/membership only; it does not require token key/API version, claim a queue item, or publish.

One-shot execution:
`python linkedin_publish_worker.py --once`

This can publish at most one eligible approved item. Do not run it until the worker credentials, role membership, queue, API version, LinkedIn test account, and manual approval gate have been validated.

## 4. Android App Links and LinkedIn OAuth provider

Canonical provider callback to register in the LinkedIn Developer Portal:
`https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback`

Browser fallback / app return URI:
`https://automacao-murici.onrender.com/kappa/linkedin/oauth/return`

Android package declared in the backend:
`com.murici.careerintelligence`

Cross-repository verification on 13 Dec 2026:
- Android PR #39 (`feat/android-linkedin-app-link-handoff-2026-12-09`) is OPEN/DRAFT, HEAD `d3c0c8ad726883f529f721054d475c80f775b2a9`.
- Android CI run #470 (ID `48660469014`) failed on that exact HEAD; the connected GitHub job-log endpoint did not return the logs, so the failure cause is not asserted here. The Android App Link handoff is not yet CI-green and must be repaired/revalidated before cross-repo release.
- Its `AndroidManifest.xml` contains an `autoVerify=true` HTTPS intent filter for the exact host/path above. Only `LinkedInOAuthReturnActivity` is exported; `MainActivity` remains `exported=false`.
- Android PR documentation records a debug signing fingerprint candidate: `e0843e83efca2b32af4a7a13b39a04d9d69357b62b09a421cac1901df5fb1929`. Re-verify it against the APK actually installed on the Redmi 10 before setting Render configuration. The release signing fingerprint is still pending.
- Android API base URL has no default; `KAPPA_API_BASE_URL` must be explicitly supplied by Gradle property or environment. Do not assume the Render URL is automatically used by the APK.

Exact OAuth scope allowlist:
`openid profile email w_member_social`

No organization publishing scope is included. Token introspection must return exactly the allowlisted scopes.

Before production:
1. Register the exact callback URI in the LinkedIn Developer Portal.
2. Confirm the Android manifest has a verified App Link intent filter for the return host/path.
3. Obtain SHA-256 fingerprints for the actual debug/test and release signing certificates; set the matching values in `ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS`.
4. Fetch `/.well-known/assetlinks.json` from the deployed service and verify package name and fingerprints.
5. Test the full browser-to-app return on the target Android device without exposing access tokens to the client or logs.

The certificate fingerprint is currently missing from Render configuration and remains a release blocker.

## 5. OTP email delivery is a separate required workload

The Android OTP request endpoint commits an encrypted outbox item and returns HTTP 202; delivery is asynchronous. A LinkedIn worker does not send OTP email.

Worker-specific settings include:
- `OTP_WORKER_DATABASE_URL` using the dedicated `kappa_otp_worker_runtime_login`;
- SMTP: `SMTP_HOST`, `SMTP_FROM`, `SMTP_PORT` (default 587), `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_USE_SSL`, `SMTP_USE_TLS`, optional `SMTP_TIMEOUT_SECONDS`;
- `OTP_DELIVERY_ENCRYPTION_KEY`, matching the API outbox key.

The OTP worker's existing role contract is separate: `kappa_otp_worker_runtime_login` with the dedicated `kappa_otp_outbox_worker_executor` membership. Do not reuse the LinkedIn worker login or executor.

No dedicated OTP worker resource was found in the current Render workspace inventory. Before selecting the LinkedIn cutover, verify whether OTP delivery is run by an external process. If not, provision a separate OTP worker schedule/process; otherwise signup/login can accept challenges that never reach the user's mailbox.

## 6. Render cutover and cost recommendation

Do not create a second web service. Keep the existing `automacao-murici` service.

The current scheduler Cron calls the legacy `/scheduler/run` endpoint every 15 minutes. That route is blocked by the publisher profile. It cannot be left unchanged after setting `KAPPA_DEPLOYMENT_PROFILE=linkedin_publisher`.

Recommended topology:
- Keep the existing web service for the tenant-scoped API.
- Repurpose the existing scheduler Cron for one workload only after the cutover decision. The preferred low-cost option is to convert it to `python linkedin_publish_worker.py --once` on a one-minute schedule, provided the OTP worker is independently covered.
- Keep OTP email delivery isolated in its own worker process/cron because it carries SMTP credentials and a different database identity.
- Avoid combining OTP SMTP credentials and LinkedIn publishing credentials in one worker process merely to save a Cron resource.

This avoids a second web service and uses the existing Cron resource for LinkedIn publishing, but a separate OTP worker may add another minimum monthly Cron charge. If OTP is already handled by an external worker, no additional OTP resource is needed. Confirm the actual OTP delivery topology before accepting that cost.

## 7. Database and release gates

The LinkedIn-only manifest remains marked `experimental_clean_bootstrap`. CI validates it in disposable PostgreSQL 16 and 18.7 schemas; that does not authorize applying it to Neon or any shared database.

Before production:
1. Independent review of the profile-specific migration and role grants.
2. Fresh disposable Neon branch or equivalent isolated PostgreSQL instance; apply the exact manifest there only after explicit approval.
3. Catalog verification of role attributes, ownership, ACLs, default ACLs, function owners, and grants.
4. Prove API and worker identities cannot access each other's capabilities or other tenants' data.
5. Prove approval is server-side, one-time, bound to content/hash/tenant/user, and that ambiguous publication outcomes enter manual reconciliation rather than automatic duplicate retry.
6. Confirm account deletion remains blocked safely for processing/uncertain posts.
7. Validate OTP delivery end-to-end with independent worker identity and SMTP TLS.
8. Validate LinkedIn OAuth and App Links with a test account.
9. Validate worker `--check`, then `--once` against an explicitly approved test publication.
10. Only then plan a coordinated Render cutover. No real LinkedIn post without a separate explicit publication authorization.

## 8. Explicitly unchanged

No Render variables, services, schedules, deploys, Neon migrations, database roles/passwords/memberships, LinkedIn Developer Portal settings, Android signing configuration, OAuth exchanges, or real publications were changed while producing this matrix.


## 9. LinkedIn terms-of-use gate — blocks scheduled auto-publishing

A separate legal review surfaced a material issue that must be resolved before enabling the worker:

- LinkedIn's official [API Terms of Use](https://developer.linkedin.com/legal), section 3.1(26), says developers must not use LinkedIn Content or APIs to automate posting on LinkedIn Services.
- The official [Share on LinkedIn documentation](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/share-on-linkedin) says `w_member_social` is required to create a post on behalf of an authenticated member. The official [Getting Access documentation](https://learn.microsoft.com/en-us/linkedin/shared/authentication/getting-access) also lists this as an open permission.
- Technical permission to create a member post does not, by itself, establish permission to schedule and publish posts automatically in the background. The API Terms state that a separate Vetted API Program agreement or signed partner agreement may apply and control in case of conflict.

**Release decision:** treat scheduled/background auto-publishing as NOT AUTHORIZED until LinkedIn Developer Support or a signed agreement confirms in writing that this exact KAPPA use case is permitted. Do not provision/enable the worker or repurpose the Cron for LinkedIn dispatch before that gate is resolved. This is a compliance blocker, not merely a technical test.

Recommended compliant fallback pending confirmation:
- keep post drafting, scheduling metadata, tenant isolation, and approval records as a draft/workflow feature;
- do not automatically dispatch scheduled posts;
- assess a user-present, explicit `Publish now` action as a separate product flow, but obtain confirmation that the intended user-triggered API call is permitted before enabling it;
- preserve the queue in a non-dispatching state and keep worker credentials/memberships unprovisioned.

This is a conservative engineering interpretation of the published terms, not legal advice. Obtain LinkedIn's written interpretation for KAPPA's specific use case before release.


### Additional terms obligations to validate in UX and lifecycle

Before any real member account is connected, verify the implementation against the same published terms:
- Section 5.1: KAPPA's own user agreement and privacy policy must be readily available and accurately explain collection, use, sharing, storage, and deletion.
- Section 5.2: before OAuth, obtain an affirmative, legally valid KAPPA consent explaining the data used/disclosed, collection timing, data categories, withdrawal, and deletion request path. The LinkedIn OAuth consent screen is not a substitute for KAPPA's own disclosure.
- Section 3.1(4): if KAPPA pre-fills or generates text for a member, prominently disclose that the content is pre-filled and allow the member to edit it before any publication action.
- Section 4.4: on user deletion/request, delete LinkedIn content and member/access tokens held on the user's behalf, subject to applicable legal retention obligations.
- Section 7.1: maintain documented security safeguards, vulnerability response, and incident handling; the terms require prompt written reporting within 24 hours for incidents that could reasonably affect LinkedIn Content, LinkedIn, or its members.

These are release acceptance criteria. They should be checked against the actual Android consent screens, backend account-deletion behavior, audit trail, and incident-response procedure—not assumed from OAuth scopes alone.

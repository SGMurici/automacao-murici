# LinkedIn Publisher — deployment and operations matrix

**Status:** implementation-ready for isolated homologation; NOT approved for production deployment.  

**Product decision (16/12/2026):** The owner confirms that LinkedIn permits publication through KAPPA's own scheduler. The product does not depend on LinkedIn's native scheduled-post feature. Older references that treat LinkedIn permission for the KAPPA-managed scheduler as unresolved are superseded. Runtime flags remain default-off only as operational release safeguards pending technical QA, consent checks and an explicit deployment decision.  
**Code reference:** Draft PR #73, branch `feat/linkedin-publisher-clean-bootstrap-2026-12-13`.  
**Validated HEAD:** `e0d2278b14180e65a67da8560b99ef903dbd8588`.  
**CI:** run #1973 SUCCESS — 654 tests on PostgreSQL 16 and 654 on PostgreSQL 18.7.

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

**API database privilege contract — implemented and CI-validated in PR #73; independent review and runtime provisioning remain gated:**

The HTTP identity/account code performs direct SQL. PR #73 now separates these privileges:
- `kappa_api_oauth_executor`: only the LinkedIn OAuth/publication SECURITY DEFINER functions.
- `kappa_api_identity_executor`: NOLOGIN/NOINHERIT role with column-scoped SELECT/INSERT/UPDATE for identity, sessions, OTP challenge/rate limits, OTP outbox INSERT, consent/audit INSERT, and account-deletion request/status rows. It has no direct access to LinkedIn queue, approvals, `external_connections`, or encrypted LinkedIn tokens.
- `kappa_identity_capability_owner`: NOLOGIN/NOINHERIT owner of the narrow global-admin row-lock capability.
- `kappa_web_runtime_login`: receives exactly the two executor memberships through the separate homologation activation script; no direct table/column/sequence ACLs.
- Concurrent signup cleanup now tombstones the losing pending user instead of requiring broad DELETE on `app_users`.
- Account deletion calls `kappa_is_global_admin_revoked_for_account_deletion(uuid)`, a SECURITY DEFINER function with fixed `pg_catalog` search path. The web role has SELECT but no UPDATE on `global_administrators`; the capability owner alone has the UPDATE privilege needed for the row lock.

The ordered profile sequence is: identity baseline through 0014, LinkedIn foundation 0001, general migration 0062 for the account-deletion lock capability, then profile migration 0002 for API identity grants, followed by LinkedIn capabilities 0050–0061. Migration 0062 is also the next general forward migration after 0061; the profile manifest applies it earlier because it depends only on identity tables and NOLOGIN roles.

Current route-to-table dependency map:

| HTTP function | Directly touched tables | Operations / protection |
|---|---|---|
| OTP signup/login request | `app_users`, `user_identities`, `otp_request_limits`, `otp_challenges`, `otp_email_outbox` | Column-scoped SELECT/INSERT/UPDATE; losing signup row is tombstoned; outbox payload is INSERT-only. |
| OTP signup/login verify | `otp_challenges`, `app_users`, `user_identities`, `tenants`, `tenant_memberships`, `auth_sessions`, `consent_events`, `audit_events` | Column-scoped SELECT/INSERT/UPDATE; consent/audit are INSERT-only. |
| `/api/v1/me`, session rotation/logout | `auth_sessions`, `app_users`, `tenant_memberships`, `tenants` | Column-scoped SELECT/INSERT/UPDATE. |
| `/api/v1/admin/session` | `global_administrators`, `app_users`, `auth_sessions`, `audit_events` | SELECT only on admin grants; append-only audit INSERT. |
| Account deletion request/status | `app_users`, `account_deletion_requests`, `account_deletion_steps`, `auth_sessions` | Column-scoped SELECT/INSERT/UPDATE; global-admin row lock is through SECURITY DEFINER capability. |

The deletion purge worker has a wider footprint and is not included in the web API role. The clean-bootstrap PostgreSQL harness simulates the web LOGIN, both membership edges, positive identity/OTP/audit/account-request operations, and negative access to ciphertext, outbox reads, LinkedIn tables, global-admin UPDATE, and DDL. Latest backend CI #1980 passed 658 tests on PostgreSQL 16 and 658 on PostgreSQL 18.7 on HEAD `896b666c84cca17ff665233a1a01e33385c18227`. This validates the contract in disposable isolated schemas; no production login, membership, or database grant has been provisioned.

| `LINKEDIN_OAUTH_CONNECTIONS_ENABLED` | Defaults to `false`. Keep unset/false until written LinkedIn clarification confirms that OIDC `sub` and its SHA-256-derived value may be retained under API Terms §§4.1–4.2. When false, OAuth start is blocked before DB access and an in-flight callback consumes state without token exchange. |\n| `LINKEDIN_CLIENT_ID`, `LINKEDIN_CLIENT_SECRET` | Customer-owned LinkedIn OAuth application credentials; they do not enable OAuth while the feature flag is false. |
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
- readiness explicitly reports `scheduled_dispatch_enabled=false` and `scheduled_dispatch_authorization_required=true` while technical QA and explicit owner release authorization remain pending. `scheduled_dispatch_platform_approval_required=false`: the project owner confirmed that LinkedIn permits publication through KAPPA's own scheduler; the native LinkedIn scheduler is not used.

Disable (404 before handler execution):
- Google/Drive and Gmail OAuth/triage;
- legacy single-account browser LinkedIn login/callback/publish;
- global legacy scheduler/enqueue/recovery;
- analytics and debug/test endpoints.

The `linkedin_oauth_bp` remains registered for the customer-owned tenant-scoped flow, App Link return, connection status, and revocation; it is not the legacy single-account integration. New account connections are separately fail-closed:
- `LINKEDIN_OAUTH_CONNECTIONS_ENABLED` defaults to `false`. Keep it unset/false until LinkedIn confirms in writing that the OIDC `sub` and its retained SHA-256 pseudonym are permitted under API Terms sections 4.1–4.2.
- When disabled, OAuth start returns 403 before session/database access. A syntactically valid in-flight callback consumes its OAuth state without exchanging the provider code or storing a token.
- Status and revocation remain available so an existing connection can still be inspected or removed.
- This is independent of `LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED`, which gates scheduled/background dispatch and remains false pending technical QA and explicit rollout approval. This is an operational release gate, not an unresolved LinkedIn platform-permission gate.

## 3. LinkedIn publication worker

The worker is a separate process; it must not share the API's database login.

| Variable | Purpose / rule |
|---|---|
| `LINKEDIN_WORKER_DATABASE_URL` | Dedicated PostgreSQL connection string for the worker LOGIN. Do not reuse API `DATABASE_URL`. |
| `LINKEDIN_WORKER_EXPECTED_LOGIN` | Must equal the actual PostgreSQL `session_user`, recommended role name `kappa_linkedin_publish_worker_runtime_login`. |
| `TOKEN_ENCRYPTION_KEY` | Exact same key value as the API service. |
| `LINKEDIN_API_VERSION` | Required in publishing mode; format `YYYYMM`. Candidate version from the current API-version review: `202611`; confirm active support before activation. |
| `LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED` | Must remain unset/false until technical QA, deployment readiness and explicit owner release approval. The worker refuses `--once` and continuous publishing unless explicitly set true. This is not blocked by the LinkedIn native scheduler or a CNPJ requirement. `--check` remains available without this flag. |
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
- Android PR #39 (`feat/android-linkedin-app-link-handoff-2026-12-09`) is OPEN/DRAFT, current HEAD `4752898b7a899d209d3d594ce808d349919a38f5`.
- Android CI run #692 failed in both jobs in about two seconds with `runner_id=0`, empty runner name, and zero steps. No runner was allocated; no Gradle/emulator command executed. Repeated runs #470, #681–#684, #691–#692 show the same pattern. The last Android CI that actually ran and passed is #462 on older SHA `dd74813f4041343c145b1de0e1490004c12d604c`; it does not validate the current App Link branch.
- Its `AndroidManifest.xml` contains an `autoVerify=true` HTTPS intent filter for the exact host/path above. Only `LinkedInOAuthReturnActivity` is exported; `MainActivity` remains `exported=false`.
- Android PR documentation records a debug signing fingerprint candidate: `e0843e83efca2b32af4a7a13b39a04d9d69357b62b09a421cac1901df5fb1929`. Re-verify it against the APK actually installed on the Redmi 10 before setting Render configuration. The release signing fingerprint is still pending.
- Android API base URL has no default; `KAPPA_API_BASE_URL` must be explicitly supplied by Gradle property or environment. Do not assume the Render URL is automatically used by the APK.

Exact OAuth scope allowlist:
`openid w_member_social`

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

The OTP worker's existing role contract is separate: `kappa_otp_worker_runtime_login` with the dedicated `kappa_otp_outbox_worker_executor` membership. Do not reuse the LinkedIn worker login or executor. Its database connection requires TLS and validates the exact session login and membership.
The clean-bootstrap manifest now includes OTP capability migrations `0032` and `0036`, plus the separate `kappa_otp_outbox_capability_owner` role. The executor receives EXECUTE on the six outbox SECURITY DEFINER functions only; it has no direct table or sequence privileges. Use `ops/homologation/activate_otp_outbox_worker_executor_membership.sql` for the publisher profile; do not use the combined Gmail/OTP membership script because Gmail is disabled in this profile.

The worker now supports a read-only preflight:
```bash
python otp_email_outbox_worker.py --check
```
It validates `OTP_WORKER_DATABASE_URL`, the runtime DB identity/membership, the independent `OTP_DELIVERY_ENCRYPTION_KEY`, and SMTP configuration without claiming an outbox item or contacting SMTP. `python otp_email_outbox_worker.py --once` (also the default mode) processes at most one email.

No dedicated OTP worker resource was found in the current Render workspace inventory. Before enabling the publisher profile, verify whether OTP delivery is already handled by an external process. If not, the lowest incremental-cost option is to repurpose the existing scheduler Cron for OTP delivery at a one-minute cadence, because the legacy scheduler route is disabled in the publisher profile. This requires explicit approval and replacement of its current command/schedule and environment variables; do not make that Render change yet.

## 6. Render cutover and cost recommendation

Do not create a second web service. Keep the existing `automacao-murici` service.

The current scheduler Cron calls the legacy `/scheduler/run` endpoint every 15 minutes. That route is blocked by the publisher profile. It cannot be left unchanged after setting `KAPPA_DEPLOYMENT_PROFILE=linkedin_publisher`.

Recommended topology:
- Keep the existing web service for the tenant-scoped API.
- The existing scheduler Cron cannot continue calling `/scheduler/run` once the publisher profile is enabled.
- If OTP is not handled externally, repurpose that existing Cron for `python otp_email_outbox_worker.py --once` every minute. Run `--check` first after setting the dedicated OTP DB URL, outbox key, and SMTP variables.
- Keep OTP SMTP credentials and the OTP database identity isolated from the LinkedIn worker.
- Keep scheduled dispatch disabled until the worker, OAuth flow, reconciliation and production configuration pass QA and the owner explicitly authorizes rollout. The LinkedIn platform-permission question for KAPPA's own scheduler is resolved; the native LinkedIn scheduler is not used. Reuse the existing Cron only after checking its current cost and whether its schedule can be safely shared; do not add a separate paid service without a cost decision.
- Do not combine OTP SMTP credentials and LinkedIn publishing credentials in one worker process merely to save a Cron resource.

This avoids a second web service and avoids adding a new OTP Cron if the existing scheduler resource can be safely repurposed. If OTP is already handled externally, the existing Cron can remain reserved for a future LinkedIn worker after technical QA and explicit rollout approval. Confirm the actual OTP delivery topology before accepting the schedule/cost change.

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
- The official [Share on LinkedIn documentation](https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/share-on-linkedin) says `w_member_social` is required to create a post on behalf of an authenticated member. General API documentation describes access tiers and permission review; for this specific KAPPA-managed scheduler, the project owner has confirmed platform permission separately. Do not infer that the LinkedIn native scheduler is required.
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


## 10. Android consent-center synchronization — integration contract

The Android client synchronizes pending consent-center decisions through `POST /api/v1/consents/sync`. This endpoint was absent in the backend before this change; without it, `KappaConsentRepository.syncPending()` would fail before LinkedIn OAuth start.

The publisher profile now includes generic consent compatibility migrations `0020` (privacy notice acknowledgement) and `0045` (append-only ledger), plus profile-forward migration `0063_android_consent_sync_capabilities.sql`.

- The API requires Bearer authentication and `X-Tenant-ID`, validates active session and membership, accepts batches of 1–6 known consent events, and returns no-store.
- Event UUID is the ledger primary key. Retries are idempotent; reuse of an event UUID with different user/tenant/decision/payload is rejected.
- Client decision timestamps are retained to preserve order when older offline batches arrive after newer decisions. Future timestamps beyond 30 seconds are rejected.
- The capability checks current policy versions and document/decision compatibility. The web runtime has no SELECT privilege on the consent ledger; the SECURITY DEFINER owner performs reads and inserts.
- LinkedIn OAuth start now requires the latest server-recorded `linkedin-publish` decision to be affirmative for the authenticated user and active tenant. A local-only checkbox cannot bypass this backend gate.
- CI clean-bootstrap coverage verifies acknowledgement support, append-only trigger, idempotent replay, cross-tenant denial, ordering, and revocation behavior.

The Android LinkedIn consent copy enumerates the minimal scopes and explains that KAPPA receives the OIDC subject only long enough to derive a one-way SHA-256 pseudonym, persists that hash instead of the raw subject, displays a generic connection label, and does not request profile/email data. It explains encrypted token retention and revocation/deletion paths. The publishing UI uses KAPPA's own scheduler, not LinkedIn's native scheduler; actual dispatch remains off until backend QA and worker activation. The AI creation card separately requests explicit consent before sending only selected evidence excerpts to OpenAI.


## 11. Data minimization — profile and email scopes removed

The current OAuth scope allowlist is exactly `openid w_member_social`. KAPPA derives a one-way SHA-256 pseudonym from the OIDC subject, persists only that hash, and displays a generic label; it does not request profile or email data. Both `profile` and `email` scopes were removed from the runtime allowlist and Android parser.

Forward migration `0064_linkedin_minimal_oauth_scopes.sql` updates the two latest SECURITY DEFINER capabilities that validate callback scopes and expose a worker token. It preserves owners, pinned search_path, ACLs, and historical migration files. The clean-bootstrap and session-bound PostgreSQL harnesses apply it after 0061.

Do not apply this change to an existing shared environment without a separate migration plan for existing LinkedIn connections that were authorized with the old four-scope set. The current Draft publisher profile is clean-bootstrap only and no real account has been connected.


## 12. LinkedIn identifier storage classification — written clarification required

The scope reduction and SHA-256 pseudonymization minimize the data KAPPA receives, but pseudonymization is not automatically a legal basis for retention. LinkedIn API Terms section 4.1 prohibits storing Content or information expressed by Content, including hashed/transformed data, except where an express exception applies. Section 4.2 permits storage of Member Tokens and OAuth Access Tokens.

Before any real OAuth connection, obtain written confirmation from LinkedIn that (1) the OIDC `sub` returned by UserInfo qualifies as a permitted Member Token, and (2) retaining a SHA-256-derived value of that identifier is within the section 4.2 exception. Until then, treat persistence of the hash as experimental and do not connect real accounts. This storage question is separate from section 3.1(26), which is resolved for publication through KAPPA's own scheduler. That resolution does not establish whether retaining a SHA-256-derived OIDC subject is permitted.

### P0 implementation mismatch — do not enable the API worker

The callback currently stores SHA-256(OIDC `sub`) in `external_account_id`, but `linkedin_publish_worker._provider_publish()` uses `external_account_id` directly as the suffix of `urn:li:person:{...}`. LinkedIn requires its provider-issued Person identifier; the SHA-256 digest is not a valid substitute. The PostgreSQL/worker unit suite does not exercise this end-to-end provider contract (worker unit fixtures use synthetic IDs such as `member-123`).

Before any worker activation, choose and validate one of these designs:
1. Store the raw OIDC `sub` only if LinkedIn confirms in writing that it qualifies as a storable Member Token under §4.2; then use it as the Person URN suffix.
2. The worker now performs a lease-bound, read-only UserInfo preflight, revalidates the connection, and marks durable dispatch intent before the provider POST. It persists only a one-way SHA-256 pseudonym of the OIDC subject, not the raw subject. Account deletion and revocation serialize with token release and dispatch intent; this is covered by PostgreSQL concurrency tests.
3. Prefer the no-API manual-share fallback for the initial release; it does not require an OAuth subject or LinkedIn token.

The API OAuth and automatic-publishing flags remain default false. Do not treat the green PostgreSQL CI as proof of a successful live LinkedIn publication contract.


## 13. No-API manual share fallback — product alternative

If LinkedIn does not authorize API-based automated publishing, the lowest-risk product fallback is to keep KAPPA as the drafting, calendar, approval, and reminder workspace, but hand the final post to the member for publication inside LinkedIn:

1. The member reviews and approves the final text in KAPPA.
2. KAPPA shows a prominent notice that the text is pre-filled/AI-assisted and can be edited before sharing.
3. Android launches the native `ACTION_SEND` text share chooser; the member selects LinkedIn (if installed), reviews the text in LinkedIn, edits if needed, and presses LinkedIn's own publish control.
4. KAPPA does not call the LinkedIn publishing API, does not automate the LinkedIn UI, does not store a LinkedIn access token, and does not mark the post as published merely because the share chooser returned.
5. The member manually confirms publication in KAPPA or pastes the resulting LinkedIn URL if they want the calendar record reconciled.

Android implementation started in Draft PR #68 (`feat/linkedin-manual-share-fallback-2026-12-13`), stacked on Android PR #60. It saves a local draft, records the manual-share request, and launches the native ACTION_SEND text chooser; the member chooses the app, reviews/edits the prefilled body, and publishes inside LinkedIn. The implementation does not call the LinkedIn API, automate the LinkedIn UI, store a LinkedIn access token, or mark the post as published when the chooser returns. PR #68 is not merged and its Android CI run #796 failed before creating steps (`steps: null`, logs unavailable); therefore compilation, unit tests and actual share-target behavior remain NOT VALIDATED. The UX must still satisfy the pre-filled-content disclosure/editability requirement in section 3.1(4), and must be smoke-tested on Android before release. Keep the API worker disabled.

# Gmail processing — technical data map and LGPD review inputs

**Status:** engineering data map; not a legal opinion or approved privacy notice.

## Purpose and scope

The customer connects a Google account to receive deterministic triage of career-related email signals: recruiter contact, interview, selection test, next stage, rejection, and job offer. The integration requests only:

- `https://www.googleapis.com/auth/gmail.readonly`

**Important scope distinction:** this OAuth scope is read-only but mailbox-wide at the Google permission layer; it is not technically restricted to the last 30 days. The 30-day query and 20-message cap are application-side minimization controls, not a narrower Google permission. The user-facing notice must disclose this accurately. A metadata-only design could reduce content access, but would require a separate API/query design and may miss career signals contained only in message bodies.

The OAuth callback reads the Gmail profile to identify the connected account. It does not request Gmail send/modify scopes. The worker uses a fixed query `newer_than:30d` and processes at most 20 messages per delivery.

## Data handled

| Data | Processing/storage |
|---|---|
| Google account email address | Stored as the external account identifier/label for the connection |
| OAuth access and refresh tokens | Stored encrypted in the external connection record; decrypted only in worker memory through a lease-bound SQL capability |
| Email message ID, sender, subject, snippet, body | Retrieved from Gmail and processed in worker memory; not persisted or logged by this worker |
| Triage categories and priority | Aggregated per sync; persisted in `gmail_sync_summaries.summary` |
| Message count and sync timestamp | Persisted in `messages_scanned` and `synced_at` |
| User, tenant, connection and event identifiers | Persisted as foreign-key/ownership metadata needed for tenant isolation and revocation |
| Consent decision/version/source/time | Persisted in the consent event ledger |

The summary endpoint returns the aggregate summary, message count, connection identifier and sync timestamp. It does not return message content or message identifiers.

## Recipients and subprocessors

- **Google:** OAuth and Gmail API provider; receives authenticated API requests for the connected account.
- **Render:** runs the web API and the isolated Gmail worker.
- **Neon:** stores encrypted OAuth credentials, consent state, event delivery metadata and aggregate summaries.
- **External AI providers:** none in this pipeline. Triage uses deterministic local rules.

Hosting and database regions, international-transfer mechanism, contractual terms and applicable subprocessors must be confirmed before release. The current Render web service is in Oregon; the future worker would use the same approved region unless a different region is selected.

## Security and user controls implemented in code

- Gmail read-only OAuth scope only.
- Dedicated worker process and dedicated PostgreSQL runtime login; no fallback to the web `DATABASE_URL`.
- TLS required before PostgreSQL authentication.
- Least-privilege SQL capabilities, RLS/FORCE RLS, tenant-scoped reads/writes and lease-bound token access.
- Consent rechecked at token retrieval, refresh, summary persistence and summary read.
- Revocation, membership deactivation, account inactivation and connection deactivation cancel pending deliveries/leases and purge summaries.
- Raw message content, message IDs and raw tokens are not logged or persisted by the worker.

## Retention and user controls — approved product decisions

The approved retention period for aggregate summaries is **90 days after the latest successful synchronization**. Each summary stores an `expires_at` timestamp computed from the latest `synced_at`; a database capability purges expired summaries during each dedicated Gmail worker cycle. The summary read capability also suppresses expired records, so an overdue cleanup run does not expose expired data.

Users can delete an aggregate summary without disconnecting the Google account through the authenticated summary-delete endpoint. This action deletes only the selected connection's aggregate; it does not change OAuth credentials or the processing-consent decision.

Disconnecting the Google account now also appends a `revoked` event for `gmail_message_processing` in the consent ledger. The existing consent and connection triggers cancel pending work, clear refresh leases and purge aggregate summaries. Explicit processing-consent revocation continues to work independently.

A user-linked aggregate can still be personal data under LGPD even when the email body is not stored. The 90-day rule applies to aggregate summaries, not to OAuth credentials or the external connection record; those have separate lifecycle and revocation controls.

## Remaining legal/security review gates

1. Approve the complete user-facing notice wording for purpose, data categories, mailbox-wide read-only scope, 30-day processing window, 20-message cap, recipients, 90-day retention and user rights.
2. Confirm how third-party personal data appearing in emails is disclosed and handled.
3. Confirm Render/Neon/Google regions, contractual terms, subprocessors and international data-transfer mechanisms.
4. Obtain independent legal and security review of the notice, migration 0047, consent/disconnect semantics, retention/purge behavior and Android consent UX.

The user approved the mailbox-wide `gmail.readonly` scope. The 30-day query and 20-message cap remain application-side minimization controls, not technical restrictions on the Google OAuth grant. The policy version currently referenced by the backend is `gmail-message-processing-v1`; it must not be treated as legally approved until the remaining review gates are closed.

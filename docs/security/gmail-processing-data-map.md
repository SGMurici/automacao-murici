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

## Retention state

The current migration purges summaries when processing consent is denied/revoked, the connection becomes inactive, tenant membership is deactivated/deleted, or the account becomes inactive/deleted.

**No time-based retention/expiry is currently implemented for active summaries or active OAuth connections.** A retention period and automatic expiry policy must be chosen before release. A user-linked aggregate can still be personal data under LGPD even when the email body is not stored.

## Decisions required before legal approval

1. Exact retention period for aggregate summaries while consent remains active.
2. Whether disconnecting Google should also revoke the separate Gmail processing consent, or only deactivate the connection.
3. Whether the user can manually delete a summary without disconnecting the account.
4. Approved wording for the purpose, data categories, processing window (30 days), maximum 20 messages per sync, recipients, retention and user rights.
5. Confirmation of Render/Neon/Google regions, contractual terms and international data-transfer requirements.
6. Confirmation whether third-party personal data in emails is included in the user-facing notice.
7. Explicit approval of the mailbox-wide read-only OAuth scope, or a decision to investigate a metadata-only alternative.

The policy version currently referenced by the backend is `gmail-message-processing-v1`; it must not be treated as approved until the notice and these decisions are reviewed.

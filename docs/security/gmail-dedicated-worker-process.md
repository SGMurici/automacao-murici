# Dedicated Gmail event worker

**Status:** Draft implementation. The service is not provisioned or deployed.

## Process and database boundary

Run as a separate process, never from Flask or the web scheduler:

```bash
python gmail_event_worker_service.py
```

Required environment:
- `GMAIL_WORKER_DATABASE_URL` — dedicated PostgreSQL login; there is no fallback to `DATABASE_URL`.
- `TOKEN_ENCRYPTION_KEY`
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- Optional `GMAIL_WORKER_POLL_INTERVAL_SECONDS` (1–60, default 2).

Every new connection validates:
- `session_user=current_user=kappa_gmail_integrations_runtime_login`;
- login has no SUPERUSER, CREATEDB, CREATEROLE, REPLICATION, or BYPASSRLS;
- the only direct membership is `kappa_event_gmail_integrations_executor` with `INHERIT TRUE, SET FALSE, ADMIN FALSE`;
- executor is NOLOGIN, NOINHERIT, non-admin, and has no nested memberships.

Migration 0047 refuses to run if the Gmail executor already has runtime members. It grants only the fixed-purpose function capability and schema usage; it does not create a login or password. Runtime provisioning is a separate release operation after migration/review.

## Hosting modes

The same worker supports two deployment modes without changing its database capabilities:

- Continuous Background Worker: `python gmail_event_worker_service.py`. It polls continuously and is the lower-latency option.
- Bounded Cron Job: `python gmail_event_worker_service.py --once --max-events 10`. It processes at most 10 event deliveries, exits, and lets Render schedule the next run. Use a 5–15 minute schedule according to the required latency and backlog. Render's single-run guarantee prevents overlapping runs of the same Cron Job.

The existing `automacao-murici-scheduler` Cron Job is not changed. Gmail would use a separate service and its own `GMAIL_WORKER_DATABASE_URL` and Google/token secrets. No Render service has been created.

## Processing contract

- Claims only the `gmail_integrations` event consumer through fixed SQL wrappers.
- Validates the event envelope before token access.
- Reads encrypted tokens only through the lease-bound SQL capability.
- Rechecks token/consent capability before each Google API request.
- Uses only Gmail read-only API calls.
- Processes at most 20 messages matching `newer_than:30d` per event.
- Runs deterministic local career triage; no external AI provider is called.
- Message bodies, snippets, senders, subjects, message IDs, and raw tokens remain in process memory and are not logged or persisted.
- Persists only aggregate counts (categories, priorities, unclassified diagnostic signals) through `kappa_store_gmail_sync_summary_for_delivery`.
- Acknowledges only after the aggregate summary is accepted. Provider/network failures use the fixed retry capability. `invalid_grant` marks the connection for reauthorization and acknowledges the event.
- Consent is rechecked in SQL at token retrieval, refresh, summary storage, and summary read. Revocation cancels deliveries/leases and purges stored summaries.

## Summary API

`GET /api/v1/gmail/connections/{external_connection_id}/summary` returns only the aggregate summary for the active user/tenant with current processing consent. It does not return message content or identifiers.

## Homologation role preparation (not executed)

Two no-secret SQL preparation scripts are maintained separately from the migrations:

- `ops/homologation/provision_kappa_capability_roles.sql` creates the NOLOGIN/NOINHERIT, non-admin owner/executor roles required by the event, OTP-outbox, and OAuth capability migrations. It does not grant memberships or privileges.
- `ops/homologation/provision_runtime_login_roles.sql` includes the dedicated `kappa_gmail_integrations_runtime_login` alongside the existing web/scheduler/OTP/analytics logins. It creates no password and grants no executor membership or table access.
- `ops/homologation/grant_dedicated_worker_memberships.sql` is a separate, explicit release step. It normalizes OTP's existing executor membership to `INHERIT TRUE, SET FALSE, ADMIN FALSE` and grants the Gmail login only its Gmail executor membership. It is not run by CI or by the role-creation scripts.

These scripts are for the disposable homologation branch named in their headers only. They have not been run.
A read-only inspection of the disposable Neon branch `br-delicate-snow-b6qpdscm` found that the OTP runtime membership currently has `SET TRUE`, so the strict worker correctly rejects it. The branch is also missing the Gmail executor and runtime login. The Neon-managed `neondb_owner` membership on LOGIN roles is granted by `cloud_admin` with ADMIN TRUE and INHERIT/SET FALSE; the Gmail worker allows only this exact administrative exception and rejects any other member. No database changes were made.
 The event migration still requires an explicit membership reconciliation (including Neon-managed `neondb_owner/cloud_admin` membership exceptions) before application. After migrations and review, the Gmail login must receive only the Gmail executor membership with `INHERIT TRUE, SET FALSE, ADMIN FALSE`; no password or Render secret is created by these scripts.

## Privacy review

Use [the Gmail processing data map](./gmail-processing-data-map.md) as the technical input for the LGPD notice and retention decision. It records the data fields, OAuth scope, recipients, deletion behavior and unresolved retention/transfer choices. It is not an approved privacy notice or legal opinion.

## Release gates

1. Approve the full user-facing privacy/consent notice, including purpose, data fields, retention, and subprocessors (if any).
2. Reconcile the actual executor grants and provision the dedicated runtime login only after migration 0047.
3. Configure the dedicated connection and encryption/Google secrets in the isolated worker service.
4. Compare Render Background Worker cost with required delivery latency before creating the service.
5. Run live Gmail read-only smoke tests, verify revocation during pagination, and confirm only aggregate rows are stored.

No runtime login, password, secret, Render service, Neon migration, or deployment is created by this code change.

The service also rejects database connections without TLS and rejects any role granted the runtime login (the runtime login must have no members), preventing a different principal from impersonating the worker.

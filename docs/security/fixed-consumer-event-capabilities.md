# Fixed-consumer event worker capabilities

**Status:** draft forward migration and disposable PostgreSQL tests  
**Prerequisite:** migration 0031 and its dedicated NOLOGIN capability owner  
**Non-goals:** runtime memberships, event consumer integration, migration application, deployment

Migration `0031` currently accepts a caller-selected consumer key in claim and lease-recovery functions. A claim-only wrapper would be insufficient: the generic acknowledge and retry functions accept a delivery ID and lease token but do not independently constrain the consumer. This proposal therefore scopes all four operations.

## Fixed wrappers

Migration `0037_event_consumer_fixed_capabilities.sql` introduces a separate wrapper set for each of:

- `push_notifications`
- `calendar_sync`
- `gmail_integrations`
- `analytics`
- `lyla_assistant`

Each wrapper hardcodes its consumer key. No wrapper accepts a consumer key from the caller. A private SECURITY DEFINER helper locks the delivery row and confirms its consumer before the wrapper delegates acknowledge/retry to the existing generic transition function. Claim and recovery delegate with a fixed key.

The migration revokes the generic functions from PUBLIC, the generic executor, and each consumer executor. It grants only each consumer's four wrappers to that consumer's dedicated NOLOGIN role. The private helper is not executable by runtime roles. Direct DML remains unavailable.

## Role preconditions

Five dedicated NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOREPLICATION, NOBYPASSRLS roles must be provisioned before migration 0037. No runtime login may be a member when the migration runs. The only permitted membership is the exact Neon platform-managed, non-inheritable/non-settable `neondb_owner` edge.

Runtime membership grants are a separate gate after consumer adapters exist and pass negative tests. The intended boundary is one runtime workload principal per consumer; a shared login granted all five consumer roles would defeat the isolation objective.

## Disposable PostgreSQL tests

`tests/test_event_consumer_capabilities_postgres.py` installs 0031 and 0037 in the isolated CI PostgreSQL service and tests:

- fixed claim cannot select another consumer;
- generic claim is denied to a consumer role;
- consumer A cannot acknowledge or retry consumer B's delivery;
- consumer-specific recovery does not touch another queue;
- consumer roles cannot write directly to the event tables.

The suite runs only with `TEST_DATABASE_URL` and `KAPPA_TEST_ALLOW_PUBLIC_MIGRATIONS=1`. It refuses to overwrite existing public event tables or role names and cleans up its fixtures.

## Runtime integration gap

A static review of the current `app.py` snapshot did not find a runtime adapter invoking migration 0031. The wrappers do not create that integration. Before any runtime membership is granted, each consumer needs an explicit adapter, bounded one-item claim, event-type allowlist, payload schema validation, idempotent side-effect handling, and lease-aware ack/retry semantics. No role, migration, database, or service is changed by this proposal.

## Consumer contracts still missing

The repository snapshot does not yet define executable payload/side-effect contracts for the five consumers. The fixed wrappers secure queue boundaries but do not invent these product behaviors.

| Consumer | Existing evidence in reviewed snapshot | Contract still required |
|---|---|---|
| `push_notifications` | No runtime push dispatcher or provider adapter found | Provider choice, device-token ownership, opt-in/permission semantics, notification categories, idempotency, delivery receipts and retry policy |
| `calendar_sync` | Migration 0033 enqueues `calendar.sync.requested` with `change_set_id` and `generation`; current calendar tests explicitly preserve local-first behavior and reject Google Calendar scopes/routes | Confirm that this consumer operates only on the internal KAPPA calendar; define change-set schema, conflict resolution, ordering, and whether any external calendar integration exists |
| `gmail_integrations` | Legacy monitor uses `GMAIL_MONITOR_SECRET` and fixed account labels `SG`/`Drive1`; the project owner clarified these are personal email accounts they intended to connect for their own automation, not platform-owned service accounts | Each customer explicitly connects their own Gmail/Google account(s); bind tokens to the authenticated user and active tenant, enforce per-connection scopes, and provide independent status/refresh/revocation. Replace fixed-account selection with tenant-scoped connection lookup; a monitor secret alone must not authorize mailbox access |
| `analytics` | Existing routes collect/record LinkedIn post metrics using `PUBLISH_SECRET`; automatic collection is disabled in the reviewed snapshot | Decide whether the consumer means LinkedIn metrics ingestion, product telemetry, or both; define tenant partitioning and raw-data retention |
| `lyla_assistant` | No event consumer adapter or event payload contract found | Define trigger events, allowed data classes, tenant boundaries, model/provider boundary, idempotency, user-visible side effects, and retention |

Before implementing a consumer adapter, each row needs an explicit event-type allowlist, versioned payload schema, data minimization rules, idempotent side-effect key, bounded execution time shorter than the lease, and tests for duplicate delivery, stale lease, cross-tenant access, and retry/uncertain outcomes.
### Gmail ownership correction — user-provided accounts

The product owner clarified that Gmail accounts are supplied by the customer. The labels `SG` and `Drive1` were personal email addresses they intended to connect for their own automation; they are not platform service accounts and must not be treated as shared/global credentials.

Target contract:
- Every customer explicitly connects their own Google account(s) through OAuth. The project owner's personal accounts use exactly the same flow.
- The authenticated Bearer session determines the user; the database derives the active tenant membership. Caller-supplied email, user ID, tenant ID, or account label is not authorization.
- Store each connection separately with least-privilege scopes, encrypted tokens, refresh state, status, reauthorization and revocation. Do not copy or migrate the old fixed-account tokens until ownership and token provenance are confirmed.
- The event consumer may process only mailbox connections authorized for its workload and tenant. `GMAIL_MONITOR_SECRET` by itself must never grant access to an arbitrary customer's mailbox.
- Keep Gmail read-only for the initial release unless a separate, approved product requirement justifies send scopes. Do not infer Gmail-send from the existence of a Gmail connection.

This replaces the earlier platform-owned-account assumption in this document. The legacy route inventory remains evidence of current code behavior, not the target ownership model.
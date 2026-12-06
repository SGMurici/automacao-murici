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

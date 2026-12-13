# LinkedIn clean-bootstrap homologation plan

Status: **design and preflight inventory only**. This document does not authorize applying migrations to Neon, production, or any shared database.

## Why the current PostgreSQL harness is not a clean bootstrap

`tests/test_linkedin_session_bound_oauth_postgres.py` creates an isolated schema, roles, membership, base identity tables, OAuth tables, external connections, and publication queue manually. It then applies migrations `0050` through `0061` against those manually assembled prerequisites. This is useful for capability behavior and SQL integration, but it does not prove that the complete migration dependency chain can create those objects from an empty database. The later migrations are covered by this focused harness; the unresolved bootstrap question is the ordered foundation and editorial-schema provenance before `0050`.

The repository's CI runs this harness on PostgreSQL 16 and 18.7, alongside the other backend tests. Passing that harness must not be described as proof of full clean-install/bootstrap correctness.

## LinkedIn dependency layers to validate

| Layer | Required inputs / migration sources | Validation target |
|---|---|---|
| Identity and tenant foundation | `0001`, `0002`, `0003`, plus approved identity/tenant migrations | Users, sessions, tenants, active memberships, role/owner bootstrap |
| Operational publication queue | `0015_operational_scheduler_analytics_schema.sql` and pre-existing editorial schema | Queue table, legacy/tenant partial indexes, analytics tables; verify `editorial_posts` prerequisite |
| Tenant and OAuth relational model | `0017`–`0029` as individually approved, especially `0022`, `0023`, `0024`, `0028`, `0029` | Composite tenant/provider/user foreign keys and queue ownership |
| Session-to-tenant resolver | `0038_google_gmail_session_bound_oauth_capability.sql` | Trusted session identity resolver required by LinkedIn `0050` and `0052`; verify role ownership and ACLs |
| LinkedIn capabilities | `0050`–`0061`, strictly ordered | Session-bound OAuth, worker queue capabilities, API capabilities, dispatch-intent/revocation serialization, reconciliation, lease recovery, uncertain-state guard, server-side editorial approval, account-deletion dispatch gate, one-time OAuth denial-state consumption and least-privilege queue UPDATE scope |
| Worker principal activation | Role provisioning script plus `ops/homologation/activate_linkedin_worker_executor_membership.sql` | NOLOGIN executor, LOGIN runtime, exact SET-only membership, no direct grants |

### Recovered source inventory and bootstrap blockers

The source inventory now supports this narrower dependency picture:

- Identity/session base: `0001`, `0002`, `0003`, `0005`, `0006`, `0009`–`0014`. `0002` creates users, identities, tenants, memberships, sessions and `external_connections`.
- Queue foundation: `0015_operational_scheduler_analytics_schema.sql` creates the queue and metrics tables but explicitly requires a pre-existing `editorial_posts` table. The migration inventory reviewed here does not identify a canonical `CREATE TABLE editorial_posts` source. Do not fabricate this table from assumptions; locate the authoritative editorial schema and its version first.
- LinkedIn relational model: `0022` adds tenant scope to the queue; `0023` creates LinkedIn OAuth states/tickets; `0024` adds the external-connection link; `0025`–`0026` add analytics structures; `0027`–`0029` add composite tenant/provider foreign keys. `0028` also alters Google and Microsoft OAuth ticket tables.
- OAuth prerequisite: migration `0050` explicitly requires `0023`, `0028`, `0038` and provisioned capability roles. Migration `0038` supplies the trusted session-to-tenant resolver used by the LinkedIn capabilities.
- Role provisioning: `ops/homologation/provision_kappa_capability_roles.sql` creates only NOLOGIN/NOINHERIT capability roles; `provision_runtime_login_roles.sql` creates LOGIN roles without passwords, memberships or grants. Membership activation remains a separate release gate.
- Forward LinkedIn sequence: `0050`–`0061`. The new `0061` narrows capability-owner queue UPDATE to explicit columns; it must follow `0060`.

Two source-provenance blockers remain material. First, the authoritative editorial schema required by `0015` is not identified in the reviewed migration chain. Second, the README records that the original `CREATE TABLE` sources for `client_google_oauth_states` and `client_google_oauth_tickets` were not recovered, while later migrations (including `0028`) assume those objects exist. A full clean bootstrap cannot claim completeness until both source contracts are recovered or an explicitly supported minimal LinkedIn deployment profile is designed and tested without silently skipping required dependencies.

This is a dependency map, not a blanket instruction to replay all files. In particular, the repository's migration inventory records recovered legacy migrations with different execution provenance. Do not apply by glob. Do not apply `0035` until its caller-controlled-GUC identity flaw is resolved and separately approved. Do not replay migrations already present in a target ledger/catalog.

## Required disposable clean-bootstrap test

Create a separate PostgreSQL integration harness, isolated by a unique schema/database and disposable roles. It must not reuse the current hand-built LinkedIn fixtures as its bootstrap source.

1. Start from an empty disposable PostgreSQL 16 database and repeat on 18.7.
2. Provision only documented prerequisite roles through a versioned fixture/script. Assert role attributes before migration execution.
3. Create or import the minimum editorial prerequisite schema required by `0015`; record its origin and schema contract.
4. Apply an explicitly reviewed, ordered migration manifest. Every source must be named; no filesystem glob or blind replay.
5. After each migration, validate required relations, constraints, indexes, function signatures, owners, SECURITY DEFINER/search_path properties, grants, PUBLIC revocations and sequence/table ACLs.
6. Exercise OAuth start, callback completion, one-time ticket consumption/replay rejection, status and revocation through the session-bound capabilities.
7. Exercise publication creation/list, tenant isolation, worker claim, token-read dispatch intent, provider-success finalization, ambiguous outcome, manual reconciliation and lease recovery. Also verify that deletion-pending users and inactive tenant memberships cannot be claimed or yield token material; the primary account purge must serialize on the account row and refuse to delete while a publication is processing or uncertain.
8. Assert the worker LOGIN cannot use capability functions before explicit `SET ROLE`, and has no direct table/sequence/schema access.
9. Drop the disposable schema/database and roles even after a failed test; never point this harness at shared Neon or production.

## Open blockers for a later approval checkpoint

- Confirm the exact canonical editorial schema baseline needed by `0015`.
- Resolve the authoritative, ordered execution manifest for legacy migrations `0016`–`0049`, reconciling source provenance with each environment's actual catalog and ledger.
- Define role ownership/provisioning for a genuinely empty database without relying on an operator's ambient superuser membership.
- Decide whether clean bootstrap should test the full application schema or a supported minimal deployment profile. The latter must be explicitly documented so it is not mistaken for a full install.
- Do not run the worker membership activation script or provision runtime credentials as part of this test.

## Release boundary

The current LinkedIn integration remains a draft implementation. No migration has been applied to a shared database, no worker credential has been provisioned, no live LinkedIn account has been authorized, and no publication has been sent. A successful clean-bootstrap test is necessary but not sufficient for release; PR review, CI on the exact HEAD, OAuth App Link completion, controlled secrets and homologation approval remain separate gates.

# OTP outbox capability adapter

**Status:** implementation proposal, stacked on migration recovery PR #36  
**Scope:** Python worker adapter only. No database migration or runtime activation.

## Capability mapping

The adapter calls the exact SQL signatures in migration 0032:

| Python operation | SQL call | Result |
|---|---|---|
| Expire due | `SELECT uncertain, failed FROM public.kappa_otp_outbox_expire_due()` | One row with integer counts |
| Claim | `SELECT challenge_id, payload_ciphertext, lease_token, attempts FROM public.kappa_otp_outbox_claim_one()` | Zero or one row |
| Dispatching | `kappa_otp_outbox_mark_dispatching(uuid, uuid, integer)` | Boolean |
| Sent | `kappa_otp_outbox_mark_sent(uuid, uuid, integer, text)` | Boolean |
| Failure | `kappa_otp_outbox_mark_failure(uuid, uuid, integer, boolean, text)` | Boolean |
| Uncertain | `kappa_otp_outbox_mark_uncertain(uuid, uuid, integer)` | Boolean |

The Python worker passes the attempt count returned by the claim capability to every state-transition capability. SQL owns both outbox and challenge updates, so Python must not call `otp_core.mark_otp_delivery` after a capability succeeds.

## Transaction boundaries

- Expiry and claim execute in one database transaction; the caller commits the lease before processing.
- Payload decryption and validation happen before dispatch authorization.
- Dispatching is committed before SMTP.
- Sent/failure/uncertain each execute in their own transaction and update both relevant records inside the SQL capability.
- If SMTP succeeds but finalization fails, the worker must not retry. Lease recovery moves the item to uncertain.
- One item is claimed per invocation. The SQL claim returns one row and the 240-second lease must not be consumed by waiting behind other serial jobs.

## Migration 0032 edge case requiring a forward SQL fix

The current `claim_one` filters out consumed challenges. If a challenge becomes consumed while its outbox item is still pending/processing, the row is no longer claimable. The current `expire_due` handles expired challenges, exhausted attempts, and expired dispatching leases, but does not immediately clear payloads for already-consumed challenges. The ciphertext can therefore remain until the challenge expires.

If a challenge is consumed after the worker claims it but before `mark_dispatching`, the capability raises and rolls back the outbox transition. No SMTP call occurs, but the processing row remains unclaimable until expiry cleanup.

If a challenge is consumed after `mark_dispatching` commits but before SMTP finalization, `mark_sent` fails closed because the challenge is no longer pending/unconsumed. The outbox dispatch lease later becomes uncertain. This avoids accepting a stale challenge but needs an explicit concurrency test and user-facing retry semantics.

Required forward fix (after migration history and target schema are reconciled):
1. Make expiry/reconciliation clear encrypted payloads for consumed challenges in pending/processing states without treating them as sent.
2. Preserve the rule that a dispatching item with an ambiguous SMTP outcome becomes uncertain, never automatically resent.
3. Add two-session PostgreSQL tests for consume-before-dispatch and consume-during-SMTP interleavings.
4. Verify challenge/outbox consistency and rollback behavior using the actual worker login.

Do not rewrite historical migration 0032 or apply a new migration until the migration ledger and target schema are reconciled. This note does not authorize migration execution, role grants, credential use, SMTP activation, Render/Neon changes, or deployment.


## Forward correction — migration 0036

Migration `0036_otp_consumed_challenge_outbox_cleanup.sql` replaces only the expiry capability function; it does not rewrite 0032. It uses the existing NOLOGIN capability owner temporarily and revokes the migration principal's temporary membership at the end. If the target migration principal cannot safely assume that owner, the migration fails rather than broadening permanent grants.

- Consumed challenge + outbox `pending`/`processing`: transition outbox to `failed`, erase ciphertext and lease data, and align a still-pending challenge delivery status to `failed`.
- Outbox `dispatching`: never classify as safe failure or retry. An expired dispatch lease becomes `uncertain`, preserving the no-duplicate-delivery rule.
- Existing challenge expiry and attempt-exhaustion behavior remains.

The migration requires migration-ledger reconciliation and explicit authorization before application.

## Disposable PostgreSQL integration

`tests/test_otp_outbox_capabilities_postgres.py` creates the exact public-schema objects needed for 0032/0036 in the ephemeral GitHub Actions PostgreSQL service, installs the migrations, then calls the actual Python adapter under the NOLOGIN executor role. It checks successful claim → dispatching → sent, denial of direct table DML, consumed pending/processing cleanup, and uncertain treatment of stale dispatch.

The suite runs only when both `TEST_DATABASE_URL` and `KAPPA_TEST_ALLOW_PUBLIC_MIGRATIONS=1` are present. The test refuses to overwrite pre-existing public tables or role names and cleans up its temporary objects. Never set the flag against Neon, staging, or production.

# Gmail synchronization event contract

**Status:** Draft contract, pure validator, and atomic OAuth-completion producer capability (migration 0044). No dispatcher, worker loop, or runtime membership is included.

## Event envelope

The only supported event is:

- Consumer: `gmail_integrations`
- Type: `gmail.connection.sync.requested`
- Payload schema version: `1`

Version 1 payload:

```json
{
  "schema_version": 1,
  "external_connection_id": "UUID"
}
```

The event row's `tenant_id` is authoritative. A producer must derive the tenant from the authenticated user's active connection; it must not accept a caller-selected tenant, user, account email, or label as authorization input. The payload intentionally contains no email address, message content, access token, or refresh token.

## Validation and authorization boundaries

`gmail_event_contract.py` validates the fixed consumer, exact event type, tenant UUID envelope, exact version-1 payload keys, and canonical connection UUID. Unknown versions, extra fields, and malformed values fail closed.

This validation is not authorization. Migration 0044 emits the event only while consuming the matching one-time OAuth completion ticket under the active Bearer session, and inserts the event plus its Gmail delivery in the same transaction. The database capabilities in migrations 0042/0043 remain authoritative: they match the claimed delivery lease, event row tenant, exact event type, payload connection ID, provider, purpose, active status, and exact Gmail readonly scope before returning token ciphertext or allowing refresh.

## Processing rules for the future adapter

1. Claim at most one item through the fixed `gmail_integrations` claim wrapper.
2. Validate the complete envelope before any token operation.
3. Use the event row tenant and connection ID only; never trust an email or tenant supplied by a caller.
4. Bind token retrieval and refresh to the same live delivery lease.
5. Persist a tenant-scoped, idempotent result before acknowledging.
6. Retry transient failures with bounded error codes; do not acknowledge uncertain side effects.
7. Acknowledge only after durable completion. Stale leases must not complete or acknowledge work.

## Deliberate exclusions

This contract validator does not query the database, decrypt tokens, call Gmail, persist messages, classify mail, acknowledge/retry deliveries, or change connection status. Migration 0044 is the proposed producer: it derives the tenant from the session-bound ticket, uses the ticket hash for idempotency, and rolls back ticket consumption if event/delivery insertion fails. It does not dispatch or process the event. Legacy fixed-account monitor routes remain unchanged and must not be used as authorization for customer Gmail connections.


## Purpose-specific consent gate — migration 0046

A customer Gmail OAuth connection is not consent to process message content. The current event producer requires the latest append-only `gmail_message_processing` decision to be `granted` under policy `gmail-message-processing-v1`. Missing, denied, revoked, or stale-version consent blocks OAuth ticket consumption and event enqueue. A later explicit grant may enqueue one new event per active Gmail-read connection.

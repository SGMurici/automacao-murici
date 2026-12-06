# Gmail worker token capability — lease-bound access

**Status:** Draft SQL capability. No worker dispatcher or runtime role membership is enabled.

## Contract

The only accepted event type is `gmail.connection.sync.requested`. Its JSON payload must include one field:

```json
{
  "external_connection_id": "UUID"
}
```

The event row's `tenant_id` is authoritative. The worker cannot supply a tenant ID, user ID, email address or account label to the capability.

## Capability

Migration `0042_google_gmail_worker_lease_token_capability.sql` exposes `kappa_read_google_gmail_tokens_for_delivery(delivery_id, lease_token, external_connection_id)` only to `kappa_event_gmail_integrations_executor`.

It returns ciphertext only when all checks match in the same query:
- delivery belongs to consumer `gmail_integrations`;
- delivery is `processing`, its lease token matches, and lease has not expired;
- event type is exactly `gmail.connection.sync.requested`;
- payload connection ID matches the requested connection;
- connection tenant matches the event tenant;
- provider/purpose are `google_gmail/gmail_read`;
- status is active and granted scope is exactly `gmail.readonly`;
- both encrypted tokens and expiry are present.

The generic event executor and API OAuth executor are explicitly denied this function. The consumer role has no direct SELECT on `external_connections`; the capability owner receives only column-level SELECT on event metadata and uses its existing narrow connection grants.

## Limits

- This is token retrieval only. It does not decrypt tokens, refresh them, update status, or execute Gmail API calls.
- The dispatcher must claim through the fixed Gmail consumer wrappers from PR #39, validate the versioned payload, perform idempotent processing, and acknowledge/retry using the same live lease.
- The event contract is proposed but not yet emitted by a runtime producer.
- No worker login membership, migration application, Google account connection, Render configuration or deployment is included.

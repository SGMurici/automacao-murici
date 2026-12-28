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


## Refresh lifecycle — migration 0043 (Draft)

Migration `0043_google_gmail_refresh_lease_capability.sql` adds one refresh lease per external connection. Acquisition is available only to the dedicated Gmail integrations executor and requires the same live `gmail.connection.sync.requested` delivery lease, tenant, connection, exact `gmail.readonly` scope, active status, and an access token expiring within five minutes. The lease expires after two minutes; a second worker cannot acquire while it remains live, and an expired lease may be reclaimed.

The refresh capability returns only the encrypted refresh-token ciphertext and the expected prior expiry. The worker must decrypt it in its isolated runtime, call Google's token endpoint, and pass the encrypted replacement access token to the completion capability. Completion revalidates both leases and performs a compare-and-set against the expected prior expiry. If Google omits a replacement refresh token, the existing ciphertext is preserved.

Only the exact provider error `invalid_grant`, reported while both leases remain valid, can transition the connection to `reauthorization_required` and clear local ciphertext. Transient network, rate-limit, and server errors do not trigger this transition. The SQL capability does not itself call Google, decrypt secrets, or emit the sync event; dispatcher/runtime integration remains separate. No migration was applied and no runtime role membership was granted.


## Consent enforcement — migration 0046

The token-read, refresh-acquisition, refresh-completion, and reauthorization capabilities now re-check the latest append-only `gmail_message_processing` consent for the connection's database-derived user and tenant. The generic worker and API cannot call the internal consent resolver. Revocation dead-letters pending/processing Gmail deliveries, clears delivery leases, and removes refresh leases. Missing consent is deny-by-default.

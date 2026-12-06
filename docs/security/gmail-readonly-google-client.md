# Google Gmail read-only client

**Status:** isolated runtime building block; not yet wired to the event consumer.

`gmail_google_client.py` provides a narrow Google OAuth refresh exchange and a Gmail REST client with read-only methods only:
- refresh access token using the fixed Google token endpoint;
- read Gmail profile;
- list message references with a bounded page size (1–100);
- retrieve a message resource by validated message ID.

The module does not expose send, modify, delete, label mutation, draft, or settings operations. API paths are fixed to `gmail.googleapis.com/gmail/v1/users/me`; caller input cannot select another host or arbitrary path. Responses are bounded to 1 MiB. The client surfaces HTTP status and provider reason so a later lease-aware worker can distinguish rate limiting/transient failures from authorization failures.

The refresh helper classifies Google's exact OAuth error string (including `invalid_grant`) but does not change connection state. That transition must be made only through migration 0043 while both delivery and refresh leases remain valid. A missing replacement refresh token is returned as `None`; callers must preserve the existing encrypted token.

## Deliberate boundaries

- No DB access, token decryption/encryption, credential persistence, event claim/ack/retry, scheduling, or production configuration.
- No automatic mailbox query or message retention policy is chosen here.
- Message parsing/classification continues to use the existing `gmail_workflow.py` pure helpers; this client only transports Gmail API resources.
- Integration requires a dedicated runtime principal with reviewed membership in `kappa_event_gmail_integrations_executor`; no such membership is provisioned by this change.
- Use only with customer-owned connections and exact `gmail.readonly` grants.

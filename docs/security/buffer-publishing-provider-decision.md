# KAPPA — Buffer publishing provider decision

**Status:** proposed implementation path; no OAuth client, account, secret, deployment, or external post has been created.
**Base:** backend publisher clean-bootstrap HEAD `1ba37b7219d15780ebea8be9927ee7f1ae700657`.
**Scope:** autonomous scheduling and publication of user-approved LinkedIn text posts through Buffer's official API, not direct LinkedIn API dispatch.

## Decision

Do not enable KAPPA's direct LinkedIn background publisher under the currently reviewed LinkedIn API Terms of Use. Section 3.1(26) says an API consumer must not use LinkedIn Content or APIs to automate posting on LinkedIn Services. The technical `w_member_social` permission alone does not override that restriction. The existing direct publisher remains disabled and experimental.

Evaluate Buffer as the publishing intermediary. Buffer publicly describes itself as an official API partner of LinkedIn, exposes an API for creating and scheduling posts, supports LinkedIn profiles, and states that using Buffer to automate LinkedIn posting does not violate LinkedIn's Terms. Buffer's own API supports OAuth 2.0 Authorization Code with PKCE for applications used by other people. KAPPA would call Buffer's API; Buffer would handle delivery to the LinkedIn channel that the member connected to Buffer.

This is a lower-risk route, not a legal guarantee from LinkedIn. Before production release, verify Buffer's current developer terms, obtain any required app approval, and confirm the integration use case with Buffer support if multi-user distribution or white-label embedding is involved.

## Intended user experience

1. The member connects a Buffer account from KAPPA using Buffer OAuth in the system browser / Custom Tab.
2. The member separately connects their own LinkedIn profile to Buffer using Buffer's supported connection flow. KAPPA never asks for LinkedIn credentials.
3. KAPPA obtains the member's Buffer channels through the authorized Buffer account and lets the member select the LinkedIn profile channel.
4. KAPPA's editorial assistant drafts posts using that member's own editorial history and metrics. The member explicitly approves the exact text and visibility before it enters the dispatch queue.
5. KAPPA schedules the approved post through Buffer's `createPost` mutation with automatic scheduling and the selected LinkedIn channel.
6. Buffer publishes at the scheduled time. KAPPA records the Buffer post ID, due time, status, and provider receipt; it must not mark a post as published until Buffer reports a sent/published state.
7. The member can pause, cancel, disconnect, or revoke the Buffer connection from KAPPA. Revocation prevents new writes and stops future unsent scheduling where the provider API permits it.

## OAuth and secret handling

- Use Buffer OAuth Authorization Code + PKCE (S256); never embed a confidential client secret in the APK.
- Register a Buffer OAuth client. Public clients receive a client ID and use PKCE; confidential clients keep the secret only on the backend.
- Use only the scopes required for the text MVP: `posts:write`, `posts:read`, `account:read`, and `offline_access`. Do not request ideas, account-write, asset-write, or other scopes until a concrete feature needs them.
- Keep access/refresh tokens server-side, encrypted at rest, tenant-scoped, and unavailable to Android. Implement refresh-token rotation by storing the newest refresh token and discarding the old token as Buffer documents.
- Bind OAuth state, PKCE verifier, callback, completion, connection, and selected channel to the authenticated KAPPA user and tenant. Reject replay, cross-tenant completion, stale sessions, and mismatched redirect URIs.
- Redact authorization codes, state, verifier, access tokens, refresh tokens, post bodies, and provider response bodies from logs.

## Publishing contract and safety

- Keep KAPPA's current editorial approval gate: the exact title/text/version approved by the member is immutable for dispatch. Any edit invalidates approval.
- The first release is text-only. Media upload and image generation are later scope.
- Use a durable KAPPA queue and idempotent local `client_post_id`. Do not assume Buffer supports an idempotency header unless its current API contract explicitly documents one.
- If a create-post request times out or the response is lost, mark the result `uncertain`; query Buffer using `posts:read` and reconcile before any retry. Never blindly repeat a create mutation.
- Distinguish KAPPA queue state from Buffer delivery state. Record provider post ID, provider status, scheduled time, sent time, last sync time, and sanitized error code.
- Use least-privilege Buffer scopes, tenant isolation, rate limits, bounded retries, audit events, deletion/revocation behavior, and retention controls.
- The user must be able to see the destination channel, exact content, scheduled time, and public nature of the post before approving dispatch. Autonomous creation is allowed; autonomous publication is only enabled after the user has explicitly enabled that policy and approved the post or an explicitly defined standing editorial policy.

## Cost and operational notes

- Buffer's published Free plan currently supports up to three connected channels and up to ten scheduled posts per channel. This may be sufficient for an initial single-profile pilot; verify current plan limits before release.
- Buffer's API access is advertised on Free and paid plans. Limits and commercial terms can change.
- KAPPA still needs its own backend queue/worker, secure token storage, status reconciliation, monitoring, and user controls. Buffer replaces the LinkedIn transport and scheduling executor; it does not replace KAPPA's editorial logic or audit trail.
- Do not create a Render worker, configure secrets, run migrations against shared/production databases, or enable live dispatch as part of this design-only change.

## Implementation sequence

1. Register the Buffer OAuth application and confirm redirect URI / app distribution requirements.
2. Implement Buffer OAuth state + PKCE and tenant-bound connection storage using the existing identity/session foundations.
3. Add a provider adapter for account/channel discovery and text post create/list/cancel operations.
4. Extend the durable queue with provider identity and Buffer delivery states; preserve the direct LinkedIn provider as disabled legacy/experimental code.
5. Implement reconciliation for ambiguous create outcomes and refresh-token rotation.
6. Add unit, HTTP contract, PostgreSQL isolation, replay, token-rotation, duplicate-prevention, and worker tests.
7. Build Android connection/channel-selection/status UX and integrate it with the existing approved-post workflow.
8. Run isolated clean-bootstrap and staging tests; obtain independent security review and confirm legal/provider terms.
9. Only after the user separately authorizes release, provision the Buffer OAuth client, deploy the API/worker, connect the member's Buffer account, and run a controlled publication test.

## External references

- Buffer API overview and official LinkedIn partner statement: https://buffer.com/api
- Buffer OAuth + PKCE, scopes, and token rotation: https://developers.buffer.com/guides/authentication.html
- Buffer post creation and automatic scheduling: https://developers.buffer.com/guides/posts-and-scheduling.html
- Buffer support statement on LinkedIn automated posting: https://support.buffer.com/en-us/articles/using-linkedin-with-buffer-K7tRkGD3mH
- Buffer Free / Essentials / Team plan limits: https://support.buffer.com/en-us/articles/buffer-pricing-and-features-6pJrOPuzAZ
- LinkedIn API Terms of Use, section 3.1(26): https://www.linkedin.com/legal/l/api-terms-of-use

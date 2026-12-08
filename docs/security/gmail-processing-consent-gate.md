# Gmail message-processing consent gate

**Status:** Draft security capability. Default is deny. No consent is inferred from Google OAuth authorization, Terms of Service acceptance, or privacy-notice acknowledgement.

## Purpose and policy version

- Purpose key: `gmail_message_processing`
- Policy version: `gmail-message-processing-v1`
- Decisions: `granted`, `denied`, `revoked`
- Source: fixed by the server as `gmail_settings`
- Consent is scoped to the authenticated user and active tenant.

The consent summary returned by the API is: “Autoriza o KAPPA a ler até 20 mensagens da conta Gmail conectada, filtradas para os últimos 30 dias, usando acesso somente leitura para classificação local de assuntos de carreira. O KAPPA não envia, altera ou exclui mensagens, não envia conteúdo a provedores externos de IA e persiste somente contagens agregadas por categoria/prioridade — nunca corpo, assunto, remetente, snippet ou identificadores das mensagens. A revogação bloqueia novos acessos e apaga os resumos agregados; desconectar a conta Google é uma operação separada.”

This is a technical summary, not the final legal notice. Before production activation, legal/product review must define and publish the full purpose, exact message fields/content processed, any AI/subprocessor disclosure, retention/deletion period, and data-subject request handling. Until then, the Gmail worker remains unprovisioned and no message content may be processed.

## Enforcement

Migration `0046_gmail_processing_consent_gate.sql` adds a monotonic identity sequence to the append-only `consent_events` ledger. Effective consent is the latest event for the exact user, tenant, and purpose. Only a latest `granted` event with the current policy version authorizes processing. Missing, denied, revoked, or outdated-version consent returns false.

The gate is enforced inside SQL capabilities, not only in Python:
- OAuth completion cannot consume the one-time ticket or enqueue a Gmail sync event without current consent.
- Token ciphertext retrieval requires current consent.
- Refresh-lease acquisition and refresh completion require current consent.
- A definitive `invalid_grant` transition also rechecks current consent.
- Revocation appends a new event, dead-letters pending/processing Gmail deliveries, clears their leases, and deletes refresh leases.
- A later grant receives a new event sequence and idempotency key; it can enqueue a fresh delivery for each active Gmail-read connection.

Consent decisions are serialized per user with a transaction-scoped advisory lock. Session, user, and tenant-membership rows are held with shared locks while a decision is recorded, preventing a concurrent session revocation or membership removal from being silently ignored by the consent write.

## API

All routes require the same active Bearer session and `X-Tenant-ID` selector as the Gmail OAuth endpoints.

- `GET /api/v1/gmail/consent` — returns effective decision, current policy version, and consent summary.
- `POST /api/v1/gmail/consent` with `{"decision":"granted"}` — explicit grant.
- `POST /api/v1/gmail/consent` with `{"decision":"denied"}` or `{"decision":"revoked"}` — append a denial/revocation and block future processing.

The client cannot choose user ID, tenant ID, purpose, policy version, source, or event sequence. These are derived or fixed by the server/database.

## Operational limits

- Consent revocation prevents new token retrieval/refresh and cancels queued/in-flight delivery leases. A Google API request already in progress at the instant of revocation cannot be retroactively cancelled; the worker must recheck consent before each new provider request.
- OAuth disconnection remains a separate action.
- No migration was applied to Neon, no role membership was provisioned, and no Render worker or secret was created.

## Aggregate-only worker output — migration 0047

The dedicated Gmail worker is bounded to 20 messages matching `newer_than:30d` per event. It performs deterministic local triage and persists only aggregate category/priority/unclassified-signal counts. Message bodies, subjects, senders, snippets, and message identifiers are not persisted. No external AI provider is called by this worker.

The summary table is accessible only through the delivery-bound worker store capability and session/tenant-bound read capability. It uses RLS with FORCE RLS and a capability-owner policy. Consent denial/revocation, account inactivity, tenant-membership removal, and connection deactivation purge stored summaries and/or cancel delivery/refresh leases.

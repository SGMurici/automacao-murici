# KAPPA LinkedIn editorial AI provider — decision and rollout boundary

**Status:** proposed pilot provider; adapter implemented but not connected to an HTTP route or enabled at runtime.  
**Decision owner:** product owner.  
**Scope:** text-only weekly LinkedIn draft generation. Image generation, scheduling, publication and analytics are separate capabilities.

## Decision

Use the OpenAI API as the first provider pilot, through the Responses API and Structured Outputs. Keep the model configurable with `OPENAI_EDITORIAL_MODEL`; the adapter's initial default is `gpt-6-luna`, subject to model availability in the target API project and a quality evaluation before production use.

Reasons:
- The current official pricing table lists GPT-6 Luna at **US$0.10 / 1M input tokens** and **US$0.50 / 1M output tokens**.
- Responses API Structured Outputs can constrain the response to a strict JSON Schema, while application-side validation still rejects invalid evidence references, duplicate topics and non-draft states.
- OpenAI states API inputs/outputs are not used to train or improve models by default unless the organization opts in.
- The current project already has a provider-neutral Kotlin generation contract; a server-side adapter avoids putting provider credentials in Android and does not couple the UI to a vendor.

This is a pilot choice, not a permanent exclusive-provider decision. Keep the adapter boundary replaceable. Do not add a second provider until a real evaluation demonstrates a material quality, availability, privacy or cost benefit.

## Cost model — text only

Published standard rates used for this estimate:
- Input: US$0.10 / 1,000,000 tokens.
- Output: US$0.50 / 1,000,000 tokens.

Illustrative weekly package:
- 6,000 input tokens.
- 8,000 output tokens (up to seven posts plus structured fields).
- Estimated model cost: **US$0.0046 per weekly package**.
- At 4.33 weekly packages/month: approximately **US$0.02 per active tenant/month** for text generation.

This is a token-based estimate, not a quote or guaranteed ceiling. Actual usage, retries, longer context, model changes and pricing changes affect cost. Image generation is excluded and must have a separate budget, quota and user-facing limit. No retry is automatic after timeout because the provider may have completed and billed the first request.

## Data protection and minimization

- API inputs/outputs are not used for foundation-model training by default; voluntary data sharing must remain disabled.
- Default abuse-monitoring logs may retain content for up to 30 days. `store=false` prevents ordinary Responses application-state storage but does **not** by itself eliminate abuse-monitoring retention.
- Zero Data Retention is an account-level eligibility/approval matter; do not claim ZDR unless the organization has actually been approved and configured.
- Send only the minimum editorial context: public/professional positioning, selected editorial pillars, prior topic labels, coarse metric signals and member-confirmed facts needed for the requested post.
- Do not send CV files, identity documents, email bodies, tokens, session IDs, raw LinkedIn profile exports, or unrelated career records.
- Keep provider API keys server-side. Never include them in Android resources, logs, database content or API responses.
- Do not log prompts, generated post bodies, provider response bodies or bearer credentials. Store only what the application needs after member review.
- Before real customer rollout, complete LGPD purpose/legal-basis assessment, privacy notice, processor/DPA review, international-transfer assessment, retention/deletion rules and vendor subprocessor review. This ADR is not a legal opinion.

## Implemented adapter boundary

Files on this branch:
- `linkedin_editorial_ai.py`
- `tests/test_linkedin_editorial_ai.py`

The adapter:
- Calls `POST /v1/responses` once per request; no automatic retry.
- Uses `store=false`, strict JSON Schema and an 8,192-token output ceiling.
- Uses a 35-second timeout and a 512 KiB response ceiling.
- Sanitizes provider errors without reflecting provider response bodies.
- Validates exactly 1–7 drafts, unique topics, required fields, character limits, evidence IDs and the mandatory `Rascunho` status.
- Returns token usage and model identifier for future cost accounting.
- Does not persist, approve, schedule, publish or render images.

## Not implemented / activation gates

This adapter is currently a tested module boundary only. It is not registered as a Flask route and cannot be called by Android yet. Do not configure a real key or enable it in production in this change.

Before endpoint integration:
1. Add an authenticated Bearer-session + active-tenant route; derive user and tenant from the server-validated session, never trust a body-supplied tenant.
2. Add a separate feature flag defaulting to false and enforce request-size, per-tenant rate, concurrency and monthly spend limits before calling the provider.
3. Record only non-content usage metadata and idempotency state; define whether generated packages are local-only or server-persisted before adding a database migration.
4. Keep the generation endpoint separate from publication/approval endpoints. A generated draft must never enter the publishing queue automatically.
5. Add provider-mock route tests, authorization/tenant-isolation tests, timeout/ambiguous-outcome tests and a manual quality evaluation set.
6. Only then provision an API key in the server secret manager and run a controlled, low-budget pilot with explicit owner approval.

## References

- OpenAI API pricing: https://developers.openai.com/api/docs/pricing
- OpenAI data controls: https://developers.openai.com/api/docs/guides/your-data
- OpenAI Structured Outputs: https://developers.openai.com/api/docs/guides/structured-outputs
- OpenAI Responses API: https://developers.openai.com/api/docs/guides/text

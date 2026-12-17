# KAPPA LinkedIn editorial AI provider — decision and rollout boundary

**Status:** adapter, authenticated draft-generation route and Android client integration are implemented in stacked Draft PRs #83 and #114; feature flag remains default-off. No real provider call or production activation has occurred.  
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
- `linkedin_publications_api.py` — authenticated `POST /api/v1/linkedin/editorial/drafts`
- `migrations/0066_linkedin_editorial_generation_budget.sql` — per-tenant monthly reservation ledger
- `tests/test_linkedin_editorial_ai.py`
- `tests/test_linkedin_publications_api.py` — consent, quota, tenant isolation and error-state integration tests

The adapter:
- Calls `POST /v1/responses` once per request; no automatic retry.
- Uses `store=false`, strict JSON Schema and an 8,192-token output ceiling.
- Uses a 35-second timeout and a 512 KiB response ceiling.
- Sanitizes provider errors without reflecting provider response bodies.
- Validates exactly 1–7 drafts, unique topics, required fields, character limits, evidence IDs and the mandatory `Rascunho` status.
- Returns token usage and model identifier for future cost accounting.
- Does not persist, approve, schedule, publish or render images.

## Not implemented / activation gates

The adapter is now registered behind `POST /api/v1/linkedin/editorial/drafts`. The route is authenticated by the existing Bearer session and active tenant, requires the versioned per-request AI-processing consent, reserves a persistent monthly request quota, and returns drafts only. It does not store prompts or generated post bodies, approve content, schedule it, or publish it.

Runtime activation remains off by default with `OPENAI_EDITORIAL_ENABLED=false`. The default budget is four generation packages per tenant/month (configurable up to twelve). The budget ledger stores only request ID, consent version, status, model and token usage; it does not store prompt, evidence descriptions or draft text. A failed/ambiguous provider request consumes a reservation to prevent accidental duplicate billing.

The Android client integration is implemented in the stacked Android PR #114. It displays and requires the following consent before sending a request:

> Para gerar rascunhos, o KAPPA enviará à OpenAI o contexto profissional e os identificadores de evidência selecionados. Envie somente informações necessárias à publicação; não inclua documentos de identidade, conteúdo de e-mails, tokens ou dados sem relação com o post. O retorno será apenas um rascunho e exigirá sua revisão. O armazenamento de estado da resposta na aplicação do provedor fica desativado, mas retenção de dados para monitoramento de abuso pode ocorrer conforme a política do provedor.

A resposta inclui `provider_application_state_storage=false` e `provider_abuse_monitoring_retention_may_apply=true`; não deve ser apresentada como retenção zero.

Remaining activation gates:
1. Validate the stacked Android PR #114 and this backend PR #83 together, including provider-mock and PostgreSQL CI on the exact HEADs. Backend CI has not yet been observed for this stacked PR; Android CI failed without exposing job logs, so neither result is conclusive.
2. Review the consent wording and data minimization in the actual Android UI; the client sends selected evidence identifiers and labels/excerpts, not complete documents, CVs, identity files or email bodies.
3. Only after explicit owner approval, configure the server-side API key and set `OPENAI_EDITORIAL_ENABLED=true` in an isolated pilot. Keep the monthly request limit at four initially.
4. Evaluate quality manually against a small set of professional topics. Generated drafts remain drafts and must not enter the publishing queue without explicit human review and approval.

## References

- OpenAI API pricing: https://developers.openai.com/api/docs/pricing
- OpenAI data controls: https://developers.openai.com/api/docs/guides/your-data
- OpenAI Structured Outputs: https://developers.openai.com/api/docs/guides/structured-outputs
- OpenAI Responses API: https://developers.openai.com/api/docs/guides/text

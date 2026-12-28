-- Additive tenant/session-scoped cost telemetry. No document text, prompts, email, or user identifiers.
CREATE TABLE IF NOT EXISTS public.kappa_ai_cost_events (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    session_hash char(64) NOT NULL CHECK (session_hash ~ '^[0-9a-f]{64}$'),
    operation text NOT NULL CHECK (operation IN ('paid_extraction','free_editorial','free_assistant','visual_kit','ssv_credit')),
    input_tokens integer NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens integer NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    credits integer NOT NULL DEFAULT 0 CHECK (credits >= 0),
    estimated_cost_brl numeric(14,6) NOT NULL DEFAULT 0 CHECK (estimated_cost_brl >= 0),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);
CREATE INDEX IF NOT EXISTS kappa_ai_cost_events_scope_created_idx
    ON public.kappa_ai_cost_events(tenant_id,session_hash,created_at DESC);
CREATE INDEX IF NOT EXISTS kappa_ai_cost_events_tenant_created_idx
    ON public.kappa_ai_cost_events(tenant_id,created_at DESC);
REVOKE ALL ON public.kappa_ai_cost_events FROM PUBLIC;
GRANT SELECT,INSERT ON public.kappa_ai_cost_events TO kappa_api_oauth_executor;
GRANT USAGE,SELECT ON SEQUENCE public.kappa_ai_cost_events_id_seq TO kappa_api_oauth_executor;
REVOKE ALL ON public.kappa_ai_cost_events FROM kappa_linkedin_publish_worker_executor;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='kappa_api_oauth_executor') THEN
        RAISE EXCEPTION 'kappa_api_oauth_executor role is required';
    END IF;
    IF pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor',
        'public.kappa_ai_cost_events','SELECT') THEN
        RAISE EXCEPTION 'LinkedIn publisher worker must not read cost telemetry';
    END IF;
END;
$$;

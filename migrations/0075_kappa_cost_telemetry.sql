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

CREATE OR REPLACE FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(
    p_session_token_hash text,
    p_tenant_id uuid
) RETURNS TABLE(balance integer,ssv_credits_validated bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $telemetry$
DECLARE
    v_user_id uuid;
BEGIN
    IF p_session_token_hash IS NULL
       OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL THEN
        RETURN QUERY SELECT 0,0::bigint;
        RETURN;
    END IF;

    SELECT resolved.user_id INTO v_user_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS resolved;

    IF v_user_id IS NULL THEN
        RETURN QUERY SELECT 0,0::bigint;
        RETURN;
    END IF;

    RETURN QUERY
      SELECT COALESCE(b.balance,0),
             COALESCE((
                 SELECT pg_catalog.sum(l.credits)::bigint
                   FROM public.kappa_ai_credit_ledger AS l
                  WHERE l.tenant_id=p_tenant_id
                    AND l.user_id=v_user_id
                    AND l.entry_type='reward_credit'
             ),0)
        FROM (SELECT 1) AS singleton
        LEFT JOIN public.kappa_ai_credit_balances AS b
          ON b.tenant_id=p_tenant_id AND b.user_id=v_user_id;
END;
$telemetry$;

GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(text,uuid)
    OWNER TO kappa_oauth_capability_owner;
REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(text,uuid)
    TO kappa_api_oauth_executor;

DO $guard$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_oauth_capability_owner'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit
           AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required capability owner is missing or unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_api_oauth_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit
           AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required capability executor is missing or unsafe';
    END IF;
    IF pg_catalog.has_table_privilege(
        'kappa_linkedin_publish_worker_executor',
        'public.kappa_ai_cost_events','SELECT'
    ) THEN
        RAISE EXCEPTION 'LinkedIn publisher worker must not read cost telemetry';
    END IF;
END;
$guard$;

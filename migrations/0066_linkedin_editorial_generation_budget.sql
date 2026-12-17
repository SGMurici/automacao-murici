-- Persistent per-tenant request budget for AI-assisted LinkedIn draft generation.
-- Prompts, evidence descriptions and generated post bodies are never stored here.

CREATE TABLE public.linkedin_editorial_generation_monthly_budget (
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    month_start date NOT NULL,
    request_count integer NOT NULL DEFAULT 0 CHECK (request_count BETWEEN 0 AND 12),
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    PRIMARY KEY (tenant_id,month_start),
    CHECK (pg_catalog.date_trunc('month',month_start)::date=month_start)
);

CREATE TABLE public.linkedin_editorial_generation_reservations (
    id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    client_request_id uuid NOT NULL,
    month_start date NOT NULL,
    status text NOT NULL DEFAULT 'reserved'
        CHECK (status IN ('reserved','completed','indeterminate')),
    consent_version varchar(100) NOT NULL,
    max_output_tokens integer NOT NULL CHECK (max_output_tokens BETWEEN 1 AND 8192),
    model varchar(100),
    input_tokens integer CHECK (input_tokens IS NULL OR input_tokens>=0),
    output_tokens integer CHECK (output_tokens IS NULL OR output_tokens>=0),
    total_tokens integer CHECK (total_tokens IS NULL OR total_tokens>=0),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    completed_at timestamptz,
    FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE RESTRICT,
    FOREIGN KEY (user_id) REFERENCES public.app_users(id) ON DELETE RESTRICT,
    UNIQUE (tenant_id,client_request_id),
    CHECK (pg_catalog.date_trunc('month',month_start)::date=month_start),
    CHECK (
        (status='reserved' AND completed_at IS NULL)
        OR (status IN ('completed','indeterminate') AND completed_at IS NOT NULL)
    ),
    CHECK (
        status<>'completed'
        OR (model IS NOT NULL AND input_tokens IS NOT NULL
            AND output_tokens IS NOT NULL AND total_tokens IS NOT NULL)
    )
);

ALTER TABLE public.linkedin_editorial_generation_monthly_budget
    OWNER TO kappa_oauth_capability_owner;
ALTER TABLE public.linkedin_editorial_generation_reservations
    OWNER TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_client_request_id uuid,
    p_monthly_limit integer,
    p_max_output_tokens integer,
    p_consent_version text
) RETURNS TABLE(authorized boolean,reservation_id uuid,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_month_start date;
    v_reservation_id uuid;
    v_request_count integer;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_client_request_id IS NULL
       OR p_monthly_limit IS NULL OR p_monthly_limit NOT BETWEEN 1 AND 12
       OR p_max_output_tokens IS NULL OR p_max_output_tokens NOT BETWEEN 1 AND 8192
       OR p_consent_version IS NULL OR pg_catalog.length(p_consent_version) NOT BETWEEN 1 AND 100
    THEN
        RETURN QUERY SELECT false,NULL::uuid,'invalid_request';
        RETURN;
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::uuid,'unauthorized';
        RETURN;
    END IF;

    v_month_start := pg_catalog.date_trunc('month',pg_catalog.now())::date;

    INSERT INTO public.linkedin_editorial_generation_reservations(
        tenant_id,user_id,client_request_id,month_start,status,
        consent_version,max_output_tokens
    ) VALUES (
        v_tenant_id,v_user_id,p_client_request_id,v_month_start,'reserved',
        p_consent_version,p_max_output_tokens
    )
    ON CONFLICT (tenant_id,client_request_id) DO NOTHING
    RETURNING id INTO v_reservation_id;

    IF v_reservation_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::uuid,'duplicate_request';
        RETURN;
    END IF;

    INSERT INTO public.linkedin_editorial_generation_monthly_budget(
        tenant_id,month_start,request_count
    ) VALUES (v_tenant_id,v_month_start,1)
    ON CONFLICT (tenant_id,month_start)
    DO UPDATE SET
        request_count=public.linkedin_editorial_generation_monthly_budget.request_count+1,
        updated_at=pg_catalog.now()
    WHERE public.linkedin_editorial_generation_monthly_budget.request_count<p_monthly_limit
    RETURNING request_count INTO v_request_count;

    IF v_request_count IS NULL THEN
        DELETE FROM public.linkedin_editorial_generation_reservations
         WHERE id=v_reservation_id AND tenant_id=v_tenant_id;
        RETURN QUERY SELECT false,NULL::uuid,'monthly_limit';
        RETURN;
    END IF;

    RETURN QUERY SELECT true,v_reservation_id,'reserved';
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_reservation_id uuid,
    p_status text,
    p_model text,
    p_input_tokens integer,
    p_output_tokens integer,
    p_total_tokens integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_reservation_id IS NULL
       OR p_status IS NULL OR p_status NOT IN ('completed','indeterminate')
       OR (p_model IS NOT NULL AND pg_catalog.length(p_model) NOT BETWEEN 1 AND 100)
       OR (p_input_tokens IS NOT NULL AND p_input_tokens<0)
       OR (p_output_tokens IS NOT NULL AND p_output_tokens<0)
       OR (p_total_tokens IS NOT NULL AND p_total_tokens<0)
       OR (p_status='completed' AND (
            p_model IS NULL OR p_input_tokens IS NULL
            OR p_output_tokens IS NULL OR p_total_tokens IS NULL
       ))
       OR (p_status='indeterminate' AND (
            p_input_tokens IS NOT NULL OR p_output_tokens IS NOT NULL OR p_total_tokens IS NOT NULL
       ))
    THEN RETURN false; END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN RETURN false; END IF;

    UPDATE public.linkedin_editorial_generation_reservations AS g
       SET status=p_status,model=p_model,
           input_tokens=p_input_tokens,output_tokens=p_output_tokens,
           total_tokens=p_total_tokens,completed_at=pg_catalog.now()
     WHERE g.id=p_reservation_id
       AND g.tenant_id=v_tenant_id
       AND g.user_id=v_user_id
       AND g.status='reserved';
    RETURN FOUND;
END;
$$;

ALTER FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(text,uuid,uuid,integer,integer,text)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(text,uuid,uuid,text,text,integer,integer,integer)
    OWNER TO kappa_oauth_capability_owner;

REVOKE ALL ON public.linkedin_editorial_generation_monthly_budget,
              public.linkedin_editorial_generation_reservations
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
GRANT SELECT (id) ON public.tenants TO kappa_oauth_capability_owner;
GRANT SELECT,INSERT,UPDATE,DELETE
    ON public.linkedin_editorial_generation_monthly_budget,
       public.linkedin_editorial_generation_reservations
    TO kappa_oauth_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(text,uuid,uuid,integer,integer,text)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(text,uuid,uuid,text,text,integer,integer,integer)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(text,uuid,uuid,integer,integer,text)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(text,uuid,uuid,text,text,integer,integer,integer)
    TO kappa_api_oauth_executor;

DO $$
DECLARE
    f regprocedure;
    v_owner text;
    v_config text[];
    v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_reserve_linkedin_editorial_generation_for_session(text,uuid,uuid,integer,integer,text)'::regprocedure,
        'public.kappa_finalize_linkedin_editorial_generation_for_session(text,uuid,uuid,text,text,integer,integer,integer)'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef
          FROM pg_catalog.pg_proc AS p WHERE p.oid=f;
        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
           OR v_secdef IS DISTINCT FROM true
           OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
           OR NOT pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
           OR pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc AS p
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                ) AS acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'LinkedIn editorial budget capability invariant failed'; END IF;
    END LOOP;
END;
$$;

-- Session-bound Google Gmail OAuth state creation.
-- This is the first provider-specific capability using database-derived identity.
-- The caller supplies only a SHA-256 Bearer-session digest and a tenant selector.
-- No user ID, role, or caller-controlled GUC is used as authorization evidence.

DO $kappa$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format(
            'GRANT kappa_oauth_capability_owner TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',
            CURRENT_USER
        );
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;
END;
$kappa$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'kappa_oauth_capability_owner'
          AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
          AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit
          AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required capability owner is missing or unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'kappa_api_oauth_executor'
          AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
          AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit
          AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required capability executor is missing or unsafe';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_resolve_session_tenant_context(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_require_recent_auth boolean DEFAULT false
) RETURNS TABLE(user_id uuid, tenant_id uuid, actor_role varchar(20))
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_session_token_hash IS NULL
       OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL
       OR p_require_recent_auth IS NULL
    THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT s.user_id, m.tenant_id, m.role::varchar(20)
      FROM public.auth_sessions AS s
      JOIN public.app_users AS u ON u.id = s.user_id
      JOIN public.tenant_memberships AS m ON m.user_id = s.user_id
     WHERE s.token_hash = p_session_token_hash::char(64)
       AND s.revoked_at IS NULL
       AND s.expires_at > pg_catalog.now()
       AND u.status = 'active'
       AND u.deleted_at IS NULL
       AND m.tenant_id = p_tenant_id
       AND m.status = 'active'
       AND (
           NOT p_require_recent_auth
           OR s.authenticated_at >= pg_catalog.now() - INTERVAL '15 minutes'
       );
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_create_google_gmail_oauth_state_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_state_hash text,
    p_pkce_verifier_ciphertext bytea,
    p_ttl_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$'
       OR p_pkce_verifier_ciphertext IS NULL
       OR pg_catalog.octet_length(p_pkce_verifier_ciphertext) < 1
       OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 60 AND 900
    THEN
        RAISE EXCEPTION 'Invalid Google Gmail OAuth state parameters';
    END IF;

    SELECT resolved.user_id, resolved.tenant_id
      INTO v_user_id, v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash, p_tenant_id, true
      ) AS resolved;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active recently authenticated session and tenant membership required';
    END IF;

    INSERT INTO public.client_google_oauth_states
        (state_hash, user_id, tenant_id, purpose,
         pkce_verifier_ciphertext, expires_at)
    VALUES (
        p_state_hash, v_user_id, v_tenant_id, 'gmail_read',
        p_pkce_verifier_ciphertext,
        pg_catalog.now() + p_ttl_seconds * INTERVAL '1 second'
    );

    RETURN true;
END;
$$;

-- Disable the previous GUC-authorized Gmail state creator for the API executor.
-- The new wrapper is the only supported Gmail state-creation capability.
REVOKE ALL ON FUNCTION public.kappa_create_google_oauth_state(text,uuid,uuid,text,bytea,integer)
    FROM PUBLIC, kappa_api_oauth_executor;

REVOKE ALL ON FUNCTION public.kappa_resolve_session_tenant_context(text,uuid,boolean)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_create_google_gmail_oauth_state_for_session(text,uuid,text,bytea,integer)
    FROM PUBLIC;

-- The helper is intentionally not granted to the runtime executor. Only the
-- fixed-purpose wrapper may expose the result of identity resolution.
GRANT EXECUTE ON FUNCTION public.kappa_create_google_gmail_oauth_state_for_session(text,uuid,text,bytea,integer)
    TO kappa_api_oauth_executor;

GRANT USAGE ON SCHEMA public TO kappa_oauth_capability_owner, kappa_api_oauth_executor;
GRANT SELECT (token_hash, user_id, authenticated_at, expires_at, revoked_at)
    ON public.auth_sessions TO kappa_oauth_capability_owner;
GRANT SELECT (id, status, deleted_at)
    ON public.app_users TO kappa_oauth_capability_owner;
GRANT SELECT (tenant_id, user_id, role, status)
    ON public.tenant_memberships TO kappa_oauth_capability_owner;
GRANT INSERT (state_hash, user_id, tenant_id, purpose,
              pkce_verifier_ciphertext, expires_at)
    ON public.client_google_oauth_states TO kappa_oauth_capability_owner;

DO $$
DECLARE
    is_superuser boolean;
    item text;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;

    IF NOT is_superuser THEN
        EXECUTE 'GRANT kappa_oauth_capability_owner TO ' || pg_catalog.quote_ident(CURRENT_USER);
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;

    FOREACH item IN ARRAY ARRAY[
        'public.kappa_resolve_session_tenant_context(text,uuid,boolean)',
        'public.kappa_create_google_gmail_oauth_state_for_session(text,uuid,text,bytea,integer)'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %s OWNER TO kappa_oauth_capability_owner',
            item::pg_catalog.regprocedure
        );
    END LOOP;

    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM ' || pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;

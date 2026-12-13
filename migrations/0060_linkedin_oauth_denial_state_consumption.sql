-- Consume a valid LinkedIn OAuth state when the member denies provider consent.
-- This is a terminal, one-time transition; it never creates a connection or ticket.

CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_state_denial(
    p_state_hash text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$' THEN
        RETURN false;
    END IF;

    UPDATE public.client_linkedin_oauth_states
       SET consumed_at = pg_catalog.clock_timestamp()
     WHERE state_hash = p_state_hash::char(64)
       AND consumed_at IS NULL
       AND expires_at > pg_catalog.clock_timestamp();

    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_state_denial(text)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_consume_linkedin_oauth_state_denial(text)
    TO kappa_api_oauth_executor;
ALTER FUNCTION public.kappa_consume_linkedin_oauth_state_denial(text)
    OWNER TO kappa_oauth_capability_owner;

DO $$
DECLARE f regprocedure :=
    'public.kappa_consume_linkedin_oauth_state_denial(text)'::regprocedure;
    v_owner text;
    v_config text[];
    v_secdef boolean;
BEGIN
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
    THEN RAISE EXCEPTION 'LinkedIn OAuth denial-state capability ACL/owner invariant failed'; END IF;
END;
$$;

-- Only quarantine a publication as uncertain after durable dispatch intent.
-- Pre-dispatch worker failures remain eligible for safe expired-lease recovery.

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

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_publication_uncertain(
    p_queue_id bigint,p_lease_token uuid,p_error_code text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_queue_id IS NULL OR p_queue_id<1 OR p_lease_token IS NULL
       OR p_error_code IS NULL OR p_error_code !~ '^[a-z0-9_]{1,80}$'
    THEN RAISE EXCEPTION 'Invalid LinkedIn uncertain publication result'; END IF;

    UPDATE public.linkedin_publish_queue AS q
       SET status='incerto',reconciliation_required_at=pg_catalog.clock_timestamp(),
           last_error_code=p_error_code,error_message=p_error_code,
           lease_token=NULL,lease_expires_at=NULL,locked_at=NULL,
           updated_at=pg_catalog.clock_timestamp()
     WHERE q.id=p_queue_id
       AND q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.clock_timestamp()
       AND q.dispatch_intent_at IS NOT NULL
       AND q.reconciliation_required_at IS NULL;
    RETURN FOUND;
END;
$$;

ALTER FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)
    OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)
    FROM PUBLIC,kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)
    TO kappa_linkedin_publish_worker_executor;

DO $$
DECLARE
    f regprocedure := 'public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)'::regprocedure;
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
       OR NOT pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
       OR pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc AS p
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
            ) AS acl
            WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
    THEN RAISE EXCEPTION 'LinkedIn uncertain-result capability invariant failed'; END IF;
END;
$$;

DO $$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
        EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
    END IF;
END;
$$;

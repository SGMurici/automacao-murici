-- Recover expired worker leases according to the durable dispatch-intent boundary.
-- Before intent, no provider POST can have started: requeue safely and refund the claim.
-- After intent, the provider outcome may be unknown: quarantine for manual reconciliation.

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

CREATE OR REPLACE FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_count integer;
BEGIN
    UPDATE public.linkedin_publish_queue AS q
       SET status=CASE
               WHEN q.dispatch_intent_at IS NULL THEN 'agendado'
               ELSE 'incerto'
           END,
           reconciliation_required_at=CASE
               WHEN q.dispatch_intent_at IS NULL THEN NULL
               ELSE pg_catalog.clock_timestamp()
           END,
           last_error_code=CASE
               WHEN q.dispatch_intent_at IS NULL THEN 'worker_interrupted_before_dispatch'
               ELSE 'lease_expired_outcome_unknown'
           END,
           error_message=CASE
               WHEN q.dispatch_intent_at IS NULL THEN 'worker_interrupted_before_dispatch'
               ELSE 'lease_expired_outcome_unknown'
           END,
           attempts=CASE
               WHEN q.dispatch_intent_at IS NULL THEN GREATEST(q.attempts-1,0)
               ELSE q.attempts
           END,
           scheduled_for=CASE
               WHEN q.dispatch_intent_at IS NULL
                   THEN pg_catalog.clock_timestamp()+INTERVAL '30 seconds'
               ELSE q.scheduled_for
           END,
           lease_token=NULL,
           lease_expires_at=NULL,
           locked_at=NULL,
           updated_at=pg_catalog.clock_timestamp()
     WHERE q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_expires_at IS NOT NULL
       AND q.lease_expires_at<=pg_catalog.clock_timestamp();
    GET DIAGNOSTICS v_count=ROW_COUNT;
    RETURN v_count;
END;
$$;

ALTER FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
    OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
    FROM PUBLIC,kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
    TO kappa_linkedin_publish_worker_executor;

DO $$
DECLARE
    f regprocedure := 'public.kappa_recover_expired_linkedin_publication_leases()'::regprocedure;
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
    THEN RAISE EXCEPTION 'LinkedIn expired-lease recovery capability invariant failed'; END IF;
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

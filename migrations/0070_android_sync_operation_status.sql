-- Account-scoped, payload-free status lookup for human conflict review.
-- The endpoint never returns ciphertext, plaintext, or the idempotency key.

CREATE OR REPLACE FUNCTION public.kappa_get_android_sync_operation_status_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_operation_id uuid
) RETURNS TABLE(
    operation_id uuid,
    aggregate_type text,
    aggregate_id text,
    operation text,
    status text,
    last_error_code text,
    server_revision bigint,
    processed_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_operation_id IS NULL
    THEN RAISE EXCEPTION 'Invalid Android sync status request'; END IF;

    SELECT resolved.user_id,resolved.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) AS resolved;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required' USING ERRCODE='28000';
    END IF;

    RETURN QUERY
    SELECT operation_row.operation_id,
           operation_row.aggregate_type::text,
           operation_row.aggregate_id::text,
           operation_row.operation::text,
           operation_row.status::text,
           operation_row.last_error_code::text,
           COALESCE(domain_row.server_revision,0),
           operation_row.processed_at
      FROM public.kappa_android_sync_operations AS operation_row
      LEFT JOIN public.kappa_android_sync_domain_records AS domain_row
        ON domain_row.tenant_id=operation_row.tenant_id
       AND domain_row.user_id=operation_row.user_id
       AND domain_row.aggregate_type=operation_row.aggregate_type
       AND domain_row.aggregate_id=operation_row.aggregate_id
     WHERE operation_row.tenant_id=v_tenant_id
       AND operation_row.user_id=v_user_id
       AND operation_row.operation_id=p_operation_id
     LIMIT 1;
END;
$$;

ALTER FUNCTION public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)
    OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor,kappa_sync_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)
    TO kappa_api_oauth_executor;

DO $$
BEGIN
    IF pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',
            'public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)','EXECUTE')
       OR pg_catalog.has_function_privilege('kappa_sync_worker_executor',
            'public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)','EXECUTE')
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc AS p
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) AS acl
            WHERE p.oid='public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)'::regprocedure
              AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
    THEN RAISE EXCEPTION 'Android sync status capability privilege invariant failed'; END IF;
END;
$$;

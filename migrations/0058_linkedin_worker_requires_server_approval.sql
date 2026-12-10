-- A tenant publication can only be claimed when its consumed approval ticket
-- still matches the exact queued user, tenant, client post and content hash.
-- Legacy rows have approval_id NULL and remain permanently non-dispatchable.

DO $kappa$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format(
            'GRANT kappa_oauth_capability_owner TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',
            CURRENT_USER
        );
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;
END;
$kappa$;

GRANT SELECT (approval_id) ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;
GRANT SELECT ON public.linkedin_publication_approvals TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_claim_linkedin_publication_for_worker(
    p_lease_token uuid,
    p_lease_seconds integer DEFAULT 120
) RETURNS TABLE(
    queue_id bigint,tenant_id uuid,requested_by_user_id uuid,
    external_connection_id uuid,title text,content text,attempts integer,
    lease_token uuid,scheduled_for timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_lease_token IS NULL OR p_lease_seconds IS NULL
       OR p_lease_seconds NOT BETWEEN 30 AND 300
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication lease parameters'; END IF;

    RETURN QUERY
    WITH candidate AS (
        SELECT q.id,c.id AS connection_id
          FROM public.linkedin_publish_queue AS q
          JOIN public.linkedin_publication_approvals AS a
            ON a.approval_id=q.approval_id
           AND a.tenant_id=q.tenant_id
           AND a.user_id=q.requested_by_user_id
           AND a.client_post_id=q.client_post_id
           AND a.content_hash=q.content_hash
           AND a.consumed_at IS NOT NULL
           AND a.revoked_at IS NULL
          JOIN public.external_connections AS c
            ON c.user_id=q.requested_by_user_id
           AND c.tenant_id=q.tenant_id
           AND c.provider='linkedin'
           AND c.connection_purpose IS NULL
           AND c.status='active'
         WHERE q.tenant_id IS NOT NULL
           AND q.requested_by_user_id IS NOT NULL
           AND q.approval_id IS NOT NULL
           AND q.status IN ('aguardando_conexao','agendado')
           AND q.scheduled_for<=pg_catalog.now()
           AND q.reconciliation_required_at IS NULL
           AND q.attempts<5
           AND c.access_token_ciphertext IS NOT NULL
           AND (
                (q.external_connection_id IS NOT NULL AND c.id=q.external_connection_id)
                OR (
                    q.external_connection_id IS NULL
                    AND (
                        SELECT pg_catalog.count(*)
                          FROM public.external_connections AS c2
                         WHERE c2.user_id=q.requested_by_user_id
                           AND c2.tenant_id=q.tenant_id
                           AND c2.provider='linkedin'
                           AND c2.connection_purpose IS NULL
                           AND c2.status='active'
                           AND c2.access_token_ciphertext IS NOT NULL
                    )=1
                )
           )
         ORDER BY q.scheduled_for,q.id
         FOR UPDATE OF q SKIP LOCKED
         LIMIT 1
    )
    UPDATE public.linkedin_publish_queue AS q
       SET status='processando',
           external_connection_id=candidate.connection_id,
           locked_at=pg_catalog.now(),
           lease_token=p_lease_token,
           lease_expires_at=pg_catalog.now()+p_lease_seconds*INTERVAL '1 second',
           dispatch_intent_at=NULL,
           attempts=q.attempts+1,
           updated_at=pg_catalog.now()
      FROM candidate
     WHERE q.id=candidate.id
    RETURNING q.id,q.tenant_id,q.requested_by_user_id,
              q.external_connection_id,q.title,q.content,q.attempts,
              q.lease_token,q.scheduled_for;
END;
$$;

ALTER FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    FROM PUBLIC,kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    TO kappa_linkedin_publish_worker_executor;

DO $$
DECLARE f regprocedure := 'public.kappa_claim_linkedin_publication_for_worker(uuid,integer)'::regprocedure;
    v_owner text; v_config text[]; v_secdef boolean;
BEGIN
    SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
      INTO v_owner,v_config,v_secdef FROM pg_catalog.pg_proc p WHERE p.oid=f;
    IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
       OR v_secdef IS DISTINCT FROM true
       OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
       OR NOT pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
       OR pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc p
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(p.proacl,pg_catalog.acldefault('f'::pg_catalog."char",p.proowner))
            ) acl
            WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
    THEN RAISE EXCEPTION 'LinkedIn approval-gated worker claim invariant failed'; END IF;
    IF pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor',
        'public.linkedin_publication_approvals','SELECT')
    THEN RAISE EXCEPTION 'LinkedIn worker has direct approval table access'; END IF;
END;
$$;

DO $kappa$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
        EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
    END IF;
END;
$kappa$;



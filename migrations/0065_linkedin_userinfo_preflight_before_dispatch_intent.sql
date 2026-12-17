-- Resolve the LinkedIn Person subject just-in-time without persisting the raw OIDC sub.
-- Read the token and perform the idempotent UserInfo preflight before durable dispatch intent.
-- The final intent capability re-locks both queue and connection rows so revocation wins
-- whenever it commits before the POST authorization point.

CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication(
    p_queue_id bigint,p_lease_token uuid
) RETURNS TABLE(
    external_connection_id uuid,tenant_id uuid,requested_by_user_id uuid,
    external_account_id varchar,granted_scopes text[],
    access_token_ciphertext bytea,token_expires_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_queue_id IS NULL OR p_queue_id<1 OR p_lease_token IS NULL THEN RETURN; END IF;

    RETURN QUERY
    SELECT c.id,c.tenant_id,q.requested_by_user_id,c.external_account_id,
           c.granted_scopes,c.access_token_ciphertext,c.token_expires_at
      FROM public.linkedin_publish_queue AS q
      JOIN public.external_connections AS c
        ON c.id=q.external_connection_id
       AND c.tenant_id=q.tenant_id
       AND c.user_id=q.requested_by_user_id
     WHERE q.id=p_queue_id
       AND q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.clock_timestamp()
       AND q.dispatch_intent_at IS NULL
       AND q.reconciliation_required_at IS NULL
       AND c.provider='linkedin'
       AND c.connection_purpose IS NULL
       AND c.status='active'
       AND c.granted_scopes=ARRAY['openid','w_member_social']::text[]
       AND c.access_token_ciphertext IS NOT NULL
       AND c.token_expires_at>pg_catalog.clock_timestamp()+INTERVAL '2 minutes'
     FOR UPDATE OF q,c;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(
    p_queue_id bigint,p_lease_token uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_queue_id IS NULL OR p_queue_id<1 OR p_lease_token IS NULL THEN RETURN false; END IF;

    -- Revalidate the exact active connection and lease immediately before dispatch.
    -- Lock order matches revocation: connection state is serialized with the intent.
    PERFORM q.id
      FROM public.linkedin_publish_queue AS q
      JOIN public.external_connections AS c
        ON c.id=q.external_connection_id
       AND c.tenant_id=q.tenant_id
       AND c.user_id=q.requested_by_user_id
     WHERE q.id=p_queue_id
       AND q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.clock_timestamp()
       AND q.dispatch_intent_at IS NULL
       AND q.reconciliation_required_at IS NULL
       AND c.provider='linkedin'
       AND c.connection_purpose IS NULL
       AND c.status='active'
       AND c.granted_scopes=ARRAY['openid','w_member_social']::text[]
       AND c.access_token_ciphertext IS NOT NULL
       AND c.token_expires_at>pg_catalog.clock_timestamp()+INTERVAL '2 minutes'
     FOR UPDATE OF q,c;
    IF NOT FOUND THEN RETURN false; END IF;

    UPDATE public.linkedin_publish_queue AS q
       SET dispatch_intent_at=pg_catalog.clock_timestamp(),
           updated_at=pg_catalog.now()
     WHERE q.id=p_queue_id
       AND q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.clock_timestamp()
       AND q.dispatch_intent_at IS NULL
       AND q.reconciliation_required_at IS NULL;
    RETURN FOUND;
END;
$$;

ALTER FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(bigint,uuid)
    OWNER TO kappa_oauth_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(bigint,uuid)
    FROM PUBLIC,kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(bigint,uuid)
    TO kappa_linkedin_publish_worker_executor;

DO $$
DECLARE
    f regprocedure := 'public.kappa_mark_linkedin_publication_dispatch_intent(bigint,uuid)'::regprocedure;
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
    THEN RAISE EXCEPTION 'LinkedIn dispatch-intent preflight capability invariant failed'; END IF;
END;
$$;

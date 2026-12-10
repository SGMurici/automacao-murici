-- Fail closed for LinkedIn dispatch after account deletion is requested.
-- The account row is the serialization point shared with account deletion:
-- token read locks app_users/tenant_memberships before locking the provider
-- connection and writing dispatch_intent_at. The deletion worker locks the
-- same app_users row before deciding whether the primary purge is safe.

GRANT UPDATE (updated_at) ON public.app_users
    TO kappa_oauth_capability_owner;
GRANT UPDATE (updated_at) ON public.tenant_memberships
    TO kappa_oauth_capability_owner;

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
          JOIN public.app_users AS u
            ON u.id=q.requested_by_user_id
           AND u.status='active'
           AND u.deleted_at IS NULL
          JOIN public.tenant_memberships AS m
            ON m.user_id=u.id
           AND m.tenant_id=q.tenant_id
           AND m.status='active'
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

    -- Lock account and membership first. Account deletion obtains FOR UPDATE
    -- on app_users before checking in-flight dispatches and cascading queue data.
    -- If deletion wins, no token is returned. If this lock wins, deletion waits
    -- and then sees the durable dispatch intent before allowing the purge.
    PERFORM u.id
      FROM public.linkedin_publish_queue AS q
      JOIN public.app_users AS u
        ON u.id=q.requested_by_user_id
       AND u.status='active'
       AND u.deleted_at IS NULL
      JOIN public.tenant_memberships AS m
        ON m.user_id=u.id
       AND m.tenant_id=q.tenant_id
       AND m.status='active'
     WHERE q.id=p_queue_id
       AND q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.clock_timestamp()
       AND q.reconciliation_required_at IS NULL
     FOR SHARE OF u,m;

    IF NOT FOUND THEN RETURN; END IF;

    -- OAuth revocation locks the same connection row. Whichever transaction
    -- obtains it first defines the ordering at the durable dispatch boundary.
    PERFORM c.id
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
       AND q.reconciliation_required_at IS NULL
       AND c.provider='linkedin'
       AND c.connection_purpose IS NULL
       AND c.status='active'
       AND c.granted_scopes=ARRAY['email','openid','profile','w_member_social']::text[]
       AND c.access_token_ciphertext IS NOT NULL
     FOR UPDATE OF c;

    IF NOT FOUND THEN RETURN; END IF;

    UPDATE public.linkedin_publish_queue AS q
       SET dispatch_intent_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.now()
     WHERE q.id=p_queue_id
       AND q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.clock_timestamp()
       AND q.reconciliation_required_at IS NULL;
    IF NOT FOUND THEN RETURN; END IF;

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
       AND q.dispatch_intent_at IS NOT NULL
       AND q.reconciliation_required_at IS NULL
       AND c.provider='linkedin'
       AND c.connection_purpose IS NULL
       AND c.status='active'
       AND c.granted_scopes=ARRAY['email','openid','profile','w_member_social']::text[]
       AND c.access_token_ciphertext IS NOT NULL;
END;
$$;

ALTER FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
    OWNER TO kappa_oauth_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
    FROM PUBLIC,kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
    TO kappa_linkedin_publish_worker_executor;

DO $kappa$
DECLARE f regprocedure; v_owner text; v_config text[]; v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_claim_linkedin_publication_for_worker(uuid,integer)'::regprocedure,
        'public.kappa_read_linkedin_token_for_publication(bigint,uuid)'::regprocedure
    ] LOOP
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
                    COALESCE(p.proacl,pg_catalog.acldefault('f'::pg_catalog."char",p.proowner))
                ) AS acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'LinkedIn account-state dispatch gate invariant failed: %',f; END IF;
    END LOOP;

    IF NOT pg_catalog.has_column_privilege(
        'kappa_oauth_capability_owner','public.app_users','updated_at','UPDATE'
    ) OR NOT pg_catalog.has_column_privilege(
        'kappa_oauth_capability_owner','public.tenant_memberships','updated_at','UPDATE'
    ) THEN
        RAISE EXCEPTION 'LinkedIn capability owner cannot serialize against account state changes';
    END IF;

    IF pg_catalog.has_column_privilege(
        'kappa_linkedin_publish_worker_executor','public.app_users','updated_at','UPDATE'
    ) OR pg_catalog.has_column_privilege(
        'kappa_linkedin_publish_worker_executor','public.tenant_memberships','updated_at','UPDATE'
    ) OR pg_catalog.has_column_privilege(
        'kappa_api_oauth_executor','public.app_users','updated_at','UPDATE'
    ) OR pg_catalog.has_column_privilege(
        'kappa_api_oauth_executor','public.tenant_memberships','updated_at','UPDATE'
    ) THEN
        RAISE EXCEPTION 'LinkedIn runtime executor has direct account-state update privileges';
    END IF;
END;
$kappa$;

-- Tenant-owned LinkedIn publication dispatch lease and token capabilities.
-- The legacy global-credential scheduler must never claim tenant-scoped rows.
-- Requires 0022/0024 queue columns, external_connections, and capability roles.
-- No worker LOGIN membership is created by this migration.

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

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_oauth_capability_owner'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN RAISE EXCEPTION 'Safe OAuth capability owner is missing'; END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_linkedin_publish_worker_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN RAISE EXCEPTION 'Dedicated LinkedIn publisher NOLOGIN executor is missing'; END IF;
    IF pg_catalog.to_regclass('public.linkedin_publish_queue') IS NULL
       OR pg_catalog.to_regclass('public.external_connections') IS NULL
       OR pg_catalog.to_regclass('public.app_users') IS NULL
    THEN RAISE EXCEPTION 'LinkedIn queue or connection schema prerequisite is missing'; END IF;
END;
$$;

ALTER TABLE public.linkedin_publish_queue
    ADD COLUMN IF NOT EXISTS requested_by_user_id uuid REFERENCES public.app_users(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS lease_token uuid,
    ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz,
    ADD COLUMN IF NOT EXISTS last_error_code varchar(80);

CREATE INDEX IF NOT EXISTS idx_linkedin_publish_queue_tenant_dispatch
    ON public.linkedin_publish_queue(tenant_id,status,scheduled_for,id)
    WHERE tenant_id IS NOT NULL AND requested_by_user_id IS NOT NULL;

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
          JOIN public.external_connections AS c
            ON c.user_id=q.requested_by_user_id
           AND c.tenant_id=q.tenant_id
           AND c.provider='linkedin'
           AND c.connection_purpose IS NULL
           AND c.status='active'
         WHERE q.tenant_id IS NOT NULL
           AND q.requested_by_user_id IS NOT NULL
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
       AND q.lease_expires_at>pg_catalog.now()
       AND q.reconciliation_required_at IS NULL
       AND c.provider='linkedin'
       AND c.connection_purpose IS NULL
       AND c.status='active'
       AND c.granted_scopes=ARRAY['email','openid','profile','w_member_social']::text[]
       AND c.access_token_ciphertext IS NOT NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_finalize_linkedin_publication_success(
    p_queue_id bigint,p_lease_token uuid,p_linkedin_post_id text,p_linkedin_post_url text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_queue_id IS NULL OR p_queue_id<1 OR p_lease_token IS NULL
       OR p_linkedin_post_id IS NULL OR pg_catalog.length(p_linkedin_post_id) NOT BETWEEN 1 AND 512
       OR (p_linkedin_post_url IS NOT NULL AND pg_catalog.length(p_linkedin_post_url)>2048)
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication success result'; END IF;
    UPDATE public.linkedin_publish_queue AS q
       SET status='publicado',published_at=pg_catalog.now(),
           linkedin_post_id=p_linkedin_post_id,linkedin_post_url=p_linkedin_post_url,
           reconciliation_required_at=NULL,last_error_code=NULL,error_message=NULL,
           lease_token=NULL,lease_expires_at=NULL,locked_at=NULL,updated_at=pg_catalog.now()
     WHERE q.id=p_queue_id AND q.tenant_id IS NOT NULL
       AND q.status='processando' AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.now()
       AND q.reconciliation_required_at IS NULL;
    RETURN FOUND;
END;
$$;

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
       SET status='incerto',reconciliation_required_at=pg_catalog.now(),
           last_error_code=p_error_code,error_message=p_error_code,
           lease_token=NULL,lease_expires_at=NULL,locked_at=NULL,updated_at=pg_catalog.now()
     WHERE q.id=p_queue_id AND q.tenant_id IS NOT NULL
       AND q.status='processando' AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.now()
       AND q.reconciliation_required_at IS NULL;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_retry_linkedin_publication(
    p_queue_id bigint,p_lease_token uuid,p_error_code text,p_delay_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_queue_id IS NULL OR p_queue_id<1 OR p_lease_token IS NULL
       OR p_error_code IS NULL OR p_error_code !~ '^[a-z0-9_]{1,80}$'
       OR p_delay_seconds IS NULL OR p_delay_seconds NOT BETWEEN 15 AND 3600
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication retry parameters'; END IF;
    UPDATE public.linkedin_publish_queue AS q
       SET status=CASE WHEN q.attempts>=5 THEN 'falhou' ELSE 'agendado' END,
           scheduled_for=CASE WHEN q.attempts>=5 THEN q.scheduled_for
                              ELSE pg_catalog.now()+p_delay_seconds*INTERVAL '1 second' END,
           last_error_code=p_error_code,error_message=p_error_code,
           lease_token=NULL,lease_expires_at=NULL,locked_at=NULL,updated_at=pg_catalog.now()
     WHERE q.id=p_queue_id AND q.tenant_id IS NOT NULL
       AND q.status='processando' AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.now()
       AND q.reconciliation_required_at IS NULL;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_fail_linkedin_publication(
    p_queue_id bigint,p_lease_token uuid,p_error_code text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_queue_id IS NULL OR p_queue_id<1 OR p_lease_token IS NULL
       OR p_error_code IS NULL OR p_error_code !~ '^[a-z0-9_]{1,80}$'
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication failure parameters'; END IF;
    UPDATE public.linkedin_publish_queue AS q
       SET status='falhou',last_error_code=p_error_code,error_message=p_error_code,
           lease_token=NULL,lease_expires_at=NULL,locked_at=NULL,updated_at=pg_catalog.now()
     WHERE q.id=p_queue_id AND q.tenant_id IS NOT NULL
       AND q.status='processando' AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.now()
       AND q.reconciliation_required_at IS NULL;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(
    p_queue_id bigint,p_lease_token uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_connection_id uuid;
BEGIN
    IF p_queue_id IS NULL OR p_queue_id<1 OR p_lease_token IS NULL THEN RETURN false; END IF;
    UPDATE public.external_connections AS c
       SET status='reauthorization_required',access_token_ciphertext=NULL,updated_at=pg_catalog.now()
      FROM public.linkedin_publish_queue AS q
     WHERE q.id=p_queue_id AND q.tenant_id IS NOT NULL
       AND q.status='processando' AND q.lease_token=p_lease_token
       AND q.lease_expires_at>pg_catalog.now()
       AND q.external_connection_id=c.id
       AND c.tenant_id=q.tenant_id
       AND c.user_id=q.requested_by_user_id
       AND c.provider='linkedin' AND c.status='active'
    RETURNING c.id INTO v_connection_id;
    IF v_connection_id IS NULL THEN RETURN false; END IF;
    UPDATE public.linkedin_publish_queue AS q
       SET status='aguardando_conexao',
           last_error_code='reauthorization_required',
           error_message='reauthorization_required',
           lease_token=NULL,lease_expires_at=NULL,locked_at=NULL,updated_at=pg_catalog.now()
     WHERE q.id=p_queue_id AND q.lease_token=p_lease_token;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_count integer;
BEGIN
    UPDATE public.linkedin_publish_queue AS q
       SET status='incerto',reconciliation_required_at=pg_catalog.now(),
           last_error_code='lease_expired_outcome_unknown',
           error_message='lease_expired_outcome_unknown',
           lease_token=NULL,lease_expires_at=NULL,locked_at=NULL,updated_at=pg_catalog.now()
     WHERE q.tenant_id IS NOT NULL
       AND q.status='processando'
       AND q.lease_expires_at IS NOT NULL
       AND q.lease_expires_at<=pg_catalog.now()
       AND q.reconciliation_required_at IS NULL;
    GET DIAGNOSTICS v_count=ROW_COUNT;
    RETURN v_count;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_retry_linkedin_publication(bigint,uuid,text,integer)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_fail_linkedin_publication(bigint,uuid,text)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid)
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
    FROM PUBLIC,kappa_api_oauth_executor;

GRANT EXECUTE ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_retry_linkedin_publication(bigint,uuid,text,integer)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_fail_linkedin_publication(bigint,uuid,text)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid)
    TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
    TO kappa_linkedin_publish_worker_executor;

GRANT SELECT (id,tenant_id,requested_by_user_id,external_connection_id,title,content,
              scheduled_for,status,attempts,locked_at,reconciliation_required_at,
              published_at,linkedin_post_id,linkedin_post_url,error_message,
              updated_at,lease_token,lease_expires_at,last_error_code),
      UPDATE (external_connection_id,status,attempts,locked_at,reconciliation_required_at,
              published_at,linkedin_post_id,linkedin_post_url,error_message,updated_at,
              lease_token,lease_expires_at,scheduled_for,last_error_code)
    ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;

GRANT USAGE ON SCHEMA public TO kappa_linkedin_publish_worker_executor;

GRANT SELECT (id,user_id,tenant_id,provider,external_account_id,granted_scopes,
              access_token_ciphertext,token_expires_at,status,connection_purpose,updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT UPDATE (status,updated_at) ON public.external_connections TO kappa_oauth_capability_owner;

-- Transfer ownership before asserting the final ACL/owner invariant.
DO $$
BEGIN
    ALTER FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_retry_linkedin_publication(bigint,uuid,text,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_fail_linkedin_publication(bigint,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
        OWNER TO kappa_oauth_capability_owner;
END;
$$;

DO $$
DECLARE f regprocedure; v_owner text; v_config text[]; v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_claim_linkedin_publication_for_worker(uuid,integer)'::regprocedure,
        'public.kappa_read_linkedin_token_for_publication(bigint,uuid)'::regprocedure,
        'public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text)'::regprocedure,
        'public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)'::regprocedure,
        'public.kappa_retry_linkedin_publication(bigint,uuid,text,integer)'::regprocedure,
        'public.kappa_fail_linkedin_publication(bigint,uuid,text)'::regprocedure,
        'public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid)'::regprocedure,
        'public.kappa_recover_expired_linkedin_publication_leases()'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef FROM pg_catalog.pg_proc p WHERE p.oid=f;
        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
           OR v_secdef IS DISTINCT FROM true
           OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
           OR NOT pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc AS p
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                ) AS acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'LinkedIn publisher capability ACL/owner invariant failed: %',f; END IF;
    END LOOP;
END;
$$;

DO $$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    ALTER FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_retry_linkedin_publication(bigint,uuid,text,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_fail_linkedin_publication(bigint,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_recover_expired_linkedin_publication_leases()
        OWNER TO kappa_oauth_capability_owner;
    IF NOT is_superuser THEN
        REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
        EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
    END IF;
END;
$$;

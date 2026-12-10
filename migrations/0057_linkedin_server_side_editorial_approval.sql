-- Server-side, one-time editorial approval tickets for LinkedIn queue insertion.
-- The API computes the canonical payload hash; SQL binds the ticket to the
-- authenticated user, tenant, client post and exact payload version.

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

CREATE TABLE public.linkedin_publication_approvals (
    approval_id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE CASCADE,
    client_post_id uuid NOT NULL,
    content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    CHECK (expires_at > created_at),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX idx_linkedin_publication_approvals_lookup
    ON public.linkedin_publication_approvals
       (tenant_id,user_id,client_post_id,content_hash,created_at DESC);

ALTER TABLE public.linkedin_publish_queue
    ADD COLUMN approval_id uuid;

ALTER TABLE public.linkedin_publish_queue
    ADD CONSTRAINT linkedin_publish_queue_approval_fk
    FOREIGN KEY (approval_id)
    REFERENCES public.linkedin_publication_approvals(approval_id)
    ON DELETE CASCADE;

CREATE INDEX idx_linkedin_publish_queue_approval
    ON public.linkedin_publish_queue(approval_id)
    WHERE approval_id IS NOT NULL;

REVOKE ALL ON TABLE public.linkedin_publication_approvals
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
GRANT SELECT,INSERT,UPDATE ON TABLE public.linkedin_publication_approvals
    TO kappa_oauth_capability_owner;
-- Reassert the complete, minimal column ACL required by the ticketed
-- SECURITY DEFINER enqueue capability after adding approval_id.
GRANT SELECT (id,tenant_id,requested_by_user_id,client_post_id,content_hash,
              status,scheduled_for,linkedin_post_url,updated_at,approval_id)
    ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;
GRANT INSERT (tenant_id,requested_by_user_id,client_post_id,content_hash,
              post_number,title,content,scheduled_for,status,approval_id)
    ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;
GRANT UPDATE (updated_at) ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;

-- This NOLOGIN role owns the SECURITY DEFINER capabilities. Runtime
-- executor roles remain without direct queue privileges.
GRANT SELECT,INSERT,UPDATE ON TABLE public.linkedin_publish_queue
    TO kappa_oauth_capability_owner;
GRANT USAGE,SELECT ON SEQUENCE public.linkedin_publish_queue_id_seq
    TO kappa_oauth_capability_owner;
ALTER TABLE public.linkedin_publication_approvals OWNER TO kappa_oauth_capability_owner;

DO $kappa$
BEGIN
    IF NOT pg_catalog.has_table_privilege('kappa_oauth_capability_owner',
        'public.linkedin_publish_queue','SELECT')
       OR NOT pg_catalog.has_table_privilege('kappa_oauth_capability_owner',
        'public.linkedin_publish_queue','INSERT')
       OR NOT pg_catalog.has_table_privilege('kappa_oauth_capability_owner',
        'public.linkedin_publish_queue','UPDATE')
       OR NOT pg_catalog.has_sequence_privilege('kappa_oauth_capability_owner',
        'public.linkedin_publish_queue_id_seq','USAGE')
    THEN RAISE EXCEPTION 'LinkedIn capability owner queue ACL invariant failed'; END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_oauth_capability_owner' AND rolcanlogin
    ) OR pg_catalog.pg_has_role('kappa_api_oauth_executor',
        'kappa_oauth_capability_owner','MEMBER')
      OR pg_catalog.pg_has_role('kappa_linkedin_publish_worker_executor',
        'kappa_oauth_capability_owner','MEMBER')
    THEN RAISE EXCEPTION 'LinkedIn runtime role can assume capability owner'; END IF;

    IF pg_catalog.has_table_privilege('kappa_api_oauth_executor',
        'public.linkedin_publish_queue','SELECT')
       OR pg_catalog.has_table_privilege('kappa_api_oauth_executor',
        'public.linkedin_publish_queue','INSERT')
       OR pg_catalog.has_table_privilege('kappa_api_oauth_executor',
        'public.linkedin_publish_queue','UPDATE')
       OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor',
        'public.linkedin_publish_queue','SELECT')
       OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor',
        'public.linkedin_publish_queue','INSERT')
       OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor',
        'public.linkedin_publish_queue','UPDATE')
    THEN RAISE EXCEPTION 'LinkedIn runtime role has direct queue privileges'; END IF;
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_approval_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_client_post_id uuid,
    p_content_hash text
) RETURNS TABLE(authorized boolean,approval_id uuid,expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_approval_id uuid;
    v_expires_at timestamptz;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_client_post_id IS NULL
       OR p_content_hash IS NULL OR p_content_hash !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication approval request'; END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::uuid,NULL::timestamptz;
        RETURN;
    END IF;

    -- Serialize ticket issuance for this exact user/tenant/post version so
    -- retries return the same still-live ticket instead of minting duplicates.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            v_user_id::text || ':' || v_tenant_id::text || ':' ||
            p_client_post_id::text || ':' || p_content_hash,0
        )
    );

    -- If this exact post version is already queued, return its consumed
    -- ticket so a lost response can be reconciled idempotently.
    SELECT a.approval_id,a.expires_at
      INTO v_approval_id,v_expires_at
      FROM public.linkedin_publication_approvals AS a
      JOIN public.linkedin_publish_queue AS q ON q.approval_id=a.approval_id
     WHERE a.user_id=v_user_id AND a.tenant_id=v_tenant_id
       AND a.client_post_id=p_client_post_id AND a.content_hash=p_content_hash
       AND q.tenant_id=v_tenant_id AND q.requested_by_user_id=v_user_id
       AND q.client_post_id=p_client_post_id AND q.content_hash=p_content_hash
       AND a.consumed_at IS NOT NULL AND a.revoked_at IS NULL
     ORDER BY a.created_at DESC
     LIMIT 1;

    IF v_approval_id IS NULL THEN
        SELECT a.approval_id,a.expires_at
          INTO v_approval_id,v_expires_at
          FROM public.linkedin_publication_approvals AS a
         WHERE a.user_id=v_user_id AND a.tenant_id=v_tenant_id
           AND a.client_post_id=p_client_post_id AND a.content_hash=p_content_hash
           AND a.consumed_at IS NULL AND a.revoked_at IS NULL
           AND a.expires_at>pg_catalog.clock_timestamp()
         ORDER BY a.created_at DESC
         LIMIT 1 FOR UPDATE;
    END IF;

    IF v_approval_id IS NULL THEN
        -- A concurrent queue insert may have consumed the ticket while the
        -- SELECT FOR UPDATE above waited. This new statement gets a fresh
        -- READ COMMITTED snapshot and returns the consumed ticket idempotently.
        SELECT a.approval_id,a.expires_at
          INTO v_approval_id,v_expires_at
          FROM public.linkedin_publication_approvals AS a
          JOIN public.linkedin_publish_queue AS q ON q.approval_id=a.approval_id
         WHERE a.user_id=v_user_id AND a.tenant_id=v_tenant_id
           AND a.client_post_id=p_client_post_id AND a.content_hash=p_content_hash
           AND q.tenant_id=v_tenant_id AND q.requested_by_user_id=v_user_id
           AND q.client_post_id=p_client_post_id AND q.content_hash=p_content_hash
       AND a.consumed_at IS NOT NULL AND a.revoked_at IS NULL
         ORDER BY a.created_at DESC
         LIMIT 1;
    END IF;

    IF v_approval_id IS NULL THEN
        INSERT INTO public.linkedin_publication_approvals AS a(
            tenant_id,user_id,client_post_id,content_hash,expires_at
        ) VALUES (
            v_tenant_id,v_user_id,p_client_post_id,p_content_hash,
            pg_catalog.clock_timestamp()+INTERVAL '15 minutes'
        ) RETURNING a.approval_id,a.expires_at
             INTO v_approval_id,v_expires_at;
    END IF;

    RETURN QUERY SELECT true,v_approval_id,v_expires_at;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_client_post_id uuid,
    p_content_hash text,
    p_post_number integer,
    p_title text,
    p_content text,
    p_scheduled_for timestamptz,
    p_approval_id uuid
) RETURNS TABLE(
    queue_id bigint,
    queue_status text,
    created boolean,
    idempotency_conflict boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_queue_id bigint;
    v_queue_status varchar;
    v_created boolean;
    v_approval public.linkedin_publication_approvals%ROWTYPE;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_client_post_id IS NULL
       OR p_content_hash IS NULL OR p_content_hash !~ '^[0-9a-f]{64}$'
       OR p_approval_id IS NULL
       OR (p_post_number IS NOT NULL AND p_post_number < 1)
       OR (p_title IS NOT NULL AND pg_catalog.length(p_title) > 180)
       OR p_content IS NULL OR pg_catalog.length(pg_catalog.btrim(p_content)) NOT BETWEEN 10 AND 3000
       OR p_scheduled_for IS NULL OR p_scheduled_for <= pg_catalog.now()
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication request'; END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN RETURN; END IF;

    -- Lock the ticket before inspecting or consuming it. A replay can only
    -- return the already-created row for this exact ticket and payload.
    SELECT a.* INTO v_approval
      FROM public.linkedin_publication_approvals AS a
     WHERE a.approval_id=p_approval_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        RETURN;
    END IF;

    IF v_approval.user_id IS DISTINCT FROM v_user_id
       OR v_approval.tenant_id IS DISTINCT FROM v_tenant_id
       OR v_approval.client_post_id IS DISTINCT FROM p_client_post_id
       OR v_approval.content_hash IS DISTINCT FROM p_content_hash
       OR v_approval.revoked_at IS NOT NULL
    THEN
        RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        RETURN;
    END IF;

    IF v_approval.consumed_at IS NOT NULL THEN
        SELECT q.id,q.status INTO v_queue_id,v_queue_status
          FROM public.linkedin_publish_queue AS q
         WHERE q.approval_id=p_approval_id
           AND q.tenant_id=v_tenant_id
           AND q.requested_by_user_id=v_user_id
           AND q.client_post_id=p_client_post_id
           AND q.content_hash=p_content_hash;
        IF v_queue_id IS NULL THEN
            RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        ELSE
            RETURN QUERY SELECT v_queue_id,v_queue_status::text,false,false;
        END IF;
        RETURN;
    END IF;

    IF v_approval.expires_at<=pg_catalog.clock_timestamp() THEN
        RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        RETURN;
    END IF;

    BEGIN
        INSERT INTO public.linkedin_publish_queue AS q (
            tenant_id,requested_by_user_id,client_post_id,content_hash,
            post_number,title,content,scheduled_for,status,approval_id
        ) VALUES (
            v_tenant_id,v_user_id,p_client_post_id,p_content_hash,
            p_post_number,p_title,pg_catalog.btrim(p_content),
            p_scheduled_for,'aguardando_conexao',p_approval_id
        )
        ON CONFLICT (tenant_id,client_post_id)
            WHERE tenant_id IS NOT NULL AND client_post_id IS NOT NULL
        DO UPDATE SET updated_at=q.updated_at
            WHERE q.content_hash=EXCLUDED.content_hash
              AND q.requested_by_user_id=EXCLUDED.requested_by_user_id
              AND q.approval_id=EXCLUDED.approval_id
        RETURNING id,status,(xmax=0)
             INTO v_queue_id,v_queue_status,v_created;
    EXCEPTION WHEN unique_violation THEN
        RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        RETURN;
    END;

    IF v_queue_id IS NULL THEN
        RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        RETURN;
    END IF;

    UPDATE public.linkedin_publication_approvals
       SET consumed_at=pg_catalog.clock_timestamp()
     WHERE approval_id=p_approval_id AND consumed_at IS NULL AND revoked_at IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'LinkedIn publication approval was concurrently consumed';
    END IF;

    RETURN QUERY SELECT v_queue_id,v_queue_status::text,v_created,false;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text)
    TO kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz,uuid)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz,uuid)
    TO kappa_api_oauth_executor;

ALTER FUNCTION public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz,uuid)
    OWNER TO kappa_oauth_capability_owner;

DO $$
DECLARE f regprocedure; v_owner text; v_config text[]; v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text)'::regprocedure,
        'public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz,uuid)'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef FROM pg_catalog.pg_proc p WHERE p.oid=f;
        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
           OR v_secdef IS DISTINCT FROM true
           OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc p
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(p.proacl,pg_catalog.acldefault('f'::pg_catalog."char",p.proowner))
                ) acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'LinkedIn approval capability owner/ACL invariant failed: %',f;
        END IF;
    END LOOP;
    IF pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.linkedin_publication_approvals','SELECT')
       OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.linkedin_publication_approvals','INSERT')
       OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.linkedin_publication_approvals','UPDATE')
       OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor','public.linkedin_publication_approvals','SELECT')
    THEN RAISE EXCEPTION 'LinkedIn approval table is directly accessible to runtime roles'; END IF;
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




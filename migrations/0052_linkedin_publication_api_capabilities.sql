-- Session-bound capabilities for tenant LinkedIn publication queue API.
-- Web runtime receives EXECUTE only; no direct table grants are required.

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

CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_client_post_id uuid,
    p_content_hash text,
    p_post_number integer,
    p_title text,
    p_content text,
    p_scheduled_for timestamptz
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
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_client_post_id IS NULL
       OR p_content_hash IS NULL OR p_content_hash !~ '^[0-9a-f]{64}$'
       OR (p_post_number IS NOT NULL AND p_post_number < 1)
       OR (p_title IS NOT NULL AND pg_catalog.length(p_title) > 180)
       OR p_content IS NULL OR pg_catalog.length(pg_catalog.btrim(p_content)) NOT BETWEEN 10 AND 3000
       OR p_scheduled_for IS NULL OR p_scheduled_for <= pg_catalog.now()
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication request'; END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        INSERT INTO public.linkedin_publish_queue AS q (
            tenant_id,requested_by_user_id,client_post_id,content_hash,
            post_number,title,content,scheduled_for,status
        ) VALUES (
            v_tenant_id,v_user_id,p_client_post_id,p_content_hash,
            p_post_number,p_title,pg_catalog.btrim(p_content),
            p_scheduled_for,'aguardando_conexao'
        )
        ON CONFLICT (tenant_id,client_post_id)
            WHERE tenant_id IS NOT NULL AND client_post_id IS NOT NULL
        DO NOTHING
        RETURNING id,status
             INTO v_queue_id,v_queue_status;

        IF FOUND THEN
            v_created := true;
        ELSE
            -- Idempotent retries read the existing row without granting the
            -- capability owner broad UPDATE privileges on the queue table.
            SELECT q.id,q.status
              INTO v_queue_id,v_queue_status
              FROM public.linkedin_publish_queue AS q
             WHERE q.tenant_id=v_tenant_id
               AND q.client_post_id=p_client_post_id
               AND q.content_hash=p_content_hash
               AND q.requested_by_user_id=v_user_id;
            IF NOT FOUND THEN
                RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
                RETURN;
            END IF;
            v_created := false;
        END IF;
    EXCEPTION WHEN unique_violation THEN
        RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        RETURN;
    END;

    IF v_queue_id IS NULL THEN
        RETURN QUERY SELECT NULL::bigint,NULL::text,false,true;
        RETURN;
    END IF;

    RETURN QUERY SELECT v_queue_id,v_queue_status::text,v_created,false;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_list_linkedin_publications_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_limit integer DEFAULT 100
) RETURNS TABLE(
    authorized boolean,
    client_post_id uuid,
    queue_id bigint,
    queue_status text,
    scheduled_for timestamptz,
    linkedin_post_url text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication list parameters'; END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::uuid,NULL::bigint,NULL::text,NULL::timestamptz,NULL::text;
        RETURN;
    END IF;

    RETURN QUERY
    SELECT true,q.client_post_id,q.id,q.status::text,q.scheduled_for,q.linkedin_post_url
      FROM public.linkedin_publish_queue AS q
     WHERE q.tenant_id=v_tenant_id
       AND q.requested_by_user_id=v_user_id
     ORDER BY q.scheduled_for DESC,q.id DESC
     LIMIT p_limit;

    IF NOT FOUND THEN
        RETURN QUERY SELECT true,NULL::uuid,NULL::bigint,NULL::text,NULL::timestamptz,NULL::text;
    END IF;
END;
$$;

-- Runtime executors must use the capabilities, never direct queue/token table access.
REVOKE ALL ON TABLE public.linkedin_publish_queue
    FROM kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON TABLE public.external_connections
    FROM kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON SEQUENCE public.linkedin_publish_queue_id_seq
    FROM kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;

-- The capability owner, not the web runtime, is the only role with table access.
GRANT SELECT (id,tenant_id,requested_by_user_id,client_post_id,content_hash,
              status,scheduled_for,linkedin_post_url,updated_at)
    ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;
GRANT INSERT (tenant_id,requested_by_user_id,client_post_id,content_hash,
              post_number,title,content,scheduled_for,status)
    ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;
GRANT UPDATE (updated_at) ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;
-- The NOLOGIN capability owner executes the complete INSERT ... ON CONFLICT
-- statement. Column grants alone are insufficient for PostgreSQL's conflict
-- privilege checks; runtime executors remain explicitly revoked above.
GRANT SELECT,INSERT,UPDATE ON TABLE public.linkedin_publish_queue
    TO kappa_oauth_capability_owner;
GRANT USAGE,SELECT ON SEQUENCE public.linkedin_publish_queue_id_seq
    TO kappa_oauth_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_create_linkedin_publication_for_session(
    text,uuid,uuid,text,integer,text,text,timestamptz
) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_list_linkedin_publications_for_session(text,uuid,integer)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_publication_for_session(
    text,uuid,uuid,text,integer,text,text,timestamptz
) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_list_linkedin_publications_for_session(text,uuid,integer)
    TO kappa_api_oauth_executor;

DO $$
BEGIN
    ALTER FUNCTION public.kappa_create_linkedin_publication_for_session(
        text,uuid,uuid,text,integer,text,text,timestamptz
    ) OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_list_linkedin_publications_for_session(text,uuid,integer)
        OWNER TO kappa_oauth_capability_owner;
END;
$$;

DO $$
DECLARE f regprocedure; v_owner text; v_config text[]; v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)'::regprocedure,
        'public.kappa_list_linkedin_publications_for_session(text,uuid,integer)'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef FROM pg_catalog.pg_proc p WHERE p.oid=f;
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
        THEN RAISE EXCEPTION 'LinkedIn publication API capability ACL/owner invariant failed: %',f; END IF;
    END LOOP;
END;
$$;

DO $$
DECLARE is_superuser boolean; runtime_role text; table_name text; column_name text; privilege_name text;
BEGIN
    FOREACH runtime_role IN ARRAY ARRAY[
        'kappa_api_oauth_executor','kappa_linkedin_publish_worker_executor'
    ] LOOP
        IF pg_catalog.has_table_privilege(runtime_role,'public.linkedin_publish_queue','SELECT')
           OR pg_catalog.has_table_privilege(runtime_role,'public.linkedin_publish_queue','INSERT')
           OR pg_catalog.has_table_privilege(runtime_role,'public.linkedin_publish_queue','UPDATE')
           OR pg_catalog.has_table_privilege(runtime_role,'public.linkedin_publish_queue','DELETE')
           OR pg_catalog.has_table_privilege(runtime_role,'public.external_connections','SELECT')
           OR pg_catalog.has_table_privilege(runtime_role,'public.external_connections','INSERT')
           OR pg_catalog.has_table_privilege(runtime_role,'public.external_connections','UPDATE')
           OR pg_catalog.has_table_privilege(runtime_role,'public.external_connections','DELETE')
           OR pg_catalog.has_sequence_privilege(runtime_role,'public.linkedin_publish_queue_id_seq','USAGE')
           OR pg_catalog.has_sequence_privilege(runtime_role,'public.linkedin_publish_queue_id_seq','SELECT')
           OR pg_catalog.has_sequence_privilege(runtime_role,'public.linkedin_publish_queue_id_seq','UPDATE')
        THEN RAISE EXCEPTION 'LinkedIn runtime executor has direct table/sequence privileges: %',runtime_role; END IF;

        FOREACH table_name IN ARRAY ARRAY['linkedin_publish_queue','external_connections'] LOOP
            FOR column_name IN
                SELECT a.attname
                  FROM pg_catalog.pg_attribute a
                  JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
                  JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                 WHERE n.nspname='public' AND c.relname=table_name
                   AND a.attnum>0 AND NOT a.attisdropped
            LOOP
                FOREACH privilege_name IN ARRAY ARRAY['SELECT','INSERT','UPDATE','REFERENCES'] LOOP
                    IF pg_catalog.has_column_privilege(
                        runtime_role,
                        pg_catalog.format('public.%I',table_name),
                        column_name,privilege_name
                    ) THEN
                        RAISE EXCEPTION 'LinkedIn runtime executor has effective column privilege %: %.%.%',
                            privilege_name,runtime_role,table_name,column_name;
                    END IF;
                END LOOP;
            END LOOP;
        END LOOP;
    END LOOP;

    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
        EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
    END IF;
END;$$;

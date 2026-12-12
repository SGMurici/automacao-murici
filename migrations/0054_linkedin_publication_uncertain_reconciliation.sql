-- Safe, session-bound manual resolution of ambiguous LinkedIn publication outcomes.
-- A resolution is terminal: this capability never requeues or redispatches a post.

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

CREATE TABLE public.linkedin_publication_reconciliation_audit (
    id bigserial PRIMARY KEY,
    queue_id bigint NOT NULL UNIQUE,
    tenant_id uuid NOT NULL,
    actor_user_id uuid NOT NULL,
    decision varchar(40) NOT NULL
        CHECK (decision IN ('confirm_published','close_not_published')),
    linkedin_post_id text,
    linkedin_post_url text,
    evidence_note text NOT NULL
        CHECK (pg_catalog.length(pg_catalog.btrim(evidence_note)) BETWEEN 10 AND 1000),
    resolved_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    CONSTRAINT linkedin_reconciliation_decision_payload_check CHECK (
        (decision='confirm_published'
            AND linkedin_post_id IS NOT NULL
            AND pg_catalog.length(linkedin_post_id) BETWEEN 1 AND 512
            AND linkedin_post_id !~ '[[:space:]]'
            AND linkedin_post_url IS NOT NULL
            AND pg_catalog.length(linkedin_post_url) BETWEEN 1 AND 2048
            AND linkedin_post_url ~ '^https://(www[.]linkedin[.]com|linkedin[.]com)/(feed/update/|posts/)[^/[:space:]?#]+$'
            AND linkedin_post_url !~ '^https://(www\.)?linkedin\.com/(feed/update/|posts/)(\.|\.\.)(/|[?#]|$)'
        )
        OR
        (decision='close_not_published'
            AND linkedin_post_id IS NULL
            AND linkedin_post_url IS NULL)
    )
);

CREATE OR REPLACE FUNCTION public.kappa_reconciliation_audit_immutable()
RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'LinkedIn publication reconciliation audit is append-only';
END;
$$;

CREATE TRIGGER linkedin_publication_reconciliation_no_row_mutation
    BEFORE UPDATE OR DELETE ON public.linkedin_publication_reconciliation_audit
    FOR EACH ROW EXECUTE FUNCTION public.kappa_reconciliation_audit_immutable();

CREATE TRIGGER linkedin_publication_reconciliation_no_truncate
    BEFORE TRUNCATE ON public.linkedin_publication_reconciliation_audit
    FOR EACH STATEMENT EXECUTE FUNCTION public.kappa_reconciliation_audit_immutable();

REVOKE ALL ON TABLE public.linkedin_publication_reconciliation_audit
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON SEQUENCE public.linkedin_publication_reconciliation_audit_id_seq
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
GRANT INSERT ON TABLE public.linkedin_publication_reconciliation_audit
    TO kappa_oauth_capability_owner;
GRANT USAGE,SELECT ON SEQUENCE public.linkedin_publication_reconciliation_audit_id_seq
    TO kappa_oauth_capability_owner;

-- The capability owner receives only the queue columns required to resolve
-- the terminal state. 0051 already grants these in the full worker migration;
-- repeat the narrow grants so this migration remains independently testable.
GRANT SELECT (id,tenant_id,requested_by_user_id,status,reconciliation_required_at)
    ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;
GRANT UPDATE (status,published_at,linkedin_post_id,linkedin_post_url,
              reconciliation_required_at,last_error_code,error_message,updated_at)
    ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_reconciliation_audit_immutable()
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;

CREATE OR REPLACE FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_queue_id bigint,
    p_decision text,
    p_linkedin_post_id text,
    p_linkedin_post_url text,
    p_evidence_note text
) RETURNS TABLE(authorized boolean,resolved boolean,queue_status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_queue_tenant_id uuid;
    v_queue_user_id uuid;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_queue_id IS NULL OR p_queue_id<1
       OR p_decision IS NULL
       OR p_decision NOT IN ('confirm_published','close_not_published')
       OR p_evidence_note IS NULL
       OR pg_catalog.length(pg_catalog.btrim(p_evidence_note)) NOT BETWEEN 10 AND 1000
    THEN RAISE EXCEPTION 'Invalid LinkedIn publication reconciliation parameters'; END IF;

    IF p_decision='confirm_published' THEN
        IF p_linkedin_post_id IS NULL
           OR pg_catalog.length(p_linkedin_post_id) NOT BETWEEN 1 AND 512
           OR p_linkedin_post_id ~ '[[:space:]]'
           OR p_linkedin_post_url IS NULL
           OR pg_catalog.length(p_linkedin_post_url) NOT BETWEEN 1 AND 2048
           OR p_linkedin_post_url !~ '^https://(www[.]linkedin[.]com|linkedin[.]com)/(feed/update/|posts/)[^/[:space:]?#]+$'
           OR p_linkedin_post_url ~ '^https://(www\.)?linkedin\.com/(feed/update/|posts/)(\.|\.\.)(/|[?#]|$)'
           OR p_linkedin_post_url ~ '[[:space:]]'
        THEN RAISE EXCEPTION 'A valid LinkedIn post identifier and URL are required'; END IF;
    ELSIF p_linkedin_post_id IS NOT NULL OR p_linkedin_post_url IS NOT NULL THEN
        RAISE EXCEPTION 'A not-published resolution cannot include a LinkedIn post'; 
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,false,NULL::text;
        RETURN;
    END IF;

    -- Lock and re-check the exact tenant/member row. Competing resolutions
    -- serialize here; the second caller observes a non-incerto terminal state.
    SELECT q.tenant_id,q.requested_by_user_id
      INTO v_queue_tenant_id,v_queue_user_id
      FROM public.linkedin_publish_queue AS q
     WHERE q.id=p_queue_id
       AND q.tenant_id=v_tenant_id
       AND q.requested_by_user_id=v_user_id
       AND q.status='incerto'
       AND q.reconciliation_required_at IS NOT NULL
     FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT true,false,NULL::text;
        RETURN;
    END IF;

    IF p_decision='confirm_published' THEN
        UPDATE public.linkedin_publish_queue AS q
           SET status='publicado',
               published_at=pg_catalog.clock_timestamp(),
               linkedin_post_id=p_linkedin_post_id,
               linkedin_post_url=p_linkedin_post_url,
               reconciliation_required_at=NULL,
               last_error_code=NULL,error_message=NULL,
               updated_at=pg_catalog.clock_timestamp()
         WHERE q.id=p_queue_id AND q.tenant_id=v_tenant_id
           AND q.requested_by_user_id=v_user_id
           AND q.status='incerto'
           AND q.reconciliation_required_at IS NOT NULL;
    ELSE
        -- Terminal close only. Never put an ambiguous POST back in the queue.
        UPDATE public.linkedin_publish_queue AS q
           SET status='falhou',
               reconciliation_required_at=NULL,
               last_error_code='reconciliation_closed_not_published',
               error_message='reconciliation_closed_not_published',
               updated_at=pg_catalog.clock_timestamp()
         WHERE q.id=p_queue_id AND q.tenant_id=v_tenant_id
           AND q.requested_by_user_id=v_user_id
           AND q.status='incerto'
           AND q.reconciliation_required_at IS NOT NULL;
    END IF;

    IF NOT FOUND THEN
        RETURN QUERY SELECT true,false,NULL::text;
        RETURN;
    END IF;

    INSERT INTO public.linkedin_publication_reconciliation_audit (
        queue_id,tenant_id,actor_user_id,decision,
        linkedin_post_id,linkedin_post_url,evidence_note
    ) VALUES (
        p_queue_id,v_tenant_id,v_user_id,p_decision,
        p_linkedin_post_id,p_linkedin_post_url,pg_catalog.btrim(p_evidence_note)
    );

    RETURN QUERY
    SELECT true,true,q.status::text
      FROM public.linkedin_publish_queue AS q
     WHERE q.id=p_queue_id AND q.tenant_id=v_tenant_id;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(
    text,uuid,bigint,text,text,text,text
) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(
    text,uuid,bigint,text,text,text,text
) TO kappa_api_oauth_executor;

ALTER TABLE public.linkedin_publication_reconciliation_audit
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_reconciliation_audit_immutable()
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(
    text,uuid,bigint,text,text,text,text
) OWNER TO kappa_oauth_capability_owner;

DO $$
DECLARE
    f regprocedure := 'public.kappa_resolve_linkedin_publication_uncertain_for_session(text,uuid,bigint,text,text,text,text)'::regprocedure;
    v_owner text;
    v_config text[];
    v_secdef boolean;
    runtime_role text;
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
    THEN RAISE EXCEPTION 'LinkedIn reconciliation capability ACL/owner invariant failed'; END IF;
    FOREACH runtime_role IN ARRAY ARRAY[
        'kappa_api_oauth_executor','kappa_linkedin_publish_worker_executor'
    ] LOOP
        IF pg_catalog.has_table_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit','SELECT')
           OR pg_catalog.has_table_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit','INSERT')
           OR pg_catalog.has_table_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit','UPDATE')
           OR pg_catalog.has_table_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit','DELETE')
           OR pg_catalog.has_table_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit','TRUNCATE')
           OR pg_catalog.has_sequence_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit_id_seq','USAGE')
           OR pg_catalog.has_sequence_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit_id_seq','SELECT')
           OR pg_catalog.has_sequence_privilege(runtime_role,
                'public.linkedin_publication_reconciliation_audit_id_seq','UPDATE')
        THEN RAISE EXCEPTION 'LinkedIn reconciliation runtime has direct audit-table/sequence access: %',runtime_role; END IF;
    END LOOP;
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

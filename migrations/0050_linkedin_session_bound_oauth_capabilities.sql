-- LinkedIn customer OAuth: derive identity from the live Bearer session,
-- atomically complete callback state/connection/ticket, and expose metadata-only
-- status plus session-bound revocation. Forward-only; never apply by glob.
--
-- Prerequisites: migrations 0023, 0028, 0038 and the capability roles.
-- This migration does not enable publishing or create a worker.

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

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_oauth_capability_owner'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_api_oauth_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe OAuth capability roles are missing';
    END IF;
    IF pg_catalog.to_regclass('public.client_linkedin_oauth_states') IS NULL
       OR pg_catalog.to_regclass('public.client_linkedin_oauth_tickets') IS NULL
       OR pg_catalog.to_regclass('public.external_connections') IS NULL
       OR pg_catalog.to_regprocedure('public.kappa_resolve_session_tenant_context(text,uuid,boolean)') IS NULL
    THEN
        RAISE EXCEPTION 'LinkedIn OAuth schema or session resolver prerequisite is missing';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_oauth_state_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_state_hash text,
    p_ttl_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$'
       OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 60 AND 900
    THEN RAISE EXCEPTION 'Invalid LinkedIn OAuth state parameters'; END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,true
      ) AS r;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active recently authenticated session and tenant membership required';
    END IF;

    INSERT INTO public.client_linkedin_oauth_states
        (state_hash,user_id,tenant_id,expires_at)
    VALUES (p_state_hash,v_user_id,v_tenant_id,
            pg_catalog.now()+p_ttl_seconds*INTERVAL '1 second');
    RETURN true;
END;
$$;

-- Read-only preflight prevents exchanging an authorization code for a
-- callback state that is already expired/consumed. Completion still performs
-- the authoritative atomic consume after the provider response is verified.
CREATE OR REPLACE FUNCTION public.kappa_linkedin_oauth_state_valid_for_callback(
    p_state_hash text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64} consume one state, revalidate its
-- owner/membership, persist only encrypted token material, and issue one ticket.
-- external_account_id must be the stable subject returned by LinkedIn userinfo;
-- token exchange and userinfo verification happen in the trusted server adapter.
CREATE OR REPLACE FUNCTION public.kappa_complete_linkedin_oauth_for_state(
    p_state_hash text,
    p_ticket_hash text,
    p_connection_id uuid,
    p_external_account_id text,
    p_account_label text,
    p_granted_scopes text[],
    p_access_token_ciphertext bytea,
    p_token_expires_at timestamptz,
    p_ticket_ttl_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid; v_connection_id uuid;
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$'
       OR p_ticket_hash IS NULL OR p_ticket_hash !~ '^[0-9a-f]{64}$'
       OR p_connection_id IS NULL
       OR p_external_account_id IS NULL
       OR pg_catalog.length(p_external_account_id) NOT BETWEEN 1 AND 255
       OR p_account_label IS NULL
       OR pg_catalog.length(p_account_label) NOT BETWEEN 1 AND 160
       OR p_granted_scopes IS NULL
       OR NOT ('w_member_social'=ANY(p_granted_scopes))
       OR NOT (p_granted_scopes <@ ARRAY['openid','profile','email','w_member_social']::text[])
       OR pg_catalog.cardinality(p_granted_scopes) <>
          (SELECT pg_catalog.count(DISTINCT scope)::integer FROM pg_catalog.unnest(p_granted_scopes) AS scopes(scope))
       OR p_access_token_ciphertext IS NULL
       OR pg_catalog.octet_length(p_access_token_ciphertext)<1
       OR p_token_expires_at IS NULL OR p_token_expires_at<=pg_catalog.now()
       OR p_ticket_ttl_seconds IS NULL OR p_ticket_ttl_seconds NOT BETWEEN 60 AND 900
    THEN RAISE EXCEPTION 'Invalid LinkedIn OAuth callback completion parameters'; END IF;

    UPDATE public.client_linkedin_oauth_states AS s
       SET consumed_at=pg_catalog.now()
     WHERE s.state_hash=p_state_hash::char(64)
       AND s.consumed_at IS NULL
       AND s.expires_at>pg_catalog.now()
    RETURNING s.user_id,s.tenant_id INTO v_user_id,v_tenant_id;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'LinkedIn OAuth state is invalid, expired or already consumed';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.tenant_memberships AS m
        JOIN public.app_users AS u ON u.id=m.user_id
         WHERE m.user_id=v_user_id AND m.tenant_id=v_tenant_id
           AND m.status='active' AND u.status='active' AND u.deleted_at IS NULL
    ) THEN RAISE EXCEPTION 'LinkedIn OAuth owner or tenant membership is no longer active'; END IF;

    INSERT INTO public.external_connections (
        id,user_id,tenant_id,provider,external_account_id,account_label,
        granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose
    ) VALUES (
        p_connection_id,v_user_id,v_tenant_id,'linkedin',p_external_account_id,
        p_account_label,p_granted_scopes,p_access_token_ciphertext,
        p_token_expires_at,'active',NULL
    )
    ON CONFLICT (tenant_id,provider,external_account_id)
        WHERE provider <> 'google_gmail'
    DO UPDATE SET
        account_label=EXCLUDED.account_label,
        granted_scopes=EXCLUDED.granted_scopes,
        access_token_ciphertext=EXCLUDED.access_token_ciphertext,
        token_expires_at=EXCLUDED.token_expires_at,
        status='active',revoked_at=NULL,updated_at=pg_catalog.now()
    WHERE external_connections.user_id=EXCLUDED.user_id
      AND external_connections.provider='linkedin'
      AND external_connections.connection_purpose IS NULL
    RETURNING id INTO v_connection_id;

    IF v_connection_id IS NULL THEN
        RAISE EXCEPTION 'LinkedIn account is already connected to a different user in this tenant';
    END IF;

    INSERT INTO public.client_linkedin_oauth_tickets
        (ticket_hash,user_id,tenant_id,external_connection_id,expires_at)
    VALUES (p_ticket_hash,v_user_id,v_tenant_id,v_connection_id,
            pg_catalog.now()+p_ticket_ttl_seconds*INTERVAL '1 second');

    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_ticket_hash text
) RETURNS TABLE(external_connection_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    IF p_ticket_hash IS NULL OR p_ticket_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid LinkedIn OAuth ticket';
    END IF;
    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    RETURN QUERY
    UPDATE public.client_linkedin_oauth_tickets AS t
       SET consumed_at=pg_catalog.now()
      FROM public.external_connections AS c
     WHERE t.ticket_hash=p_ticket_hash::char(64)
       AND t.user_id=v_user_id AND t.tenant_id=v_tenant_id
       AND t.external_provider='linkedin'
       AND t.consumed_at IS NULL AND t.expires_at>pg_catalog.now()
       AND c.id=t.external_connection_id
       AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
       AND c.provider='linkedin' AND c.connection_purpose IS NULL
       AND c.status='active'
    RETURNING t.external_connection_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'LinkedIn OAuth ticket is invalid, expired, consumed or not owned by this session';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_connection_status_for_session(
    p_session_token_hash text,p_tenant_id uuid
) RETURNS TABLE(
    external_connection_id uuid,external_account_id varchar,account_label varchar,
    granted_scopes text[],connection_status varchar,token_expires_at timestamptz,
    revoked_at timestamptz,updated_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;
    RETURN QUERY
    SELECT c.id,c.external_account_id,c.account_label,c.granted_scopes,
           c.status,c.token_expires_at,c.revoked_at,c.updated_at
      FROM public.external_connections AS c
     WHERE c.user_id=v_user_id AND c.tenant_id=v_tenant_id
       AND c.provider='linkedin' AND c.connection_purpose IS NULL
     ORDER BY c.updated_at DESC,c.id;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_revoke_linkedin_connection_for_session(
    p_session_token_hash text,p_tenant_id uuid,p_external_connection_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid; v_revoked boolean;
BEGIN
    IF p_external_connection_id IS NULL THEN RETURN false; END IF;
    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;
    UPDATE public.external_connections AS c
       SET status='revoked',revoked_at=pg_catalog.now(),
           access_token_ciphertext=NULL,updated_at=pg_catalog.now()
     WHERE c.id=p_external_connection_id
       AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
       AND c.provider='linkedin' AND c.connection_purpose IS NULL
       AND c.status<>'revoked';
    v_revoked:=FOUND;
    RETURN v_revoked;
END;
$$;

-- Remove the legacy API-facing LinkedIn functions that accept caller identity
-- or rely on caller-controlled GUC context. Guard each revocation so the
-- forward migration also works when 0035 has not been applied to a target.
DO $$
BEGIN
    IF pg_catalog.to_regprocedure('public.kappa_create_linkedin_oauth_state(text,uuid,uuid,integer)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_create_linkedin_oauth_state(text,uuid,uuid,integer)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_consume_linkedin_oauth_state(text)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_state(text)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_consume_linkedin_oauth_ticket(text,uuid,uuid)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_ticket(text,uuid,uuid)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_upsert_linkedin_connection(uuid,uuid,uuid,text,text,text[],bytea,timestamptz)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_upsert_linkedin_connection(uuid,uuid,uuid,text,text,text[],bytea,timestamptz)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_revoke_linkedin_connection(uuid,uuid,uuid)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_revoke_linkedin_connection(uuid,uuid,uuid)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_linkedin_oauth_state_valid_for_callback(text) FROM PUBLIC;\nREVOKE ALL ON FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_linkedin_oauth_state_valid_for_callback(text) TO kappa_api_oauth_executor;\nGRANT EXECUTE ON FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid) TO kappa_api_oauth_executor;

GRANT SELECT (token_hash,user_id,authenticated_at,expires_at,revoked_at) ON public.auth_sessions TO kappa_oauth_capability_owner;
GRANT SELECT (id,status,deleted_at) ON public.app_users TO kappa_oauth_capability_owner;
GRANT SELECT (tenant_id,user_id,role,status) ON public.tenant_memberships TO kappa_oauth_capability_owner;
GRANT INSERT (state_hash,user_id,tenant_id,expires_at),
      SELECT (state_hash,user_id,tenant_id,consumed_at,expires_at),
      UPDATE (consumed_at)
    ON public.client_linkedin_oauth_states TO kappa_oauth_capability_owner;
GRANT SELECT (ticket_hash,user_id,tenant_id,external_connection_id,external_provider,consumed_at,expires_at),
      INSERT (ticket_hash,user_id,tenant_id,external_connection_id,expires_at),
      UPDATE (consumed_at)
    ON public.client_linkedin_oauth_tickets TO kappa_oauth_capability_owner;
GRANT SELECT (id,user_id,tenant_id,provider,external_account_id,account_label,
              granted_scopes,access_token_ciphertext,token_expires_at,status,
              connection_purpose,revoked_at,updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT INSERT (id,user_id,tenant_id,provider,external_account_id,account_label,
              granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT UPDATE (account_label,granted_scopes,access_token_ciphertext,
              token_expires_at,status,revoked_at,updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;

DO $$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    ALTER FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_linkedin_oauth_state_valid_for_callback(text)\n        OWNER TO kappa_oauth_capability_owner;\n    ALTER FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    IF NOT is_superuser THEN
        REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
        EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
    END IF;
END;
$$;

DO $$
DECLARE f regprocedure; v_owner text; v_config text[]; v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer)'::regprocedure,
        'public.kappa_linkedin_oauth_state_valid_for_callback(text)'::regprocedure,\n        'public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)'::regprocedure,
        'public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text)'::regprocedure,
        'public.kappa_read_linkedin_connection_status_for_session(text,uuid)'::regprocedure,
        'public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid)'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef FROM pg_catalog.pg_proc p WHERE p.oid=f;
        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
           OR v_secdef IS DISTINCT FROM true
           OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
           OR NOT pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc AS p
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                ) AS acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'LinkedIn session-bound capability ACL/owner/security invariant failed: %',f; END IF;
    END LOOP;
END;
$$;
 THEN
        RETURN false;
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM public.client_linkedin_oauth_states AS s
         WHERE s.state_hash=p_state_hash::char(64)
           AND s.consumed_at IS NULL
           AND s.expires_at>pg_catalog.now()
    );
END;
$;

-- Callback completion is one transaction: consume one state, revalidate its
-- owner/membership, persist only encrypted token material, and issue one ticket.
-- external_account_id must be the stable subject returned by LinkedIn userinfo;
-- token exchange and userinfo verification happen in the trusted server adapter.
CREATE OR REPLACE FUNCTION public.kappa_complete_linkedin_oauth_for_state(
    p_state_hash text,
    p_ticket_hash text,
    p_connection_id uuid,
    p_external_account_id text,
    p_account_label text,
    p_granted_scopes text[],
    p_access_token_ciphertext bytea,
    p_token_expires_at timestamptz,
    p_ticket_ttl_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid; v_connection_id uuid;
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$'
       OR p_ticket_hash IS NULL OR p_ticket_hash !~ '^[0-9a-f]{64}$'
       OR p_connection_id IS NULL
       OR p_external_account_id IS NULL
       OR pg_catalog.length(p_external_account_id) NOT BETWEEN 1 AND 255
       OR p_account_label IS NULL
       OR pg_catalog.length(p_account_label) NOT BETWEEN 1 AND 160
       OR p_granted_scopes IS NULL
       OR NOT ('w_member_social'=ANY(p_granted_scopes))
       OR NOT (p_granted_scopes <@ ARRAY['openid','profile','email','w_member_social']::text[])
       OR pg_catalog.cardinality(p_granted_scopes) <>
          (SELECT pg_catalog.count(DISTINCT scope)::integer FROM pg_catalog.unnest(p_granted_scopes) AS scopes(scope))
       OR p_access_token_ciphertext IS NULL
       OR pg_catalog.octet_length(p_access_token_ciphertext)<1
       OR p_token_expires_at IS NULL OR p_token_expires_at<=pg_catalog.now()
       OR p_ticket_ttl_seconds IS NULL OR p_ticket_ttl_seconds NOT BETWEEN 60 AND 900
    THEN RAISE EXCEPTION 'Invalid LinkedIn OAuth callback completion parameters'; END IF;

    UPDATE public.client_linkedin_oauth_states AS s
       SET consumed_at=pg_catalog.now()
     WHERE s.state_hash=p_state_hash::char(64)
       AND s.consumed_at IS NULL
       AND s.expires_at>pg_catalog.now()
    RETURNING s.user_id,s.tenant_id INTO v_user_id,v_tenant_id;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'LinkedIn OAuth state is invalid, expired or already consumed';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.tenant_memberships AS m
        JOIN public.app_users AS u ON u.id=m.user_id
         WHERE m.user_id=v_user_id AND m.tenant_id=v_tenant_id
           AND m.status='active' AND u.status='active' AND u.deleted_at IS NULL
    ) THEN RAISE EXCEPTION 'LinkedIn OAuth owner or tenant membership is no longer active'; END IF;

    INSERT INTO public.external_connections (
        id,user_id,tenant_id,provider,external_account_id,account_label,
        granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose
    ) VALUES (
        p_connection_id,v_user_id,v_tenant_id,'linkedin',p_external_account_id,
        p_account_label,p_granted_scopes,p_access_token_ciphertext,
        p_token_expires_at,'active',NULL
    )
    ON CONFLICT (tenant_id,provider,external_account_id)
        WHERE provider <> 'google_gmail'
    DO UPDATE SET
        account_label=EXCLUDED.account_label,
        granted_scopes=EXCLUDED.granted_scopes,
        access_token_ciphertext=EXCLUDED.access_token_ciphertext,
        token_expires_at=EXCLUDED.token_expires_at,
        status='active',revoked_at=NULL,updated_at=pg_catalog.now()
    WHERE external_connections.user_id=EXCLUDED.user_id
      AND external_connections.provider='linkedin'
      AND external_connections.connection_purpose IS NULL
    RETURNING id INTO v_connection_id;

    IF v_connection_id IS NULL THEN
        RAISE EXCEPTION 'LinkedIn account is already connected to a different user in this tenant';
    END IF;

    INSERT INTO public.client_linkedin_oauth_tickets
        (ticket_hash,user_id,tenant_id,external_connection_id,expires_at)
    VALUES (p_ticket_hash,v_user_id,v_tenant_id,v_connection_id,
            pg_catalog.now()+p_ticket_ttl_seconds*INTERVAL '1 second');

    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_ticket_hash text
) RETURNS TABLE(external_connection_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    IF p_ticket_hash IS NULL OR p_ticket_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid LinkedIn OAuth ticket';
    END IF;
    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    RETURN QUERY
    UPDATE public.client_linkedin_oauth_tickets AS t
       SET consumed_at=pg_catalog.now()
      FROM public.external_connections AS c
     WHERE t.ticket_hash=p_ticket_hash::char(64)
       AND t.user_id=v_user_id AND t.tenant_id=v_tenant_id
       AND t.external_provider='linkedin'
       AND t.consumed_at IS NULL AND t.expires_at>pg_catalog.now()
       AND c.id=t.external_connection_id
       AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
       AND c.provider='linkedin' AND c.connection_purpose IS NULL
       AND c.status='active'
    RETURNING t.external_connection_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'LinkedIn OAuth ticket is invalid, expired, consumed or not owned by this session';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_connection_status_for_session(
    p_session_token_hash text,p_tenant_id uuid
) RETURNS TABLE(
    external_connection_id uuid,external_account_id varchar,account_label varchar,
    granted_scopes text[],connection_status varchar,token_expires_at timestamptz,
    revoked_at timestamptz,updated_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;
    RETURN QUERY
    SELECT c.id,c.external_account_id,c.account_label,c.granted_scopes,
           c.status,c.token_expires_at,c.revoked_at,c.updated_at
      FROM public.external_connections AS c
     WHERE c.user_id=v_user_id AND c.tenant_id=v_tenant_id
       AND c.provider='linkedin' AND c.connection_purpose IS NULL
     ORDER BY c.updated_at DESC,c.id;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_revoke_linkedin_connection_for_session(
    p_session_token_hash text,p_tenant_id uuid,p_external_connection_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid; v_revoked boolean;
BEGIN
    IF p_external_connection_id IS NULL THEN RETURN false; END IF;
    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;
    UPDATE public.external_connections AS c
       SET status='revoked',revoked_at=pg_catalog.now(),
           access_token_ciphertext=NULL,updated_at=pg_catalog.now()
     WHERE c.id=p_external_connection_id
       AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
       AND c.provider='linkedin' AND c.connection_purpose IS NULL
       AND c.status<>'revoked';
    v_revoked:=FOUND;
    RETURN v_revoked;
END;
$$;

-- Remove the legacy API-facing LinkedIn functions that accept caller identity
-- or rely on caller-controlled GUC context. Guard each revocation so the
-- forward migration also works when 0035 has not been applied to a target.
DO $$
BEGIN
    IF pg_catalog.to_regprocedure('public.kappa_create_linkedin_oauth_state(text,uuid,uuid,integer)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_create_linkedin_oauth_state(text,uuid,uuid,integer)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_consume_linkedin_oauth_state(text)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_state(text)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_consume_linkedin_oauth_ticket(text,uuid,uuid)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_ticket(text,uuid,uuid)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_upsert_linkedin_connection(uuid,uuid,uuid,text,text,text[],bytea,timestamptz)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_upsert_linkedin_connection(uuid,uuid,uuid,text,text,text[],bytea,timestamptz)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
    IF pg_catalog.to_regprocedure('public.kappa_revoke_linkedin_connection(uuid,uuid,uuid)') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.kappa_revoke_linkedin_connection(uuid,uuid,uuid)
            FROM PUBLIC,kappa_api_oauth_executor;
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid) TO kappa_api_oauth_executor;

GRANT SELECT (token_hash,user_id,authenticated_at,expires_at,revoked_at) ON public.auth_sessions TO kappa_oauth_capability_owner;
GRANT SELECT (id,status,deleted_at) ON public.app_users TO kappa_oauth_capability_owner;
GRANT SELECT (tenant_id,user_id,role,status) ON public.tenant_memberships TO kappa_oauth_capability_owner;
GRANT INSERT (state_hash,user_id,tenant_id,expires_at),
      SELECT (state_hash,user_id,tenant_id,consumed_at,expires_at),
      UPDATE (consumed_at)
    ON public.client_linkedin_oauth_states TO kappa_oauth_capability_owner;
GRANT SELECT (ticket_hash,user_id,tenant_id,external_connection_id,external_provider,consumed_at,expires_at),
      INSERT (ticket_hash,user_id,tenant_id,external_connection_id,expires_at),
      UPDATE (consumed_at)
    ON public.client_linkedin_oauth_tickets TO kappa_oauth_capability_owner;
GRANT SELECT (id,user_id,tenant_id,provider,external_account_id,account_label,
              granted_scopes,access_token_ciphertext,token_expires_at,status,
              connection_purpose,revoked_at,updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT INSERT (id,user_id,tenant_id,provider,external_account_id,account_label,
              granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT UPDATE (account_label,granted_scopes,access_token_ciphertext,
              token_expires_at,status,revoked_at,updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;

DO $$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    ALTER FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    IF NOT is_superuser THEN
        REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
        EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
    END IF;
END;
$$;

DO $$
DECLARE f regprocedure; v_owner text; v_config text[]; v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer)'::regprocedure,
        'public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)'::regprocedure,
        'public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text)'::regprocedure,
        'public.kappa_read_linkedin_connection_status_for_session(text,uuid)'::regprocedure,
        'public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid)'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef FROM pg_catalog.pg_proc p WHERE p.oid=f;
        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
           OR v_secdef IS DISTINCT FROM true
           OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
           OR NOT pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc AS p
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                ) AS acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'LinkedIn session-bound capability ACL/owner/security invariant failed: %',f; END IF;
    END LOOP;
END;
$$;

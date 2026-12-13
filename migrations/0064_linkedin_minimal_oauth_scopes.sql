-- Forward-only reduction of LinkedIn OAuth scopes.
-- KAPPA needs only the OIDC subject plus member-sharing permission; it does not
-- request profile or email data. Historical migrations remain unchanged.
-- The two capability bodies below are the latest definitions from 0050/0059,
-- narrowed to the minimal exact set. CREATE OR REPLACE preserves owner and ACL.

CREATE OR REPLACE FUNCTION public.kappa_complete_linkedin_oauth_for_state(
    p_state_hash text,p_ticket_hash text,p_connection_id uuid,
    p_external_account_id text,p_account_label text,p_granted_scopes text[],
    p_access_token_ciphertext bytea,p_token_expires_at timestamptz,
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
       OR p_external_account_id !~ '^[0-9a-f]{64}       OR p_granted_scopes IS NULL
       OR NOT ('w_member_social'=ANY(p_granted_scopes))
       OR p_granted_scopes <> ARRAY['openid','w_member_social']::text[]
       OR NOT (p_granted_scopes <@ ARRAY['openid','w_member_social']::text[])
       OR pg_catalog.cardinality(p_granted_scopes) <>
          (SELECT pg_catalog.count(DISTINCT scope)::integer
             FROM pg_catalog.unnest(p_granted_scopes) AS scopes(scope))
       OR p_access_token_ciphertext IS NULL
       OR pg_catalog.octet_length(p_access_token_ciphertext)<1
       OR p_token_expires_at IS NULL OR p_token_expires_at<=pg_catalog.now()
       OR p_ticket_ttl_seconds IS NULL OR p_ticket_ttl_seconds NOT BETWEEN 60 AND 900
    THEN RAISE EXCEPTION 'Invalid LinkedIn OAuth callback completion parameters'; END IF;

    UPDATE public.client_linkedin_oauth_states AS s
       SET consumed_at=pg_catalog.now()
     WHERE s.state_hash=p_state_hash::char(64)
       AND s.consumed_at IS NULL AND s.expires_at>pg_catalog.now()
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
       AND c.granted_scopes=ARRAY['openid','w_member_social']::text[]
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
       AND c.granted_scopes=ARRAY['openid','w_member_social']::text[]
       AND c.access_token_ciphertext IS NOT NULL;
END;
$$;

DO $kappa$
DECLARE
    item record;
BEGIN
    FOR item IN
        SELECT p.oid,p.prosrc,p.proowner,p.prosecdef,p.proconfig,
               p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid) AS args
          FROM pg_catalog.pg_proc p
         WHERE p.oid IN (
            'public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)'::regprocedure,
            'public.kappa_read_linkedin_token_for_publication(bigint,uuid)'::regprocedure
         )
    LOOP
        IF item.proowner <> (SELECT oid FROM pg_catalog.pg_roles
                              WHERE rolname='kappa_oauth_capability_owner')
           OR item.prosecdef IS DISTINCT FROM true
           OR NOT ('search_path=pg_catalog'=ANY(COALESCE(item.proconfig,ARRAY[]::text[])))
           OR position('email' IN item.prosrc)>0
           OR position('profile' IN item.prosrc)>0
           OR position('w_member_social' IN item.prosrc)=0
        THEN
            RAISE EXCEPTION 'LinkedIn minimal-scope capability contract failed for %(%)',
                item.proname,item.args;
        END IF;
    END LOOP;
END;
$kappa$;

       OR p_account_label IS DISTINCT FROM 'LinkedIn member'
       OR p_granted_scopes IS NULL
       OR NOT ('w_member_social'=ANY(p_granted_scopes))
       OR p_granted_scopes <> ARRAY['openid','w_member_social']::text[]
       OR NOT (p_granted_scopes <@ ARRAY['openid','w_member_social']::text[])
       OR pg_catalog.cardinality(p_granted_scopes) <>
          (SELECT pg_catalog.count(DISTINCT scope)::integer
             FROM pg_catalog.unnest(p_granted_scopes) AS scopes(scope))
       OR p_access_token_ciphertext IS NULL
       OR pg_catalog.octet_length(p_access_token_ciphertext)<1
       OR p_token_expires_at IS NULL OR p_token_expires_at<=pg_catalog.now()
       OR p_ticket_ttl_seconds IS NULL OR p_ticket_ttl_seconds NOT BETWEEN 60 AND 900
    THEN RAISE EXCEPTION 'Invalid LinkedIn OAuth callback completion parameters'; END IF;

    UPDATE public.client_linkedin_oauth_states AS s
       SET consumed_at=pg_catalog.now()
     WHERE s.state_hash=p_state_hash::char(64)
       AND s.consumed_at IS NULL AND s.expires_at>pg_catalog.now()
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
       AND c.granted_scopes=ARRAY['openid','w_member_social']::text[]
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
       AND c.granted_scopes=ARRAY['openid','w_member_social']::text[]
       AND c.access_token_ciphertext IS NOT NULL;
END;
$$;

DO $kappa$
DECLARE
    item record;
BEGIN
    FOR item IN
        SELECT p.oid,p.prosrc,p.proowner,p.prosecdef,p.proconfig,
               p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid) AS args
          FROM pg_catalog.pg_proc p
         WHERE p.oid IN (
            'public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)'::regprocedure,
            'public.kappa_read_linkedin_token_for_publication(bigint,uuid)'::regprocedure
         )
    LOOP
        IF item.proowner <> (SELECT oid FROM pg_catalog.pg_roles
                              WHERE rolname='kappa_oauth_capability_owner')
           OR item.prosecdef IS DISTINCT FROM true
           OR NOT ('search_path=pg_catalog'=ANY(COALESCE(item.proconfig,ARRAY[]::text[])))
           OR position('email' IN item.prosrc)>0
           OR position('profile' IN item.prosrc)>0
           OR position('w_member_social' IN item.prosrc)=0
        THEN
            RAISE EXCEPTION 'LinkedIn minimal-scope capability contract failed for %(%)',
                item.proname,item.args;
        END IF;
    END LOOP;
END;
$kappa$;

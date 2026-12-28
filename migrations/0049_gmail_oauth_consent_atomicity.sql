-- Enforce current Gmail processing consent at OAuth start and callback.
-- Uses the exact per-user advisory lock established by migration 0046.
-- A callback blocked by revoked consent consumes its state but creates no
-- connection, token record, or completion ticket.

CREATE OR REPLACE FUNCTION public.kappa_create_google_gmail_oauth_state_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_state_hash text,
    p_pkce_verifier_ciphertext bytea,
    p_ttl_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_consent_sequence bigint;
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$'
       OR p_pkce_verifier_ciphertext IS NULL
       OR pg_catalog.octet_length(p_pkce_verifier_ciphertext) < 1
       OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 60 AND 900
    THEN
        RAISE EXCEPTION 'Invalid Google Gmail OAuth state parameters';
    END IF;

    SELECT resolved.user_id, resolved.tenant_id
      INTO v_user_id, v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash, p_tenant_id, true
      ) AS resolved;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active recently authenticated session and tenant membership required';
    END IF;

    -- Share the exact per-user serialization lock used by consent grant/revoke.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(v_user_id::text,0)
    );
    v_consent_sequence := public.kappa_current_gmail_processing_consent_sequence(
        v_user_id,v_tenant_id
    );
    IF v_consent_sequence IS NULL THEN
        RETURN false;
    END IF;

    INSERT INTO public.client_google_oauth_states
        (state_hash, user_id, tenant_id, purpose,
         pkce_verifier_ciphertext, expires_at)
    VALUES (
        p_state_hash, v_user_id, v_tenant_id, 'gmail_read',
        p_pkce_verifier_ciphertext,
        pg_catalog.now() + p_ttl_seconds * INTERVAL '1 second'
    );

    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_complete_google_gmail_oauth_for_state(
    p_state_hash text,
    p_ticket_hash text,
    p_connection_id uuid,
    p_external_account_id text,
    p_account_label text,
    p_granted_scopes text[],
    p_access_token_ciphertext bytea,
    p_refresh_token_ciphertext bytea,
    p_token_expires_at timestamptz,
    p_ticket_ttl_seconds integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_connection_id uuid;
    v_consent_sequence bigint;
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$'
       OR p_ticket_hash IS NULL OR p_ticket_hash !~ '^[0-9a-f]{64}$'
       OR p_connection_id IS NULL
       OR p_external_account_id IS NULL
       OR pg_catalog.length(p_external_account_id) NOT BETWEEN 1 AND 255
       OR p_account_label IS NULL
       OR pg_catalog.length(p_account_label) NOT BETWEEN 1 AND 160
       OR p_granted_scopes IS DISTINCT FROM
            ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[]
       OR p_access_token_ciphertext IS NULL
       OR pg_catalog.octet_length(p_access_token_ciphertext) < 1
       OR (p_refresh_token_ciphertext IS NOT NULL
           AND pg_catalog.octet_length(p_refresh_token_ciphertext) < 1)
       OR p_token_expires_at IS NULL OR p_token_expires_at <= pg_catalog.now()
       OR p_ticket_ttl_seconds IS NULL
       OR p_ticket_ttl_seconds NOT BETWEEN 60 AND 900
    THEN
        RAISE EXCEPTION 'Invalid Gmail OAuth callback completion parameters';
    END IF;

    -- Read the owner without consuming the state. This lets us acquire the
    -- same user lock as grant/revoke before making the consent decision.
    SELECT s.user_id,s.tenant_id
      INTO v_user_id,v_tenant_id
      FROM public.client_google_oauth_states AS s
     WHERE s.state_hash=p_state_hash::char(64)
       AND s.purpose='gmail_read'
       AND s.consumed_at IS NULL
       AND s.expires_at>pg_catalog.now();

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Gmail OAuth state is invalid, expired or already consumed';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(v_user_id::text,0)
    );
    v_consent_sequence := public.kappa_current_gmail_processing_consent_sequence(
        v_user_id,v_tenant_id
    );

    IF v_consent_sequence IS NULL THEN
        -- Persist one-time invalidation even though no connection is created.
        UPDATE public.client_google_oauth_states AS s
           SET consumed_at=pg_catalog.now()
         WHERE s.state_hash=p_state_hash::char(64)
           AND s.user_id=v_user_id
           AND s.tenant_id=v_tenant_id
           AND s.purpose='gmail_read'
           AND s.consumed_at IS NULL
           AND s.expires_at>pg_catalog.now()
        RETURNING s.user_id,s.tenant_id INTO v_user_id,v_tenant_id;

        IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
            RAISE EXCEPTION 'Gmail OAuth state is invalid, expired or already consumed';
        END IF;
        RETURN false;
    END IF;

    -- Re-check all state predicates after the lock; concurrent callbacks
    -- serialize here and only one can consume the one-time state.
    UPDATE public.client_google_oauth_states AS s
       SET consumed_at=pg_catalog.now()
     WHERE s.state_hash=p_state_hash::char(64)
       AND s.user_id=v_user_id
       AND s.tenant_id=v_tenant_id
       AND s.purpose='gmail_read'
       AND s.consumed_at IS NULL
       AND s.expires_at>pg_catalog.now()
    RETURNING s.user_id,s.tenant_id INTO v_user_id,v_tenant_id;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Gmail OAuth state is invalid, expired or already consumed';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM public.tenant_memberships AS m
          JOIN public.app_users AS u ON u.id = m.user_id
         WHERE m.user_id = v_user_id
           AND m.tenant_id = v_tenant_id
           AND m.status = 'active'
           AND u.status = 'active'
           AND u.deleted_at IS NULL
    ) THEN
        RAISE EXCEPTION 'Gmail OAuth owner or tenant membership is no longer active';
    END IF;

    INSERT INTO public.external_connections (
        id,user_id,tenant_id,provider,external_account_id,account_label,
        granted_scopes,access_token_ciphertext,refresh_token_ciphertext,
        token_expires_at,status,connection_purpose
    )
    VALUES (
        p_connection_id,v_user_id,v_tenant_id,'google_gmail',
        p_external_account_id,p_account_label,p_granted_scopes,
        p_access_token_ciphertext,p_refresh_token_ciphertext,
        p_token_expires_at,'active','gmail_read'
    )
    ON CONFLICT (tenant_id,provider,external_account_id,connection_purpose)
        WHERE provider = 'google_gmail'
    DO UPDATE SET
        account_label = EXCLUDED.account_label,
        granted_scopes = EXCLUDED.granted_scopes,
        access_token_ciphertext = EXCLUDED.access_token_ciphertext,
        refresh_token_ciphertext = COALESCE(
            EXCLUDED.refresh_token_ciphertext,
            external_connections.refresh_token_ciphertext
        ),
        token_expires_at = EXCLUDED.token_expires_at,
        status = 'active',
        revoked_at = NULL,
        updated_at = pg_catalog.now()
    WHERE external_connections.user_id = EXCLUDED.user_id
      AND external_connections.connection_purpose = 'gmail_read'
    RETURNING id INTO v_connection_id;

    IF v_connection_id IS NULL THEN
        RAISE EXCEPTION 'Google account is already connected to a different user in this tenant';
    END IF;

    -- Google may omit refresh_token on reauthorization. Preserve the previously
    -- encrypted refresh token for the same owner/account; never create a new
    -- connection that cannot refresh offline access.
    IF NOT EXISTS (
        SELECT 1
          FROM public.external_connections AS c
         WHERE c.id = v_connection_id
           AND c.refresh_token_ciphertext IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'Google did not provide a refresh token for a new Gmail connection';
    END IF;

    INSERT INTO public.client_google_oauth_tickets (
        ticket_hash,user_id,tenant_id,purpose,external_connection_id,expires_at
    )
    VALUES (
        p_ticket_hash,v_user_id,v_tenant_id,'gmail_read',v_connection_id,
        pg_catalog.now() + p_ticket_ttl_seconds * INTERVAL '1 second'
    );

    RETURN true;
END;
$$;

-- CREATE OR REPLACE preserves ownership and ACLs, but fail the migration if
-- either capability ever drifts away from its least-privilege contract.
DO $kappa$
DECLARE
    v_function regprocedure;
    v_function_count integer := 0;
    v_owner text;
    v_security_definer boolean;
    v_config text[];
    v_schema_oid oid;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'public.kappa_create_google_gmail_oauth_state_for_session(text,uuid,text,bytea,integer)'::regprocedure,
        'public.kappa_complete_google_gmail_oauth_for_state(text,text,uuid,text,text,text[],bytea,bytea,timestamptz,integer)'::regprocedure
    ]
    LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),
               p.prosecdef,
               p.proconfig,
               p.pronamespace
          INTO v_owner,v_security_definer,v_config,v_schema_oid
          FROM pg_catalog.pg_proc AS p
         WHERE p.oid=v_function;

        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner' THEN
            RAISE EXCEPTION 'Gmail OAuth capability has unexpected owner: %',v_owner;
        END IF;
        IF v_security_definer IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'Gmail OAuth capability must remain SECURITY DEFINER';
        END IF;
        IF NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false) THEN
            RAISE EXCEPTION 'Gmail OAuth capability must pin search_path to pg_catalog';
        END IF;
        IF NOT pg_catalog.has_function_privilege(
            'kappa_api_oauth_executor',v_function,'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'API OAuth executor is missing Gmail OAuth capability EXECUTE';
        END IF;
        IF NOT pg_catalog.has_function_privilege(
            'kappa_oauth_capability_owner',v_function,'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'Gmail OAuth capability owner is missing function EXECUTE';
        END IF;
        IF EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc AS p
              CROSS JOIN LATERAL pg_catalog.aclexplode(
                  COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
              ) AS acl
             WHERE p.oid=v_function
               AND acl.grantee=0
               AND acl.privilege_type='EXECUTE'
        ) THEN
            RAISE EXCEPTION 'PUBLIC must not have EXECUTE on Gmail OAuth capabilities';
        END IF;
        IF pg_catalog.has_schema_privilege(
            'kappa_oauth_capability_owner',v_schema_oid,'CREATE'
        ) THEN
            RAISE EXCEPTION 'Gmail OAuth capability owner must not retain CREATE on its schema';
        END IF;

        v_function_count := v_function_count + 1;
    END LOOP;

    IF v_function_count <> 2 THEN
        RAISE EXCEPTION 'Expected exactly two Gmail OAuth capabilities, found %',v_function_count;
    END IF;
END;
$kappa$;

-- Atomic Google Gmail OAuth callback completion.
-- The callback may read only the encrypted PKCE verifier for an unconsumed state.
-- After provider token exchange, this function consumes that state, validates
-- the current membership, upserts the encrypted gmail_read connection, and
-- creates the one-time app completion ticket in a single transaction.

DO $kappa$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        -- Temporary migration-only membership: inherit the owner capabilities
        -- while creating wrappers, then the migration's final block revokes it.
        EXECUTE pg_catalog.format(
            'GRANT kappa_oauth_capability_owner TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',
            CURRENT_USER
        );
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_read_google_gmail_pkce_for_callback(
    p_state_hash text
) RETURNS TABLE(pkce_verifier_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$' THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT s.pkce_verifier_ciphertext
      FROM public.client_google_oauth_states AS s
     WHERE s.state_hash = p_state_hash::char(64)
       AND s.purpose = 'gmail_read'
       AND s.pkce_verifier_ciphertext IS NOT NULL
       AND s.consumed_at IS NULL
       AND s.expires_at > pg_catalog.now();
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

    UPDATE public.client_google_oauth_states AS s
       SET consumed_at = pg_catalog.now()
     WHERE s.state_hash = p_state_hash::char(64)
       AND s.purpose = 'gmail_read'
       AND s.consumed_at IS NULL
       AND s.expires_at > pg_catalog.now()
    RETURNING s.user_id, s.tenant_id
         INTO v_user_id, v_tenant_id;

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

-- The old state consumer exposed user/tenant and allowed the callback adapter
-- to perform token persistence as separate caller-controlled steps. Replace it
-- with PKCE-only read plus atomic state/connection/ticket completion.
REVOKE ALL ON FUNCTION public.kappa_consume_google_oauth_state(text)
    FROM PUBLIC, kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_read_google_gmail_pkce_for_callback(text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_complete_google_gmail_oauth_for_state(
    text,text,uuid,text,text,text[],bytea,bytea,timestamptz,integer
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.kappa_read_google_gmail_pkce_for_callback(text)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_complete_google_gmail_oauth_for_state(
    text,text,uuid,text,text,text[],bytea,bytea,timestamptz,integer
) TO kappa_api_oauth_executor;

GRANT SELECT (state_hash,user_id,tenant_id,purpose,pkce_verifier_ciphertext,consumed_at,expires_at),
      UPDATE (consumed_at)
    ON public.client_google_oauth_states TO kappa_oauth_capability_owner;
GRANT SELECT (id,status,deleted_at)
    ON public.app_users TO kappa_oauth_capability_owner;
GRANT SELECT (tenant_id,user_id,status,role)
    ON public.tenant_memberships TO kappa_oauth_capability_owner;

GRANT SELECT (id,user_id,tenant_id,provider,external_account_id,account_label,
              granted_scopes,access_token_ciphertext,refresh_token_ciphertext,
              token_expires_at,status,connection_purpose)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT INSERT (id,user_id,tenant_id,provider,external_account_id,account_label,
              granted_scopes,access_token_ciphertext,refresh_token_ciphertext,
              token_expires_at,status,connection_purpose)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT UPDATE (account_label,granted_scopes,access_token_ciphertext,
              refresh_token_ciphertext,token_expires_at,status,revoked_at,updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT INSERT (ticket_hash,user_id,tenant_id,purpose,external_connection_id,expires_at)
    ON public.client_google_oauth_tickets TO kappa_oauth_capability_owner;

DO $$
DECLARE
    is_superuser boolean;
    item text;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;

    IF NOT is_superuser THEN
        EXECUTE 'GRANT kappa_oauth_capability_owner TO ' || pg_catalog.quote_ident(CURRENT_USER);
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;

    FOREACH item IN ARRAY ARRAY[
        'public.kappa_read_google_gmail_pkce_for_callback(text)',
        'public.kappa_complete_google_gmail_oauth_for_state(text,text,uuid,text,text,text[],bytea,bytea,timestamptz,integer)'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %s OWNER TO kappa_oauth_capability_owner',
            item::pg_catalog.regprocedure
        );
    END LOOP;

    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM ' || pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;

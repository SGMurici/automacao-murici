-- Session-bound Gmail connection status and per-connection revocation.
-- This migration exposes metadata only to the authenticated owner. OAuth tokens
-- remain inaccessible to the API executor; worker token retrieval is a separate
-- capability and must be bound to an authorized event delivery.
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

CREATE OR REPLACE FUNCTION public.kappa_read_google_gmail_connection_status_for_session(
    p_session_token_hash text,
    p_tenant_id uuid
)
RETURNS TABLE(
    external_connection_id uuid,
    external_account_id varchar,
    account_label varchar,
    granted_scopes text[],
    connection_status varchar,
    token_expires_at timestamptz,
    revoked_at timestamptz,
    updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
BEGIN
    SELECT resolved.user_id, resolved.tenant_id
      INTO v_user_id, v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash, p_tenant_id, false
      ) AS resolved;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    RETURN QUERY
    SELECT c.id, c.external_account_id, c.account_label, c.granted_scopes,
           c.status, c.token_expires_at, c.revoked_at, c.updated_at
      FROM public.external_connections AS c
     WHERE c.user_id = v_user_id
       AND c.tenant_id = v_tenant_id
       AND c.provider = 'google_gmail'
       AND c.connection_purpose = 'gmail_read'
     ORDER BY c.updated_at DESC, c.id;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_revoke_google_gmail_connection_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_external_connection_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_revoked boolean;
BEGIN
    IF p_external_connection_id IS NULL THEN
        RETURN false;
    END IF;

    SELECT resolved.user_id, resolved.tenant_id
      INTO v_user_id, v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash, p_tenant_id, false
      ) AS resolved;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    UPDATE public.external_connections AS c
       SET status = 'revoked',
           revoked_at = pg_catalog.now(),
           access_token_ciphertext = NULL,
           refresh_token_ciphertext = NULL,
           updated_at = pg_catalog.now()
     WHERE c.id = p_external_connection_id
       AND c.user_id = v_user_id
       AND c.tenant_id = v_tenant_id
       AND c.provider = 'google_gmail'
       AND c.connection_purpose = 'gmail_read'
       AND c.status <> 'revoked';

    v_revoked := FOUND;
    IF v_revoked THEN
        -- Disconnecting the Google account also revokes the separate KAPPA
        -- Gmail-content-processing consent. The append-only consent ledger is
        -- the authoritative record; migration 0047 purges the aggregate summary.
        INSERT INTO public.consent_events
            (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
        VALUES
            (pg_catalog.gen_random_uuid(),v_user_id,v_tenant_id,
             'gmail_message_processing','gmail-message-processing-v1',
             'revoked','google_disconnect',pg_catalog.now(),
             pg_catalog.jsonb_build_object(
                 'surface','google_account_disconnect',
                 'external_connection_id',p_external_connection_id::text
             ));
    END IF;
    RETURN v_revoked;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_read_google_gmail_connection_status_for_session(text,uuid)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_revoke_google_gmail_connection_for_session(text,uuid,uuid)
    FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.kappa_read_google_gmail_connection_status_for_session(text,uuid)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_revoke_google_gmail_connection_for_session(text,uuid,uuid)
    TO kappa_api_oauth_executor;

-- Extend only the dedicated owner with the two metadata columns used by this
-- status view. No runtime role receives table access or token-column access.
GRANT SELECT (revoked_at, updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;
DO $$
DECLARE
    is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;

    IF NOT is_superuser THEN
        EXECUTE 'GRANT kappa_oauth_capability_owner TO ' || pg_catalog.quote_ident(CURRENT_USER);
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;

    ALTER FUNCTION public.kappa_read_google_gmail_connection_status_for_session(text,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_revoke_google_gmail_connection_for_session(text,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;

    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM ' || pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;

-- Session-bound consumption of the customer Gmail OAuth completion ticket.
-- The runtime caller supplies a Bearer-session digest, tenant selector and
-- opaque ticket hash. User and tenant are derived from the database.
-- The ticket can be consumed only by the same active user/tenant that owns
-- the active Gmail-read connection.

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

CREATE OR REPLACE FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_ticket_hash text
) RETURNS TABLE(external_connection_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
BEGIN
    IF p_ticket_hash IS NULL OR p_ticket_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid Gmail OAuth ticket';
    END IF;

    SELECT resolved.user_id, resolved.tenant_id
      INTO v_user_id, v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash, p_tenant_id, false
      ) AS resolved;

    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    RETURN QUERY
    UPDATE public.client_google_oauth_tickets AS t
       SET consumed_at = pg_catalog.now()
      FROM public.external_connections AS c
     WHERE t.ticket_hash = p_ticket_hash::char(64)
       AND t.user_id = v_user_id
       AND t.tenant_id = v_tenant_id
       AND t.purpose = 'gmail_read'
       AND t.external_provider = 'google_gmail'
       AND t.consumed_at IS NULL
       AND t.expires_at > pg_catalog.now()
       AND c.id = t.external_connection_id
       AND c.user_id = v_user_id
       AND c.tenant_id = v_tenant_id
       AND c.provider = 'google_gmail'
       AND c.connection_purpose = 'gmail_read'
       AND c.status = 'active'
    RETURNING t.external_connection_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Gmail OAuth ticket is invalid, expired, consumed or not owned by this session';
    END IF;
END;
$$;

-- Remove the old API operation that trusted caller-supplied user_id/tenant_id.
REVOKE ALL ON FUNCTION public.kappa_consume_google_oauth_ticket(text,uuid,uuid)
    FROM PUBLIC, kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
    FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
    TO kappa_api_oauth_executor;

GRANT USAGE ON SCHEMA public TO kappa_oauth_capability_owner;
GRANT SELECT (ticket_hash,user_id,tenant_id,purpose,external_connection_id,
              external_provider,consumed_at,expires_at),
      UPDATE (consumed_at)
    ON public.client_google_oauth_tickets TO kappa_oauth_capability_owner;
GRANT SELECT (id,user_id,tenant_id,provider,connection_purpose,status)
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

    ALTER FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
        OWNER TO kappa_oauth_capability_owner;

    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM ' || pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;

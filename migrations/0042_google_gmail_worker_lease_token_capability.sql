-- Gmail worker token retrieval is authorized by a live, consumer-scoped event lease.
-- The event payload must identify exactly one customer connection. No API or
-- generic worker role receives this capability.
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

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = 'kappa_event_gmail_integrations_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe NOLOGIN Gmail event consumer role is missing';
    END IF;
    IF pg_catalog.to_regclass('public.kappa_event_deliveries') IS NULL
       OR pg_catalog.to_regclass('public.kappa_domain_events') IS NULL THEN
        RAISE EXCEPTION 'Event bus migrations must be applied before Gmail worker token capability';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_read_google_gmail_tokens_for_delivery(
    p_delivery_id bigint,
    p_lease_token uuid,
    p_external_connection_id uuid
)
RETURNS TABLE(
    external_connection_id uuid,
    tenant_id uuid,
    external_account_id varchar,
    account_label varchar,
    granted_scopes text[],
    token_expires_at timestamptz,
    access_token_ciphertext bytea,
    refresh_token_ciphertext bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    IF p_delivery_id IS NULL OR p_delivery_id < 1
       OR p_lease_token IS NULL OR p_external_connection_id IS NULL
    THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT c.id, c.tenant_id, c.external_account_id, c.account_label,
           c.granted_scopes, c.token_expires_at,
           c.access_token_ciphertext, c.refresh_token_ciphertext
      FROM public.kappa_event_deliveries AS d
      JOIN public.kappa_domain_events AS e ON e.id = d.event_id
      JOIN public.external_connections AS c
        ON c.id = p_external_connection_id
       AND c.tenant_id = e.tenant_id
     WHERE d.id = p_delivery_id
       AND d.consumer_key = 'gmail_integrations'
       AND d.status = 'processing'
       AND d.lease_token = p_lease_token
       AND d.lease_expires_at > pg_catalog.now()
       AND e.event_type = 'gmail.connection.sync.requested'
       AND e.payload->>'external_connection_id' = p_external_connection_id::text
       AND c.provider = 'google_gmail'
       AND c.connection_purpose = 'gmail_read'
       AND c.status = 'active'
       AND c.granted_scopes = ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[]
       AND c.access_token_ciphertext IS NOT NULL
       AND c.refresh_token_ciphertext IS NOT NULL
       AND c.token_expires_at IS NOT NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_read_google_gmail_tokens_for_delivery(bigint,uuid,uuid)
    FROM PUBLIC, kappa_api_oauth_executor, kappa_event_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_google_gmail_tokens_for_delivery(bigint,uuid,uuid)
    TO kappa_event_gmail_integrations_executor;

GRANT SELECT (id, event_id, consumer_key, status, lease_token, lease_expires_at)
    ON public.kappa_event_deliveries TO kappa_oauth_capability_owner;
GRANT SELECT (id, tenant_id, event_type, payload)
    ON public.kappa_domain_events TO kappa_oauth_capability_owner;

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

    ALTER FUNCTION public.kappa_read_google_gmail_tokens_for_delivery(bigint,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;

    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM ' || pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;

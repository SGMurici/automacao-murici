-- Gmail refresh is serialized per connection and bound to the live event lease.
-- No API or generic worker role receives these capabilities.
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
         WHERE rolname='kappa_event_gmail_integrations_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe NOLOGIN Gmail event consumer role is missing';
    END IF;
END;
$$;

CREATE TABLE public.google_gmail_refresh_leases (
    external_connection_id uuid PRIMARY KEY
        REFERENCES public.external_connections(id) ON DELETE CASCADE,
    delivery_id bigint NOT NULL REFERENCES public.kappa_event_deliveries(id) ON DELETE CASCADE,
    delivery_lease_token uuid NOT NULL,
    refresh_lease_token uuid NOT NULL UNIQUE,
    expected_token_expires_at timestamptz NOT NULL,
    lease_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

CREATE OR REPLACE FUNCTION public.kappa_acquire_google_gmail_refresh_lease(
    p_delivery_id bigint,
    p_delivery_lease_token uuid,
    p_external_connection_id uuid,
    p_refresh_lease_token uuid
) RETURNS TABLE(
    external_connection_id uuid,
    expected_token_expires_at timestamptz,
    refresh_token_ciphertext bytea,
    refresh_lease_expires_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
    v_expires timestamptz;
    v_ciphertext bytea;
    v_lease_expires timestamptz := pg_catalog.now() + INTERVAL '2 minutes';
BEGIN
    IF p_delivery_id IS NULL OR p_delivery_id < 1
       OR p_delivery_lease_token IS NULL OR p_external_connection_id IS NULL
       OR p_refresh_lease_token IS NULL THEN RETURN; END IF;

    SELECT c.token_expires_at,c.refresh_token_ciphertext
      INTO v_expires,v_ciphertext
      FROM public.kappa_event_deliveries d
      JOIN public.kappa_domain_events e ON e.id=d.event_id
      JOIN public.external_connections c
        ON c.id=p_external_connection_id AND c.tenant_id=e.tenant_id
     WHERE d.id=p_delivery_id AND d.consumer_key='gmail_integrations'
       AND d.status='processing' AND d.lease_token=p_delivery_lease_token
       AND d.lease_expires_at>pg_catalog.now()
       AND e.event_type='gmail.connection.sync.requested'
       AND e.payload->>'external_connection_id'=p_external_connection_id::text
       AND c.provider='google_gmail' AND c.connection_purpose='gmail_read'
       AND c.status='active'
       AND c.granted_scopes=ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[]
       AND c.refresh_token_ciphertext IS NOT NULL
       AND c.token_expires_at<=pg_catalog.now()+INTERVAL '5 minutes'
     FOR UPDATE OF c;
    IF v_expires IS NULL OR v_ciphertext IS NULL THEN RETURN; END IF;

    INSERT INTO public.google_gmail_refresh_leases(
        external_connection_id,delivery_id,delivery_lease_token,
        refresh_lease_token,expected_token_expires_at,lease_expires_at
    ) VALUES (
        p_external_connection_id,p_delivery_id,p_delivery_lease_token,
        p_refresh_lease_token,v_expires,v_lease_expires
    )
    ON CONFLICT ON CONSTRAINT google_gmail_refresh_leases_pkey DO UPDATE SET
        delivery_id=EXCLUDED.delivery_id,
        delivery_lease_token=EXCLUDED.delivery_lease_token,
        refresh_lease_token=EXCLUDED.refresh_lease_token,
        expected_token_expires_at=EXCLUDED.expected_token_expires_at,
        lease_expires_at=EXCLUDED.lease_expires_at,
        created_at=pg_catalog.now()
    WHERE public.google_gmail_refresh_leases.lease_expires_at<=pg_catalog.now();

    IF NOT EXISTS (
        SELECT 1 FROM public.google_gmail_refresh_leases l
         WHERE l.external_connection_id=p_external_connection_id
           AND l.refresh_lease_token=p_refresh_lease_token
           AND l.delivery_id=p_delivery_id
           AND l.delivery_lease_token=p_delivery_lease_token
           AND l.lease_expires_at>pg_catalog.now()
    ) THEN RETURN; END IF;

    RETURN QUERY SELECT p_external_connection_id,v_expires,v_ciphertext,v_lease_expires;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_complete_google_gmail_refresh(
    p_delivery_id bigint,
    p_delivery_lease_token uuid,
    p_external_connection_id uuid,
    p_refresh_lease_token uuid,
    p_expected_token_expires_at timestamptz,
    p_access_token_ciphertext bytea,
    p_refresh_token_ciphertext bytea,
    p_new_token_expires_at timestamptz
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_updated uuid;
BEGIN
    IF p_access_token_ciphertext IS NULL OR pg_catalog.octet_length(p_access_token_ciphertext)<1
       OR p_new_token_expires_at IS NULL OR p_new_token_expires_at<=pg_catalog.now()
       OR (p_refresh_token_ciphertext IS NOT NULL AND pg_catalog.octet_length(p_refresh_token_ciphertext)<1)
    THEN RETURN false; END IF;

    UPDATE public.external_connections c
       SET access_token_ciphertext=p_access_token_ciphertext,
           refresh_token_ciphertext=COALESCE(p_refresh_token_ciphertext,c.refresh_token_ciphertext),
           token_expires_at=p_new_token_expires_at,updated_at=pg_catalog.now()
      FROM public.google_gmail_refresh_leases l,
           public.kappa_event_deliveries d,
           public.kappa_domain_events e
     WHERE c.id=p_external_connection_id AND c.status='active'
       AND c.provider='google_gmail' AND c.connection_purpose='gmail_read'
       AND c.granted_scopes=ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[]
       AND c.token_expires_at=p_expected_token_expires_at
       AND l.external_connection_id=c.id AND l.delivery_id=p_delivery_id
       AND l.delivery_lease_token=p_delivery_lease_token
       AND l.refresh_lease_token=p_refresh_lease_token
       AND l.expected_token_expires_at=p_expected_token_expires_at
       AND l.lease_expires_at>pg_catalog.now()
       AND d.id=p_delivery_id AND d.consumer_key='gmail_integrations'
       AND d.status='processing' AND d.lease_token=p_delivery_lease_token
       AND d.lease_expires_at>pg_catalog.now()
       AND e.id=d.event_id AND e.tenant_id=c.tenant_id
       AND e.event_type='gmail.connection.sync.requested'
       AND e.payload->>'external_connection_id'=c.id::text
    RETURNING c.id INTO v_updated;

    IF v_updated IS NULL THEN RETURN false; END IF;
    DELETE FROM public.google_gmail_refresh_leases
     WHERE external_connection_id=p_external_connection_id
       AND refresh_lease_token=p_refresh_lease_token;
    RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_mark_google_gmail_reauthorization_required(
    p_delivery_id bigint,
    p_delivery_lease_token uuid,
    p_external_connection_id uuid,
    p_refresh_lease_token uuid,
    p_expected_token_expires_at timestamptz,
    p_provider_error text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_updated uuid;
BEGIN
    -- Only Google's definitive invalid_grant response may invalidate credentials.
    IF p_provider_error IS DISTINCT FROM 'invalid_grant' THEN RETURN false; END IF;

    UPDATE public.external_connections c
       SET status='reauthorization_required',
           access_token_ciphertext=NULL,refresh_token_ciphertext=NULL,
           updated_at=pg_catalog.now()
      FROM public.google_gmail_refresh_leases l,
           public.kappa_event_deliveries d,
           public.kappa_domain_events e
     WHERE c.id=p_external_connection_id AND c.status='active'
       AND c.provider='google_gmail' AND c.connection_purpose='gmail_read'
       AND c.token_expires_at=p_expected_token_expires_at
       AND l.external_connection_id=c.id AND l.delivery_id=p_delivery_id
       AND l.delivery_lease_token=p_delivery_lease_token
       AND l.refresh_lease_token=p_refresh_lease_token
       AND l.expected_token_expires_at=p_expected_token_expires_at
       AND l.lease_expires_at>pg_catalog.now()
       AND d.id=p_delivery_id AND d.consumer_key='gmail_integrations'
       AND d.status='processing' AND d.lease_token=p_delivery_lease_token
       AND d.lease_expires_at>pg_catalog.now()
       AND e.id=d.event_id AND e.tenant_id=c.tenant_id
       AND e.event_type='gmail.connection.sync.requested'
       AND e.payload->>'external_connection_id'=c.id::text
    RETURNING c.id INTO v_updated;

    IF v_updated IS NULL THEN RETURN false; END IF;
    DELETE FROM public.google_gmail_refresh_leases
     WHERE external_connection_id=p_external_connection_id
       AND refresh_lease_token=p_refresh_lease_token;
    RETURN true;
END;
$$;

REVOKE ALL ON public.google_gmail_refresh_leases
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor,
         kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_acquire_google_gmail_refresh_lease(bigint,uuid,uuid,uuid)
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_complete_google_gmail_refresh(bigint,uuid,uuid,uuid,timestamptz,bytea,bytea,timestamptz)
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_mark_google_gmail_reauthorization_required(bigint,uuid,uuid,uuid,timestamptz,text)
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_acquire_google_gmail_refresh_lease(bigint,uuid,uuid,uuid)
    TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_complete_google_gmail_refresh(bigint,uuid,uuid,uuid,timestamptz,bytea,bytea,timestamptz)
    TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_google_gmail_reauthorization_required(bigint,uuid,uuid,uuid,timestamptz,text)
    TO kappa_event_gmail_integrations_executor;

GRANT SELECT,INSERT,UPDATE,DELETE ON public.google_gmail_refresh_leases TO kappa_oauth_capability_owner;
GRANT SELECT (id,event_id,consumer_key,status,lease_token,lease_expires_at)
    ON public.kappa_event_deliveries TO kappa_oauth_capability_owner;
GRANT SELECT (id,tenant_id,event_type,payload)
    ON public.kappa_domain_events TO kappa_oauth_capability_owner;
GRANT SELECT (id,tenant_id,provider,connection_purpose,status,granted_scopes,
              refresh_token_ciphertext,token_expires_at)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT UPDATE (access_token_ciphertext,refresh_token_ciphertext,token_expires_at,status,updated_at)
    ON public.external_connections TO kappa_oauth_capability_owner;

DO $$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE 'GRANT kappa_oauth_capability_owner TO '||pg_catalog.quote_ident(CURRENT_USER);
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;
    ALTER TABLE public.google_gmail_refresh_leases OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_acquire_google_gmail_refresh_lease(bigint,uuid,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_complete_google_gmail_refresh(bigint,uuid,uuid,uuid,timestamptz,bytea,bytea,timestamptz)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_mark_google_gmail_reauthorization_required(bigint,uuid,uuid,uuid,timestamptz,text)
        OWNER TO kappa_oauth_capability_owner;
    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM '||pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;

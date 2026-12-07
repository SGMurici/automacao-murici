-- Atomically enqueue a tenant-scoped Gmail sync event when the customer
-- completes the one-time OAuth ticket. The API call consumes the ticket and
-- creates the event + delivery in the same transaction; rollback restores all.
--
-- This is a forward-only capability proposal. It does not enable a worker,
-- provision runtime role memberships, or authorize applying migrations.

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
         WHERE rolname = 'kappa_oauth_capability_owner'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe Gmail OAuth capability owner is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = 'kappa_api_oauth_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe Gmail OAuth API executor is missing';
    END IF;
    IF pg_catalog.to_regclass('public.kappa_domain_events') IS NULL
       OR pg_catalog.to_regclass('public.kappa_event_deliveries') IS NULL THEN
        RAISE EXCEPTION 'KAPPA event bus tables from migration 0016 are required';
    END IF;
END;
$$;

-- The existing OAuth capability owner receives only the columns needed to
-- append and verify one fixed Gmail delivery. The API executor receives none.
GRANT USAGE ON SCHEMA public TO kappa_oauth_capability_owner;
GRANT SELECT (id, tenant_id, event_type, payload, idempotency_key)
    ON public.kappa_domain_events TO kappa_oauth_capability_owner;
GRANT INSERT (tenant_id, event_type, payload, idempotency_key)
    ON public.kappa_domain_events TO kappa_oauth_capability_owner;
GRANT SELECT (event_id, consumer_key)
    ON public.kappa_event_deliveries TO kappa_oauth_capability_owner;
GRANT INSERT (event_id, consumer_key, status, attempts, available_at)
    ON public.kappa_event_deliveries TO kappa_oauth_capability_owner;
GRANT USAGE ON SEQUENCE public.kappa_event_deliveries_id_seq
    TO kappa_oauth_capability_owner;

-- Replace ticket consumption with a single transaction boundary:
--   1. derive user/tenant from the active Bearer session;
--   2. consume only that user's live Gmail-read ticket and active connection;
--   3. append the fixed v1 Gmail sync event and one gmail_integrations delivery.
-- The idempotency key is derived from the one-time ticket hash, not client input.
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
    v_connection_id uuid;
    v_event_id uuid;
    v_existing_event_type text;
    v_existing_payload jsonb;
    v_expected_payload jsonb;
    v_idempotency_key text;
    v_delivery_count integer;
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
       AND c.granted_scopes =
           ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[]
       AND c.refresh_token_ciphertext IS NOT NULL
    RETURNING t.external_connection_id INTO v_connection_id;

    IF v_connection_id IS NULL THEN
        RAISE EXCEPTION 'Gmail OAuth ticket is invalid, expired, consumed or not owned by this session';
    END IF;

    v_expected_payload := pg_catalog.jsonb_build_object(
        'schema_version', 1,
        'external_connection_id', v_connection_id::text
    );
    v_idempotency_key := 'gmail-oauth-complete:' || p_ticket_hash;

    INSERT INTO public.kappa_domain_events
        (tenant_id, event_type, payload, idempotency_key)
    VALUES
        (v_tenant_id, 'gmail.connection.sync.requested',
         v_expected_payload, v_idempotency_key)
    ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
    RETURNING id INTO v_event_id;

    IF v_event_id IS NULL THEN
        SELECT e.id, e.event_type, e.payload
          INTO v_event_id, v_existing_event_type, v_existing_payload
          FROM public.kappa_domain_events AS e
         WHERE e.tenant_id = v_tenant_id
           AND e.idempotency_key = v_idempotency_key;

        IF v_event_id IS NULL
           OR v_existing_event_type IS DISTINCT FROM 'gmail.connection.sync.requested'
           OR v_existing_payload IS DISTINCT FROM v_expected_payload THEN
            RAISE EXCEPTION 'Gmail sync idempotency key conflicts with different event data';
        END IF;

        SELECT pg_catalog.count(*)::integer
          INTO v_delivery_count
          FROM public.kappa_event_deliveries AS d
         WHERE d.event_id = v_event_id
           AND d.consumer_key = 'gmail_integrations';

        IF v_delivery_count <> 1 THEN
            RAISE EXCEPTION 'Gmail sync event has an invalid delivery count';
        END IF;
    ELSE
        INSERT INTO public.kappa_event_deliveries
            (event_id, consumer_key, status, attempts, available_at)
        VALUES
            (v_event_id, 'gmail_integrations', 'pending', 0, pg_catalog.now());
    END IF;

    RETURN QUERY SELECT v_connection_id;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
    FROM PUBLIC, kappa_event_worker_executor, kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
    TO kappa_api_oauth_executor;

-- The SECURITY DEFINER function must run with the least-privilege capability
-- owner, not with the migration login. Remove migration-only privileges before
-- this migration completes so they do not persist between migration steps.
ALTER FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
    OWNER TO kappa_oauth_capability_owner;

DO $kappa$
DECLARE
    is_superuser boolean;
    function_owner text;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;

    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE pg_catalog.format(
            'REVOKE kappa_oauth_capability_owner FROM %I',
            CURRENT_USER
        );
    END IF;

    SELECT pg_catalog.pg_get_userbyid(p.proowner)
      INTO function_owner
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
     WHERE n.nspname='public'
       AND p.proname='kappa_consume_google_gmail_oauth_ticket_for_session'
       AND pg_catalog.pg_get_function_identity_arguments(p.oid)='p_session_token_hash text, p_tenant_id uuid, p_ticket_hash text';

    IF function_owner IS DISTINCT FROM 'kappa_oauth_capability_owner' THEN
        RAISE EXCEPTION 'Gmail OAuth ticket capability has unexpected owner: %', function_owner;
    END IF;

    IF pg_catalog.has_schema_privilege(
        'kappa_oauth_capability_owner','public','CREATE'
    ) THEN
        RAISE EXCEPTION 'Gmail OAuth capability owner retained CREATE on public schema';
    END IF;

    IF NOT pg_catalog.has_function_privilege(
        'kappa_api_oauth_executor',
        'public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Gmail OAuth API executor lost the session-bound ticket capability';
    END IF;
END;
$kappa$;

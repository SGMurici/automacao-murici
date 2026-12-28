-- Purpose-specific, append-only Gmail content-processing consent gate.
-- Default is deny. OAuth connection consent is not content-processing consent.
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

ALTER TABLE public.consent_events
    ADD COLUMN IF NOT EXISTS event_sequence bigint GENERATED ALWAYS AS IDENTITY;
CREATE UNIQUE INDEX IF NOT EXISTS uq_consent_events_event_sequence
    ON public.consent_events(event_sequence);
CREATE INDEX IF NOT EXISTS idx_consent_events_gmail_effective
    ON public.consent_events(user_id,tenant_id,purpose,event_sequence DESC);

GRANT SELECT (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,event_sequence),
      INSERT (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
    ON public.consent_events TO kappa_oauth_capability_owner;
GRANT UPDATE (status,lease_token,lease_expires_at,last_error_code,updated_at)
    ON public.kappa_event_deliveries TO kappa_oauth_capability_owner;
GRANT SELECT (id,event_id,consumer_key,status,lease_token,lease_expires_at)
    ON public.kappa_event_deliveries TO kappa_oauth_capability_owner;
GRANT SELECT (id,user_id,tenant_id,provider,connection_purpose,status,granted_scopes,refresh_token_ciphertext)
    ON public.external_connections TO kappa_oauth_capability_owner;
GRANT SELECT (id,status,deleted_at)
    ON public.app_users TO kappa_oauth_capability_owner;
GRANT SELECT (tenant_id,user_id,status)
    ON public.tenant_memberships TO kappa_oauth_capability_owner;
GRANT DELETE ON public.google_gmail_refresh_leases TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_current_gmail_processing_consent_sequence(
    p_user_id uuid, p_tenant_id uuid
) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog
AS $$
    SELECT CASE
        WHEN latest.decision='granted'
         AND latest.policy_version='gmail-message-processing-v1'
         AND EXISTS (
             SELECT 1 FROM public.app_users u
              WHERE u.id=p_user_id AND u.status='active' AND u.deleted_at IS NULL
         )
         AND EXISTS (
             SELECT 1 FROM public.tenant_memberships m
              WHERE m.user_id=p_user_id AND m.tenant_id=p_tenant_id
                AND m.status='active'
         )
        THEN latest.event_sequence
        ELSE NULL
    END
      FROM (
          SELECT ce.decision,ce.policy_version,ce.event_sequence
            FROM public.consent_events ce
           WHERE ce.user_id=p_user_id
             AND ce.tenant_id=p_tenant_id
             AND ce.purpose='gmail_message_processing'
           ORDER BY ce.event_sequence DESC
           LIMIT 1
      ) AS latest;
$$;

CREATE OR REPLACE FUNCTION public.kappa_read_gmail_processing_consent_for_session(
    p_session_token_hash text, p_tenant_id uuid
) RETURNS TABLE(
    consent_required boolean,
    consent_granted boolean,
    decision text,
    policy_version text,
    event_sequence bigint,
    decided_at timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    SELECT resolved.user_id,resolved.tenant_id
      INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS resolved;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    RETURN QUERY
    SELECT true,
           COALESCE(latest.decision='granted'
                    AND latest.policy_version='gmail-message-processing-v1',false),
           latest.decision::text,latest.policy_version::text,latest.event_sequence,latest.decided_at
      FROM (SELECT 1) seed
      LEFT JOIN LATERAL (
          SELECT ce.decision,ce.policy_version,ce.event_sequence,ce.decided_at
            FROM public.consent_events ce
           WHERE ce.user_id=v_user_id
             AND ce.tenant_id=v_tenant_id
             AND ce.purpose='gmail_message_processing'
           ORDER BY ce.event_sequence DESC
           LIMIT 1
      ) latest ON true;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_record_gmail_processing_consent_for_session(
    p_session_token_hash text, p_tenant_id uuid, p_decision text
) RETURNS TABLE(
    decision text,
    policy_version text,
    event_sequence bigint,
    decided_at timestamptz,
    affected_deliveries integer
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
    v_user_id uuid; v_tenant_id uuid;
    v_sequence bigint; v_decided_at timestamptz;
    v_affected integer := 0;
BEGIN
    IF p_decision IS NULL OR p_decision NOT IN ('granted','denied','revoked') THEN
        RAISE EXCEPTION 'Invalid Gmail processing consent decision';
    END IF;

    SELECT resolved.user_id,resolved.tenant_id
      INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS resolved;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    -- Serialize consent decisions per user. The session resolver above
    -- already requires a live session and active membership. Runtime token
    -- capabilities independently re-check current user/membership state.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(v_user_id::text,0)
    );

    INSERT INTO public.consent_events
        (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
    VALUES
        (pg_catalog.gen_random_uuid(),v_user_id,v_tenant_id,
         'gmail_message_processing','gmail-message-processing-v1',
         p_decision,'gmail_settings',pg_catalog.now(),
         pg_catalog.jsonb_build_object('surface','gmail_settings'))
    RETURNING consent_events.event_sequence,consent_events.decided_at
         INTO v_sequence,v_decided_at;

    IF p_decision='granted' THEN
        WITH inserted_events AS (
            INSERT INTO public.kappa_domain_events
                (tenant_id,event_type,payload,idempotency_key)
            SELECT c.tenant_id,
                   'gmail.connection.sync.requested',
                   pg_catalog.jsonb_build_object(
                       'schema_version',1,
                       'external_connection_id',c.id::text
                   ),
                   'gmail-sync:'||c.id::text||':'||v_sequence::text
              FROM public.external_connections c
             WHERE c.user_id=v_user_id AND c.tenant_id=v_tenant_id
               AND c.provider='google_gmail'
               AND c.connection_purpose='gmail_read'
               AND c.status='active'
               AND c.granted_scopes=ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[]
               AND c.refresh_token_ciphertext IS NOT NULL
            ON CONFLICT (tenant_id,idempotency_key) DO NOTHING
            RETURNING id
        )
        INSERT INTO public.kappa_event_deliveries
            (event_id,consumer_key,status,attempts,available_at)
        SELECT id,'gmail_integrations','pending',0,pg_catalog.now()
          FROM inserted_events;
        GET DIAGNOSTICS v_affected=ROW_COUNT;
    ELSE
        UPDATE public.kappa_event_deliveries d
           SET status='dead_letter',lease_token=NULL,lease_expires_at=NULL,
               last_error_code='consent_revoked',updated_at=pg_catalog.now()
          FROM public.kappa_domain_events e,public.external_connections c
         WHERE d.event_id=e.id AND d.consumer_key='gmail_integrations'
           AND d.status IN ('pending','processing')
           AND e.tenant_id=v_tenant_id
           AND e.event_type='gmail.connection.sync.requested'
           AND e.payload->>'external_connection_id'=c.id::text
           AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
           AND c.provider='google_gmail' AND c.connection_purpose='gmail_read';
        GET DIAGNOSTICS v_affected=ROW_COUNT;

        DELETE FROM public.google_gmail_refresh_leases l
         USING public.external_connections c
         WHERE l.external_connection_id=c.id
           AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
           AND c.provider='google_gmail' AND c.connection_purpose='gmail_read';
    END IF;

    RETURN QUERY SELECT p_decision,'gmail-message-processing-v1',
                        v_sequence,v_decided_at,v_affected;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_gmail_processing_consent_is_granted(
    p_user_id uuid,p_tenant_id uuid
) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog
AS $$
    SELECT public.kappa_current_gmail_processing_consent_sequence(
        p_user_id,p_tenant_id
    ) IS NOT NULL;
$$;

REVOKE ALL ON FUNCTION public.kappa_current_gmail_processing_consent_sequence(uuid,uuid)
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_gmail_processing_consent_is_granted(uuid,uuid)
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_read_gmail_processing_consent_for_session(text,uuid)
    FROM PUBLIC,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_record_gmail_processing_consent_for_session(text,uuid,text)
    FROM PUBLIC,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_processing_consent_for_session(text,uuid)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_record_gmail_processing_consent_for_session(text,uuid,text)
    TO kappa_api_oauth_executor;

ALTER FUNCTION public.kappa_read_google_gmail_tokens_for_delivery(bigint,uuid,uuid)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.kappa_acquire_google_gmail_refresh_lease(bigint,uuid,uuid,uuid)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.kappa_complete_google_gmail_refresh(bigint,uuid,uuid,uuid,timestamptz,bytea,bytea,timestamptz)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.kappa_mark_google_gmail_reauthorization_required(bigint,uuid,uuid,uuid,timestamptz,text)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
    OWNER TO CURRENT_USER;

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
       AND c.token_expires_at IS NOT NULL
       AND public.kappa_current_gmail_processing_consent_sequence(c.user_id,c.tenant_id) IS NOT NULL;
END;
$$;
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
       AND public.kappa_current_gmail_processing_consent_sequence(c.user_id,c.tenant_id) IS NOT NULL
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
       AND public.kappa_current_gmail_processing_consent_sequence(c.user_id,c.tenant_id) IS NOT NULL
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
       AND public.kappa_current_gmail_processing_consent_sequence(c.user_id,c.tenant_id) IS NOT NULL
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
    v_consent_sequence bigint;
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

    -- Serialize OAuth completion with concurrent grant/revocation decisions.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(v_user_id::text,0)
    );
    v_consent_sequence := public.kappa_current_gmail_processing_consent_sequence(
        v_user_id, v_tenant_id
    );
    IF v_consent_sequence IS NULL THEN
        RAISE EXCEPTION 'Explicit Gmail message-processing consent is required';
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
    v_idempotency_key := 'gmail-sync:' || v_connection_id::text || ':' || v_consent_sequence::text;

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

DO $$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE 'GRANT kappa_oauth_capability_owner TO '||pg_catalog.quote_ident(CURRENT_USER);
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;
    ALTER FUNCTION public.kappa_current_gmail_processing_consent_sequence(uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_gmail_processing_consent_is_granted(uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_read_gmail_processing_consent_for_session(text,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_record_gmail_processing_consent_for_session(text,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_read_google_gmail_tokens_for_delivery(bigint,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_acquire_google_gmail_refresh_lease(bigint,uuid,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_complete_google_gmail_refresh(bigint,uuid,uuid,uuid,timestamptz,bytea,bytea,timestamptz)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_mark_google_gmail_reauthorization_required(bigint,uuid,uuid,uuid,timestamptz,text)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_consume_google_gmail_oauth_ticket_for_session(text,uuid,text)
        OWNER TO kappa_oauth_capability_owner;
    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM '||pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;


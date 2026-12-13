-- Generic Android consent-center synchronization for the LinkedIn publisher profile.
-- Client event IDs make retries idempotent; client timestamps preserve ordering
-- when offline batches arrive newest-first across multiple requests.
-- The API receives EXECUTE only; ledger reads/inserts are performed by this
-- SECURITY DEFINER capability under a dedicated NOLOGIN owner.

DO $kappa$
DECLARE
    item text;
    role_row record;
BEGIN
    FOREACH item IN ARRAY ARRAY[
        'kappa_identity_capability_owner',
        'kappa_api_identity_executor',
        'kappa_api_oauth_executor'
    ] LOOP
        SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
               rolreplication,rolbypassrls
          INTO role_row
          FROM pg_catalog.pg_roles
         WHERE rolname=item;

        IF NOT FOUND
           OR role_row.rolcanlogin IS DISTINCT FROM false
           OR role_row.rolinherit IS DISTINCT FROM false
           OR role_row.rolsuper OR role_row.rolcreatedb OR role_row.rolcreaterole
           OR role_row.rolreplication OR role_row.rolbypassrls
        THEN
            RAISE EXCEPTION 'Consent capability role % is missing or unsafe',item;
        END IF;
    END LOOP;
END;
$kappa$;

GRANT USAGE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT CREATE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT SELECT (token_hash,user_id,expires_at,revoked_at)
    ON TABLE public.auth_sessions TO kappa_identity_capability_owner;
GRANT SELECT (id,status,deleted_at)
    ON TABLE public.app_users TO kappa_identity_capability_owner;
GRANT SELECT (tenant_id,user_id,status)
    ON TABLE public.tenant_memberships TO kappa_identity_capability_owner;
GRANT SELECT (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata),
      INSERT (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
    ON TABLE public.consent_events TO kappa_identity_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_sync_consent_events_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_events jsonb
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_user_id uuid;
    v_item jsonb;
    v_event_id uuid;
    v_document_id text;
    v_purpose text;
    v_policy_version text;
    v_decision text;
    v_decided_at_ms bigint;
    v_decided_at timestamptz;
    v_metadata jsonb;
    v_existing record;
    v_inserted integer;
    v_processed integer := 0;
BEGIN
    IF p_session_token_hash IS NULL
       OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL
       OR p_events IS NULL
       OR pg_catalog.jsonb_typeof(p_events) IS DISTINCT FROM 'array'
    THEN
        RAISE EXCEPTION 'Invalid consent synchronization request'
            USING ERRCODE='22023';
    END IF;
    IF pg_catalog.jsonb_array_length(p_events) < 1
       OR pg_catalog.jsonb_array_length(p_events) > 6
    THEN
        RAISE EXCEPTION 'Consent synchronization batch must contain one to six events'
            USING ERRCODE='22023';
    END IF;

    SELECT s.user_id
      INTO v_user_id
      FROM public.auth_sessions AS s
      JOIN public.app_users AS u ON u.id=s.user_id
      JOIN public.tenant_memberships AS m
        ON m.user_id=s.user_id AND m.tenant_id=p_tenant_id
     WHERE s.token_hash=p_session_token_hash::char(64)
       AND s.revoked_at IS NULL
       AND s.expires_at > pg_catalog.now()
       AND u.status='active'
       AND u.deleted_at IS NULL
       AND m.status='active'
     LIMIT 1;

    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required'
            USING ERRCODE='28000';
    END IF;

    FOR v_item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_events)
    LOOP
        IF pg_catalog.jsonb_typeof(v_item) IS DISTINCT FROM 'object'
           OR (v_item - ARRAY['event_id','document_id','version','decision','decided_at']) <> '{}'::jsonb
           OR pg_catalog.jsonb_typeof(v_item->'event_id') IS DISTINCT FROM 'string'
           OR pg_catalog.jsonb_typeof(v_item->'document_id') IS DISTINCT FROM 'string'
           OR pg_catalog.jsonb_typeof(v_item->'version') IS DISTINCT FROM 'string'
           OR pg_catalog.jsonb_typeof(v_item->'decision') IS DISTINCT FROM 'string'
           OR pg_catalog.jsonb_typeof(v_item->'decided_at') IS DISTINCT FROM 'number'
        THEN
            RAISE EXCEPTION 'Consent event has an invalid shape'
                USING ERRCODE='22023';
        END IF;

        BEGIN
            v_event_id := (v_item->>'event_id')::uuid;
            v_document_id := v_item->>'document_id';
            v_policy_version := v_item->>'version';
            v_decision := v_item->>'decision';
            v_decided_at_ms := (v_item->>'decided_at')::bigint;
        EXCEPTION WHEN OTHERS THEN
            RAISE EXCEPTION 'Consent event fields are invalid'
                USING ERRCODE='22023';
        END;

        IF v_event_id IS NULL
           OR v_document_id IS NULL
           OR v_policy_version IS NULL
           OR v_decision IS NULL
           OR v_document_id NOT IN (
                'core-terms','privacy-notice','academic-documents',
                'gmail-read','gmail-send','microsoft-mail-read',
                'linkedin-publish','linkedin-analytics','third-party-sharing'
           )
           OR v_policy_version !~ '^[0-9]{1,3}\.[0-9]{1,3}$'
           OR v_decision NOT IN ('granted','denied','revoked','acknowledged')
           OR v_decided_at_ms IS NULL
           OR v_decided_at_ms < 946684800000
        THEN
            RAISE EXCEPTION 'Consent event values are invalid'
                USING ERRCODE='22023';
        END IF;

        IF (v_document_id='privacy-notice' AND v_decision NOT IN ('acknowledged','denied'))
           OR (v_document_id<>'privacy-notice' AND v_decision='acknowledged')
        THEN
            RAISE EXCEPTION 'Consent decision does not match document type'
                USING ERRCODE='22023';
        END IF;

        IF (v_document_id='gmail-read' AND v_policy_version<>'1.1')
           OR (v_document_id<>'gmail-read' AND v_policy_version<>'1.0')
        THEN
            RAISE EXCEPTION 'Consent document version is not current'
                USING ERRCODE='22023';
        END IF;

        v_decided_at := pg_catalog.to_timestamp(v_decided_at_ms::numeric / 1000);
        IF v_decided_at > pg_catalog.now() + interval '30 seconds' THEN
            RAISE EXCEPTION 'Consent event timestamp is in the future'
                USING ERRCODE='22023';
        END IF;

        v_purpose := CASE v_document_id
            WHEN 'core-terms' THEN 'terms_of_service'
            WHEN 'privacy-notice' THEN 'privacy_notice'
            ELSE v_document_id
        END;
        v_metadata := pg_catalog.jsonb_build_object(
            'client_event_id',v_event_id::text,
            'document_id',v_document_id,
            'client_decided_at_ms',v_decided_at_ms
        );

        INSERT INTO public.consent_events
            (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
        VALUES
            (v_event_id,v_user_id,p_tenant_id,v_purpose,v_policy_version,
             v_decision,'android_consent_center',v_decided_at,v_metadata)
        ON CONFLICT (id) DO NOTHING;

        GET DIAGNOSTICS v_inserted = ROW_COUNT;
        IF v_inserted=0 THEN
            SELECT user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata
              INTO v_existing
              FROM public.consent_events
             WHERE id=v_event_id;

            IF NOT FOUND
               OR v_existing.user_id IS DISTINCT FROM v_user_id
               OR v_existing.tenant_id IS DISTINCT FROM p_tenant_id
               OR v_existing.purpose IS DISTINCT FROM v_purpose
               OR v_existing.policy_version IS DISTINCT FROM v_policy_version
               OR v_existing.decision IS DISTINCT FROM v_decision
               OR v_existing.source IS DISTINCT FROM 'android_consent_center'
               OR v_existing.decided_at IS DISTINCT FROM v_decided_at
               OR v_existing.metadata IS DISTINCT FROM v_metadata
            THEN
                RAISE EXCEPTION 'Consent event ID conflicts with a different decision'
                    USING ERRCODE='22023';
            END IF;
        END IF;

        v_processed := v_processed + 1;
    END LOOP;

    RETURN v_processed;
END;
$function$;

CREATE OR REPLACE FUNCTION public.kappa_linkedin_publish_consent_is_granted_for_session(
    p_session_token_hash text,
    p_tenant_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_user_id uuid;
    v_decision text;
    v_version text;
BEGIN
    IF p_session_token_hash IS NULL
       OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL
    THEN
        RETURN false;
    END IF;

    SELECT s.user_id
      INTO v_user_id
      FROM public.auth_sessions AS s
      JOIN public.app_users AS u ON u.id=s.user_id
      JOIN public.tenant_memberships AS m
        ON m.user_id=s.user_id AND m.tenant_id=p_tenant_id
     WHERE s.token_hash=p_session_token_hash::char(64)
       AND s.revoked_at IS NULL
       AND s.expires_at > pg_catalog.now()
       AND u.status='active'
       AND u.deleted_at IS NULL
       AND m.status='active'
     LIMIT 1;

    IF v_user_id IS NULL THEN
        RETURN false;
    END IF;

    SELECT decision,policy_version
      INTO v_decision,v_version
      FROM public.consent_events
     WHERE user_id=v_user_id
       AND tenant_id=p_tenant_id
       AND purpose='linkedin-publish'
     ORDER BY decided_at DESC,id DESC
     LIMIT 1;

    RETURN COALESCE(v_decision='granted' AND v_version='1.0',false);
END;
$function$;

ALTER FUNCTION public.kappa_sync_consent_events_for_session(text,uuid,jsonb)
    OWNER TO kappa_identity_capability_owner;
ALTER FUNCTION public.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid)
    OWNER TO kappa_identity_capability_owner;
REVOKE CREATE ON SCHEMA public FROM kappa_identity_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_sync_consent_events_for_session(text,uuid,jsonb)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_sync_consent_events_for_session(text,uuid,jsonb)
    TO kappa_api_identity_executor,kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid)
    TO kappa_api_identity_executor,kappa_api_oauth_executor;

DO $kappa$
DECLARE
    v_function regprocedure;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'public.kappa_sync_consent_events_for_session(text,uuid,jsonb)'::regprocedure,
        'public.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid)'::regprocedure
    ] LOOP
        IF NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc p
             WHERE p.oid=v_function
               AND p.proowner=(SELECT oid FROM pg_catalog.pg_roles
                                WHERE rolname='kappa_identity_capability_owner')
               AND 'search_path=pg_catalog'=ANY(COALESCE(p.proconfig,ARRAY[]::text[]))
        ) THEN
            RAISE EXCEPTION 'Consent capability has unsafe owner or search_path: %',v_function;
        END IF;

        IF EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc p
              CROSS JOIN LATERAL pg_catalog.aclexplode(
                  COALESCE(p.proacl,pg_catalog.acldefault('f'::pg_catalog."char",p.proowner))
              ) acl
             WHERE p.oid=v_function
               AND acl.grantee=0
               AND acl.privilege_type='EXECUTE'
        ) THEN
            RAISE EXCEPTION 'Consent capability is executable by PUBLIC: %',v_function;
        END IF;
    END LOOP;
END;
$kappa$;

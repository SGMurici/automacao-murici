-- Additive consent sync routine used by POST /api/v1/consents/sync.
-- Event IDs are client-generated UUIDs and provide idempotency across retries.
CREATE OR REPLACE FUNCTION kappa_app.kappa_sync_consent_events_for_session(
    p_session_hash text,
    p_tenant uuid,
    p_events jsonb
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog'
AS $function$
DECLARE
    v_user uuid;
    v_tenant uuid;
    v_event jsonb;
    v_event_id uuid;
    v_document_id text;
    v_version text;
    v_decision text;
    v_decided_at_ms bigint;
    v_processed integer := 0;
    v_rows integer := 0;
BEGIN
    IF p_events IS NULL OR jsonb_typeof(p_events) <> 'array' THEN
        RAISE EXCEPTION 'Invalid consent event batch' USING ERRCODE = '22023';
    END IF;
    IF jsonb_array_length(p_events) < 1 OR jsonb_array_length(p_events) > 6 THEN
        RAISE EXCEPTION 'Invalid consent event batch' USING ERRCODE = '22023';
    END IF;

    SELECT c.user_id, c.tenant_id INTO v_user, v_tenant
      FROM kappa_app.kappa_resolve_session_tenant_context(p_session_hash, p_tenant, false) AS c
      LIMIT 1;
    IF v_user IS NULL OR v_tenant IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required' USING ERRCODE = '28000';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_user::text, 0));

    FOR v_event IN SELECT value FROM jsonb_array_elements(p_events)
    LOOP
        IF jsonb_typeof(v_event) <> 'object'
           OR NOT (v_event ?& ARRAY['event_id','document_id','version','decision','decided_at'])
           OR (SELECT count(*) FROM jsonb_object_keys(v_event)) <> 5 THEN
            RAISE EXCEPTION 'Invalid consent event shape' USING ERRCODE = '22023';
        END IF;

        BEGIN
            v_event_id := (v_event->>'event_id')::uuid;
            v_document_id := v_event->>'document_id';
            v_version := v_event->>'version';
            v_decision := v_event->>'decision';
            v_decided_at_ms := (v_event->>'decided_at')::bigint;
        EXCEPTION WHEN OTHERS THEN
            RAISE EXCEPTION 'Invalid consent event fields' USING ERRCODE = '22023';
        END;

        IF v_event_id IS NULL
           OR v_document_id IS NULL OR length(v_document_id) NOT BETWEEN 1 AND 100
           OR v_version IS NULL OR length(v_version) NOT BETWEEN 1 AND 120
           OR v_decision IS NULL OR v_decision NOT IN ('granted','denied','revoked','acknowledged')
           OR v_document_id NOT IN ('core-terms','privacy-notice','academic-documents','document-ocr','gmail-read','microsoft-mail-read','linkedin-publish','linkedin-analytics','career-data-sync','third-party-sharing')
           OR v_decided_at_ms IS NULL OR v_decided_at_ms < 0
           OR v_decided_at_ms > 4102444800000 THEN
            RAISE EXCEPTION 'Invalid consent event values' USING ERRCODE = '22023';
        END IF;

        INSERT INTO kappa_app.consent_events(
            id, user_id, tenant_id, purpose, policy_version, decision,
            source, decided_at, metadata, event_sequence
        ) OVERRIDING SYSTEM VALUE
        VALUES(
            v_event_id, v_user, v_tenant, v_document_id, v_version, v_decision,
            'android_consent_sync',
            pg_catalog.to_timestamp(v_decided_at_ms::double precision / 1000.0),
            pg_catalog.jsonb_build_object('event_id', v_event_id::text),
            v_decided_at_ms
        )
        ON CONFLICT (id) DO NOTHING;

        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_processed := v_processed + v_rows;
    END LOOP;

    RETURN v_processed;
END;
$function$;

GRANT EXECUTE ON FUNCTION kappa_app.kappa_sync_consent_events_for_session(text, uuid, jsonb) TO kappa_runtime;

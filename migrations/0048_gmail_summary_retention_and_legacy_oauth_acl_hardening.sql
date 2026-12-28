-- Corrective security migration: enforce the approved aggregate retention and close legacy GUC-based OAuth capabilities.
-- The original 0047 store capability had an INSERT target/value arity defect; this
-- forward-only replacement adds expires_at to the target column list.
-- Legacy functions that accepted caller-controlled user/tenant identity are
-- superseded by session-bound capabilities from migrations 0038–0046.

DO $kappa$
DECLARE
    is_superuser boolean;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_oauth_capability_owner'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit
           AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'OAuth capability owner missing or unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_api_oauth_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit
           AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'OAuth API executor missing or unsafe';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members m
          JOIN pg_catalog.pg_roles member_r ON member_r.oid=m.member
          JOIN pg_catalog.pg_roles grantor_r ON grantor_r.oid=m.grantor
         WHERE m.roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='kappa_api_oauth_executor')
           AND NOT (member_r.rolname='neondb_owner' AND grantor_r.rolname='cloud_admin'
                    AND m.admin_option AND NOT m.inherit_option AND NOT m.set_option)
    ) THEN
        RAISE EXCEPTION 'OAuth API executor has unexpected runtime members';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members m
          JOIN pg_catalog.pg_roles member_r ON member_r.oid=m.member
          JOIN pg_catalog.pg_roles grantor_r ON grantor_r.oid=m.grantor
         WHERE m.roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='kappa_oauth_capability_owner')
           AND NOT (member_r.rolname='neondb_owner' AND grantor_r.rolname='cloud_admin'
                    AND m.admin_option AND NOT m.inherit_option AND NOT m.set_option)
    ) THEN
        RAISE EXCEPTION 'OAuth capability owner has unexpected memberships';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
         WHERE member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='kappa_oauth_capability_owner')
    ) THEN
        RAISE EXCEPTION 'OAuth capability owner must not inherit another role';
    END IF;

    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format(
            'GRANT kappa_oauth_capability_owner TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',
            CURRENT_USER
        );
        EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
    END IF;
END;
$kappa$;

-- CREATE OR REPLACE requires ownership of the existing function. Transfer it
-- only to the migration principal inside this transaction, then restore owner.
ALTER FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)
    OWNER TO CURRENT_USER;

CREATE OR REPLACE FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(
    p_delivery_id bigint,
    p_lease_token uuid,
    p_external_connection_id uuid,
    p_messages_scanned integer,
    p_summary jsonb
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_event_id uuid;
    v_key text;
    v_value jsonb;
    v_priority_total integer;
    v_rows integer;
BEGIN
    IF p_delivery_id IS NULL OR p_delivery_id<1 OR p_lease_token IS NULL
       OR p_external_connection_id IS NULL
       OR p_messages_scanned IS NULL OR p_messages_scanned NOT BETWEEN 0 AND 20
       OR p_summary IS NULL OR pg_catalog.jsonb_typeof(p_summary)<>'object'
       OR COALESCE((SELECT pg_catalog.count(*) FROM pg_catalog.jsonb_object_keys(p_summary)),0)<>4
       OR NOT (p_summary ?& ARRAY['total','categories','priorities','unclassified_signals'])
       OR pg_catalog.jsonb_typeof(p_summary->'categories')<>'object'
       OR pg_catalog.jsonb_typeof(p_summary->'priorities')<>'object'
       OR pg_catalog.jsonb_typeof(p_summary->'unclassified_signals')<>'object'
       OR COALESCE(p_summary->>'total','') !~ '^[0-9]{1,2}$'
       OR (p_summary->>'total')::integer<>p_messages_scanned
    THEN
        RETURN false;
    END IF;

    FOR v_key,v_value IN SELECT key,value FROM pg_catalog.jsonb_each(p_summary->'categories')
    LOOP
        IF v_key NOT IN (
            'entrevista','teste_seletivo','proxima_etapa','rejeicao','oferta',
            'documentos','contato_recrutador','seguranca_conta','alerta_operacional',
            'recuperacao_acesso','cadastro_validacao','notificacao_servico',
            'marketing_newsletter','alerta_vaga','nao_classificado'
        ) OR pg_catalog.jsonb_typeof(v_value)<>'number'
          OR v_value::text !~ '^[0-9]{1,2}$'
          OR (v_value::text)::integer>20
        THEN RETURN false; END IF;
    END LOOP;

    FOR v_key,v_value IN SELECT key,value FROM pg_catalog.jsonb_each(p_summary->'priorities')
    LOOP
        IF v_key NOT IN ('alta','media','normal')
          OR pg_catalog.jsonb_typeof(v_value)<>'number'
          OR v_value::text !~ '^[0-9]{1,2}$'
          OR (v_value::text)::integer>20
        THEN RETURN false; END IF;
    END LOOP;

    FOR v_key,v_value IN SELECT key,value FROM pg_catalog.jsonb_each(p_summary->'unclassified_signals')
    LOOP
        IF v_key NOT IN ('cadastro_validacao','recuperacao_acesso','marketing_newsletter','notificacao_servico')
          OR pg_catalog.jsonb_typeof(v_value)<>'number'
          OR v_value::text !~ '^[0-9]{1,2}$'
          OR (v_value::text)::integer>20
        THEN RETURN false; END IF;
    END LOOP;

    SELECT COALESCE(sum((value::text)::integer),0)
      INTO v_priority_total
      FROM pg_catalog.jsonb_each(p_summary->'priorities');
    IF v_priority_total<>p_messages_scanned THEN
        RETURN false;
    END IF;

    SELECT e.id,c.user_id,c.tenant_id
      INTO v_event_id,v_user_id,v_tenant_id
      FROM public.kappa_event_deliveries d
      JOIN public.kappa_domain_events e ON e.id=d.event_id
      JOIN public.external_connections c
        ON c.id=p_external_connection_id AND c.tenant_id=e.tenant_id
     WHERE d.id=p_delivery_id
       AND d.consumer_key='gmail_integrations'
       AND d.status='processing'
       AND d.lease_token=p_lease_token
       AND d.lease_expires_at>pg_catalog.now()
       AND e.event_type='gmail.connection.sync.requested'
       AND e.payload=pg_catalog.jsonb_build_object(
           'schema_version',1,'external_connection_id',p_external_connection_id::text
       )
       AND c.provider='google_gmail'
       AND c.connection_purpose='gmail_read'
       AND c.status='active'
       AND c.granted_scopes=ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[]
       AND c.refresh_token_ciphertext IS NOT NULL
       AND public.kappa_current_gmail_processing_consent_sequence(c.user_id,c.tenant_id) IS NOT NULL
     FOR UPDATE OF d;

    IF v_event_id IS NULL OR v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN false;
    END IF;

    INSERT INTO public.gmail_sync_summaries
        (external_connection_id,tenant_id,user_id,last_event_id,
         messages_scanned,summary,synced_at,expires_at,updated_at)
    VALUES
        (p_external_connection_id,v_tenant_id,v_user_id,v_event_id,
         p_messages_scanned,p_summary,pg_catalog.now(),
         pg_catalog.now()+interval '90 days',pg_catalog.now())
    ON CONFLICT (external_connection_id) DO UPDATE SET
        tenant_id=EXCLUDED.tenant_id,
        user_id=EXCLUDED.user_id,
        last_event_id=EXCLUDED.last_event_id,
        messages_scanned=EXCLUDED.messages_scanned,
        summary=EXCLUDED.summary,
        synced_at=EXCLUDED.synced_at,
        expires_at=EXCLUDED.expires_at,
        updated_at=EXCLUDED.updated_at
    WHERE public.gmail_sync_summaries.tenant_id=EXCLUDED.tenant_id
      AND public.gmail_sync_summaries.user_id=EXCLUDED.user_id;

    GET DIAGNOSTICS v_rows=ROW_COUNT;
    RETURN v_rows=1;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)
    TO kappa_event_gmail_integrations_executor;

DO $kappa$
DECLARE
    signature text;
    target_function regprocedure;
    legacy_signatures text[] := ARRAY[
        'public.kappa_create_google_oauth_state(text,uuid,uuid,text,bytea,integer)',
        'public.kappa_consume_google_oauth_ticket(text,uuid,uuid)',
        'public.kappa_consume_google_oauth_state(text)',
        'public.kappa_oauth_connection_context_valid(uuid,uuid)',
        'public.kappa_upsert_google_gmail_connection(uuid,uuid,uuid,text,text,text[],bytea,bytea,timestamptz)',
        'public.kappa_upsert_microsoft_connection(uuid,uuid,uuid,text,text,text[],bytea,bytea,timestamptz)',
        'public.kappa_upsert_linkedin_connection(uuid,uuid,uuid,text,text,text[],bytea,timestamptz)',
        'public.kappa_read_external_connection_status(uuid,uuid,text)',
        'public.kappa_read_google_gmail_token(uuid,uuid,uuid)',
        'public.kappa_read_microsoft_token(uuid,uuid,uuid)',
        'public.kappa_refresh_google_gmail_token(uuid,uuid,uuid,bytea,bytea,bytea,timestamptz)',
        'public.kappa_refresh_microsoft_token(uuid,uuid,uuid,bytea,bytea,bytea,timestamptz)',
        'public.kappa_mark_google_gmail_reauthorization_required(uuid,uuid,uuid,bytea)',
        'public.kappa_mark_microsoft_reauthorization_required(uuid,uuid,uuid)',
        'public.kappa_begin_google_gmail_revocation(uuid,uuid)',
        'public.kappa_finish_google_gmail_revocation(uuid,uuid,uuid)',
        'public.kappa_revoke_microsoft_connections(uuid,uuid)',
        'public.kappa_revoke_linkedin_connection(uuid,uuid,uuid)'
    ];
BEGIN
    FOREACH signature IN ARRAY legacy_signatures LOOP
        target_function := pg_catalog.to_regprocedure(signature);
        IF target_function IS NOT NULL THEN
            EXECUTE pg_catalog.format(
                'REVOKE ALL ON FUNCTION %s FROM PUBLIC,kappa_api_oauth_executor',
                target_function
            );
        END IF;
    END LOOP;
END;
$kappa$;

ALTER FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)
    OWNER TO kappa_oauth_capability_owner;

DO $kappa$
DECLARE
    is_superuser boolean;
    signature text;
    target_function regprocedure;
    legacy_signatures text[] := ARRAY[
        'public.kappa_create_google_oauth_state(text,uuid,uuid,text,bytea,integer)',
        'public.kappa_consume_google_oauth_ticket(text,uuid,uuid)',
        'public.kappa_consume_google_oauth_state(text)',
        'public.kappa_oauth_connection_context_valid(uuid,uuid)',
        'public.kappa_upsert_google_gmail_connection(uuid,uuid,uuid,text,text,text[],bytea,bytea,timestamptz)',
        'public.kappa_upsert_microsoft_connection(uuid,uuid,uuid,text,text,text[],bytea,bytea,timestamptz)',
        'public.kappa_upsert_linkedin_connection(uuid,uuid,uuid,text,text,text[],bytea,timestamptz)',
        'public.kappa_read_external_connection_status(uuid,uuid,text)',
        'public.kappa_read_google_gmail_token(uuid,uuid,uuid)',
        'public.kappa_read_microsoft_token(uuid,uuid,uuid)',
        'public.kappa_refresh_google_gmail_token(uuid,uuid,uuid,bytea,bytea,bytea,timestamptz)',
        'public.kappa_refresh_microsoft_token(uuid,uuid,uuid,bytea,bytea,bytea,timestamptz)',
        'public.kappa_mark_google_gmail_reauthorization_required(uuid,uuid,uuid,bytea)',
        'public.kappa_mark_microsoft_reauthorization_required(uuid,uuid,uuid)',
        'public.kappa_begin_google_gmail_revocation(uuid,uuid)',
        'public.kappa_finish_google_gmail_revocation(uuid,uuid,uuid)',
        'public.kappa_revoke_microsoft_connections(uuid,uuid)',
        'public.kappa_revoke_linkedin_connection(uuid,uuid,uuid)'
    ];
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
    END IF;

    FOREACH signature IN ARRAY legacy_signatures LOOP
        target_function := pg_catalog.to_regprocedure(signature);
        IF target_function IS NOT NULL
           AND pg_catalog.has_function_privilege(
               'kappa_api_oauth_executor',target_function,'EXECUTE'
           ) THEN
            RAISE EXCEPTION 'Legacy caller-GUC capability remains executable by API executor: %',signature;
        END IF;
    END LOOP;

    IF NOT pg_catalog.has_function_privilege(
        'kappa_api_oauth_executor',
        'public.kappa_create_google_gmail_oauth_state_for_session(text,uuid,text,bytea,integer)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Session-bound OAuth state capability was unexpectedly revoked';
    END IF;
    IF NOT pg_catalog.has_function_privilege(
        'kappa_event_gmail_integrations_executor',
        'public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Gmail worker summary capability was not retained';
    END IF;
END;
$kappa$;

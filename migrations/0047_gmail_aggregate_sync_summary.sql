-- Tenant-scoped aggregate-only Gmail triage storage.
-- The worker cannot read or write this table directly; it receives one
-- delivery-bound store capability. Message bodies and identifiers are never persisted.

DO $$
DECLARE
    owner_role text := 'kappa_oauth_capability_owner';
    executor_role text := 'kappa_event_gmail_integrations_executor';
    is_superuser boolean;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname=executor_role AND NOT rolsuper AND NOT rolcanlogin
           AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe NOLOGIN Gmail executor is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname=owner_role AND NOT rolsuper AND NOT rolcanlogin
           AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe NOLOGIN OAuth capability owner is missing';
    END IF;

    -- Permit only Neon's non-inheriting administrative reverse membership.
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members m
        JOIN pg_catalog.pg_roles member_r ON member_r.oid=m.member
        JOIN pg_catalog.pg_roles grantor_r ON grantor_r.oid=m.grantor
        WHERE m.roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=executor_role)
          AND NOT (member_r.rolname='neondb_owner' AND grantor_r.rolname='cloud_admin'
                   AND m.admin_option AND NOT m.inherit_option AND NOT m.set_option)
    ) THEN
        RAISE EXCEPTION 'Gmail executor has an unexpected runtime membership';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members m
        JOIN pg_catalog.pg_roles member_r ON member_r.oid=m.member
        JOIN pg_catalog.pg_roles grantor_r ON grantor_r.oid=m.grantor
        WHERE m.member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=executor_role)
    ) THEN
        RAISE EXCEPTION 'Gmail executor must not be a member of another role';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members m
        JOIN pg_catalog.pg_roles member_r ON member_r.oid=m.member
        JOIN pg_catalog.pg_roles grantor_r ON grantor_r.oid=m.grantor
        WHERE m.roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=owner_role)
          AND NOT (member_r.rolname='neondb_owner' AND grantor_r.rolname='cloud_admin'
                   AND m.admin_option AND NOT m.inherit_option AND NOT m.set_option)
    ) THEN
        RAISE EXCEPTION 'OAuth capability owner has an unexpected membership';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members m
        WHERE m.member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=owner_role)
    ) THEN
        RAISE EXCEPTION 'OAuth capability owner must not inherit other roles';
    END IF;

    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format(
            'GRANT %I TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',
            owner_role, CURRENT_USER
        );
        EXECUTE pg_catalog.format('GRANT CREATE ON SCHEMA public TO %I',owner_role);
    END IF;
END;
$$;

CREATE TABLE public.gmail_sync_summaries (
    external_connection_id uuid PRIMARY KEY
        REFERENCES public.external_connections(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    last_event_id uuid NOT NULL
        REFERENCES public.kappa_domain_events(id) ON DELETE RESTRICT,
    messages_scanned integer NOT NULL CHECK (messages_scanned BETWEEN 0 AND 20),
    summary jsonb NOT NULL CHECK (pg_catalog.jsonb_typeof(summary)='object'),
    synced_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX idx_gmail_sync_summaries_expiry
    ON public.gmail_sync_summaries (expires_at);

ALTER TABLE public.gmail_sync_summaries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.gmail_sync_summaries FORCE ROW LEVEL SECURITY;
CREATE POLICY gmail_sync_summaries_capability_owner
    ON public.gmail_sync_summaries
    TO kappa_oauth_capability_owner
    USING (true)
    WITH CHECK (true);

GRANT SELECT,INSERT,UPDATE ON public.gmail_sync_summaries
    TO kappa_oauth_capability_owner;

GRANT DELETE ON public.gmail_sync_summaries TO kappa_oauth_capability_owner;
GRANT SELECT (id) ON public.tenants TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_purge_gmail_summary_on_consent_event()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
BEGIN
    IF NEW.purpose='gmail_message_processing'
       AND NEW.decision IN ('denied','revoked') THEN
        DELETE FROM public.gmail_sync_summaries
         WHERE user_id=NEW.user_id AND tenant_id=NEW.tenant_id;
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER trg_purge_gmail_summary_on_consent_event
AFTER INSERT ON public.consent_events
FOR EACH ROW EXECUTE FUNCTION public.kappa_purge_gmail_summary_on_consent_event();

CREATE OR REPLACE FUNCTION public.kappa_purge_gmail_summary_on_connection_inactive()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status AND NEW.status<>'active' THEN
        UPDATE public.kappa_event_deliveries d
           SET status='dead_letter',lease_token=NULL,lease_expires_at=NULL,
               last_error_code='connection_inactive',updated_at=pg_catalog.now()
          FROM public.kappa_domain_events e
         WHERE d.event_id=e.id AND d.consumer_key='gmail_integrations'
           AND d.status IN ('pending','processing')
           AND e.tenant_id=NEW.tenant_id
           AND e.event_type='gmail.connection.sync.requested'
           AND e.payload->>'external_connection_id'=NEW.id::text;
        DELETE FROM public.google_gmail_refresh_leases
         WHERE external_connection_id=NEW.id;
        DELETE FROM public.gmail_sync_summaries
         WHERE external_connection_id=NEW.id;
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER trg_purge_gmail_summary_on_connection_inactive
AFTER UPDATE OF status ON public.external_connections
FOR EACH ROW EXECUTE FUNCTION public.kappa_purge_gmail_summary_on_connection_inactive();

CREATE OR REPLACE FUNCTION public.kappa_revoke_gmail_processing_on_membership_inactive()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
    v_user_id:=OLD.user_id;
    v_tenant_id:=OLD.tenant_id;
    IF OLD.status='active'
       AND (TG_OP='DELETE' OR NEW.status IS DISTINCT FROM 'active')
       AND EXISTS (SELECT 1 FROM public.app_users u WHERE u.id=v_user_id)
       AND EXISTS (SELECT 1 FROM public.tenants t WHERE t.id=v_tenant_id) THEN
        INSERT INTO public.consent_events
            (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
        VALUES
            (pg_catalog.gen_random_uuid(),v_user_id,v_tenant_id,
             'gmail_message_processing','gmail-message-processing-v1',
             'revoked','membership_revocation',pg_catalog.now(),
             pg_catalog.jsonb_build_object('surface','tenant_membership'));
        UPDATE public.kappa_event_deliveries d
           SET status='dead_letter',lease_token=NULL,lease_expires_at=NULL,
               last_error_code='membership_revoked',updated_at=pg_catalog.now()
          FROM public.kappa_domain_events e,public.external_connections c
         WHERE d.event_id=e.id AND d.consumer_key='gmail_integrations'
           AND d.status IN ('pending','processing')
           AND e.tenant_id=v_tenant_id
           AND e.event_type='gmail.connection.sync.requested'
           AND e.payload->>'external_connection_id'=c.id::text
           AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
           AND c.provider='google_gmail' AND c.connection_purpose='gmail_read';
        DELETE FROM public.google_gmail_refresh_leases l
         USING public.external_connections c
         WHERE l.external_connection_id=c.id
           AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
           AND c.provider='google_gmail' AND c.connection_purpose='gmail_read';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER trg_revoke_gmail_processing_on_membership_inactive
AFTER UPDATE OF status OR DELETE ON public.tenant_memberships
FOR EACH ROW EXECUTE FUNCTION public.kappa_revoke_gmail_processing_on_membership_inactive();

CREATE OR REPLACE FUNCTION public.kappa_purge_gmail_summary_on_user_inactive()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
DECLARE v_tenant_id uuid;
BEGIN
    IF (OLD.status='active' AND NEW.status IS DISTINCT FROM 'active')
       OR (OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL) THEN
        FOR v_tenant_id IN
            SELECT m.tenant_id
              FROM public.tenant_memberships m
             WHERE m.user_id=NEW.id AND m.status='active'
        LOOP
            INSERT INTO public.consent_events
                (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
            VALUES
                (pg_catalog.gen_random_uuid(),NEW.id,v_tenant_id,
                 'gmail_message_processing','gmail-message-processing-v1',
                 'revoked','account_inactive',pg_catalog.now(),
                 pg_catalog.jsonb_build_object('surface','account_status'));
            UPDATE public.kappa_event_deliveries d
               SET status='dead_letter',lease_token=NULL,lease_expires_at=NULL,
                   last_error_code='account_inactive',updated_at=pg_catalog.now()
              FROM public.kappa_domain_events e,public.external_connections c
             WHERE d.event_id=e.id AND d.consumer_key='gmail_integrations'
               AND d.status IN ('pending','processing')
               AND e.tenant_id=v_tenant_id
               AND e.event_type='gmail.connection.sync.requested'
               AND e.payload->>'external_connection_id'=c.id::text
               AND c.user_id=NEW.id AND c.tenant_id=v_tenant_id
               AND c.provider='google_gmail' AND c.connection_purpose='gmail_read';
            DELETE FROM public.google_gmail_refresh_leases l
             USING public.external_connections c
             WHERE l.external_connection_id=c.id
               AND c.user_id=NEW.id AND c.tenant_id=v_tenant_id
               AND c.provider='google_gmail' AND c.connection_purpose='gmail_read';
        END LOOP;
        DELETE FROM public.gmail_sync_summaries WHERE user_id=NEW.id;
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER trg_purge_gmail_summary_on_user_inactive
AFTER UPDATE OF status,deleted_at ON public.app_users
FOR EACH ROW EXECUTE FUNCTION public.kappa_purge_gmail_summary_on_user_inactive();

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
         messages_scanned,summary,synced_at,updated_at)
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

CREATE OR REPLACE FUNCTION public.kappa_read_gmail_sync_summary_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_external_connection_id uuid
) RETURNS TABLE(
    external_connection_id uuid,
    messages_scanned integer,
    summary jsonb,
    synced_at timestamptz,
    expires_at timestamptz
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
    IF v_user_id IS NULL OR v_tenant_id IS NULL
       OR public.kappa_current_gmail_processing_consent_sequence(v_user_id,v_tenant_id) IS NULL
    THEN
        RAISE EXCEPTION 'Active session and current Gmail processing consent required';
    END IF;

    RETURN QUERY
    SELECT s.external_connection_id,s.messages_scanned,s.summary,s.synced_at,s.expires_at
      FROM public.gmail_sync_summaries s
      JOIN public.external_connections c
        ON c.id=s.external_connection_id AND c.user_id=s.user_id
       AND c.tenant_id=s.tenant_id
     WHERE s.external_connection_id=p_external_connection_id
       AND s.user_id=v_user_id AND s.tenant_id=v_tenant_id
       AND s.expires_at>pg_catalog.now()
       AND c.status='active' AND c.provider='google_gmail'
       AND c.connection_purpose='gmail_read';
END;
$$;


CREATE OR REPLACE FUNCTION public.kappa_purge_expired_gmail_sync_summaries()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_deleted integer;
BEGIN
    DELETE FROM public.gmail_sync_summaries
     WHERE expires_at<=pg_catalog.now();
    GET DIAGNOSTICS v_deleted=ROW_COUNT;
    RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_delete_gmail_sync_summary_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_external_connection_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_deleted integer;
BEGIN
    IF p_external_connection_id IS NULL THEN
        RETURN false;
    END IF;
    SELECT resolved.user_id,resolved.tenant_id
      INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS resolved;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required';
    END IF;

    DELETE FROM public.gmail_sync_summaries s
     USING public.external_connections c
     WHERE s.external_connection_id=p_external_connection_id
       AND s.external_connection_id=c.id
       AND s.user_id=v_user_id AND s.tenant_id=v_tenant_id
       AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
       AND c.provider='google_gmail' AND c.connection_purpose='gmail_read';
    GET DIAGNOSTICS v_deleted=ROW_COUNT;
    RETURN v_deleted=1;
END;
$$;

REVOKE ALL ON FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)
    FROM PUBLIC,kappa_event_worker_executor,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_read_gmail_sync_summary_for_session(text,uuid,uuid)
    FROM PUBLIC,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_purge_gmail_summary_on_consent_event()
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_purge_gmail_summary_on_connection_inactive()
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_revoke_gmail_processing_on_membership_inactive()
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_purge_gmail_summary_on_user_inactive()
    FROM PUBLIC,kappa_api_oauth_executor,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;

REVOKE ALL ON FUNCTION public.kappa_purge_expired_gmail_sync_summaries()
    FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON FUNCTION public.kappa_delete_gmail_sync_summary_for_session(text,uuid,uuid)
    FROM PUBLIC,kappa_event_worker_executor,kappa_event_gmail_integrations_executor;

GRANT USAGE ON SCHEMA public TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)
    TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_sync_summary_for_session(text,uuid,uuid)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_purge_expired_gmail_sync_summaries()
    TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_delete_gmail_sync_summary_for_session(text,uuid,uuid)
    TO kappa_api_oauth_executor;

DO $$
DECLARE is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
    IF NOT is_superuser THEN
        -- Temporary membership and schema CREATE were granted before DDL.
        NULL;
    END IF;
    ALTER TABLE public.gmail_sync_summaries OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_store_gmail_sync_summary_for_delivery(bigint,uuid,uuid,integer,jsonb)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_read_gmail_sync_summary_for_session(text,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_purge_expired_gmail_sync_summaries()
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_delete_gmail_sync_summary_for_session(text,uuid,uuid)
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_purge_gmail_summary_on_consent_event()
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_purge_gmail_summary_on_connection_inactive()
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_revoke_gmail_processing_on_membership_inactive()
        OWNER TO kappa_oauth_capability_owner;
    ALTER FUNCTION public.kappa_purge_gmail_summary_on_user_inactive()
        OWNER TO kappa_oauth_capability_owner;
    IF NOT is_superuser THEN
        EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
        EXECUTE 'REVOKE kappa_oauth_capability_owner FROM '||pg_catalog.quote_ident(CURRENT_USER);
    END IF;
END;
$$;

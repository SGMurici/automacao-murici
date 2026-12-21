-- Additive encrypted inbox for Android offline-first synchronization.
-- No runtime DDL; apply only after disposable PostgreSQL validation and approval.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_oauth_capability_owner'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_api_oauth_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required KAPPA sync capability roles are missing';
    END IF;
    IF pg_catalog.to_regprocedure(
        'public.kappa_resolve_session_tenant_context(text,uuid,boolean)'
    ) IS NULL THEN
        RAISE EXCEPTION 'Session/tenant resolver prerequisite is missing';
    END IF;
END;
$$;

CREATE TABLE public.kappa_android_sync_operations (
    id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE RESTRICT,
    operation_id uuid NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    aggregate_type varchar(40) NOT NULL,
    aggregate_id varchar(128) NOT NULL,
    operation varchar(8) NOT NULL,
    schema_version integer NOT NULL,
    payload_ciphertext bytea NOT NULL,
    payload_sha256 char(64) NOT NULL,
    encryption_key_version smallint NOT NULL DEFAULT 1 CHECK (encryption_key_version=1),
    status varchar(16) NOT NULL DEFAULT 'received',
    received_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    processed_at timestamptz,
    last_error_code varchar(48),
    CONSTRAINT kappa_android_sync_operation_type_check
        CHECK (aggregate_type IN (
            'CAREER_PROFILE','EDUCATION_PROGRAM','LEARNING_RECORD','COMPETENCY',
            'CREDENTIAL','RESUME_VERSION','JOB_OPPORTUNITY','APPLICATION',
            'INTERVIEW','APPLICATION_TASK'
        )),
    CONSTRAINT kappa_android_sync_operation_action_check
        CHECK (operation IN ('CREATE','UPDATE','DELETE')),
    CONSTRAINT kappa_android_sync_operation_schema_check
        CHECK (schema_version=1),
    CONSTRAINT kappa_android_sync_payload_size_check
        CHECK (pg_catalog.octet_length(payload_ciphertext) BETWEEN 1 AND 90000),
    CONSTRAINT kappa_android_sync_payload_hash_check
        CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT kappa_android_sync_status_check
        CHECK (status IN ('received','processing','applied','conflict','rejected')),
    CONSTRAINT kappa_android_sync_idempotency_unique
        UNIQUE (tenant_id,idempotency_key),
    CONSTRAINT kappa_android_sync_operation_unique
        UNIQUE (tenant_id,operation_id)
);

ALTER TABLE public.kappa_android_sync_operations
    OWNER TO kappa_oauth_capability_owner;

CREATE INDEX kappa_android_sync_pending_idx
    ON public.kappa_android_sync_operations(tenant_id,status,received_at)
    WHERE status IN ('received','processing');

CREATE OR REPLACE FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_operation_id uuid,
    p_idempotency_key text,
    p_aggregate_type text,
    p_aggregate_id text,
    p_operation text,
    p_schema_version integer,
    p_payload_ciphertext bytea,
    p_payload_sha256 text
) RETURNS TABLE(outcome text,operation_id uuid,server_revision text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_id uuid;
    v_existing public.kappa_android_sync_operations%ROWTYPE;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_operation_id IS NULL
       OR p_idempotency_key IS NULL OR pg_catalog.length(p_idempotency_key) NOT BETWEEN 16 AND 128
       OR p_idempotency_key !~ '^[A-Za-z0-9._:-]+$'
       OR p_aggregate_type IS NULL OR p_aggregate_type NOT IN (
            'CAREER_PROFILE','EDUCATION_PROGRAM','LEARNING_RECORD','COMPETENCY',
            'CREDENTIAL','RESUME_VERSION','JOB_OPPORTUNITY','APPLICATION',
            'INTERVIEW','APPLICATION_TASK'
       )
       OR p_aggregate_id IS NULL OR pg_catalog.length(p_aggregate_id) NOT BETWEEN 1 AND 128
       OR p_operation IS NULL OR p_operation NOT IN ('CREATE','UPDATE','DELETE')
       OR p_schema_version IS DISTINCT FROM 1
       OR p_payload_ciphertext IS NULL OR pg_catalog.octet_length(p_payload_ciphertext) NOT BETWEEN 1 AND 90000
       OR p_payload_sha256 IS NULL OR p_payload_sha256 !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'Invalid Android sync operation'; END IF;

    SELECT resolved.user_id,resolved.tenant_id
      INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS resolved;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required' USING ERRCODE='28000';
    END IF;

    INSERT INTO public.kappa_android_sync_operations(
        tenant_id,user_id,operation_id,idempotency_key,aggregate_type,
        aggregate_id,operation,schema_version,payload_ciphertext,payload_sha256
    ) VALUES (
        v_tenant_id,v_user_id,p_operation_id,p_idempotency_key,p_aggregate_type,
        p_aggregate_id,p_operation,p_schema_version,p_payload_ciphertext,p_payload_sha256
    )
    ON CONFLICT DO NOTHING
    RETURNING id INTO v_id;

    IF v_id IS NOT NULL THEN
        RETURN QUERY SELECT 'CREATED'::text,p_operation_id,v_id::text;
        RETURN;
    END IF;

    SELECT * INTO v_existing
      FROM public.kappa_android_sync_operations AS existing
     WHERE existing.tenant_id=v_tenant_id
       AND existing.idempotency_key=p_idempotency_key;

    IF NOT FOUND THEN
        SELECT * INTO v_existing
          FROM public.kappa_android_sync_operations AS existing
         WHERE existing.tenant_id=v_tenant_id
           AND existing.operation_id=p_operation_id;
        IF NOT FOUND THEN
            RETURN QUERY SELECT 'CONFLICT'::text,p_operation_id,NULL::text;
            RETURN;
        END IF;
    END IF;

    IF v_existing.user_id=v_user_id
       AND v_existing.operation_id=p_operation_id
       AND v_existing.idempotency_key=p_idempotency_key
       AND v_existing.aggregate_type=p_aggregate_type
       AND v_existing.aggregate_id=p_aggregate_id
       AND v_existing.operation=p_operation
       AND v_existing.schema_version=p_schema_version
       AND v_existing.payload_sha256=p_payload_sha256
    THEN
        RETURN QUERY SELECT 'REPLAYED'::text,v_existing.operation_id,v_existing.id::text;
    ELSE
        RETURN QUERY SELECT 'CONFLICT'::text,p_operation_id,NULL::text;
    END IF;
END;
$$;

ALTER FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text
) OWNER TO kappa_oauth_capability_owner;

GRANT USAGE ON SCHEMA public TO kappa_oauth_capability_owner;
GRANT SELECT,INSERT ON public.kappa_android_sync_operations TO kappa_oauth_capability_owner;
REVOKE ALL ON public.kappa_android_sync_operations
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text
) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text
) TO kappa_api_oauth_executor;

DO $$
DECLARE
    v_owner text;
    v_config text[];
    v_secdef boolean;
BEGIN
    SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
      INTO v_owner,v_config,v_secdef
      FROM pg_catalog.pg_proc AS p
     WHERE p.oid='public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text)'::regprocedure;
    IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
       OR v_secdef IS DISTINCT FROM true
       OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
       OR NOT pg_catalog.has_function_privilege(
            'kappa_api_oauth_executor',
            'public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text)'::regprocedure,
            'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
            'kappa_linkedin_publish_worker_executor',
            'public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text)'::regprocedure,
            'EXECUTE'
       )
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc AS p
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
            ) AS acl
            WHERE p.oid='public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text)'::regprocedure
              AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
    THEN RAISE EXCEPTION 'Android sync capability privilege invariant failed'; END IF;
END;
$$;

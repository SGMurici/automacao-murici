-- Domain consumer for the encrypted Android sync inbox.
-- This migration is additive and must be exercised only in disposable PostgreSQL 16/18.7.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_sync_worker_executor'
           AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required kappa_sync_worker_executor role is missing';
    END IF;
END;
$$;

ALTER TABLE public.kappa_android_sync_operations
    ADD COLUMN attempt_count integer NOT NULL DEFAULT 0
        CHECK (attempt_count BETWEEN 0 AND 10000),
    ADD COLUMN lease_expires_at timestamptz;

-- Fail before changing constraints if 0067 accepted rows outside the domain allowlist.
-- Never delete, rewrite, or silently reclassify those operations to make this migration pass.
DO $kappa_aggregate_preflight$
DECLARE
    v_invalid_count bigint;
    v_invalid_types text;
BEGIN
    SELECT pg_catalog.count(*),
           pg_catalog.string_agg(DISTINCT aggregate_type, ', ' ORDER BY aggregate_type)
      INTO v_invalid_count,v_invalid_types
      FROM public.kappa_android_sync_operations
     WHERE aggregate_type NOT IN ('CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION');
    IF v_invalid_count > 0 THEN
        RAISE EXCEPTION '0068 preflight blocked: unsupported Android sync aggregate types exist'
            USING DETAIL=pg_catalog.format('rows=%s; aggregate_types=%s',v_invalid_count,v_invalid_types),
                  HINT='Review and explicitly resolve each operation under an approved compatibility policy; do not delete or reclassify automatically.';
    END IF;
END;
$kappa_aggregate_preflight$;

ALTER TABLE public.kappa_android_sync_operations
    DROP CONSTRAINT kappa_android_sync_operation_type_check,
    ADD CONSTRAINT kappa_android_sync_operation_type_check
        CHECK (aggregate_type IN (
            'CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION'
        ));

CREATE TABLE public.kappa_android_sync_domain_records (
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE RESTRICT,
    aggregate_type varchar(40) NOT NULL
        CHECK (aggregate_type IN ('CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION')),
    aggregate_id varchar(128) NOT NULL,
    server_revision bigint NOT NULL CHECK (server_revision > 0),
    payload_ciphertext bytea,
    payload_sha256 char(64),
    encryption_key_version smallint NOT NULL DEFAULT 1 CHECK (encryption_key_version = 1),
    is_deleted boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    deleted_at timestamptz,
    PRIMARY KEY (tenant_id,aggregate_type,aggregate_id),
    CHECK (
        (is_deleted AND payload_ciphertext IS NULL AND payload_sha256 IS NULL AND deleted_at IS NOT NULL)
        OR
        (NOT is_deleted AND payload_ciphertext IS NOT NULL
            AND pg_catalog.octet_length(payload_ciphertext) BETWEEN 1 AND 90000
            AND payload_sha256 ~ '^[0-9a-f]{64}$' AND deleted_at IS NULL)
    )
);

ALTER TABLE public.kappa_android_sync_domain_records OWNER TO kappa_oauth_capability_owner;
GRANT SELECT,INSERT,UPDATE ON public.kappa_android_sync_domain_records TO kappa_oauth_capability_owner;
REVOKE ALL ON public.kappa_android_sync_domain_records FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor,kappa_sync_worker_executor;

CREATE OR REPLACE FUNCTION public.kappa_claim_android_sync_operation_for_worker()
RETURNS TABLE(
    id uuid, tenant_id uuid, user_id uuid, operation_id uuid,
    aggregate_type text, aggregate_id text, operation text,
    schema_version integer, payload_ciphertext bytea, payload_sha256 text,
    encryption_key_version smallint, attempt_count integer
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
    v_row public.kappa_android_sync_operations%ROWTYPE;
BEGIN
    UPDATE public.kappa_android_sync_operations AS operation
       SET status='processing',
           attempt_count=operation.attempt_count+1,
           lease_expires_at=pg_catalog.now()+interval '2 minutes',
           updated_at=pg_catalog.now()
     WHERE operation.id=(
         SELECT candidate.id
           FROM public.kappa_android_sync_operations AS candidate
          WHERE candidate.attempt_count < 10
            AND (
                candidate.status='received'
                OR (candidate.status='processing' AND candidate.lease_expires_at < pg_catalog.now())
            )
          ORDER BY candidate.received_at,candidate.id
          FOR UPDATE SKIP LOCKED
          LIMIT 1
     )
    RETURNING operation.* INTO v_row;

    IF NOT FOUND THEN
        UPDATE public.kappa_android_sync_operations
           SET status='rejected',last_error_code='RETRY_LIMIT',
               processed_at=pg_catalog.now(),lease_expires_at=NULL,updated_at=pg_catalog.now()
         WHERE status IN ('received','processing') AND attempt_count >= 10;
        RETURN;
    END IF;

    RETURN QUERY SELECT v_row.id,v_row.tenant_id,v_row.user_id,v_row.operation_id,
        v_row.aggregate_type::text,v_row.aggregate_id::text,v_row.operation::text,
        v_row.schema_version,v_row.payload_ciphertext,v_row.payload_sha256::text,
        v_row.encryption_key_version,v_row.attempt_count;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(
    p_operation_row_id uuid,
    p_base_revision bigint,
    p_domain_ciphertext bytea,
    p_domain_sha256 text,
    p_key_version smallint
) RETURNS TABLE(outcome text,server_revision bigint,conflict_code text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE
    v_operation public.kappa_android_sync_operations%ROWTYPE;
    v_current_revision bigint := 0;
    v_current_deleted boolean := false;
    v_next_revision bigint;
    v_conflict text := NULL;
BEGIN
    SELECT * INTO v_operation
      FROM public.kappa_android_sync_operations
     WHERE id=p_operation_row_id AND status='processing'
       AND lease_expires_at > pg_catalog.now()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NOT_CLAIMED'::text,NULL::bigint,'LEASE_INVALID'::text;
        RETURN;
    END IF;

    IF v_operation.aggregate_type NOT IN ('CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION')
       OR p_base_revision < 0 OR p_key_version <> 1
       OR (v_operation.operation IN ('CREATE','UPDATE') AND (
            p_domain_ciphertext IS NULL
            OR pg_catalog.octet_length(p_domain_ciphertext) NOT BETWEEN 1 AND 90000
            OR p_domain_sha256 IS NULL OR p_domain_sha256 !~ '^[0-9a-f]{64}$'
       ))
       OR (v_operation.operation='DELETE' AND (p_domain_ciphertext IS NOT NULL OR p_domain_sha256 IS NOT NULL))
    THEN
        UPDATE public.kappa_android_sync_operations
           SET status='rejected',last_error_code='DOMAIN_CONTRACT_INVALID',
               processed_at=pg_catalog.now(),lease_expires_at=NULL,updated_at=pg_catalog.now()
         WHERE id=p_operation_row_id;
        RETURN QUERY SELECT 'REJECTED'::text,NULL::bigint,'DOMAIN_CONTRACT_INVALID'::text;
        RETURN;
    END IF;

    SELECT record.server_revision,record.is_deleted
      INTO v_current_revision,v_current_deleted
      FROM public.kappa_android_sync_domain_records AS record
     WHERE record.tenant_id=v_operation.tenant_id
       AND record.aggregate_type=v_operation.aggregate_type
       AND record.aggregate_id=v_operation.aggregate_id
     FOR UPDATE;
    v_current_revision := COALESCE(v_current_revision,0);

    IF p_base_revision <> v_current_revision THEN
        v_conflict := 'REVISION_MISMATCH';
    ELSIF v_operation.operation='CREATE' AND v_current_revision > 0 AND NOT v_current_deleted THEN
        v_conflict := 'RESOURCE_EXISTS';
    ELSIF v_operation.operation='UPDATE' AND (v_current_revision=0 OR v_current_deleted) THEN
        v_conflict := 'RESOURCE_DELETED';
    ELSIF v_operation.operation='DELETE' AND (v_current_revision=0 OR v_current_deleted) THEN
        v_conflict := 'RESOURCE_DELETED';
    END IF;

    IF v_conflict IS NOT NULL THEN
        UPDATE public.kappa_android_sync_operations
           SET status='conflict',last_error_code=v_conflict,
               processed_at=pg_catalog.now(),lease_expires_at=NULL,updated_at=pg_catalog.now()
         WHERE id=p_operation_row_id;
        RETURN QUERY SELECT 'CONFLICT'::text,v_current_revision,v_conflict;
        RETURN;
    END IF;

    v_next_revision := v_current_revision+1;
    INSERT INTO public.kappa_android_sync_domain_records(
        tenant_id,user_id,aggregate_type,aggregate_id,server_revision,
        payload_ciphertext,payload_sha256,encryption_key_version,is_deleted,updated_at,deleted_at
    ) VALUES (
        v_operation.tenant_id,v_operation.user_id,v_operation.aggregate_type,
        v_operation.aggregate_id,v_next_revision,
        CASE WHEN v_operation.operation='DELETE' THEN NULL ELSE p_domain_ciphertext END,
        CASE WHEN v_operation.operation='DELETE' THEN NULL ELSE p_domain_sha256 END,
        p_key_version,v_operation.operation='DELETE',pg_catalog.now(),
        CASE WHEN v_operation.operation='DELETE' THEN pg_catalog.now() ELSE NULL END
    )
    ON CONFLICT (tenant_id,aggregate_type,aggregate_id) DO UPDATE SET
        user_id=EXCLUDED.user_id,server_revision=EXCLUDED.server_revision,
        payload_ciphertext=EXCLUDED.payload_ciphertext,payload_sha256=EXCLUDED.payload_sha256,
        encryption_key_version=EXCLUDED.encryption_key_version,is_deleted=EXCLUDED.is_deleted,
        updated_at=EXCLUDED.updated_at,deleted_at=EXCLUDED.deleted_at;

    UPDATE public.kappa_android_sync_operations
       SET status='applied',processed_at=pg_catalog.now(),lease_expires_at=NULL,
           last_error_code=NULL,updated_at=pg_catalog.now()
     WHERE id=p_operation_row_id;
    RETURN QUERY SELECT 'APPLIED'::text,v_next_revision,NULL::text;
END;
$$;

ALTER FUNCTION public.kappa_claim_android_sync_operation_for_worker()
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint)
    OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_claim_android_sync_operation_for_worker() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_claim_android_sync_operation_for_worker() TO kappa_sync_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint) TO kappa_sync_worker_executor;

DO $$
BEGIN
    IF pg_catalog.has_function_privilege('kappa_api_oauth_executor',
            'public.kappa_claim_android_sync_operation_for_worker()','EXECUTE')
       OR pg_catalog.has_function_privilege('kappa_api_oauth_executor',
            'public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint)','EXECUTE')
       OR pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',
            'public.kappa_claim_android_sync_operation_for_worker()','EXECUTE')
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc AS p
            CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) AS acl
            WHERE p.oid IN (
                'public.kappa_claim_android_sync_operation_for_worker()'::regprocedure,
                'public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint)'::regprocedure
            ) AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
       )
    THEN RAISE EXCEPTION 'Android sync worker capability privilege invariant failed'; END IF;
END;
$$;

-- Extend the enqueue capability's allowlist for CAREER_GOAL while preserving
-- session-derived tenant identity and idempotency semantics.
ALTER TABLE public.kappa_android_sync_operations
    DROP CONSTRAINT kappa_android_sync_operation_type_check,
    ADD CONSTRAINT kappa_android_sync_operation_type_check
        CHECK (aggregate_type IN ('CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION'));

CREATE OR REPLACE FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    p_session_token_hash text,p_tenant_id uuid,p_operation_id uuid,p_idempotency_key text,
    p_aggregate_type text,p_aggregate_id text,p_operation text,p_schema_version integer,
    p_payload_ciphertext bytea,p_payload_sha256 text
) RETURNS TABLE(outcome text,operation_id uuid,server_revision text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid; v_id uuid; v_existing public.kappa_android_sync_operations%ROWTYPE;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_operation_id IS NULL
       OR p_idempotency_key IS NULL OR pg_catalog.length(p_idempotency_key) NOT BETWEEN 16 AND 128
       OR p_idempotency_key !~ '^[A-Za-z0-9._:-]+$'
       OR p_aggregate_type IS NULL OR p_aggregate_type NOT IN ('CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION')
       OR p_aggregate_id IS NULL OR pg_catalog.length(p_aggregate_id) NOT BETWEEN 1 AND 128
       OR p_operation IS NULL OR p_operation NOT IN ('CREATE','UPDATE','DELETE')
       OR p_schema_version IS DISTINCT FROM 1
       OR p_payload_ciphertext IS NULL OR pg_catalog.octet_length(p_payload_ciphertext) NOT BETWEEN 1 AND 90000
       OR p_payload_sha256 IS NULL OR p_payload_sha256 !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'Invalid Android sync operation'; END IF;
    SELECT resolved.user_id,resolved.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) AS resolved;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required' USING ERRCODE='28000';
    END IF;
    INSERT INTO public.kappa_android_sync_operations(
        tenant_id,user_id,operation_id,idempotency_key,aggregate_type,aggregate_id,
        operation,schema_version,payload_ciphertext,payload_sha256
    ) VALUES (
        v_tenant_id,v_user_id,p_operation_id,p_idempotency_key,p_aggregate_type,p_aggregate_id,
        p_operation,p_schema_version,p_payload_ciphertext,p_payload_sha256
    ) ON CONFLICT DO NOTHING RETURNING id INTO v_id;
    IF v_id IS NOT NULL THEN
        RETURN QUERY SELECT 'CREATED'::text,p_operation_id,NULL::text; RETURN;
    END IF;
    SELECT * INTO v_existing FROM public.kappa_android_sync_operations
     WHERE tenant_id=v_tenant_id AND idempotency_key=p_idempotency_key;
    IF NOT FOUND THEN
        SELECT * INTO v_existing FROM public.kappa_android_sync_operations
         WHERE tenant_id=v_tenant_id AND operation_id=p_operation_id;
        IF NOT FOUND THEN RETURN QUERY SELECT 'CONFLICT'::text,p_operation_id,NULL::text; RETURN; END IF;
    END IF;
    IF v_existing.user_id=v_user_id AND v_existing.operation_id=p_operation_id
       AND v_existing.idempotency_key=p_idempotency_key
       AND v_existing.aggregate_type=p_aggregate_type AND v_existing.aggregate_id=p_aggregate_id
       AND v_existing.operation=p_operation AND v_existing.schema_version=p_schema_version
       AND v_existing.payload_sha256=p_payload_sha256
    THEN
        RETURN QUERY SELECT 'REPLAYED'::text,v_existing.operation_id,NULL::text;
    ELSE
        RETURN QUERY SELECT 'CONFLICT'::text,p_operation_id,NULL::text;
    END IF;
END;
$$;

ALTER FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text
) OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text
) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text
) TO kappa_api_oauth_executor;

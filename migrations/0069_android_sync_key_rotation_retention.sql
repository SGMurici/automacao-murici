-- Versioned tenant-derived encryption keys and bounded sync payload retention.
-- Apply only in disposable PostgreSQL 16/18.7 until reviewed and explicitly approved.

ALTER TABLE public.kappa_android_sync_operations
    DROP CONSTRAINT kappa_android_sync_operations_encryption_key_version_check,
    ADD CONSTRAINT kappa_android_sync_operations_encryption_key_version_check
        CHECK (encryption_key_version IN (1,2)),
    ALTER COLUMN payload_ciphertext DROP NOT NULL,
    ADD COLUMN payload_purge_at timestamptz,
    ADD COLUMN metadata_purge_at timestamptz;

ALTER TABLE public.kappa_android_sync_domain_records
    DROP CONSTRAINT kappa_android_sync_domain_records_encryption_key_version_check,
    ADD CONSTRAINT kappa_android_sync_domain_records_encryption_key_version_check
        CHECK (encryption_key_version IN (1,2));

-- New signature records the key version used for each ciphertext.
DROP FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text
);

CREATE OR REPLACE FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    p_session_token_hash text,p_tenant_id uuid,p_operation_id uuid,p_idempotency_key text,
    p_aggregate_type text,p_aggregate_id text,p_operation text,p_schema_version integer,
    p_payload_ciphertext bytea,p_payload_sha256 text,p_encryption_key_version smallint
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
       OR p_encryption_key_version NOT IN (1,2)
    THEN RAISE EXCEPTION 'Invalid Android sync operation'; END IF;
    SELECT resolved.user_id,resolved.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) AS resolved;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RAISE EXCEPTION 'Active session and tenant membership required' USING ERRCODE='28000';
    END IF;
    INSERT INTO public.kappa_android_sync_operations(
        tenant_id,user_id,operation_id,idempotency_key,aggregate_type,aggregate_id,
        operation,schema_version,payload_ciphertext,payload_sha256,encryption_key_version
    ) VALUES (
        v_tenant_id,v_user_id,p_operation_id,p_idempotency_key,p_aggregate_type,p_aggregate_id,
        p_operation,p_schema_version,p_payload_ciphertext,p_payload_sha256,p_encryption_key_version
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
    text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint
) OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint
) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(
    text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint
) TO kappa_api_oauth_executor;

CREATE OR REPLACE FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(
    p_operation_row_id uuid,p_base_revision bigint,p_domain_ciphertext bytea,
    p_domain_sha256 text,p_key_version smallint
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
        RETURN QUERY SELECT 'NOT_CLAIMED'::text,NULL::bigint,'LEASE_INVALID'::text; RETURN;
    END IF;

    IF v_operation.aggregate_type NOT IN ('CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION')
       OR p_base_revision < 0 OR p_key_version NOT IN (1,2)
       OR (v_operation.operation IN ('CREATE','UPDATE') AND (
            p_domain_ciphertext IS NULL
            OR pg_catalog.octet_length(p_domain_ciphertext) NOT BETWEEN 1 AND 90000
            OR p_domain_sha256 IS NULL OR p_domain_sha256 !~ '^[0-9a-f]{64}$'
       ))
       OR (v_operation.operation='DELETE' AND (p_domain_ciphertext IS NOT NULL OR p_domain_sha256 IS NOT NULL))
    THEN
        UPDATE public.kappa_android_sync_operations
           SET status='rejected',last_error_code='DOMAIN_CONTRACT_INVALID',
               processed_at=pg_catalog.now(),lease_expires_at=NULL,
               payload_ciphertext=NULL,payload_purge_at=NULL,
               metadata_purge_at=pg_catalog.now()+interval '180 days',updated_at=pg_catalog.now()
         WHERE id=p_operation_row_id;
        RETURN QUERY SELECT 'REJECTED'::text,NULL::bigint,'DOMAIN_CONTRACT_INVALID'::text; RETURN;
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
               processed_at=pg_catalog.now(),lease_expires_at=NULL,
               payload_purge_at=pg_catalog.now()+interval '90 days',
               metadata_purge_at=pg_catalog.now()+interval '180 days',updated_at=pg_catalog.now()
         WHERE id=p_operation_row_id;
        RETURN QUERY SELECT 'CONFLICT'::text,v_current_revision,v_conflict; RETURN;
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
           last_error_code=NULL,payload_ciphertext=NULL,payload_purge_at=NULL,
           metadata_purge_at=pg_catalog.now()+interval '180 days',updated_at=pg_catalog.now()
     WHERE id=p_operation_row_id;
    RETURN QUERY SELECT 'APPLIED'::text,v_next_revision,NULL::text;
END;
$$;
ALTER FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint)
    OWNER TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_purge_android_sync_retention_for_worker()
RETURNS TABLE(payloads_purged bigint,metadata_rows_purged bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_payloads bigint; v_rows bigint;
BEGIN
    UPDATE public.kappa_android_sync_operations
       SET payload_ciphertext=NULL,updated_at=pg_catalog.now()
     WHERE payload_ciphertext IS NOT NULL
       AND payload_purge_at IS NOT NULL AND payload_purge_at <= pg_catalog.now()
       AND status IN ('conflict','applied','rejected');
    GET DIAGNOSTICS v_payloads = ROW_COUNT;

    DELETE FROM public.kappa_android_sync_operations
     WHERE metadata_purge_at IS NOT NULL AND metadata_purge_at <= pg_catalog.now()
       AND status IN ('conflict','applied','rejected');
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN QUERY SELECT v_payloads,v_rows;
END;
$$;
ALTER FUNCTION public.kappa_purge_android_sync_retention_for_worker()
    OWNER TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_purge_android_sync_retention_for_worker() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_purge_android_sync_retention_for_worker() TO kappa_sync_worker_executor;

-- Keep worker-only capability boundaries after replacing the versioned apply function.
REVOKE ALL ON FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint) TO kappa_sync_worker_executor;

DO $$
BEGIN
    IF pg_catalog.has_function_privilege('kappa_api_oauth_executor',
            'public.kappa_purge_android_sync_retention_for_worker()','EXECUTE')
       OR pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',
            'public.kappa_purge_android_sync_retention_for_worker()','EXECUTE')
    THEN RAISE EXCEPTION 'Sync retention capability privilege invariant failed'; END IF;
END;
$$;

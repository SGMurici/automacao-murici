-- Least-privilege direct SQL contract for the LinkedIn publisher HTTP API.
-- This is a profile migration, not a runtime-login or membership provisioner.
-- The web LOGIN receives these grants only through the NOLOGIN identity executor.
-- Never grant this role to a mobile/client identity or to the LinkedIn worker.

DO $kappa$
DECLARE
    role_name text;
    role_row record;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'kappa_api_identity_executor',
        'kappa_identity_capability_owner'
    ] LOOP
        SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
               rolreplication,rolbypassrls
          INTO role_row
          FROM pg_catalog.pg_roles
         WHERE rolname=role_name;

        IF NOT FOUND
           OR role_row.rolcanlogin IS DISTINCT FROM false
           OR role_row.rolinherit IS DISTINCT FROM false
           OR role_row.rolsuper OR role_row.rolcreatedb OR role_row.rolcreaterole
           OR role_row.rolreplication OR role_row.rolbypassrls
        THEN
            RAISE EXCEPTION 'Required API identity capability role % is missing or unsafe',role_name;
        END IF;
    END LOOP;
END;
$kappa$;

-- Reconcile only this dedicated executor's ACLs. It must not own objects.
REVOKE ALL ON SCHEMA public FROM kappa_api_identity_executor;
GRANT USAGE ON SCHEMA public TO kappa_api_identity_executor;

REVOKE ALL ON TABLE
    public.app_users,
    public.user_identities,
    public.tenants,
    public.tenant_memberships,
    public.auth_sessions,
    public.otp_challenges,
    public.otp_request_limits,
    public.otp_email_outbox,
    public.consent_events,
    public.audit_events,
    public.account_deletion_requests,
    public.account_deletion_steps,
    public.global_administrators
FROM kappa_api_identity_executor;

REVOKE ALL ON SEQUENCE
    public.otp_email_outbox_id_seq,
    public.account_deletion_steps_id_seq
FROM kappa_api_identity_executor;

-- Application identity: never expose encrypted identity values to the web role.
GRANT SELECT (id,status,deleted_at)
    ON TABLE public.app_users TO kappa_api_identity_executor;
GRANT INSERT (id,status)
    ON TABLE public.app_users TO kappa_api_identity_executor;
GRANT UPDATE (status,deleted_at,updated_at)
    ON TABLE public.app_users TO kappa_api_identity_executor;

GRANT SELECT (id,user_id,identity_type,identity_lookup_hash,verified_at)
    ON TABLE public.user_identities TO kappa_api_identity_executor;
GRANT INSERT (id,user_id,identity_type,identity_lookup_hash,identity_value_ciphertext,is_primary)
    ON TABLE public.user_identities TO kappa_api_identity_executor;
GRANT UPDATE (verified_at,is_primary)
    ON TABLE public.user_identities TO kappa_api_identity_executor;

GRANT SELECT (id,tenant_type,display_name,created_at)
    ON TABLE public.tenants TO kappa_api_identity_executor;
GRANT INSERT (id,tenant_type,display_name)
    ON TABLE public.tenants TO kappa_api_identity_executor;

GRANT SELECT (tenant_id,user_id,role,status,created_at)
    ON TABLE public.tenant_memberships TO kappa_api_identity_executor;
GRANT INSERT (tenant_id,user_id,role,status)
    ON TABLE public.tenant_memberships TO kappa_api_identity_executor;

-- Session hashes are stored; raw bearer tokens are never stored in PostgreSQL.
GRANT SELECT (token_hash,user_id,created_at,authenticated_at,expires_at,last_seen_at,revoked_at,replaced_by_token_hash,device_label)
    ON TABLE public.auth_sessions TO kappa_api_identity_executor;
GRANT INSERT (token_hash,user_id,created_at,authenticated_at,expires_at,last_seen_at,device_label)
    ON TABLE public.auth_sessions TO kappa_api_identity_executor;
GRANT UPDATE (last_seen_at,revoked_at,replaced_by_token_hash)
    ON TABLE public.auth_sessions TO kappa_api_identity_executor;

-- OTP verification needs the challenge hash and lifecycle columns, but not outbox payload reads.
GRANT SELECT (id,user_id,identity_type,identity_lookup_hash,purpose,code_hash,created_at,expires_at,consumed_at,failed_attempts,max_attempts,delivery_status,terms_policy_version,privacy_notice_version)
    ON TABLE public.otp_challenges TO kappa_api_identity_executor;
GRANT INSERT (id,user_id,identity_type,identity_lookup_hash,purpose,code_hash,expires_at,max_attempts,delivery_status,terms_policy_version,privacy_notice_version)
    ON TABLE public.otp_challenges TO kappa_api_identity_executor;
GRANT UPDATE (consumed_at,failed_attempts)
    ON TABLE public.otp_challenges TO kappa_api_identity_executor;

GRANT SELECT (dimension_type,dimension_hash,purpose,window_started_at,request_count,last_requested_at)
    ON TABLE public.otp_request_limits TO kappa_api_identity_executor;
GRANT INSERT (dimension_type,dimension_hash,purpose,window_started_at,request_count,last_requested_at)
    ON TABLE public.otp_request_limits TO kappa_api_identity_executor;
GRANT UPDATE (window_started_at,request_count,last_requested_at)
    ON TABLE public.otp_request_limits TO kappa_api_identity_executor;

GRANT INSERT (challenge_id,payload_ciphertext,status,attempts,available_at)
    ON TABLE public.otp_email_outbox TO kappa_api_identity_executor;
GRANT USAGE,SELECT ON SEQUENCE public.otp_email_outbox_id_seq
    TO kappa_api_identity_executor;

-- Consent and audit are append-only from the HTTP process.
GRANT INSERT (id,user_id,tenant_id,purpose,policy_version,decision,source,metadata)
    ON TABLE public.consent_events TO kappa_api_identity_executor;
GRANT INSERT (id,actor_user_id,tenant_id,action,resource_type,resource_id,result,metadata)
    ON TABLE public.audit_events TO kappa_api_identity_executor;

-- The HTTP API can request deletion and read its receipt status; purge is a separate worker.
GRANT SELECT (id,user_id,receipt_hash,status,requested_at,started_at,completed_at,receipt_expires_at,failure_code)
    ON TABLE public.account_deletion_requests TO kappa_api_identity_executor;
GRANT INSERT (id,user_id,receipt_hash,status,requested_at,receipt_expires_at)
    ON TABLE public.account_deletion_requests TO kappa_api_identity_executor;

GRANT SELECT (id,request_id,system_key,status,started_at,completed_at,evidence_reference)
    ON TABLE public.account_deletion_steps TO kappa_api_identity_executor;
GRANT INSERT (request_id,system_key)
    ON TABLE public.account_deletion_steps TO kappa_api_identity_executor;
GRANT USAGE,SELECT ON SEQUENCE public.account_deletion_steps_id_seq
    TO kappa_api_identity_executor;

-- Read-only global-admin check. The row-lock capability below owns the UPDATE
-- privilege needed by SELECT ... FOR UPDATE; the web executor never receives it.
GRANT SELECT (user_id,status)
    ON TABLE public.global_administrators TO kappa_api_identity_executor;

-- A SECURITY DEFINER capability performs the global-admin row lock without
-- giving the web runtime UPDATE privileges on global_administrators.
GRANT USAGE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT CREATE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT SELECT (user_id,status,revoked_at),
      UPDATE (revoked_at)
    ON TABLE public.global_administrators TO kappa_identity_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(
    p_user_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_status text;
    v_revoked_at timestamptz;
BEGIN
    SELECT ga.status,ga.revoked_at
      INTO v_status,v_revoked_at
      FROM public.global_administrators AS ga
     WHERE ga.user_id=p_user_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RETURN true;
    END IF;

    RETURN v_status='revoked' AND v_revoked_at IS NOT NULL;
END;
$function$;

ALTER FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid)
    OWNER TO kappa_identity_capability_owner;

REVOKE CREATE ON SCHEMA public FROM kappa_identity_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid)
    TO kappa_api_identity_executor;

-- Fail closed if the executor accidentally receives broad table-level access,
-- direct access to LinkedIn data, or an unsafe function owner/search_path.
DO $kappa$
DECLARE
    v_function oid;
    v_owner oid;
    v_config text[];
BEGIN
    SELECT p.oid,p.proowner,p.proconfig
      INTO v_function,v_owner,v_config
      FROM pg_catalog.pg_proc AS p
     WHERE p.oid='public.kappa_is_global_admin_revoked_for_account_deletion(uuid)'::regprocedure;

    IF v_owner <> (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='kappa_identity_capability_owner')
       OR NOT ('search_path=pg_catalog' = ANY(COALESCE(v_config,ARRAY[]::text[])))
    THEN
        RAISE EXCEPTION 'Global-admin deletion capability owner/search_path is unsafe';
    END IF;

    IF pg_catalog.has_table_privilege(
           'kappa_api_identity_executor','public.global_administrators','UPDATE')
    THEN
        RAISE EXCEPTION 'API identity executor must not UPDATE global_administrators';
    END IF;

    IF pg_catalog.has_table_privilege(
           'kappa_api_identity_executor','public.external_connections','SELECT')
       OR pg_catalog.has_table_privilege(
           'kappa_api_identity_executor','public.linkedin_publish_queue','SELECT')
       OR pg_catalog.has_table_privilege(
           'kappa_api_identity_executor','public.linkedin_publication_approvals','SELECT')
    THEN
        RAISE EXCEPTION 'API identity executor has direct access to LinkedIn secrets or queue tables';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS p
          CROSS JOIN LATERAL pg_catalog.aclexplode(
              COALESCE(
                  p.proacl,
                  pg_catalog.acldefault('f'::pg_catalog."char",p.proowner)
              )
          ) AS acl
         WHERE p.oid=v_function
           AND acl.grantee=0
           AND acl.privilege_type='EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Global-admin deletion capability is executable by PUBLIC';
    END IF;
END;
$kappa$;

COMMENT ON ROLE kappa_api_identity_executor IS
    'NOLOGIN/NOINHERIT direct-SQL identity, OTP, consent, audit and account-request executor; no LinkedIn queue/token table access.';
COMMENT ON ROLE kappa_identity_capability_owner IS
    'NOLOGIN/NOINHERIT owner of narrow account-deletion authorization capability; never grant to runtime logins.';

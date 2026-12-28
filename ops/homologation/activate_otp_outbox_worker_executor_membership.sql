-- OTP outbox worker membership activation — HOMOLOGATION ONLY.
-- Apply only after migrations 0011/0013, 0032/0036, and capability-role
-- provisioning have been reviewed on a disposable database.
--
-- Grants one NOLOGIN executor membership to the dedicated OTP worker LOGIN.
-- No Gmail role, LinkedIn role, direct table ACL, password, or secret is changed.
-- Never run against production/shared databases without a separate release gate.

DO $kappa$
DECLARE
    v_login_oid oid;
    v_executor_oid oid;
    v_owner_oid oid;
    v_login_can_login boolean;
    v_login_inherit boolean;
    v_login_super boolean;
    v_login_createdb boolean;
    v_login_createrole boolean;
    v_login_replication boolean;
    v_login_bypassrls boolean;
    v_executor_can_login boolean;
    v_executor_inherit boolean;
    v_executor_super boolean;
    v_executor_createdb boolean;
    v_executor_createrole boolean;
    v_executor_replication boolean;
    v_executor_bypassrls boolean;
    v_membership record;
    v_function regprocedure;
    v_function_name text;
BEGIN
    SELECT oid,rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
           rolreplication,rolbypassrls
      INTO v_login_oid,v_login_can_login,v_login_inherit,v_login_super,
           v_login_createdb,v_login_createrole,v_login_replication,v_login_bypassrls
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_otp_worker_runtime_login';

    IF v_login_oid IS NULL
       OR v_login_can_login IS DISTINCT FROM true
       OR v_login_inherit IS DISTINCT FROM true
       OR v_login_super OR v_login_createdb OR v_login_createrole
       OR v_login_replication OR v_login_bypassrls
    THEN
        RAISE EXCEPTION 'OTP worker runtime login is missing or violates LOGIN/INHERIT non-admin contract';
    END IF;

    SELECT oid,rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
           rolreplication,rolbypassrls
      INTO v_executor_oid,v_executor_can_login,v_executor_inherit,
           v_executor_super,v_executor_createdb,v_executor_createrole,
           v_executor_replication,v_executor_bypassrls
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_otp_outbox_worker_executor';

    IF v_executor_oid IS NULL
       OR v_executor_can_login IS DISTINCT FROM false
       OR v_executor_inherit IS DISTINCT FROM false
       OR v_executor_super OR v_executor_createdb OR v_executor_createrole
       OR v_executor_replication OR v_executor_bypassrls
    THEN
        RAISE EXCEPTION 'OTP outbox executor is missing or violates NOLOGIN/NOINHERIT non-admin contract';
    END IF;

    SELECT oid INTO v_owner_oid
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_otp_outbox_capability_owner';

    IF v_owner_oid IS NULL
       OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles
             WHERE oid=v_owner_oid
               AND (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb
                    OR rolcreaterole OR rolreplication OR rolbypassrls)
       )
    THEN
        RAISE EXCEPTION 'OTP outbox capability owner is missing or unsafe';
    END IF;

    -- Validate the existing worker membership or add the exact required edge.
    SELECT inherit_option,set_option,admin_option
      INTO v_membership
      FROM pg_catalog.pg_auth_members
     WHERE member=v_login_oid AND roleid=v_executor_oid;

    IF FOUND THEN
        IF v_membership.inherit_option IS DISTINCT FROM true
           OR v_membership.set_option IS DISTINCT FROM false
           OR v_membership.admin_option IS DISTINCT FROM false
        THEN
            RAISE EXCEPTION 'Existing OTP worker membership has unsafe options; reconcile manually';
        END IF;
    ELSE
        EXECUTE 'GRANT kappa_otp_outbox_worker_executor TO kappa_otp_worker_runtime_login '
             || 'WITH INHERIT TRUE, SET FALSE, ADMIN FALSE';
    END IF;

    -- The runtime LOGIN may have exactly one membership. The executor may
    -- have the runtime LOGIN and, on Neon only, the documented platform edge.
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members m
         WHERE (m.member=v_login_oid AND m.roleid<>v_executor_oid)
            OR m.roleid=v_login_oid
    ) THEN
        RAISE EXCEPTION 'OTP worker login has an unexpected role membership';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members m
          JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
          JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=m.grantor
         WHERE m.member=v_executor_oid
            OR (
                m.roleid=v_executor_oid
                AND m.member<>v_login_oid
                AND NOT (
                    member_role.rolname='neondb_owner'
                    AND grantor_role.rolname='cloud_admin'
                    AND m.admin_option
                    AND NOT m.inherit_option
                    AND NOT m.set_option
                )
            )
    ) THEN
        RAISE EXCEPTION 'OTP outbox executor has an unexpected role membership';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members m
          JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
          JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=m.grantor
         WHERE m.member=v_owner_oid
            OR (
                m.roleid=v_owner_oid
                AND NOT (
                    member_role.rolname='neondb_owner'
                    AND grantor_role.rolname='cloud_admin'
                    AND m.admin_option
                    AND NOT m.inherit_option
                    AND NOT m.set_option
                )
            )
    ) THEN
        RAISE EXCEPTION 'OTP outbox capability owner has an unexpected role membership';
    END IF;

    -- The LOGIN receives no direct relation, column, or sequence ACL entries.
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_class c
          CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
         WHERE c.relnamespace='public'::pg_catalog.regnamespace
           AND c.relacl IS NOT NULL
           AND c.relkind IN ('r','p','v','m','f','S')
           AND acl.grantee=v_login_oid
    ) OR EXISTS (
        SELECT 1
          FROM pg_catalog.pg_attribute a
          JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
          CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
         WHERE c.relnamespace='public'::pg_catalog.regnamespace
           AND a.attacl IS NOT NULL
           AND a.attnum>0 AND NOT a.attisdropped
           AND acl.grantee=v_login_oid
    ) THEN
        RAISE EXCEPTION 'OTP worker LOGIN has direct table/column/sequence ACL entries';
    END IF;

    IF NOT pg_catalog.has_schema_privilege(
           'kappa_otp_worker_runtime_login','public','USAGE')
       OR pg_catalog.has_schema_privilege(
           'kappa_otp_worker_runtime_login','public','CREATE')
    THEN
        RAISE EXCEPTION 'OTP worker LOGIN requires USAGE and must not CREATE in public schema';
    END IF;

    -- The executor is function-only: no direct access to OTP payload/challenge
    -- rows, LinkedIn queue, or external connection/token tables.
    FOREACH v_function_name IN ARRAY ARRAY[
        'public.otp_email_outbox',
        'public.otp_challenges',
        'public.linkedin_publish_queue',
        'public.external_connections'
    ] LOOP
        IF pg_catalog.to_regclass(v_function_name) IS NULL THEN
            RAISE EXCEPTION 'Required protected relation % is missing',v_function_name;
        END IF;
        IF pg_catalog.has_table_privilege(
               'kappa_otp_outbox_worker_executor',v_function_name,'SELECT')
           OR pg_catalog.has_table_privilege(
               'kappa_otp_outbox_worker_executor',v_function_name,'INSERT')
           OR pg_catalog.has_table_privilege(
               'kappa_otp_outbox_worker_executor',v_function_name,'UPDATE')
           OR pg_catalog.has_table_privilege(
               'kappa_otp_outbox_worker_executor',v_function_name,'DELETE')
           OR EXISTS (
               SELECT 1
                 FROM pg_catalog.pg_attribute a
                 JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
                 CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
                WHERE c.oid=pg_catalog.to_regclass(v_function_name)
                  AND a.attacl IS NOT NULL
                  AND a.attnum>0 AND NOT a.attisdropped
                  AND acl.grantee=v_executor_oid
           )
        THEN
            RAISE EXCEPTION 'OTP executor has direct table/column privileges on %',v_function_name;
        END IF;
    END LOOP;

    IF pg_catalog.has_sequence_privilege(
           'kappa_otp_outbox_worker_executor','public.otp_email_outbox_id_seq','USAGE')
       OR pg_catalog.has_sequence_privilege(
           'kappa_otp_outbox_worker_executor','public.otp_email_outbox_id_seq','SELECT')
       OR pg_catalog.has_sequence_privilege(
           'kappa_otp_outbox_worker_executor','public.otp_email_outbox_id_seq','UPDATE')
    THEN
        RAISE EXCEPTION 'OTP executor must not have direct sequence privileges';
    END IF;

    FOREACH v_function_name IN ARRAY ARRAY[
        'public.kappa_otp_outbox_expire_due()',
        'public.kappa_otp_outbox_claim_one()',
        'public.kappa_otp_outbox_mark_dispatching(uuid,uuid,integer)',
        'public.kappa_otp_outbox_mark_sent(uuid,uuid,integer,text)',
        'public.kappa_otp_outbox_mark_failure(uuid,uuid,integer,boolean,text)',
        'public.kappa_otp_outbox_mark_uncertain(uuid,uuid,integer)'
    ] LOOP
        v_function := v_function_name::pg_catalog.regprocedure;

        IF NOT pg_catalog.has_function_privilege(
               'kappa_otp_outbox_worker_executor',v_function,'EXECUTE')
           OR NOT pg_catalog.has_function_privilege(
               'kappa_otp_worker_runtime_login',v_function,'EXECUTE')
        THEN
            RAISE EXCEPTION 'OTP executor/runtime is missing EXECUTE on %',v_function_name;
        END IF;

        IF EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc p
              CROSS JOIN LATERAL pg_catalog.aclexplode(
                  COALESCE(
                      p.proacl,
                      pg_catalog.acldefault('f'::pg_catalog."char",p.proowner)
                  )
              ) acl
             WHERE p.oid=v_function
               AND acl.grantee IN (0,v_login_oid)
               AND acl.privilege_type='EXECUTE'
        ) THEN
            RAISE EXCEPTION 'OTP capability % has PUBLIC or direct LOGIN EXECUTE grant',v_function_name;
        END IF;

        IF NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc p
             WHERE p.oid=v_function
               AND p.proowner=v_owner_oid
               AND 'search_path=pg_catalog'=ANY(COALESCE(p.proconfig,ARRAY[]::text[]))
        ) THEN
            RAISE EXCEPTION 'OTP capability % has unsafe owner/search_path',v_function_name;
        END IF;
    END LOOP;
END;
$kappa$;

-- Read-only postcondition: one exact OTP worker membership.
SELECT member_role.rolname AS member,
       granted_role.rolname AS granted_role,
       m.inherit_option,m.set_option,m.admin_option
  FROM pg_catalog.pg_auth_members m
  JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
  JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
 WHERE member_role.rolname='kappa_otp_worker_runtime_login'
   AND granted_role.rolname='kappa_otp_outbox_worker_executor';

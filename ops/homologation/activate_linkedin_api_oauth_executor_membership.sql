-- LinkedIn API runtime memberships — HOMOLOGATION ONLY.
-- Apply only after identity migration 0062 and publisher profile migrations 0001-0002,
-- capability-role provisioning, CI, and independent review on a disposable DB.
--
-- Grants the web runtime two NOLOGIN roles:
--   * kappa_api_oauth_executor: SECURITY DEFINER LinkedIn OAuth/publication APIs
--   * kappa_api_identity_executor: narrow identity/OTP/consent/audit/account-request DML
-- It does not grant direct table privileges to the LOGIN, set passwords/secrets,
-- or activate the LinkedIn worker. Never run against production/shared DBs.

DO $kappa$
DECLARE
    v_login_oid oid;
    v_executor_oid oid;
    v_identity_executor_oid oid;
    v_identity_owner_oid oid;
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
    v_identity_executor_can_login boolean;
    v_identity_executor_inherit boolean;
    v_identity_executor_super boolean;
    v_identity_executor_createdb boolean;
    v_identity_executor_createrole boolean;
    v_identity_executor_replication boolean;
    v_identity_executor_bypassrls boolean;
    v_membership record;
    v_identity_membership record;
    v_function regprocedure;
    v_identity_function regprocedure;
    v_linkedin_api_functions regprocedure[] := ARRAY[
        'public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer)'::regprocedure,
        'public.kappa_linkedin_oauth_state_valid_for_callback(text)'::regprocedure,
        'public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)'::regprocedure,
        'public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text)'::regprocedure,
        'public.kappa_read_linkedin_connection_status_for_session(text,uuid)'::regprocedure,
        'public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid)'::regprocedure,
        'public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text)'::regprocedure,
        'public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz,uuid)'::regprocedure,
        'public.kappa_list_linkedin_publications_for_session(text,uuid,integer)'::regprocedure
    ];
BEGIN
    SELECT oid,rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
           rolreplication,rolbypassrls
      INTO v_login_oid,v_login_can_login,v_login_inherit,v_login_super,
           v_login_createdb,v_login_createrole,v_login_replication,
           v_login_bypassrls
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_web_runtime_login';

    IF v_login_oid IS NULL
       OR v_login_can_login IS DISTINCT FROM true
       OR v_login_inherit IS DISTINCT FROM true
       OR v_login_super OR v_login_createdb OR v_login_createrole
       OR v_login_replication OR v_login_bypassrls
    THEN
        RAISE EXCEPTION 'kappa_web_runtime_login is missing or violates the non-admin INHERIT LOGIN contract';
    END IF;

    SELECT oid,rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
           rolreplication,rolbypassrls
      INTO v_executor_oid,v_executor_can_login,v_executor_inherit,
           v_executor_super,v_executor_createdb,v_executor_createrole,
           v_executor_replication,v_executor_bypassrls
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_api_oauth_executor';

    IF v_executor_oid IS NULL
       OR v_executor_can_login IS DISTINCT FROM false
       OR v_executor_inherit IS DISTINCT FROM false
       OR v_executor_super OR v_executor_createdb OR v_executor_createrole
       OR v_executor_replication OR v_executor_bypassrls
    THEN
        RAISE EXCEPTION 'kappa_api_oauth_executor is missing or violates the NOLOGIN/NOINHERIT non-admin contract';
    END IF;

    SELECT oid,rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
           rolreplication,rolbypassrls
      INTO v_identity_executor_oid,v_identity_executor_can_login,
           v_identity_executor_inherit,v_identity_executor_super,
           v_identity_executor_createdb,v_identity_executor_createrole,
           v_identity_executor_replication,v_identity_executor_bypassrls
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_api_identity_executor';

    IF v_identity_executor_oid IS NULL
       OR v_identity_executor_can_login IS DISTINCT FROM false
       OR v_identity_executor_inherit IS DISTINCT FROM false
       OR v_identity_executor_super OR v_identity_executor_createdb
       OR v_identity_executor_createrole OR v_identity_executor_replication
       OR v_identity_executor_bypassrls
    THEN
        RAISE EXCEPTION 'kappa_api_identity_executor is missing or violates the NOLOGIN/NOINHERIT non-admin contract';
    END IF;

    SELECT oid INTO v_identity_owner_oid
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_identity_capability_owner';
    IF v_identity_owner_oid IS NULL OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE oid=v_identity_owner_oid
           AND (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb
                OR rolcreaterole OR rolreplication OR rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'kappa_identity_capability_owner is missing or unsafe';
    END IF;

    SELECT inherit_option,set_option,admin_option
      INTO v_membership
      FROM pg_catalog.pg_auth_members
     WHERE member=v_login_oid AND roleid=v_executor_oid;

    IF FOUND THEN
        IF v_membership.inherit_option IS DISTINCT FROM true
           OR v_membership.set_option IS DISTINCT FROM true
           OR v_membership.admin_option IS DISTINCT FROM false
        THEN
            RAISE EXCEPTION 'Existing OAuth executor membership has unsafe options; reconcile manually';
        END IF;
    ELSE
        EXECUTE 'GRANT kappa_api_oauth_executor TO kappa_web_runtime_login '
             || 'WITH INHERIT TRUE, SET TRUE, ADMIN FALSE';
    END IF;

    SELECT inherit_option,set_option,admin_option
      INTO v_identity_membership
      FROM pg_catalog.pg_auth_members
     WHERE member=v_login_oid AND roleid=v_identity_executor_oid;

    IF FOUND THEN
        IF v_identity_membership.inherit_option IS DISTINCT FROM true
           OR v_identity_membership.set_option IS DISTINCT FROM true
           OR v_identity_membership.admin_option IS DISTINCT FROM false
        THEN
            RAISE EXCEPTION 'Existing identity executor membership has unsafe options; reconcile manually';
        END IF;
    ELSE
        EXECUTE 'GRANT kappa_api_identity_executor TO kappa_web_runtime_login '
             || 'WITH INHERIT TRUE, SET TRUE, ADMIN FALSE';
    END IF;

    -- The web login must have exactly these two memberships. Neither executor
    -- may inherit other roles or be granted to another runtime principal.
    -- must be its only member; neither role may participate in any other
    -- membership chain. This prevents accidental privilege inheritance.
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members AS m
          LEFT JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=m.member
          LEFT JOIN pg_catalog.pg_roles AS grantor_role ON grantor_role.oid=m.grantor
         WHERE (m.member=v_login_oid
                AND m.roleid NOT IN (v_executor_oid,v_identity_executor_oid))
            OR (m.roleid=v_login_oid)
            OR (m.member IN (v_executor_oid,v_identity_executor_oid))
            OR (
                m.roleid IN (v_executor_oid,v_identity_executor_oid)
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
        RAISE EXCEPTION 'Web runtime or API executor has an unexpected role membership';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members AS m
          LEFT JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=m.member
          LEFT JOIN pg_catalog.pg_roles AS grantor_role ON grantor_role.oid=m.grantor
         WHERE m.member=v_identity_owner_oid
            OR (
                m.roleid=v_identity_owner_oid
                AND NOT (
                    member_role.rolname='neondb_owner'
                    AND grantor_role.rolname='cloud_admin'
                    AND m.admin_option
                    AND NOT m.inherit_option
                    AND NOT m.set_option
                )
            )
    ) THEN
        RAISE EXCEPTION 'Identity capability owner has an unexpected role membership';
    END IF;

    IF NOT pg_catalog.has_schema_privilege(
           'kappa_web_runtime_login','public','USAGE')
       OR pg_catalog.has_schema_privilege(
           'kappa_web_runtime_login','public','CREATE')
    THEN
        RAISE EXCEPTION 'Web runtime public schema privileges violate the usage-only contract';
    END IF;

    -- Confirm that INHERIT TRUE makes every OAuth and publication capability
    -- executable by the web login, without direct grants to that login.
    FOREACH v_function IN ARRAY v_linkedin_api_functions LOOP
        IF NOT pg_catalog.has_function_privilege(
            'kappa_web_runtime_login',v_function,'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'Web runtime is missing inherited LinkedIn API capability: %',v_function;
        END IF;
        IF EXISTS (
            SELECT 1
              FROM pg_catalog.pg_proc AS p
              CROSS JOIN LATERAL pg_catalog.aclexplode(
                  COALESCE(p.proacl,pg_catalog.acldefault('f'::pg_catalog."char",p.proowner))
              ) AS acl
             WHERE p.oid=v_function
               AND acl.privilege_type='EXECUTE'
               AND acl.grantee IN (0,v_login_oid)
        ) THEN
            RAISE EXCEPTION 'Web runtime has a PUBLIC or direct EXECUTE grant instead of inherited capability: %',v_function;
        END IF;
    END LOOP;

    -- The account-deletion row-lock capability must be inherited through
    -- the identity executor; the web runtime must not UPDATE global admins.
    v_identity_function :=
        'public.kappa_is_global_admin_revoked_for_account_deletion(uuid)'::regprocedure;
    IF NOT pg_catalog.has_function_privilege(
        'kappa_web_runtime_login',v_identity_function,'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'Web runtime is missing the account-deletion lock capability';
    END IF;
    IF pg_catalog.has_table_privilege(
        'kappa_web_runtime_login','public.global_administrators','UPDATE'
    ) THEN
        RAISE EXCEPTION 'Web runtime must not UPDATE global_administrators';
    END IF;

    -- The web LOGIN must not receive direct table/column ACL entries. It
    -- inherits only from the two explicit executor roles.
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_class AS c
          CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) AS acl
         WHERE c.relnamespace='public'::pg_catalog.regnamespace
           AND c.relacl IS NOT NULL
           AND c.relkind IN ('r','p','v','m','f','S')
           AND acl.grantee=v_login_oid
    ) OR EXISTS (
        SELECT 1
          FROM pg_catalog.pg_attribute AS a
          JOIN pg_catalog.pg_class AS c ON c.oid=a.attrelid
          CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) AS acl
         WHERE c.relnamespace='public'::pg_catalog.regnamespace
           AND a.attacl IS NOT NULL
           AND a.attnum>0 AND NOT a.attisdropped
           AND acl.grantee=v_login_oid
    ) THEN
        RAISE EXCEPTION 'Web runtime has direct table/column/sequence ACL entries';
    END IF;

    -- The runtime must receive capabilities only through SECURITY DEFINER
    -- functions, never direct access to queue, approval, or OAuth token tables.
    IF pg_catalog.to_regclass('public.linkedin_publish_queue') IS NOT NULL THEN
        IF pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publish_queue','SELECT')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publish_queue','INSERT')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publish_queue','UPDATE')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publish_queue','DELETE')
        THEN
            RAISE EXCEPTION 'Web runtime has direct LinkedIn queue privileges';
        END IF;
    END IF;
    IF pg_catalog.to_regclass('public.linkedin_publication_approvals') IS NOT NULL THEN
        IF pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publication_approvals','SELECT')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publication_approvals','INSERT')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publication_approvals','UPDATE')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.linkedin_publication_approvals','DELETE')
        THEN
            RAISE EXCEPTION 'Web runtime has direct LinkedIn approval-table privileges';
        END IF;
    END IF;
    IF pg_catalog.to_regclass('public.external_connections') IS NOT NULL THEN
        IF pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.external_connections','SELECT')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.external_connections','INSERT')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.external_connections','UPDATE')
           OR pg_catalog.has_table_privilege(
               'kappa_web_runtime_login','public.external_connections','DELETE')
        THEN
            RAISE EXCEPTION 'Web runtime has direct LinkedIn token-table privileges';
        END IF;
    END IF;

    -- Column-level ACLs do not necessarily appear as table-level privileges.
    -- Reject them explicitly for every column in both protected tables.
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_attribute AS a
          JOIN pg_catalog.pg_class AS c ON c.oid=a.attrelid
          JOIN pg_catalog.pg_namespace AS n ON n.oid=c.relnamespace
         WHERE n.nspname='public'
           AND c.relname IN ('linkedin_publish_queue','linkedin_publication_approvals','external_connections')
           AND a.attnum>0 AND NOT a.attisdropped
           AND (
               pg_catalog.has_column_privilege(
                   'kappa_web_runtime_login',c.oid,a.attnum,'SELECT')
               OR pg_catalog.has_column_privilege(
                   'kappa_web_runtime_login',c.oid,a.attnum,'INSERT')
               OR pg_catalog.has_column_privilege(
                   'kappa_web_runtime_login',c.oid,a.attnum,'UPDATE')
               OR pg_catalog.has_column_privilege(
                   'kappa_web_runtime_login',c.oid,a.attnum,'REFERENCES')
           )
    ) THEN
        RAISE EXCEPTION 'Web runtime has direct LinkedIn queue, approval, or token column privileges';
    END IF;
    IF pg_catalog.to_regclass('public.linkedin_publish_queue_id_seq') IS NOT NULL
       AND (
           pg_catalog.has_sequence_privilege(
               'kappa_web_runtime_login','public.linkedin_publish_queue_id_seq','USAGE')
           OR pg_catalog.has_sequence_privilege(
               'kappa_web_runtime_login','public.linkedin_publish_queue_id_seq','SELECT')
           OR pg_catalog.has_sequence_privilege(
               'kappa_web_runtime_login','public.linkedin_publish_queue_id_seq','UPDATE')
       )
    THEN
        RAISE EXCEPTION 'Web runtime has direct LinkedIn queue sequence privileges';
    END IF;
END;
$kappa$;

-- Read-only postcondition: exactly the two intended membership edges.
SELECT member_role.rolname AS member,
       granted_role.rolname AS granted_role,
       membership.inherit_option,
       membership.set_option,
       membership.admin_option
  FROM pg_catalog.pg_auth_members AS membership
  JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=membership.member
  JOIN pg_catalog.pg_roles AS granted_role ON granted_role.oid=membership.roleid
 WHERE member_role.rolname='kappa_web_runtime_login'
   AND granted_role.rolname IN (
       'kappa_api_oauth_executor',
       'kappa_api_identity_executor'
   )
 ORDER BY granted_role.rolname;

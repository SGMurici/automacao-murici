-- LinkedIn API OAuth executor membership — HOMOLOGATION ONLY.
-- Apply only after migrations 0050–0052 and capability-role provisioning
-- have been reviewed and applied to a disposable homologation database.
--
-- This grants the web runtime only the NOLOGIN OAuth/API executor role.
-- It does not create passwords, change secrets, grant table/sequence access,
-- or activate the LinkedIn worker. Do not run against production/shared DBs.

DO $kappa$
DECLARE
    v_login_oid oid;
    v_executor_oid oid;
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

    SELECT inherit_option,set_option,admin_option
      INTO v_membership
      FROM pg_catalog.pg_auth_members
     WHERE member=v_login_oid AND roleid=v_executor_oid;

    IF FOUND THEN
        IF v_membership.inherit_option IS DISTINCT FROM true
           OR v_membership.set_option IS DISTINCT FROM true
           OR v_membership.admin_option IS DISTINCT FROM false
        THEN
            RAISE EXCEPTION 'Existing web runtime membership has unsafe options; reconcile manually';
        END IF;
    ELSE
        EXECUTE 'GRANT kappa_api_oauth_executor TO kappa_web_runtime_login '
             || 'WITH INHERIT TRUE, SET TRUE, ADMIN FALSE';
    END IF;

    -- The runtime must receive capabilities only through SECURITY DEFINER
    -- functions, never direct access to customer queue or OAuth token tables.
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
END;
$kappa$;

-- Read-only postcondition: exactly the intended membership options.
SELECT member_role.rolname AS member,
       granted_role.rolname AS granted_role,
       membership.inherit_option,
       membership.set_option,
       membership.admin_option
  FROM pg_catalog.pg_auth_members AS membership
  JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=membership.member
  JOIN pg_catalog.pg_roles AS granted_role ON granted_role.oid=membership.roleid
 WHERE member_role.rolname='kappa_web_runtime_login'
   AND granted_role.rolname='kappa_api_oauth_executor';

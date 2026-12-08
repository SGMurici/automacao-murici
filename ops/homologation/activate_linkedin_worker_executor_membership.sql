-- Explicit activation step for LinkedIn publisher worker membership.
-- HOMOLOGATION / RELEASE GATE: do not run until PR review, CI, database
-- migration validation, and credential custody are approved.
--
-- The LOGIN receives SET but NOT INHERIT. Therefore the capability grants
-- below are unavailable until the worker explicitly executes SET ROLE.
-- ADMIN is false: the runtime LOGIN cannot re-grant this capability.
-- This script sets no password and grants no direct table/function privileges.

DO $kappa$
DECLARE
    login_ok boolean;
    executor_ok boolean;
BEGIN
    SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
      INTO login_ok
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_linkedin_publish_worker_runtime_login';

    SELECT NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
           AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
      INTO executor_ok
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_linkedin_publish_worker_executor';

    IF login_ok IS DISTINCT FROM TRUE OR executor_ok IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'LinkedIn worker LOGIN/executor roles missing or have unsafe attributes';
    END IF;
END;
$kappa$;

GRANT kappa_linkedin_publish_worker_executor
   TO kappa_linkedin_publish_worker_runtime_login
   WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- Read-only postcondition: exactly the intended membership options.
SELECT member_role.rolname AS member_login,
       granted_role.rolname AS granted_executor,
       membership.inherit_option,
       membership.set_option,
       membership.admin_option
  FROM pg_catalog.pg_auth_members AS membership
  JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=membership.member
  JOIN pg_catalog.pg_roles AS granted_role ON granted_role.oid=membership.roleid
 WHERE member_role.rolname='kappa_linkedin_publish_worker_runtime_login'
   AND granted_role.rolname='kappa_linkedin_publish_worker_executor';

-- Explicit activation step for LinkedIn publisher worker membership.
-- HOMOLOGATION / RELEASE GATE: do not run until PR review, CI, database
-- migration validation, and credential custody are approved.
--
-- The LOGIN receives SET but NOT INHERIT. Therefore capability grants are
-- unavailable until the worker explicitly executes SET ROLE. ADMIN is false.
-- This script sets no password and grants no direct table/function privileges.

DO $kappa$
DECLARE
    login_oid oid;
    executor_oid oid;
    login_ok boolean;
    executor_ok boolean;
    expected_membership_ok boolean;
    unexpected_login_membership boolean;
    login_granted_to_other_role boolean;
    executor_membership_extra boolean;
    executor_granted_to_other_role boolean;
BEGIN
    SELECT oid, rolcanlogin AND NOT rolinherit
           AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
           AND NOT rolreplication AND NOT rolbypassrls
      INTO login_oid, login_ok
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_linkedin_publish_worker_runtime_login';

    SELECT oid, NOT rolcanlogin AND NOT rolinherit
           AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
           AND NOT rolreplication AND NOT rolbypassrls
      INTO executor_oid, executor_ok
      FROM pg_catalog.pg_roles
     WHERE rolname='kappa_linkedin_publish_worker_executor';

    IF login_oid IS NULL OR executor_oid IS NULL
       OR login_ok IS DISTINCT FROM TRUE
       OR executor_ok IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'LinkedIn worker LOGIN/executor roles missing or have unsafe attributes';
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
         WHERE member=login_oid AND roleid=executor_oid
           AND inherit_option IS FALSE
           AND set_option IS TRUE
           AND admin_option IS FALSE
    ) INTO expected_membership_ok;

    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
         WHERE member=login_oid AND roleid<>executor_oid
    ) INTO unexpected_login_membership;

    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
         WHERE roleid=login_oid
    ) INTO login_granted_to_other_role;

    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
         WHERE member=executor_oid
    ) INTO executor_membership_extra;

    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
         WHERE roleid=executor_oid AND member<>login_oid
    ) INTO executor_granted_to_other_role;

    IF unexpected_login_membership
       OR login_granted_to_other_role
       OR executor_membership_extra
       OR executor_granted_to_other_role THEN
        RAISE EXCEPTION 'LinkedIn worker roles have unexpected role memberships';
    END IF;

    -- Idempotency is allowed only when the existing edge has exact options.
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
         WHERE member=login_oid AND roleid=executor_oid
    ) AND NOT expected_membership_ok THEN
        RAISE EXCEPTION 'LinkedIn worker executor membership has unsafe options';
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

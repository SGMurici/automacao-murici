-- Dedicated worker memberships — HOMOLOGATION RELEASE STEP ONLY.
-- Run only after capability migrations 0032/0037/0038–0047 have been
-- reconciled and reviewed on the disposable branch. Never run on production.
--
-- This script changes role memberships. It is intentionally separate from
-- role creation and must not be executed without explicit release approval.
-- It creates no passwords, secrets, services, or table grants.

DO $kappa$
DECLARE
    role_row record;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_otp_worker_runtime_login'
           AND rolcanlogin AND rolinherit
           AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
           AND NOT rolreplication AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'OTP runtime login is missing or unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_otp_outbox_worker_executor'
           AND NOT rolcanlogin AND NOT rolinherit
           AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
           AND NOT rolreplication AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'OTP executor is missing or unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_gmail_integrations_runtime_login'
           AND rolcanlogin AND rolinherit
           AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
           AND NOT rolreplication AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Gmail runtime login is missing or unsafe';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname='kappa_event_gmail_integrations_executor'
           AND NOT rolcanlogin AND NOT rolinherit
           AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
           AND NOT rolreplication AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Gmail executor is missing or unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members m
          JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
          JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
         WHERE member_role.rolname='kappa_otp_worker_runtime_login'
           AND granted_role.rolname<>'kappa_otp_outbox_worker_executor'
    ) THEN
        RAISE EXCEPTION 'OTP runtime login has unexpected direct memberships';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_auth_members m
          JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
          JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
         WHERE member_role.rolname='kappa_gmail_integrations_runtime_login'
           AND granted_role.rolname<>'kappa_event_gmail_integrations_executor'
    ) THEN
        RAISE EXCEPTION 'Gmail runtime login has unexpected direct memberships';
    END IF;
END;
$kappa$;

-- These GRANTs also normalize an existing membership's options.
GRANT kappa_otp_outbox_worker_executor TO kappa_otp_worker_runtime_login
    WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
GRANT kappa_event_gmail_integrations_executor TO kappa_gmail_integrations_runtime_login
    WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

-- Read-only postcondition: each worker login has exactly its own executor.
SELECT member_role.rolname AS runtime_login,
       granted_role.rolname AS executor,
       m.inherit_option,m.set_option,m.admin_option
  FROM pg_catalog.pg_auth_members m
  JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
  JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
 WHERE member_role.rolname IN (
       'kappa_otp_worker_runtime_login',
       'kappa_gmail_integrations_runtime_login'
 )
 ORDER BY member_role.rolname,granted_role.rolname;

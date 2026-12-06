-- OTP worker executor membership — HOMOLOGATION RELEASE STEP ONLY.
-- Run only after the OTP capability migration and independent review.
-- Never run on production without explicit release approval.
--
-- This normalizes the existing grant; it creates no password, secret,
-- service, table privilege, or additional membership.

DO $otp$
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
END;
$otp$;

-- Updates the existing membership options from SET TRUE to SET FALSE.
GRANT kappa_otp_outbox_worker_executor TO kappa_otp_worker_runtime_login
    WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;

SELECT member_role.rolname AS runtime_login,
       granted_role.rolname AS executor,
       m.inherit_option,m.set_option,m.admin_option
  FROM pg_catalog.pg_auth_members m
  JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
  JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
 WHERE member_role.rolname='kappa_otp_worker_runtime_login';

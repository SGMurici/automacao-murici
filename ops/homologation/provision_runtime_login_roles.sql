-- KAPPA runtime login roles — HOMOLOGATION ONLY
-- Target used for the initial provision: Neon project sweet-dust-48417314,
-- disposable branch br-delicate-snow-b6qpdscm (not production/default).
--
-- This script creates non-admin LOGIN roles without setting passwords and
-- without granting table privileges, function EXECUTE, or memberships. The LinkedIn worker LOGIN is NOINHERIT.
-- Do not run against production or a persistent/customer-data branch.
-- Credentials and workload memberships are intentionally deferred until
-- each workload's capability contract and negative privilege tests are ready.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kappa_web_runtime_login') THEN
        CREATE ROLE kappa_web_runtime_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kappa_scheduler_runtime_login') THEN
        CREATE ROLE kappa_scheduler_runtime_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kappa_otp_worker_runtime_login') THEN
        CREATE ROLE kappa_otp_worker_runtime_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kappa_analytics_runtime_login') THEN
        CREATE ROLE kappa_analytics_runtime_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kappa_gmail_integrations_runtime_login') THEN
        CREATE ROLE kappa_gmail_integrations_runtime_login
            LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kappa_linkedin_publish_worker_runtime_login') THEN
        CREATE ROLE kappa_linkedin_publish_worker_runtime_login
            LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

-- Existing roles are not silently repaired: fail closed if their effective
-- identity differs from the declared contract. The LinkedIn worker LOGIN is
-- NOINHERIT so it cannot inherit executor privileges before SET ROLE.
DO $$
DECLARE
    expected RECORD;
    actual pg_catalog.pg_roles%ROWTYPE;
BEGIN
    FOR expected IN
        SELECT * FROM (VALUES
            ('kappa_web_runtime_login', true),
            ('kappa_scheduler_runtime_login', true),
            ('kappa_otp_worker_runtime_login', true),
            ('kappa_analytics_runtime_login', true),
            ('kappa_gmail_integrations_runtime_login', true),
            ('kappa_linkedin_publish_worker_runtime_login', false)
        ) AS roles(role_name, expected_inherit)
    LOOP
        SELECT * INTO actual
          FROM pg_catalog.pg_roles
         WHERE rolname = expected.role_name;
        IF NOT FOUND
           OR NOT actual.rolcanlogin
           OR actual.rolinherit IS DISTINCT FROM expected.expected_inherit
           OR actual.rolsuper OR actual.rolcreatedb OR actual.rolcreaterole
           OR actual.rolreplication OR actual.rolbypassrls
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_authid a
                 WHERE a.oid = actual.oid AND a.rolpassword IS NOT NULL
           )
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_auth_members m
                 WHERE m.member = actual.oid OR m.roleid = actual.oid
           )
           OR EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_class c
                  CROSS JOIN LATERAL pg_catalog.aclexplode(
                      COALESCE(c.relacl, pg_catalog.acldefault(
                          (CASE WHEN c.relkind = 'S' THEN 'S' ELSE 'r' END)::pg_catalog."char",
                          c.relowner
                      ))
                  ) acl
                 WHERE c.relkind IN ('r','p','v','m','f','S')
                   AND (c.relowner = actual.oid OR acl.grantee = actual.oid)
           )
           OR EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_namespace n
                  CROSS JOIN LATERAL pg_catalog.aclexplode(
                      COALESCE(n.nspacl, pg_catalog.acldefault('n'::pg_catalog."char", n.nspowner))
                  ) acl
                 WHERE n.nspowner = actual.oid OR acl.grantee = actual.oid
           )
           OR EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_proc p
                  CROSS JOIN LATERAL pg_catalog.aclexplode(
                      COALESCE(p.proacl, pg_catalog.acldefault('f'::pg_catalog."char", p.proowner))
                  ) acl
                 WHERE p.proowner = actual.oid
                    OR (acl.grantee = actual.oid AND acl.privilege_type = 'EXECUTE')
           )
           OR EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_default_acl d
                  CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) acl
                 WHERE d.defaclrole = actual.oid
                    OR acl.grantee = actual.oid
           )
           OR EXISTS (
                SELECT 1 FROM information_schema.column_privileges cp
                 WHERE cp.grantee = expected.role_name
           )
        THEN
            RAISE EXCEPTION 'runtime login role % violates the no-secret/no-membership/no-direct-grant contract', expected.role_name;
        END IF;
    END LOOP;
END
$$;

COMMENT ON ROLE kappa_web_runtime_login IS
    'Homologation runtime login. No direct table privileges or capability memberships until API capability contract is frozen.';
COMMENT ON ROLE kappa_scheduler_runtime_login IS
    'Homologation runtime login. No direct table privileges or capability memberships until scheduler capability contract is frozen.';
COMMENT ON ROLE kappa_otp_worker_runtime_login IS
    'Homologation runtime login. No direct table privileges or capability memberships until OTP worker capability contract is frozen.';
COMMENT ON ROLE kappa_analytics_runtime_login IS
    'Homologation runtime login. No direct table privileges or capability memberships until analytics capability contract is frozen.';
COMMENT ON ROLE kappa_gmail_integrations_runtime_login IS
    'Homologation Gmail worker login. No password, direct table privileges or executor membership until migration 0047, CI, independent review and explicit release approval.';
COMMENT ON ROLE kappa_linkedin_publish_worker_runtime_login IS
    'Homologation LinkedIn publisher worker login. No password, direct table privileges or executor membership until CI, independent review and explicit release approval.';

-- Expected postcondition: all six roles have LOGIN=true and all admin
-- attributes false; only the LinkedIn worker LOGIN has INHERIT=false. No passwords,
-- role memberships, direct table grants,
-- sequence grants, or function EXECUTE grants are created by this script.
SELECT rolname, rolcanlogin, rolinherit, rolsuper, rolcreatedb,
       rolcreaterole, rolreplication, rolbypassrls
FROM pg_catalog.pg_roles
WHERE rolname IN (
    'kappa_web_runtime_login',
    'kappa_scheduler_runtime_login',
    'kappa_otp_worker_runtime_login',
    'kappa_analytics_runtime_login',
    'kappa_gmail_integrations_runtime_login',
    'kappa_linkedin_publish_worker_runtime_login'
)
ORDER BY rolname;

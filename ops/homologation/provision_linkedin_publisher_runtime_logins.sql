-- LinkedIn publisher profile runtime LOGIN provisioning — HOMOLOGATION ONLY.
-- Creates only the HTTP API and OTP delivery worker LOGINs required by this
-- profile. It deliberately does not create Gmail, legacy scheduler, or LinkedIn
-- publishing worker LOGINs. The latter remains gated on written LinkedIn
-- authorization and separate runtime approval.
--
-- No password is set here. Configure credentials through the database provider's
-- secure role-password workflow and store connection URLs only in the runtime
-- secret manager. Memberships are separate scripts.

DO $kappa$
DECLARE
    role_name text;
    role_row record;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'kappa_web_runtime_login',
        'kappa_otp_worker_runtime_login'
    ] LOOP
        SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
               rolreplication,rolbypassrls
          INTO role_row
          FROM pg_catalog.pg_roles
         WHERE rolname=role_name;

        IF NOT FOUND THEN
            EXECUTE pg_catalog.format(
                'CREATE ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB '
                'NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                role_name
            );
        ELSIF role_row.rolcanlogin IS DISTINCT FROM true
           OR role_row.rolinherit IS DISTINCT FROM true
           OR role_row.rolsuper OR role_row.rolcreatedb OR role_row.rolcreaterole
           OR role_row.rolreplication OR role_row.rolbypassrls
        THEN
            RAISE EXCEPTION 'Existing runtime LOGIN % violates the profile non-admin contract',role_name;
        END IF;
    END LOOP;
END;
$kappa$;

-- Read-only postcondition. The profile provisions exactly two LOGIN roles here.
SELECT rolname,rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
       rolreplication,rolbypassrls
  FROM pg_catalog.pg_roles
 WHERE rolname IN ('kappa_web_runtime_login','kappa_otp_worker_runtime_login')
 ORDER BY rolname;

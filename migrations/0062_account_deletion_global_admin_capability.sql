-- Narrow global-administrator row-lock capability for account deletion.
-- The HTTP runtime must not receive UPDATE on global_administrators merely to
-- issue SELECT ... FOR UPDATE. The function owner is NOLOGIN/NOINHERIT and the
-- only caller is the dedicated API identity executor.

DO $kappa$
DECLARE
    item text;
    role_row record;
BEGIN
    FOREACH item IN ARRAY ARRAY[
        'kappa_identity_capability_owner',
        'kappa_api_identity_executor'
    ] LOOP
        SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
               rolreplication,rolbypassrls
          INTO role_row
          FROM pg_catalog.pg_roles
         WHERE rolname=item;

        IF NOT FOUND
           OR role_row.rolcanlogin IS DISTINCT FROM false
           OR role_row.rolinherit IS DISTINCT FROM false
           OR role_row.rolsuper OR role_row.rolcreatedb OR role_row.rolcreaterole
           OR role_row.rolreplication OR role_row.rolbypassrls
        THEN
            RAISE EXCEPTION 'Required account-deletion capability role % is missing or unsafe',item;
        END IF;
    END LOOP;
END;
$kappa$;

GRANT USAGE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT CREATE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT SELECT (user_id,status,revoked_at),
      UPDATE (revoked_at)
    ON TABLE public.global_administrators
    TO kappa_identity_capability_owner;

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

COMMENT ON FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid) IS
    'Atomically locks/checks a global-admin grant for account deletion; runtime receives EXECUTE only.';

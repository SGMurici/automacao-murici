-- Forward migration: replace caller-selected event consumers with fixed wrappers.
-- Historical migration 0031 is intentionally left unchanged.
-- Requires five pre-provisioned NOLOGIN executor roles with no runtime members.
-- Do not apply until the event runtime adapters and target role state are reviewed.

DO $kappa$
DECLARE
    owner_role text := 'kappa_event_capability_owner';
    generic_role text := 'kappa_event_worker_executor';
    item text;
    member_role text;
    grantor_role text;
    is_superuser boolean;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = owner_role AND NOT rolsuper AND NOT rolcanlogin
           AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe NOLOGIN capability owner % is missing', owner_role;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = generic_role AND NOT rolsuper AND NOT rolcanlogin
           AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
           AND NOT rolinherit AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'Required safe NOLOGIN generic executor % is missing', generic_role;
    END IF;

    IF pg_catalog.to_regprocedure('public.kappa_claim_event_delivery(text,integer)') IS NULL
       OR pg_catalog.to_regprocedure('public.kappa_ack_event_delivery(bigint,uuid)') IS NULL
       OR pg_catalog.to_regprocedure('public.kappa_retry_event_delivery(bigint,uuid,integer,text)') IS NULL
       OR pg_catalog.to_regprocedure('public.kappa_recover_exhausted_event_leases(text)') IS NULL THEN
        RAISE EXCEPTION 'Historical event capabilities from migration 0031 are missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
        WHERE p.oid = pg_catalog.to_regprocedure('public.kappa_claim_event_delivery(text,integer)')
          AND p.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = owner_role)
    ) THEN
        RAISE EXCEPTION 'Generic event capabilities must be owned by %', owner_role;
    END IF;

    FOREACH item IN ARRAY ARRAY[
        'kappa_event_push_notifications_executor',
        'kappa_event_calendar_sync_executor',
        'kappa_event_gmail_integrations_executor',
        'kappa_event_analytics_executor',
        'kappa_event_lyla_assistant_executor'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles
             WHERE rolname = item AND NOT rolsuper AND NOT rolcanlogin
               AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
               AND NOT rolinherit AND NOT rolbypassrls
        ) THEN
            RAISE EXCEPTION 'Required safe NOLOGIN consumer executor % is missing', item;
        END IF;

        -- No application login may inherit or SET ROLE into a consumer executor
        -- until a separate runtime grant is explicitly reviewed and authorized.
        IF EXISTS (
            SELECT 1
              FROM pg_catalog.pg_auth_members m
              JOIN pg_catalog.pg_roles member_r ON member_r.oid = m.member
              JOIN pg_catalog.pg_roles grantor_r ON grantor_r.oid = m.grantor
             WHERE m.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = item)
                OR (
                    m.roleid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = item)
                    AND NOT (
                        member_r.rolname = 'neondb_owner'
                        AND grantor_r.rolname = 'cloud_admin'
                        AND m.admin_option
                        AND NOT m.inherit_option
                        AND NOT m.set_option
                    )
                )
        ) THEN
            RAISE EXCEPTION 'Consumer executor % has an unexpected membership', item;
        END IF;
    END LOOP;

    -- The fixed wrappers call generic capabilities owned by owner_role.
    -- On managed Neon, the migration principal may have only the non-inheriting
    -- cloud_admin membership. Add a temporary inheriting/SET-capable membership
    -- before wrapper creation so PL/pgSQL validation and ALTER OWNER can succeed.
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format(
            'GRANT %I TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',
            owner_role, CURRENT_USER
        );
        EXECUTE pg_catalog.format(
            'GRANT CREATE ON SCHEMA public TO %I', owner_role
        );
    END IF;
END;
$kappa$;

-- Internal row-locking guard. Runtime roles never receive EXECUTE on this helper.
CREATE OR REPLACE FUNCTION public.kappa_event_delivery_matches_consumer(
    p_delivery_id bigint,
    p_consumer_key text
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
DECLARE
    actual_consumer text;
BEGIN
    IF p_delivery_id IS NULL OR p_delivery_id < 1 OR p_consumer_key IS NULL THEN
        RETURN false;
    END IF;
    SELECT d.consumer_key INTO actual_consumer
      FROM public.kappa_event_deliveries d
     WHERE d.id = p_delivery_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    RETURN actual_consumer = p_consumer_key;
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_claim_event_delivery_push_notifications(p_limit integer DEFAULT 1)
RETURNS TABLE(
    delivery_id bigint,
    event_id uuid,
    lease_token uuid,
    attempts integer,
    consumer_key varchar(40),
    tenant_id uuid,
    event_type varchar(100),
    payload jsonb
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN QUERY
    SELECT * FROM public.kappa_claim_event_delivery('push_notifications', p_limit);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_ack_event_delivery_push_notifications(
    p_delivery_id bigint, p_lease_token uuid
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'push_notifications') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_ack_event_delivery(p_delivery_id, p_lease_token);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_retry_event_delivery_push_notifications(
    p_delivery_id bigint, p_lease_token uuid, p_attempts integer,
    p_error_code text DEFAULT 'consumer_error'
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'push_notifications') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_retry_event_delivery(
        p_delivery_id, p_lease_token, p_attempts, p_error_code
    );
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_recover_exhausted_event_leases_push_notifications()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN public.kappa_recover_exhausted_event_leases('push_notifications');
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_claim_event_delivery_calendar_sync(p_limit integer DEFAULT 1)
RETURNS TABLE(
    delivery_id bigint,
    event_id uuid,
    lease_token uuid,
    attempts integer,
    consumer_key varchar(40),
    tenant_id uuid,
    event_type varchar(100),
    payload jsonb
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN QUERY
    SELECT * FROM public.kappa_claim_event_delivery('calendar_sync', p_limit);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_ack_event_delivery_calendar_sync(
    p_delivery_id bigint, p_lease_token uuid
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'calendar_sync') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_ack_event_delivery(p_delivery_id, p_lease_token);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_retry_event_delivery_calendar_sync(
    p_delivery_id bigint, p_lease_token uuid, p_attempts integer,
    p_error_code text DEFAULT 'consumer_error'
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'calendar_sync') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_retry_event_delivery(
        p_delivery_id, p_lease_token, p_attempts, p_error_code
    );
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_recover_exhausted_event_leases_calendar_sync()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN public.kappa_recover_exhausted_event_leases('calendar_sync');
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_claim_event_delivery_gmail_integrations(p_limit integer DEFAULT 1)
RETURNS TABLE(
    delivery_id bigint,
    event_id uuid,
    lease_token uuid,
    attempts integer,
    consumer_key varchar(40),
    tenant_id uuid,
    event_type varchar(100),
    payload jsonb
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN QUERY
    SELECT * FROM public.kappa_claim_event_delivery('gmail_integrations', p_limit);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_ack_event_delivery_gmail_integrations(
    p_delivery_id bigint, p_lease_token uuid
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'gmail_integrations') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_ack_event_delivery(p_delivery_id, p_lease_token);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_retry_event_delivery_gmail_integrations(
    p_delivery_id bigint, p_lease_token uuid, p_attempts integer,
    p_error_code text DEFAULT 'consumer_error'
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'gmail_integrations') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_retry_event_delivery(
        p_delivery_id, p_lease_token, p_attempts, p_error_code
    );
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_recover_exhausted_event_leases_gmail_integrations()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN public.kappa_recover_exhausted_event_leases('gmail_integrations');
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_claim_event_delivery_analytics(p_limit integer DEFAULT 1)
RETURNS TABLE(
    delivery_id bigint,
    event_id uuid,
    lease_token uuid,
    attempts integer,
    consumer_key varchar(40),
    tenant_id uuid,
    event_type varchar(100),
    payload jsonb
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN QUERY
    SELECT * FROM public.kappa_claim_event_delivery('analytics', p_limit);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_ack_event_delivery_analytics(
    p_delivery_id bigint, p_lease_token uuid
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'analytics') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_ack_event_delivery(p_delivery_id, p_lease_token);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_retry_event_delivery_analytics(
    p_delivery_id bigint, p_lease_token uuid, p_attempts integer,
    p_error_code text DEFAULT 'consumer_error'
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'analytics') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_retry_event_delivery(
        p_delivery_id, p_lease_token, p_attempts, p_error_code
    );
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_recover_exhausted_event_leases_analytics()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN public.kappa_recover_exhausted_event_leases('analytics');
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_claim_event_delivery_lyla_assistant(p_limit integer DEFAULT 1)
RETURNS TABLE(
    delivery_id bigint,
    event_id uuid,
    lease_token uuid,
    attempts integer,
    consumer_key varchar(40),
    tenant_id uuid,
    event_type varchar(100),
    payload jsonb
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN QUERY
    SELECT * FROM public.kappa_claim_event_delivery('lyla_assistant', p_limit);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_ack_event_delivery_lyla_assistant(
    p_delivery_id bigint, p_lease_token uuid
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'lyla_assistant') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_ack_event_delivery(p_delivery_id, p_lease_token);
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_retry_event_delivery_lyla_assistant(
    p_delivery_id bigint, p_lease_token uuid, p_attempts integer,
    p_error_code text DEFAULT 'consumer_error'
)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    IF NOT public.kappa_event_delivery_matches_consumer(p_delivery_id, 'lyla_assistant') THEN
        RETURN false;
    END IF;
    RETURN public.kappa_retry_event_delivery(
        p_delivery_id, p_lease_token, p_attempts, p_error_code
    );
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_recover_exhausted_event_leases_lyla_assistant()
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
BEGIN
    RETURN public.kappa_recover_exhausted_event_leases('lyla_assistant');
END;
$kappa$;

-- The generic functions remain available only to their NOLOGIN owner.
REVOKE ALL ON FUNCTION public.kappa_event_delivery_matches_consumer(bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_event_delivery_matches_consumer(bigint, text)
    FROM kappa_event_worker_executor;

REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery(text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery(bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery(bigint, uuid, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases(text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery(text, integer)
    FROM kappa_event_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery(bigint, uuid)
    FROM kappa_event_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery(bigint, uuid, integer, text)
    FROM kappa_event_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases(text)
    FROM kappa_event_worker_executor;


REVOKE ALL ON FUNCTION public.kappa_event_delivery_matches_consumer(bigint, text) FROM kappa_event_push_notifications_executor;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery(text, integer) FROM kappa_event_push_notifications_executor;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery(bigint, uuid) FROM kappa_event_push_notifications_executor;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery(bigint, uuid, integer, text) FROM kappa_event_push_notifications_executor;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases(text) FROM kappa_event_push_notifications_executor;
REVOKE ALL ON FUNCTION public.kappa_event_delivery_matches_consumer(bigint, text) FROM kappa_event_calendar_sync_executor;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery(text, integer) FROM kappa_event_calendar_sync_executor;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery(bigint, uuid) FROM kappa_event_calendar_sync_executor;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery(bigint, uuid, integer, text) FROM kappa_event_calendar_sync_executor;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases(text) FROM kappa_event_calendar_sync_executor;
REVOKE ALL ON FUNCTION public.kappa_event_delivery_matches_consumer(bigint, text) FROM kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery(text, integer) FROM kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery(bigint, uuid) FROM kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery(bigint, uuid, integer, text) FROM kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases(text) FROM kappa_event_gmail_integrations_executor;
REVOKE ALL ON FUNCTION public.kappa_event_delivery_matches_consumer(bigint, text) FROM kappa_event_analytics_executor;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery(text, integer) FROM kappa_event_analytics_executor;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery(bigint, uuid) FROM kappa_event_analytics_executor;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery(bigint, uuid, integer, text) FROM kappa_event_analytics_executor;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases(text) FROM kappa_event_analytics_executor;
REVOKE ALL ON FUNCTION public.kappa_event_delivery_matches_consumer(bigint, text) FROM kappa_event_lyla_assistant_executor;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery(text, integer) FROM kappa_event_lyla_assistant_executor;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery(bigint, uuid) FROM kappa_event_lyla_assistant_executor;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery(bigint, uuid, integer, text) FROM kappa_event_lyla_assistant_executor;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases(text) FROM kappa_event_lyla_assistant_executor;

GRANT USAGE ON SCHEMA public TO
    kappa_event_push_notifications_executor,
    kappa_event_calendar_sync_executor,
    kappa_event_gmail_integrations_executor,
    kappa_event_analytics_executor,
    kappa_event_lyla_assistant_executor;

REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery_push_notifications(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery_push_notifications(bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery_push_notifications(bigint, uuid, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases_push_notifications() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery_calendar_sync(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery_calendar_sync(bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery_calendar_sync(bigint, uuid, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases_calendar_sync() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery_gmail_integrations(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery_gmail_integrations(bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery_gmail_integrations(bigint, uuid, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases_gmail_integrations() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery_analytics(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery_analytics(bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery_analytics(bigint, uuid, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases_analytics() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_claim_event_delivery_lyla_assistant(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_ack_event_delivery_lyla_assistant(bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_retry_event_delivery_lyla_assistant(bigint, uuid, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_recover_exhausted_event_leases_lyla_assistant() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.kappa_claim_event_delivery_push_notifications(integer) TO kappa_event_push_notifications_executor;
GRANT EXECUTE ON FUNCTION public.kappa_ack_event_delivery_push_notifications(bigint, uuid) TO kappa_event_push_notifications_executor;
GRANT EXECUTE ON FUNCTION public.kappa_retry_event_delivery_push_notifications(bigint, uuid, integer, text) TO kappa_event_push_notifications_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_exhausted_event_leases_push_notifications() TO kappa_event_push_notifications_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_event_delivery_calendar_sync(integer) TO kappa_event_calendar_sync_executor;
GRANT EXECUTE ON FUNCTION public.kappa_ack_event_delivery_calendar_sync(bigint, uuid) TO kappa_event_calendar_sync_executor;
GRANT EXECUTE ON FUNCTION public.kappa_retry_event_delivery_calendar_sync(bigint, uuid, integer, text) TO kappa_event_calendar_sync_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_exhausted_event_leases_calendar_sync() TO kappa_event_calendar_sync_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_event_delivery_gmail_integrations(integer) TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_ack_event_delivery_gmail_integrations(bigint, uuid) TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_retry_event_delivery_gmail_integrations(bigint, uuid, integer, text) TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_exhausted_event_leases_gmail_integrations() TO kappa_event_gmail_integrations_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_event_delivery_analytics(integer) TO kappa_event_analytics_executor;
GRANT EXECUTE ON FUNCTION public.kappa_ack_event_delivery_analytics(bigint, uuid) TO kappa_event_analytics_executor;
GRANT EXECUTE ON FUNCTION public.kappa_retry_event_delivery_analytics(bigint, uuid, integer, text) TO kappa_event_analytics_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_exhausted_event_leases_analytics() TO kappa_event_analytics_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_event_delivery_lyla_assistant(integer) TO kappa_event_lyla_assistant_executor;
GRANT EXECUTE ON FUNCTION public.kappa_ack_event_delivery_lyla_assistant(bigint, uuid) TO kappa_event_lyla_assistant_executor;
GRANT EXECUTE ON FUNCTION public.kappa_retry_event_delivery_lyla_assistant(bigint, uuid, integer, text) TO kappa_event_lyla_assistant_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_exhausted_event_leases_lyla_assistant() TO kappa_event_lyla_assistant_executor;

-- Transfer all new SECURITY DEFINER functions to the existing NOLOGIN owner.
-- Temporary membership and schema CREATE are revoked before the migration ends.
DO $kappa$
DECLARE
    owner_role text := 'kappa_event_capability_owner';
    is_superuser boolean;
    item text;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;
    IF NOT is_superuser THEN
        -- Temporary owner membership and schema CREATE were granted before
        -- wrapper creation; do not create a second membership here.
        NULL;
    END IF;

    FOREACH item IN ARRAY ARRAY[
        'public.kappa_event_delivery_matches_consumer(bigint,text)',
        'public.kappa_claim_event_delivery_push_notifications(integer)',
        'public.kappa_ack_event_delivery_push_notifications(bigint,uuid)',
        'public.kappa_retry_event_delivery_push_notifications(bigint,uuid,integer,text)',
        'public.kappa_recover_exhausted_event_leases_push_notifications()',
        'public.kappa_claim_event_delivery_calendar_sync(integer)',
        'public.kappa_ack_event_delivery_calendar_sync(bigint,uuid)',
        'public.kappa_retry_event_delivery_calendar_sync(bigint,uuid,integer,text)',
        'public.kappa_recover_exhausted_event_leases_calendar_sync()',
        'public.kappa_claim_event_delivery_gmail_integrations(integer)',
        'public.kappa_ack_event_delivery_gmail_integrations(bigint,uuid)',
        'public.kappa_retry_event_delivery_gmail_integrations(bigint,uuid,integer,text)',
        'public.kappa_recover_exhausted_event_leases_gmail_integrations()',
        'public.kappa_claim_event_delivery_analytics(integer)',
        'public.kappa_ack_event_delivery_analytics(bigint,uuid)',
        'public.kappa_retry_event_delivery_analytics(bigint,uuid,integer,text)',
        'public.kappa_recover_exhausted_event_leases_analytics()',
        'public.kappa_claim_event_delivery_lyla_assistant(integer)',
        'public.kappa_ack_event_delivery_lyla_assistant(bigint,uuid)',
        'public.kappa_retry_event_delivery_lyla_assistant(bigint,uuid,integer,text)',
        'public.kappa_recover_exhausted_event_leases_lyla_assistant()'
    ]
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %s OWNER TO %I', item::pg_catalog.regprocedure, owner_role
        );
    END LOOP;

    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA public FROM %I', owner_role);
        EXECUTE pg_catalog.format('REVOKE %I FROM %I', owner_role, CURRENT_USER);
    END IF;
END;
$kappa$;

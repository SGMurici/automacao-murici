-- KAPPA capability-owner and executor roles — HOMOLOGATION ONLY.
-- Target for initial rehearsal: Neon project sweet-dust-48417314,
-- disposable branch br-delicate-snow-b6qpdscm (never production/default).
--
-- This script creates only NOLOGIN, NOINHERIT, non-admin capability roles.
-- It does NOT grant memberships, table privileges, schema privileges,
-- function EXECUTE, or create any LOGIN/password.
-- Migration 0037 performs its own membership reconciliation and must be
-- applied only after the executor membership state is inspected.

DO $kappa$
DECLARE
    item text;
    required_roles text[] := ARRAY[
        'kappa_event_capability_owner',
        'kappa_event_worker_executor',
        'kappa_event_push_notifications_executor',
        'kappa_event_calendar_sync_executor',
        'kappa_event_gmail_integrations_executor',
        'kappa_event_analytics_executor',
        'kappa_event_lyla_assistant_executor',
        'kappa_otp_outbox_capability_owner',
        'kappa_otp_outbox_worker_executor',
        'kappa_oauth_capability_owner',
        'kappa_api_oauth_executor',
        'kappa_api_identity_executor',
        'kappa_identity_capability_owner',
        'kappa_linkedin_publish_worker_executor'
    ];
    role_record record;
BEGIN
    FOREACH item IN ARRAY required_roles LOOP
        SELECT * INTO role_record
          FROM pg_catalog.pg_roles
         WHERE rolname=item;

        IF NOT FOUND THEN
            EXECUTE pg_catalog.format(
                'CREATE ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                item
            );
        ELSE
            IF role_record.rolcanlogin
               OR role_record.rolinherit
               OR role_record.rolsuper
               OR role_record.rolcreatedb
               OR role_record.rolcreaterole
               OR role_record.rolreplication
               OR role_record.rolbypassrls THEN
                RAISE EXCEPTION 'Existing capability role % has unsafe attributes; reconcile manually', item;
            END IF;
        END IF;
    END LOOP;
END;
$kappa$;

COMMENT ON ROLE kappa_event_capability_owner IS
    'KAPPA event capability owner; NOLOGIN/NOINHERIT. Do not grant to application logins.';
COMMENT ON ROLE kappa_event_worker_executor IS
    'KAPPA internal generic event executor; NOLOGIN/NOINHERIT. Runtime consumers use fixed wrappers only.';
COMMENT ON ROLE kappa_event_push_notifications_executor IS
    'KAPPA push notification consumer executor; NOLOGIN/NOINHERIT.';
COMMENT ON ROLE kappa_event_calendar_sync_executor IS
    'KAPPA calendar sync consumer executor; NOLOGIN/NOINHERIT.';
COMMENT ON ROLE kappa_event_gmail_integrations_executor IS
    'KAPPA Gmail integration consumer executor; NOLOGIN/NOINHERIT. Dedicated runtime membership is a separate release gate.';
COMMENT ON ROLE kappa_event_analytics_executor IS
    'KAPPA analytics consumer executor; NOLOGIN/NOINHERIT.';
COMMENT ON ROLE kappa_event_lyla_assistant_executor IS
    'KAPPA Lyla assistant executor; NOLOGIN/NOINHERIT.';
COMMENT ON ROLE kappa_otp_outbox_capability_owner IS
    'KAPPA OTP outbox capability owner; NOLOGIN/NOINHERIT.';
COMMENT ON ROLE kappa_otp_outbox_worker_executor IS
    'KAPPA OTP outbox worker executor; NOLOGIN/NOINHERIT. Dedicated runtime membership is a separate release gate.';
COMMENT ON ROLE kappa_oauth_capability_owner IS
    'KAPPA OAuth capability owner; NOLOGIN/NOINHERIT.';
COMMENT ON ROLE kappa_api_oauth_executor IS
    'KAPPA API OAuth executor; NOLOGIN/NOINHERIT. Runtime membership is a separate release gate.';
COMMENT ON ROLE kappa_api_identity_executor IS
    'KAPPA API identity executor; NOLOGIN/NOINHERIT. Receives narrowly scoped identity/OTP/audit/account-request grants; never receives LinkedIn queue/token table access.';
COMMENT ON ROLE kappa_identity_capability_owner IS
    'KAPPA identity capability owner; NOLOGIN/NOINHERIT. Owns narrow SECURITY DEFINER account-deletion authorization capabilities; never grant to runtime logins.';
COMMENT ON ROLE kappa_linkedin_publish_worker_executor IS
    'KAPPA LinkedIn publication capability executor; NOLOGIN/NOINHERIT. Dedicated worker LOGIN membership is a separate release gate.';

-- Read-only postcondition: all required capability roles must be NOLOGIN,
-- NOINHERIT and non-admin. Memberships are intentionally not changed here.
SELECT rolname,rolcanlogin,rolinherit,rolsuper,rolcreatedb,
       rolcreaterole,rolreplication,rolbypassrls
  FROM pg_catalog.pg_roles
 WHERE rolname = ANY(ARRAY[
        'kappa_event_capability_owner',
        'kappa_event_worker_executor',
        'kappa_event_push_notifications_executor',
        'kappa_event_calendar_sync_executor',
        'kappa_event_gmail_integrations_executor',
        'kappa_event_analytics_executor',
        'kappa_event_lyla_assistant_executor',
        'kappa_otp_outbox_capability_owner',
        'kappa_otp_outbox_worker_executor',
        'kappa_oauth_capability_owner',
        'kappa_api_oauth_executor',
        'kappa_api_identity_executor',
        'kappa_identity_capability_owner',
        'kappa_linkedin_publish_worker_executor'
 ])
 ORDER BY rolname;

-- Narrow the LinkedIn capability owner's queue UPDATE rights.
-- 0057 temporarily granted table-wide UPDATE although the SECURITY DEFINER
-- capabilities only need a bounded set of queue columns. Keep the historical
-- migration immutable and revoke the broad grant forward-only.
REVOKE UPDATE ON TABLE public.linkedin_publish_queue
    FROM kappa_oauth_capability_owner;

-- REVOKE of the table-level grant also clears prior column ACL entries.
-- Re-establish only the union of columns used by the audited capabilities.
GRANT UPDATE (
    status,
    external_connection_id,
    attempts,
    locked_at,
    reconciliation_required_at,
    published_at,
    linkedin_post_id,
    linkedin_post_url,
    error_message,
    updated_at,
    lease_token,
    lease_expires_at,
    scheduled_for,
    last_error_code,
    dispatch_intent_at
) ON public.linkedin_publish_queue TO kappa_oauth_capability_owner;

DO $kappa$
DECLARE
    v_column text;
    v_required_columns text[] := ARRAY[
        'status',
        'external_connection_id',
        'attempts',
        'locked_at',
        'reconciliation_required_at',
        'published_at',
        'linkedin_post_id',
        'linkedin_post_url',
        'error_message',
        'updated_at',
        'lease_token',
        'lease_expires_at',
        'scheduled_for',
        'last_error_code',
        'dispatch_intent_at'
    ];
BEGIN
    IF pg_catalog.has_table_privilege(
        'kappa_oauth_capability_owner',
        'public.linkedin_publish_queue',
        'UPDATE'
    ) THEN
        RAISE EXCEPTION 'LinkedIn capability owner still has table-wide queue UPDATE';
    END IF;

    FOREACH v_column IN ARRAY v_required_columns LOOP
        IF NOT pg_catalog.has_column_privilege(
            'kappa_oauth_capability_owner',
            'public.linkedin_publish_queue',
            v_column,
            'UPDATE'
        ) THEN
            RAISE EXCEPTION 'LinkedIn capability owner is missing required queue UPDATE column: %',v_column;
        END IF;
    END LOOP;

    IF pg_catalog.has_table_privilege(
        'kappa_api_oauth_executor',
        'public.linkedin_publish_queue',
        'UPDATE'
    ) OR pg_catalog.has_table_privilege(
        'kappa_linkedin_publish_worker_executor',
        'public.linkedin_publish_queue',
        'UPDATE'
    ) THEN
        RAISE EXCEPTION 'LinkedIn runtime executor unexpectedly has direct queue UPDATE';
    END IF;
END;
$kappa$;

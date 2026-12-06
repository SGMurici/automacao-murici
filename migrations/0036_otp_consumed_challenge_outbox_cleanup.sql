-- Forward correction for OTP outbox rows whose challenge was consumed
-- before SMTP dispatch authorization. Do not rewrite historical migration 0032.
-- Apply only after migration-ledger reconciliation and explicit authorization.

-- Reuse the existing capability owner without leaving the migration
-- principal as a permanent member. If temporary elevation is not permitted,
-- the migration fails without changing the function.
DO $kappa$
DECLARE
    owner_role text := 'kappa_otp_outbox_capability_owner';
    is_superuser boolean;
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Current migration principal is missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = owner_role AND NOT rolcanlogin
           AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
           AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit
    ) THEN
        RAISE EXCEPTION 'Expected safe NOLOGIN OTP capability owner is missing';
    END IF;
    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format('GRANT %I TO %I', owner_role, CURRENT_USER);
    END IF;
END;
$kappa$;

CREATE OR REPLACE FUNCTION public.kappa_otp_outbox_expire_due()
RETURNS TABLE(uncertain integer, failed integer)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $kappa$
DECLARE
    v_uncertain integer := 0;
    v_failed integer := 0;
    v_count integer := 0;
    v_challenge_count integer := 0;
BEGIN
    -- A consumed challenge must not be claimed or retried. Clear its encrypted
    -- payload immediately when its outbox state is pending/processing.
    -- Dispatching is excluded because SMTP may already have accepted the mail.
    WITH consumed AS (
        UPDATE public.otp_email_outbox o
           SET status = 'failed',
               payload_ciphertext = NULL,
               lease_token = NULL,
               lease_expires_at = NULL,
               last_error_code = 'challenge_consumed',
               updated_at = pg_catalog.now()
          FROM public.otp_challenges c
         WHERE c.id = o.challenge_id
           AND c.consumed_at IS NOT NULL
           AND o.status IN ('pending', 'processing')
         RETURNING o.challenge_id
    ),
    finalized AS (
        UPDATE public.otp_challenges c
           SET delivery_status = 'failed',
               delivery_attempted_at = COALESCE(c.delivery_attempted_at, pg_catalog.now())
          FROM consumed x
         WHERE c.id = x.challenge_id
           AND c.delivery_status = 'pending'
         RETURNING c.id
    )
    SELECT (SELECT pg_catalog.count(*)::integer FROM consumed),
           (SELECT pg_catalog.count(*)::integer FROM finalized)
      INTO v_count, v_challenge_count;
    v_failed := v_failed + v_count;

    -- Once SMTP dispatching has been committed, an expired lease is
    -- ambiguous and must become uncertain, never retryable.
    WITH stale_dispatch AS (
        UPDATE public.otp_email_outbox
           SET status = 'uncertain', payload_ciphertext = NULL,
               lease_token = NULL, lease_expires_at = NULL,
               last_error_code = 'delivery_uncertain', updated_at = pg_catalog.now()
         WHERE status = 'dispatching' AND lease_expires_at <= pg_catalog.now()
         RETURNING challenge_id
    ),
    finalized AS (
        UPDATE public.otp_challenges c
           SET delivery_status = 'uncertain',
               delivery_attempted_at = COALESCE(c.delivery_attempted_at, pg_catalog.now()),
               consumed_at = COALESCE(c.consumed_at, pg_catalog.now())
          FROM stale_dispatch s
         WHERE c.id = s.challenge_id AND c.delivery_status = 'pending'
         RETURNING c.id
    )
    SELECT (SELECT pg_catalog.count(*)::integer FROM stale_dispatch),
           (SELECT pg_catalog.count(*)::integer FROM finalized)
      INTO v_uncertain, v_challenge_count;

    -- Preserve the existing expiry and exhausted-attempt behavior.
    WITH expired AS (
        UPDATE public.otp_email_outbox o
           SET status = 'failed', payload_ciphertext = NULL,
               lease_token = NULL, lease_expires_at = NULL,
               last_error_code = CASE
                   WHEN c.expires_at <= pg_catalog.now() THEN 'expired'
                   ELSE 'attempts_exhausted'
               END,
               updated_at = pg_catalog.now()
          FROM public.otp_challenges c
         WHERE c.id = o.challenge_id
           AND (c.expires_at <= pg_catalog.now() OR o.attempts >= 8)
           AND o.status IN ('pending', 'processing')
         RETURNING o.challenge_id
    ),
    finalized AS (
        UPDATE public.otp_challenges c
           SET delivery_status = 'failed',
               delivery_attempted_at = COALESCE(c.delivery_attempted_at, pg_catalog.now()),
               consumed_at = COALESCE(c.consumed_at, pg_catalog.now())
          FROM expired e
         WHERE c.id = e.challenge_id AND c.delivery_status = 'pending'
         RETURNING c.id
    )
    SELECT (SELECT pg_catalog.count(*)::integer FROM expired),
           (SELECT pg_catalog.count(*)::integer FROM finalized)
      INTO v_count, v_challenge_count;
    v_failed := v_failed + v_count;

    RETURN QUERY SELECT v_uncertain, v_failed;
END;
$kappa$;

-- Remove the temporary owner membership. CREATE OR REPLACE preserves the
-- original capability owner and function ACLs from migration 0032.
DO $kappa$
DECLARE
    is_superuser boolean;
    owner_role text := 'kappa_otp_outbox_capability_owner';
BEGIN
    SELECT rolsuper INTO is_superuser
      FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;
    IF NOT is_superuser THEN
        EXECUTE pg_catalog.format('REVOKE %I FROM %I', owner_role, CURRENT_USER);
    END IF;
END;
$kappa$;

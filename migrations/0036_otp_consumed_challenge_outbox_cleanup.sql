-- Forward correction for OTP outbox rows whose challenge was consumed
-- before SMTP dispatch authorization. Do not rewrite historical migration 0032.
-- Apply only after migration-ledger reconciliation and explicit authorization.

CREATE OR REPLACE FUNCTION public.kappa_otp_outbox_expire_due()
RETURNS TABLE(uncertain integer, failed integer)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    v_uncertain integer := 0;
    v_failed integer := 0;
    v_count integer := 0;
BEGIN
    -- A challenge consumed while its outbox row is pending/processing must
    -- never be claimed. Erase the encrypted delivery payload immediately.
    -- A dispatching row is deliberately excluded: its SMTP outcome may be
    -- ambiguous and is handled by the stale-dispatch -> uncertain transition.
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
       AND o.status IN ('pending', 'processing');
    GET DIAGNOSTICS v_count = ROW_COUNT;
    v_failed := v_failed + v_count;

    -- Keep challenge state internally consistent if consumption was recorded
    -- while delivery_status was still pending. Do not overwrite an existing
    -- sent/failed/uncertain state.
    UPDATE public.otp_challenges c
       SET delivery_status = 'failed',
           delivery_attempted_at = COALESCE(c.delivery_attempted_at, pg_catalog.now())
     WHERE c.consumed_at IS NOT NULL
       AND c.delivery_status = 'pending'
       AND EXISTS (
           SELECT 1 FROM public.otp_email_outbox o
            WHERE o.challenge_id = c.id
              AND o.status = 'failed'
              AND o.last_error_code = 'challenge_consumed'
       );

    -- Once SMTP dispatching has been committed, an expired lease is
    -- ambiguous and must become uncertain, never retryable.
    WITH stale_dispatch AS (
        UPDATE public.otp_email_outbox
           SET status = 'uncertain', payload_ciphertext = NULL,
               lease_token = NULL, lease_expires_at = NULL,
               last_error_code = 'delivery_uncertain', updated_at = pg_catalog.now()
         WHERE status = 'dispatching' AND lease_expires_at <= pg_catalog.now()
         RETURNING challenge_id
    )
    UPDATE public.otp_challenges c
       SET delivery_status = 'uncertain',
           delivery_attempted_at = COALESCE(c.delivery_attempted_at, pg_catalog.now()),
           consumed_at = COALESCE(c.consumed_at, pg_catalog.now())
      FROM stale_dispatch s
     WHERE c.id = s.challenge_id AND c.delivery_status = 'pending';
    GET DIAGNOSTICS v_uncertain = ROW_COUNT;

    -- Existing expiry and exhausted-attempt behavior is retained.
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
    )
    UPDATE public.otp_challenges c
       SET delivery_status = 'failed',
           delivery_attempted_at = COALESCE(c.delivery_attempted_at, pg_catalog.now()),
           consumed_at = COALESCE(c.consumed_at, pg_catalog.now())
      FROM expired e
     WHERE c.id = e.challenge_id AND c.delivery_status = 'pending';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    v_failed := v_failed + v_count;

    RETURN QUERY SELECT v_uncertain, v_failed;
END;
$$;

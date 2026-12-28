-- Keep consent decisions as an append-only audit ledger.
-- A user deletion may still erase the user's consent rows through the existing
-- ON DELETE CASCADE relationship; direct mutation/truncation is rejected.

DO $$
BEGIN
    IF pg_catalog.to_regclass('public.consent_events') IS NULL THEN
        RAISE EXCEPTION 'consent_events from migration 0002 is required';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_prevent_consent_event_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    -- Permit only FK-driven cleanup caused by deleting the parent app_user.
    -- A direct DELETE runs at trigger depth 1 and is rejected.
    IF TG_OP = 'DELETE' AND pg_catalog.pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;

    RAISE EXCEPTION 'consent_events is append-only; record a new decision instead'
        USING ERRCODE = '55000';
END;
$$;

DROP TRIGGER IF EXISTS consent_events_reject_update_delete
    ON public.consent_events;
CREATE TRIGGER consent_events_reject_update_delete
    BEFORE UPDATE OR DELETE ON public.consent_events
    FOR EACH ROW
    EXECUTE FUNCTION public.kappa_prevent_consent_event_mutation();

DROP TRIGGER IF EXISTS consent_events_reject_truncate
    ON public.consent_events;
CREATE TRIGGER consent_events_reject_truncate
    BEFORE TRUNCATE ON public.consent_events
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.kappa_prevent_consent_event_mutation();

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.consent_events FROM PUBLIC;
COMMENT ON TABLE public.consent_events IS
    'Append-only consent decision ledger. Record changed decisions as new rows; user deletion may cascade-clean this personal data.';

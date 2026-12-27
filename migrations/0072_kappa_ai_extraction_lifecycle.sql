-- KAPPA Gemini extraction request lifecycle. Source document text is never persisted.
CREATE TABLE IF NOT EXISTS public.kappa_ai_extraction_requests (
    request_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    status text NOT NULL CHECK (status IN ('created','debited','processing','completed','refunded','refund_pending')),
    credits integer NOT NULL CHECK (credits BETWEEN 1 AND 1000),
    result_json jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id,user_id,request_id),
    CHECK ((status='completed') = (result_json IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS kappa_ai_extraction_requests_reconcile_idx
    ON public.kappa_ai_extraction_requests(updated_at)
    WHERE status IN ('created','debited','processing','refund_pending');

REVOKE ALL ON public.kappa_ai_extraction_requests FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON public.kappa_ai_extraction_requests TO kappa_api_oauth_executor;
REVOKE ALL ON public.kappa_ai_extraction_requests FROM kappa_linkedin_publish_worker_executor;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='kappa_api_oauth_executor'
    ) THEN
        RAISE EXCEPTION 'kappa_api_oauth_executor role is required';
    END IF;
    IF pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor',
        'public.kappa_ai_extraction_requests','SELECT') THEN
        RAISE EXCEPTION 'LinkedIn publisher worker must not read AI extraction requests';
    END IF;
END;
$$;

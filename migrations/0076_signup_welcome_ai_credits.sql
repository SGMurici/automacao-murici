-- One-time welcome AI credits for each newly activated personal account/tenant.
-- The grant is ledger-backed, server-authoritative, and committed atomically with signup.

ALTER TABLE public.kappa_ai_credit_ledger
    DROP CONSTRAINT IF EXISTS kappa_ai_credit_ledger_entry_type_check;
ALTER TABLE public.kappa_ai_credit_ledger
    DROP CONSTRAINT IF EXISTS kappa_ai_credit_ledger_source_check;
ALTER TABLE public.kappa_ai_credit_ledger
    DROP CONSTRAINT IF EXISTS kappa_ai_credit_ledger_check;

ALTER TABLE public.kappa_ai_credit_ledger
    ADD CONSTRAINT kappa_ai_credit_ledger_entry_type_check
    CHECK (entry_type IN ('reward_credit','ai_debit','refund','welcome_credit'));
ALTER TABLE public.kappa_ai_credit_ledger
    ADD CONSTRAINT kappa_ai_credit_ledger_source_check
    CHECK (source IN ('admob_ssv','ai_document_extract','manual_refund','welcome_signup'));
ALTER TABLE public.kappa_ai_credit_ledger
    ADD CONSTRAINT kappa_ai_credit_ledger_entry_source_check
    CHECK (
        (entry_type='reward_credit' AND source='admob_ssv' AND external_transaction_id IS NOT NULL)
        OR (entry_type='ai_debit' AND source='ai_document_extract' AND external_transaction_id IS NULL)
        OR (entry_type='refund' AND source='manual_refund')
        OR (entry_type='welcome_credit' AND source='welcome_signup' AND external_transaction_id IS NULL AND credits=15)
    );

CREATE OR REPLACE FUNCTION public.kappa_grant_signup_welcome_credits(
    p_user_id uuid,
    p_tenant_id uuid,
    p_signup_challenge_id uuid
) RETURNS TABLE(granted boolean,balance integer,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $welcome$
DECLARE
    v_entry_id uuid;
    v_balance integer;
    v_idempotency_key text;
BEGIN
    IF p_user_id IS NULL OR p_tenant_id IS NULL OR p_signup_challenge_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::integer,'invalid_request';
        RETURN;
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM public.otp_challenges AS c
         WHERE c.id=p_signup_challenge_id
           AND c.user_id=p_user_id
           AND c.purpose='signup'
           AND c.consumed_at IS NOT NULL
    ) THEN
        RETURN QUERY SELECT false,NULL::integer,'signup_challenge_not_verified';
        RETURN;
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM public.app_users AS u
          JOIN public.tenant_memberships AS m ON m.user_id=u.id
          JOIN public.tenants AS t ON t.id=m.tenant_id
         WHERE u.id=p_user_id
           AND u.status='active'
           AND t.id=p_tenant_id
           AND t.tenant_type='personal'
           AND m.role='owner'
           AND m.status='active'
    ) THEN
        RETURN QUERY SELECT false,NULL::integer,'unauthorized';
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('kappa-welcome:'||p_tenant_id::text||':'||p_user_id::text,0)
    );

    v_idempotency_key := 'welcome-signup:'||p_tenant_id::text||':'||p_user_id::text;

    INSERT INTO public.kappa_ai_credit_ledger(
        tenant_id,user_id,entry_type,credits,source,idempotency_key,
        external_transaction_id,reference_id
    ) VALUES (
        p_tenant_id,p_user_id,'welcome_credit',15,'welcome_signup',
        v_idempotency_key,NULL,p_tenant_id
    )
    ON CONFLICT (idempotency_key) DO NOTHING
    RETURNING id INTO v_entry_id;

    IF v_entry_id IS NULL THEN
        IF EXISTS (
            SELECT 1
              FROM public.kappa_ai_credit_ledger AS l
             WHERE l.idempotency_key=v_idempotency_key
               AND l.tenant_id=p_tenant_id
               AND l.user_id=p_user_id
               AND l.entry_type='welcome_credit'
               AND l.source='welcome_signup'
               AND l.credits=15
               AND l.external_transaction_id IS NULL
        ) THEN
            SELECT b.balance INTO v_balance
              FROM public.kappa_ai_credit_balances AS b
             WHERE b.tenant_id=p_tenant_id AND b.user_id=p_user_id;
            RETURN QUERY SELECT false,COALESCE(v_balance,0),'already_granted';
        ELSE
            RETURN QUERY SELECT false,NULL::integer,'idempotency_conflict';
        END IF;
        RETURN;
    END IF;

    INSERT INTO public.kappa_ai_credit_balances AS b(tenant_id,user_id,balance)
    VALUES (p_tenant_id,p_user_id,15)
    ON CONFLICT (tenant_id,user_id)
    DO UPDATE SET balance=b.balance+15,updated_at=pg_catalog.now()
    RETURNING balance INTO v_balance;

    RETURN QUERY SELECT true,v_balance,'granted';
END;
$welcome$;

ALTER FUNCTION public.kappa_grant_signup_welcome_credits(uuid,uuid,uuid)
    OWNER TO kappa_oauth_capability_owner;
GRANT SELECT (id,user_id,purpose,consumed_at)
    ON public.otp_challenges TO kappa_oauth_capability_owner;
GRANT SELECT (id,tenant_type)
    ON public.tenants TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_grant_signup_welcome_credits(uuid,uuid,uuid)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_grant_signup_welcome_credits(uuid,uuid,uuid)
    TO kappa_api_oauth_executor;

DO $guard$
DECLARE v_owner text; v_secdef boolean;
BEGIN
    SELECT pg_catalog.pg_get_userbyid(p.proowner),p.prosecdef
      INTO v_owner,v_secdef
      FROM pg_catalog.pg_proc AS p
     WHERE p.oid='public.kappa_grant_signup_welcome_credits(uuid,uuid,uuid)'::regprocedure;
    IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner' OR v_secdef IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Welcome credit capability owner/security-definer contract failed';
    END IF;
    IF pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.kappa_ai_credit_ledger','INSERT')
       OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.kappa_ai_credit_balances','UPDATE') THEN
        RAISE EXCEPTION 'API executor must use the welcome-credit capability, not direct ledger writes';
    END IF;
END;
$guard$;

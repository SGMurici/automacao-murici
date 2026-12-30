-- Fix ambiguous output-column reference in signup welcome-credit grant.
-- The RETURNS TABLE output parameter is also named "balance"; qualify the
-- target column so PostgreSQL resolves RETURNING against the INSERT target.
CREATE OR REPLACE FUNCTION kappa_app.kappa_grant_signup_welcome_credits(
    p_user_id uuid,
    p_tenant_id uuid,
    p_signup_challenge_id uuid
)
RETURNS TABLE(granted boolean, balance integer, reason text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog'
AS $function$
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
          FROM kappa_app.otp_challenges AS c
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
          FROM kappa_app.app_users AS u
          JOIN kappa_app.tenant_memberships AS m ON m.user_id=u.id
          JOIN kappa_app.tenants AS t ON t.id=m.tenant_id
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

    INSERT INTO kappa_app.kappa_ai_credit_ledger(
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
              FROM kappa_app.kappa_ai_credit_ledger AS l
             WHERE l.idempotency_key=v_idempotency_key
               AND l.tenant_id=p_tenant_id
               AND l.user_id=p_user_id
               AND l.entry_type='welcome_credit'
               AND l.source='welcome_signup'
               AND l.credits=15
               AND l.external_transaction_id IS NULL
        ) THEN
            SELECT b.balance INTO v_balance
              FROM kappa_app.kappa_ai_credit_balances AS b
             WHERE b.tenant_id=p_tenant_id AND b.user_id=p_user_id;
            RETURN QUERY SELECT false,COALESCE(v_balance,0),'already_granted';
        ELSE
            RETURN QUERY SELECT false,NULL::integer,'idempotency_conflict';
        END IF;
        RETURN;
    END IF;

    INSERT INTO kappa_app.kappa_ai_credit_balances AS b(tenant_id,user_id,balance)
    VALUES (p_tenant_id,p_user_id,15)
    ON CONFLICT (tenant_id,user_id)
    DO UPDATE SET balance=b.balance+15,updated_at=pg_catalog.now()
    RETURNING b.balance INTO v_balance;

    RETURN QUERY SELECT true,v_balance,'granted';
END;
$function$;

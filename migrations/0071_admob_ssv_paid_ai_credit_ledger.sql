-- AdMob SSV-backed paid AI credits. This migration is additive and must be
-- applied only after validation in disposable PostgreSQL 16/18 environments.
-- The raw custom_data token is never stored; only its SHA-256 digest is persisted.

CREATE TABLE public.kappa_ai_credit_balances (
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE RESTRICT,
    balance integer NOT NULL DEFAULT 0 CHECK (balance >= 0),
    updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    PRIMARY KEY (tenant_id,user_id)
);

CREATE TABLE public.kappa_admob_reward_intents (
    id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE RESTRICT,
    client_request_id uuid NOT NULL,
    token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    ad_unit_id varchar(128) NOT NULL CHECK (pg_catalog.length(ad_unit_id) BETWEEN 1 AND 128),
    reward_item varchar(80) NOT NULL CHECK (pg_catalog.length(reward_item) BETWEEN 1 AND 80),
    reward_amount integer NOT NULL CHECK (reward_amount BETWEEN 1 AND 1000),
    credit_amount integer NOT NULL CHECK (credit_amount BETWEEN 1 AND 1000),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','credited','expired')),
    expires_at timestamptz NOT NULL,
    transaction_id varchar(128) UNIQUE,
    reward_timestamp_raw bigint,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    consumed_at timestamptz,
    UNIQUE (tenant_id,user_id,client_request_id),
    CHECK (
        (status='pending' AND consumed_at IS NULL AND transaction_id IS NULL AND reward_timestamp_raw IS NULL)
        OR (status='credited' AND consumed_at IS NOT NULL AND transaction_id IS NOT NULL)
        OR (status='expired' AND consumed_at IS NULL)
    )
);

CREATE INDEX kappa_admob_reward_intents_pending_idx
    ON public.kappa_admob_reward_intents(tenant_id,user_id,expires_at)
    WHERE status='pending';

CREATE TABLE public.kappa_ai_credit_ledger (
    id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE RESTRICT,
    entry_type text NOT NULL CHECK (entry_type IN ('reward_credit','ai_debit','refund')),
    credits integer NOT NULL CHECK (credits BETWEEN 1 AND 1000),
    source text NOT NULL CHECK (source IN ('admob_ssv','ai_document_extract','manual_refund')),
    idempotency_key varchar(180) NOT NULL UNIQUE,
    external_transaction_id varchar(128) UNIQUE,
    reference_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
    CHECK (
        (entry_type='reward_credit' AND source='admob_ssv' AND external_transaction_id IS NOT NULL)
        OR (entry_type='ai_debit' AND source='ai_document_extract' AND external_transaction_id IS NULL)
        OR (entry_type='refund' AND source='manual_refund')
    )
);

CREATE INDEX kappa_ai_credit_ledger_tenant_user_created_idx
    ON public.kappa_ai_credit_ledger(tenant_id,user_id,created_at DESC);

ALTER TABLE public.kappa_ai_credit_balances OWNER TO kappa_oauth_capability_owner;
ALTER TABLE public.kappa_admob_reward_intents OWNER TO kappa_oauth_capability_owner;
ALTER TABLE public.kappa_ai_credit_ledger OWNER TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_create_admob_reward_intent_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_client_request_id uuid,
    p_token_hash text,
    p_ad_unit_id text,
    p_reward_item text,
    p_reward_amount integer,
    p_credit_amount integer,
    p_ttl_seconds integer
) RETURNS TABLE(authorized boolean,intent_id uuid,expires_at timestamptz,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_existing_id uuid;
    v_existing_token_hash text;
    v_existing_status text;
    v_existing_expires_at timestamptz;
    v_existing_ad_unit text;
    v_existing_reward_item text;
    v_existing_reward_amount integer;
    v_existing_credit_amount integer;
    v_pending_count integer;
    v_intent_id uuid;
    v_expires_at timestamptz;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_client_request_id IS NULL
       OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$'
       OR p_ad_unit_id IS NULL OR pg_catalog.length(p_ad_unit_id) NOT BETWEEN 1 AND 128
       OR p_reward_item IS NULL OR pg_catalog.length(p_reward_item) NOT BETWEEN 1 AND 80
       OR p_reward_amount IS NULL OR p_reward_amount NOT BETWEEN 1 AND 1000
       OR p_credit_amount IS NULL OR p_credit_amount NOT BETWEEN 1 AND 1000
       OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 60 AND 86400
    THEN
        RETURN QUERY SELECT false,NULL::uuid,NULL::timestamptz,'invalid_request';
        RETURN;
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::uuid,NULL::timestamptz,'unauthorized';
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(v_tenant_id::text||':'||v_user_id::text,0)
    );

    SELECT i.id,i.token_hash,i.status,i.expires_at,i.ad_unit_id,
           i.reward_item,i.reward_amount,i.credit_amount
      INTO v_existing_id,v_existing_token_hash,v_existing_status,
           v_existing_expires_at,v_existing_ad_unit,v_existing_reward_item,
           v_existing_reward_amount,v_existing_credit_amount
      FROM public.kappa_admob_reward_intents AS i
     WHERE i.tenant_id=v_tenant_id
       AND i.user_id=v_user_id
       AND i.client_request_id=p_client_request_id
     FOR UPDATE;

    IF FOUND THEN
        IF v_existing_token_hash=p_token_hash
           AND v_existing_status='pending'
           AND v_existing_expires_at>pg_catalog.now()
           AND v_existing_ad_unit=p_ad_unit_id
           AND v_existing_reward_item=p_reward_item
           AND v_existing_reward_amount=p_reward_amount
           AND v_existing_credit_amount=p_credit_amount
        THEN
            RETURN QUERY SELECT true,v_existing_id,v_existing_expires_at,'replayed';
        ELSE
            RETURN QUERY SELECT false,v_existing_id,v_existing_expires_at,'duplicate_request';
        END IF;
        RETURN;
    END IF;

    SELECT pg_catalog.count(*)::integer INTO v_pending_count
      FROM public.kappa_admob_reward_intents AS i
     WHERE i.tenant_id=v_tenant_id
       AND i.user_id=v_user_id
       AND i.status='pending'
       AND i.expires_at>pg_catalog.now();

    IF v_pending_count>=3 THEN
        RETURN QUERY SELECT false,NULL::uuid,NULL::timestamptz,'too_many_pending';
        RETURN;
    END IF;

    v_expires_at := pg_catalog.now() + (p_ttl_seconds * INTERVAL '1 second');
    INSERT INTO public.kappa_admob_reward_intents(
        tenant_id,user_id,client_request_id,token_hash,ad_unit_id,
        reward_item,reward_amount,credit_amount,status,expires_at
    ) VALUES (
        v_tenant_id,v_user_id,p_client_request_id,p_token_hash,p_ad_unit_id,
        p_reward_item,p_reward_amount,p_credit_amount,'pending',v_expires_at
    )
    RETURNING id,expires_at INTO v_intent_id,v_expires_at;

    RETURN QUERY SELECT true,v_intent_id,v_expires_at,'created';
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_apply_admob_ssv_reward(
    p_token_hash text,
    p_transaction_id text,
    p_ad_unit_id text,
    p_reward_item text,
    p_reward_amount integer,
    p_reward_timestamp bigint
) RETURNS TABLE(applied boolean,balance integer,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_intent public.kappa_admob_reward_intents%ROWTYPE;
    v_existing_reference uuid;
    v_existing_type text;
    v_entry_id uuid;
    v_balance integer;
BEGIN
    IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$'
       OR p_transaction_id IS NULL OR p_transaction_id !~ '^[0-9a-fA-F]{32,128}$'
       OR p_ad_unit_id IS NULL OR pg_catalog.length(p_ad_unit_id) NOT BETWEEN 1 AND 128
       OR p_reward_item IS NULL OR pg_catalog.length(p_reward_item) NOT BETWEEN 1 AND 80
       OR p_reward_amount IS NULL OR p_reward_amount NOT BETWEEN 1 AND 1000
       OR p_reward_timestamp IS NULL OR p_reward_timestamp<=0
    THEN
        RETURN QUERY SELECT false,NULL::integer,'invalid_callback';
        RETURN;
    END IF;

    SELECT i.* INTO v_intent
      FROM public.kappa_admob_reward_intents AS i
     WHERE i.token_hash=p_token_hash
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT false,NULL::integer,'invalid_intent';
        RETURN;
    END IF;

    SELECT l.reference_id,l.entry_type INTO v_existing_reference,v_existing_type
      FROM public.kappa_ai_credit_ledger AS l
     WHERE l.external_transaction_id=p_transaction_id;
    IF FOUND THEN
        IF v_existing_reference=v_intent.id AND v_existing_type='reward_credit' THEN
            SELECT b.balance INTO v_balance
              FROM public.kappa_ai_credit_balances AS b
             WHERE b.tenant_id=v_intent.tenant_id AND b.user_id=v_intent.user_id;
            RETURN QUERY SELECT false,COALESCE(v_balance,0),'duplicate';
        ELSE
            RETURN QUERY SELECT false,NULL::integer,'transaction_conflict';
        END IF;
        RETURN;
    END IF;

    IF v_intent.status='credited' THEN
        IF v_intent.transaction_id=p_transaction_id THEN
            SELECT b.balance INTO v_balance
              FROM public.kappa_ai_credit_balances AS b
             WHERE b.tenant_id=v_intent.tenant_id AND b.user_id=v_intent.user_id;
            RETURN QUERY SELECT false,COALESCE(v_balance,0),'duplicate';
        ELSE
            RETURN QUERY SELECT false,NULL::integer,'intent_consumed';
        END IF;
        RETURN;
    END IF;

    IF v_intent.status<>'pending'
       OR pg_catalog.now()>v_intent.expires_at+INTERVAL '1 hour'
    THEN
        UPDATE public.kappa_admob_reward_intents
           SET status='expired'
         WHERE id=v_intent.id AND status='pending';
        RETURN QUERY SELECT false,NULL::integer,'intent_expired';
        RETURN;
    END IF;

    IF v_intent.ad_unit_id<>p_ad_unit_id
       OR v_intent.reward_item<>p_reward_item
       OR v_intent.reward_amount<>p_reward_amount
    THEN
        RETURN QUERY SELECT false,NULL::integer,'reward_mismatch';
        RETURN;
    END IF;

    INSERT INTO public.kappa_ai_credit_ledger(
        tenant_id,user_id,entry_type,credits,source,idempotency_key,
        external_transaction_id,reference_id
    ) VALUES (
        v_intent.tenant_id,v_intent.user_id,'reward_credit',
        v_intent.credit_amount,'admob_ssv','admob:'||p_transaction_id,
        p_transaction_id,v_intent.id
    )
    ON CONFLICT DO NOTHING
    RETURNING id INTO v_entry_id;

    IF v_entry_id IS NULL THEN
        SELECT l.reference_id,l.entry_type INTO v_existing_reference,v_existing_type
          FROM public.kappa_ai_credit_ledger AS l
         WHERE l.external_transaction_id=p_transaction_id;
        IF v_existing_reference=v_intent.id AND v_existing_type='reward_credit' THEN
            SELECT b.balance INTO v_balance
              FROM public.kappa_ai_credit_balances AS b
             WHERE b.tenant_id=v_intent.tenant_id AND b.user_id=v_intent.user_id;
            RETURN QUERY SELECT false,COALESCE(v_balance,0),'duplicate';
        ELSE
            RETURN QUERY SELECT false,NULL::integer,'transaction_conflict';
        END IF;
        RETURN;
    END IF;

    INSERT INTO public.kappa_ai_credit_balances AS b(tenant_id,user_id,balance)
    VALUES (v_intent.tenant_id,v_intent.user_id,v_intent.credit_amount)
    ON CONFLICT (tenant_id,user_id)
    DO UPDATE SET balance=b.balance+EXCLUDED.balance,updated_at=pg_catalog.now()
    RETURNING balance INTO v_balance;

    UPDATE public.kappa_admob_reward_intents
       SET status='credited',consumed_at=pg_catalog.now(),
           transaction_id=p_transaction_id,reward_timestamp_raw=p_reward_timestamp
     WHERE id=v_intent.id AND status='pending';

    RETURN QUERY SELECT true,v_balance,'credited';
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_debit_paid_ai_credit_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_client_request_id uuid,
    p_credits integer
) RETURNS TABLE(debited boolean,balance integer,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_idempotency_key text;
    v_existing_id uuid;
    v_existing_credits integer;
    v_existing_type text;
    v_balance integer;
    v_entry_id uuid;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_client_request_id IS NULL
       OR p_credits IS NULL OR p_credits NOT BETWEEN 1 AND 1000
    THEN
        RETURN QUERY SELECT false,NULL::integer,'invalid_request';
        RETURN;
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::integer,'unauthorized';
        RETURN;
    END IF;

    v_idempotency_key := 'ai-debit:'||v_tenant_id::text||':'||v_user_id::text||':'||p_client_request_id::text;

    SELECT l.id,l.credits,l.entry_type INTO v_existing_id,v_existing_credits,v_existing_type
      FROM public.kappa_ai_credit_ledger AS l
     WHERE l.idempotency_key=v_idempotency_key
       AND l.tenant_id=v_tenant_id AND l.user_id=v_user_id;
    IF FOUND THEN
        SELECT b.balance INTO v_balance
          FROM public.kappa_ai_credit_balances AS b
         WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;
        IF v_existing_credits=p_credits AND v_existing_type='ai_debit' THEN
            RETURN QUERY SELECT true,COALESCE(v_balance,0),'already_debited';
        ELSE
            RETURN QUERY SELECT false,COALESCE(v_balance,0),'idempotency_conflict';
        END IF;
        RETURN;
    END IF;

    INSERT INTO public.kappa_ai_credit_balances(tenant_id,user_id,balance)
    VALUES (v_tenant_id,v_user_id,0)
    ON CONFLICT (tenant_id,user_id) DO NOTHING;

    SELECT b.balance INTO v_balance
      FROM public.kappa_ai_credit_balances AS b
     WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id
     FOR UPDATE;

    SELECT l.id,l.credits,l.entry_type INTO v_existing_id,v_existing_credits,v_existing_type
      FROM public.kappa_ai_credit_ledger AS l
     WHERE l.idempotency_key=v_idempotency_key
       AND l.tenant_id=v_tenant_id AND l.user_id=v_user_id;
    IF FOUND THEN
        IF v_existing_credits=p_credits AND v_existing_type='ai_debit' THEN
            RETURN QUERY SELECT true,v_balance,'already_debited';
        ELSE
            RETURN QUERY SELECT false,v_balance,'idempotency_conflict';
        END IF;
        RETURN;
    END IF;

    IF v_balance<p_credits THEN
        RETURN QUERY SELECT false,v_balance,'insufficient_credits';
        RETURN;
    END IF;

    INSERT INTO public.kappa_ai_credit_ledger(
        tenant_id,user_id,entry_type,credits,source,idempotency_key,
        external_transaction_id,reference_id
    ) VALUES (
        v_tenant_id,v_user_id,'ai_debit',p_credits,'ai_document_extract',
        v_idempotency_key,NULL,p_client_request_id
    )
    ON CONFLICT DO NOTHING
    RETURNING id INTO v_entry_id;

    IF v_entry_id IS NULL THEN
        SELECT b.balance INTO v_balance
          FROM public.kappa_ai_credit_balances AS b
         WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;
        RETURN QUERY SELECT false,COALESCE(v_balance,0),'idempotency_conflict';
        RETURN;
    END IF;

    UPDATE public.kappa_ai_credit_balances AS b
       SET balance=b.balance-p_credits,updated_at=pg_catalog.now()
     WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id
     RETURNING b.balance INTO v_balance;

    RETURN QUERY SELECT true,v_balance,'debited';
END;
$$;

CREATE OR REPLACE FUNCTION public.kappa_refund_paid_ai_credit_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_client_request_id uuid,
    p_credits integer
) RETURNS TABLE(refunded boolean,balance integer,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_debit_key text;
    v_refund_key text;
    v_debit_credits integer;
    v_debit_type text;
    v_refund_id uuid;
    v_balance integer;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}
    p_session_token_hash text,
    p_tenant_id uuid
) RETURNS TABLE(authorized boolean,balance integer,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_balance integer;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL
    THEN
        RETURN QUERY SELECT false,0,'invalid_request';
        RETURN;
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,0,'unauthorized';
        RETURN;
    END IF;

    SELECT b.balance INTO v_balance
      FROM public.kappa_ai_credit_balances AS b
     WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;

    RETURN QUERY SELECT true,COALESCE(v_balance,0),'ok';
END;
$$;

ALTER FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)
    OWNER TO kappa_oauth_capability_owner;

REVOKE ALL ON public.kappa_ai_credit_balances,
              public.kappa_admob_reward_intents,
              public.kappa_ai_credit_ledger
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
GRANT SELECT,INSERT,UPDATE,DELETE
    ON public.kappa_ai_credit_balances,
       public.kappa_admob_reward_intents,
       public.kappa_ai_credit_ledger
    TO kappa_oauth_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;

GRANT EXECUTE ON FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)
    TO kappa_api_oauth_executor;

DO $$
DECLARE
    f regprocedure;
    v_owner text;
    v_config text[];
    v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)'::regprocedure,
        'public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)'::regprocedure,
        'public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)'::regprocedure,
        'public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef
          FROM pg_catalog.pg_proc AS p WHERE p.oid=f;
        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
           OR v_secdef IS DISTINCT FROM true
           OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
           OR NOT pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
           OR pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc AS p
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                ) AS acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'AdMob paid AI credit capability invariant failed'; END IF;
    END LOOP;
END;
$$;

       OR p_tenant_id IS NULL OR p_client_request_id IS NULL
       OR p_credits IS NULL OR p_credits NOT BETWEEN 1 AND 1000
    THEN
        RETURN QUERY SELECT false,NULL::integer,'invalid_request';
        RETURN;
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::integer,'unauthorized';
        RETURN;
    END IF;

    v_debit_key := 'ai-debit:'||v_tenant_id::text||':'||v_user_id::text||':'||p_client_request_id::text;
    v_refund_key := 'ai-refund:'||v_tenant_id::text||':'||v_user_id::text||':'||p_client_request_id::text;

    SELECT l.credits,l.entry_type INTO v_debit_credits,v_debit_type
      FROM public.kappa_ai_credit_ledger AS l
     WHERE l.idempotency_key=v_debit_key
       AND l.tenant_id=v_tenant_id AND l.user_id=v_user_id
     FOR UPDATE;
    IF NOT FOUND THEN
        SELECT b.balance INTO v_balance
          FROM public.kappa_ai_credit_balances AS b
         WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;
        RETURN QUERY SELECT false,COALESCE(v_balance,0),'debit_not_found';
        RETURN;
    END IF;

    IF v_debit_type<>'ai_debit' OR v_debit_credits<>p_credits THEN
        SELECT b.balance INTO v_balance
          FROM public.kappa_ai_credit_balances AS b
         WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;
        RETURN QUERY SELECT false,COALESCE(v_balance,0),'debit_mismatch';
        RETURN;
    END IF;

    SELECT l.id INTO v_refund_id
      FROM public.kappa_ai_credit_ledger AS l
     WHERE l.idempotency_key=v_refund_key
       AND l.tenant_id=v_tenant_id AND l.user_id=v_user_id
     FOR UPDATE;
    IF FOUND THEN
        SELECT b.balance INTO v_balance
          FROM public.kappa_ai_credit_balances AS b
         WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;
        RETURN QUERY SELECT true,COALESCE(v_balance,0),'already_refunded';
        RETURN;
    END IF;

    SELECT b.balance INTO v_balance
      FROM public.kappa_ai_credit_balances AS b
     WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT false,0,'balance_missing';
        RETURN;
    END IF;

    INSERT INTO public.kappa_ai_credit_ledger(
        tenant_id,user_id,entry_type,credits,source,idempotency_key,
        external_transaction_id,reference_id
    ) VALUES (
        v_tenant_id,v_user_id,'refund',p_credits,'manual_refund',
        v_refund_key,NULL,p_client_request_id
    )
    ON CONFLICT DO NOTHING
    RETURNING id INTO v_refund_id;

    IF v_refund_id IS NULL THEN
        SELECT l.id INTO v_refund_id
          FROM public.kappa_ai_credit_ledger AS l
         WHERE l.idempotency_key=v_refund_key
           AND l.tenant_id=v_tenant_id AND l.user_id=v_user_id;
        IF v_refund_id IS NOT NULL THEN
            SELECT b.balance INTO v_balance
              FROM public.kappa_ai_credit_balances AS b
             WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;
            RETURN QUERY SELECT true,COALESCE(v_balance,0),'already_refunded';
        ELSE
            RETURN QUERY SELECT false,v_balance,'refund_conflict';
        END IF;
        RETURN;
    END IF;

    UPDATE public.kappa_ai_credit_balances AS b
       SET balance=b.balance+p_credits,updated_at=pg_catalog.now()
     WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id
     RETURNING b.balance INTO v_balance;

    RETURN QUERY SELECT true,v_balance,'refunded';
END;
$;

CREATE OR REPLACE FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(
    p_session_token_hash text,
    p_tenant_id uuid
) RETURNS TABLE(authorized boolean,balance integer,reason text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_balance integer;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL
    THEN
        RETURN QUERY SELECT false,0,'invalid_request';
        RETURN;
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM public.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,0,'unauthorized';
        RETURN;
    END IF;

    SELECT b.balance INTO v_balance
      FROM public.kappa_ai_credit_balances AS b
     WHERE b.tenant_id=v_tenant_id AND b.user_id=v_user_id;

    RETURN QUERY SELECT true,COALESCE(v_balance,0),'ok';
END;
$$;

ALTER FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)
    OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)
    OWNER TO kappa_oauth_capability_owner;

REVOKE ALL ON public.kappa_ai_credit_balances,
              public.kappa_admob_reward_intents,
              public.kappa_ai_credit_ledger
    FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
GRANT SELECT,INSERT,UPDATE,DELETE
    ON public.kappa_ai_credit_balances,
       public.kappa_admob_reward_intents,
       public.kappa_ai_credit_ledger
    TO kappa_oauth_capability_owner;

REVOKE ALL ON FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;

GRANT EXECUTE ON FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)
    TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)
    TO kappa_api_oauth_executor;

DO $$
DECLARE
    f regprocedure;
    v_owner text;
    v_config text[];
    v_secdef boolean;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer)'::regprocedure,
        'public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint)'::regprocedure,
        'public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer)'::regprocedure,
        'public.kappa_get_paid_ai_credit_balance_for_session(text,uuid)'::regprocedure
    ] LOOP
        SELECT pg_catalog.pg_get_userbyid(p.proowner),p.proconfig,p.prosecdef
          INTO v_owner,v_config,v_secdef
          FROM pg_catalog.pg_proc AS p WHERE p.oid=f;
        IF v_owner IS DISTINCT FROM 'kappa_oauth_capability_owner'
           OR v_secdef IS DISTINCT FROM true
           OR NOT COALESCE(v_config @> ARRAY['search_path=pg_catalog'],false)
           OR NOT pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
           OR pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
           OR EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc AS p
                CROSS JOIN LATERAL pg_catalog.aclexplode(
                    COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                ) AS acl
                WHERE p.oid=f AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
           )
        THEN RAISE EXCEPTION 'AdMob paid AI credit capability invariant failed'; END IF;
    END LOOP;
END;
$$;

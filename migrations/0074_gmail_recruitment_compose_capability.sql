-- PR #97: separate least-privilege Gmail recruitment connection with read + draft scopes.
-- Existing gmail_read integrations and event worker remain unchanged.
DO $kappa$
DECLARE is_superuser boolean;
BEGIN
  SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
  IF NOT is_superuser THEN
    EXECUTE pg_catalog.format('GRANT kappa_oauth_capability_owner TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',CURRENT_USER);
    EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
  END IF;
END;
$kappa$;

DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='kappa_oauth_capability_owner' AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit AND NOT rolbypassrls)
 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='kappa_api_oauth_executor' AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolinherit AND NOT rolbypassrls)
 THEN RAISE EXCEPTION 'Safe Gmail capability roles are required'; END IF;
 IF pg_catalog.to_regprocedure('public.kappa_resolve_session_tenant_context(text,uuid,boolean)') IS NULL
 THEN RAISE EXCEPTION 'Session tenant resolver prerequisite missing'; END IF;
END;
$$;

CREATE TABLE public.kappa_gmail_recruitment_oauth_states (
 state_hash char(64) PRIMARY KEY,
 user_id uuid NOT NULL,
 tenant_id uuid NOT NULL,
 pkce_verifier_ciphertext bytea NOT NULL,
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
 CHECK (state_hash::text ~ '^[0-9a-f]{64}$'),
 CHECK (pg_catalog.octet_length(pkce_verifier_ciphertext)>0)
);
CREATE INDEX kappa_gmail_recruitment_oauth_states_expiry_idx
 ON public.kappa_gmail_recruitment_oauth_states(expires_at) WHERE consumed_at IS NULL;

CREATE TABLE public.kappa_gmail_recruitment_connections (
 id uuid PRIMARY KEY,
 tenant_id uuid NOT NULL,
 user_id uuid NOT NULL,
 google_account text NOT NULL CHECK (pg_catalog.length(google_account) BETWEEN 3 AND 320),
 granted_scopes text[] NOT NULL CHECK (
   granted_scopes = ARRAY[
    'https://www.googleapis.com/auth/gmail.compose',
    'https://www.googleapis.com/auth/gmail.readonly'
   ]::text[]
 ),
 access_token_ciphertext bytea NOT NULL,
 refresh_token_ciphertext bytea NOT NULL,
 token_expires_at timestamptz NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked','reauthorization_required')),
 created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
 updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
 revoked_at timestamptz,
 UNIQUE(tenant_id,user_id),
 CHECK(pg_catalog.octet_length(access_token_ciphertext)>0),
 CHECK(pg_catalog.octet_length(refresh_token_ciphertext)>0)
);
CREATE INDEX kappa_gmail_recruitment_connections_owner_idx
 ON public.kappa_gmail_recruitment_connections(tenant_id,user_id,status);

REVOKE ALL ON public.kappa_gmail_recruitment_oauth_states FROM PUBLIC,kappa_api_oauth_executor;
REVOKE ALL ON public.kappa_gmail_recruitment_connections FROM PUBLIC,kappa_api_oauth_executor;
GRANT USAGE ON SCHEMA public TO kappa_oauth_capability_owner;
GRANT SELECT,INSERT,UPDATE,DELETE ON public.kappa_gmail_recruitment_oauth_states TO kappa_oauth_capability_owner;
GRANT SELECT,INSERT,UPDATE ON public.kappa_gmail_recruitment_connections TO kappa_oauth_capability_owner;
GRANT SELECT(id,status,deleted_at) ON public.app_users TO kappa_oauth_capability_owner;
GRANT SELECT(tenant_id,user_id,status) ON public.tenant_memberships TO kappa_oauth_capability_owner;


-- Draft creation changes the mailbox and therefore requires a separate, explicit
-- processing/draft consent. The existing read-only consent is not reused.
GRANT SELECT(id,user_id,tenant_id,purpose,policy_version,decision,event_sequence)
 ON public.consent_events TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_gmail_recruitment_draft_consent_is_granted(p_user uuid,p_tenant uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $
 SELECT EXISTS(
  SELECT 1 FROM public.consent_events e
  WHERE e.user_id=p_user AND e.tenant_id=p_tenant
    AND e.purpose='gmail_recruitment_draft'
    AND e.policy_version='gmail-recruitment-draft-v1'
    AND e.decision='granted'
    AND e.event_sequence=(SELECT pg_catalog.max(latest.event_sequence) FROM public.consent_events latest
      WHERE latest.user_id=p_user AND latest.tenant_id=p_tenant AND latest.purpose='gmail_recruitment_draft')
 );
$;

CREATE OR REPLACE FUNCTION public.kappa_record_gmail_recruitment_draft_consent_for_session(
 p_session_hash text,p_tenant uuid,p_decision text
) RETURNS TABLE(decision text,policy_version text,event_sequence bigint,decided_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $
DECLARE v_user uuid; v_tenant uuid;
BEGIN
 IF p_decision IS NULL OR p_decision NOT IN ('granted','denied','revoked') THEN
  RAISE EXCEPTION 'Invalid Gmail recruitment draft consent decision';
 END IF;
 SELECT user_id,tenant_id INTO v_user,v_tenant
 FROM public.kappa_resolve_session_tenant_context(p_session_hash,p_tenant,false);
 IF v_user IS NULL OR v_tenant IS NULL THEN RAISE EXCEPTION 'Active session and tenant membership required'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_user::text,0));
 RETURN QUERY
 INSERT INTO public.consent_events(id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
 VALUES(pg_catalog.gen_random_uuid(),v_user,v_tenant,'gmail_recruitment_draft','gmail-recruitment-draft-v1',
 p_decision,'gmail_recruitment_settings',pg_catalog.now(),
 pg_catalog.jsonb_build_object('surface','gmail_recruitment','scope','gmail.compose'))
 RETURNING consent_events.decision::text,consent_events.policy_version::text,
 consent_events.event_sequence,consent_events.decided_at;
END; $;

CREATE OR REPLACE FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(
 p_session_hash text,p_tenant uuid,p_state_hash text,p_verifier_ciphertext bytea,p_ttl integer
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_user uuid; v_tenant uuid;
BEGIN
 IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$' OR p_verifier_ciphertext IS NULL
 OR pg_catalog.octet_length(p_verifier_ciphertext) NOT BETWEEN 1 AND 4096
 OR p_ttl NOT BETWEEN 60 AND 900 THEN RAISE EXCEPTION 'Invalid Gmail recruitment OAuth state'; END IF;
 SELECT user_id,tenant_id INTO v_user,v_tenant
 FROM public.kappa_resolve_session_tenant_context(p_session_hash,p_tenant,true);
 IF v_user IS NULL OR v_tenant IS NULL THEN RETURN false; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_user::text,0));
 IF NOT public.kappa_gmail_recruitment_draft_consent_is_granted(v_user,v_tenant) THEN RETURN false; END IF;
 INSERT INTO public.kappa_gmail_recruitment_oauth_states(state_hash,user_id,tenant_id,pkce_verifier_ciphertext,expires_at)
 VALUES(p_state_hash,v_user,v_tenant,p_verifier_ciphertext,pg_catalog.now()+p_ttl*INTERVAL '1 second');
 RETURN true;
END; $$;

CREATE OR REPLACE FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(p_state_hash text)
RETURNS TABLE(pkce_verifier_ciphertext bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$' THEN RETURN; END IF;
 RETURN QUERY SELECT s.pkce_verifier_ciphertext FROM public.kappa_gmail_recruitment_oauth_states s
 WHERE s.state_hash=p_state_hash::char(64) AND s.consumed_at IS NULL AND s.expires_at>pg_catalog.now();
END; $$;

CREATE OR REPLACE FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(
 p_state_hash text,p_connection_id uuid,p_google_account text,p_scopes text[],
 p_access_ciphertext bytea,p_refresh_ciphertext bytea,p_expires timestamptz
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_user uuid; v_tenant uuid; v_consent boolean;
BEGIN
 IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}
 OR p_google_account IS NULL OR pg_catalog.length(p_google_account) NOT BETWEEN 3 AND 320
 OR p_scopes IS DISTINCT FROM ARRAY['https://www.googleapis.com/auth/gmail.compose','https://www.googleapis.com/auth/gmail.readonly']::text[]
 OR p_access_ciphertext IS NULL OR p_refresh_ciphertext IS NULL
 OR pg_catalog.octet_length(p_access_ciphertext)=0 OR pg_catalog.octet_length(p_refresh_ciphertext)=0
 OR p_expires IS NULL OR p_expires<=pg_catalog.now() THEN RAISE EXCEPTION 'Invalid Gmail recruitment OAuth completion'; END IF;
 SELECT user_id,tenant_id INTO v_user,v_tenant FROM public.kappa_gmail_recruitment_oauth_states
 WHERE state_hash=p_state_hash::char(64) AND consumed_at IS NULL AND expires_at>pg_catalog.now();
 IF v_user IS NULL OR v_tenant IS NULL THEN RAISE EXCEPTION 'OAuth state expired, consumed or invalid'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_user::text,0));
 v_consent := public.kappa_gmail_recruitment_draft_consent_is_granted(v_user,v_tenant);
 UPDATE public.kappa_gmail_recruitment_oauth_states SET consumed_at=pg_catalog.now()
 WHERE state_hash=p_state_hash::char(64) AND user_id=v_user AND tenant_id=v_tenant AND consumed_at IS NULL AND expires_at>pg_catalog.now();
 IF NOT FOUND THEN RAISE EXCEPTION 'OAuth state expired, consumed or invalid'; END IF;
 IF NOT v_consent THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.tenant_memberships m JOIN public.app_users u ON u.id=m.user_id
 WHERE m.user_id=v_user AND m.tenant_id=v_tenant AND m.status='active' AND u.status='active' AND u.deleted_at IS NULL)
 THEN RAISE EXCEPTION 'User or tenant membership inactive'; END IF;
 INSERT INTO public.kappa_gmail_recruitment_connections(id,tenant_id,user_id,google_account,granted_scopes,
 access_token_ciphertext,refresh_token_ciphertext,token_expires_at,status,revoked_at,updated_at)
 VALUES(p_connection_id,v_tenant,v_user,pg_catalog.lower(p_google_account),p_scopes,p_access_ciphertext,
 p_refresh_ciphertext,p_expires,'active',NULL,pg_catalog.now())
 ON CONFLICT(tenant_id,user_id) DO UPDATE SET
 google_account=EXCLUDED.google_account,granted_scopes=EXCLUDED.granted_scopes,
 access_token_ciphertext=EXCLUDED.access_token_ciphertext,
 refresh_token_ciphertext=EXCLUDED.refresh_token_ciphertext,
 token_expires_at=EXCLUDED.token_expires_at,status='active',revoked_at=NULL,updated_at=pg_catalog.now();
 RETURN true;
END; $$;

CREATE OR REPLACE FUNCTION public.kappa_read_gmail_recruitment_token_for_session(p_session_hash text,p_tenant uuid)
RETURNS TABLE(connection_id uuid,google_account text,access_token_ciphertext bytea,refresh_token_ciphertext bytea,token_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_user uuid; v_tenant uuid;
BEGIN
 SELECT user_id,tenant_id INTO v_user,v_tenant FROM public.kappa_resolve_session_tenant_context(p_session_hash,p_tenant,false);
 IF v_user IS NULL OR v_tenant IS NULL OR NOT public.kappa_gmail_recruitment_draft_consent_is_granted(v_user,v_tenant) THEN RETURN; END IF;
 RETURN QUERY SELECT c.id,c.google_account,c.access_token_ciphertext,c.refresh_token_ciphertext,c.token_expires_at
 FROM public.kappa_gmail_recruitment_connections c WHERE c.user_id=v_user AND c.tenant_id=v_tenant
 AND c.status='active' AND c.granted_scopes=ARRAY['https://www.googleapis.com/auth/gmail.compose','https://www.googleapis.com/auth/gmail.readonly']::text[];
END; $$;

CREATE OR REPLACE FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(
 p_session_hash text,p_tenant uuid,p_access_ciphertext bytea,p_refresh_ciphertext bytea,p_expires timestamptz
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_user uuid; v_tenant uuid; v_count integer;
BEGIN
 SELECT user_id,tenant_id INTO v_user,v_tenant FROM public.kappa_resolve_session_tenant_context(p_session_hash,p_tenant,false);
 IF v_user IS NULL OR v_tenant IS NULL OR p_access_ciphertext IS NULL OR p_expires<=pg_catalog.now() THEN RETURN false; END IF;
 UPDATE public.kappa_gmail_recruitment_connections SET access_token_ciphertext=p_access_ciphertext,
 refresh_token_ciphertext=COALESCE(p_refresh_ciphertext,refresh_token_ciphertext),token_expires_at=p_expires,updated_at=pg_catalog.now()
 WHERE user_id=v_user AND tenant_id=v_tenant AND status='active';
 GET DIAGNOSTICS v_count=ROW_COUNT; RETURN v_count=1;
END; $$;

REVOKE ALL ON FUNCTION public.kappa_gmail_recruitment_draft_consent_is_granted(uuid,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_record_gmail_recruitment_draft_consent_for_session(text,uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_read_gmail_recruitment_token_for_session(text,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_record_gmail_recruitment_draft_consent_for_session(text,uuid,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_recruitment_token_for_session(text,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz) TO kappa_api_oauth_executor;

DO $$
DECLARE is_superuser boolean; item text;
BEGIN
 SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
 FOREACH item IN ARRAY ARRAY[
 'public.kappa_gmail_recruitment_draft_consent_is_granted(uuid,uuid)',
 'public.kappa_record_gmail_recruitment_draft_consent_for_session(text,uuid,text)',
 'public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer)',
 'public.kappa_read_gmail_recruitment_pkce_for_callback(text)',
 'public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz)',
 'public.kappa_read_gmail_recruitment_token_for_session(text,uuid)',
 'public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz)'
 ] LOOP EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO kappa_oauth_capability_owner',item::pg_catalog.regprocedure); END LOOP;
 IF NOT is_superuser THEN
  EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
  EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
 END IF;
END; $$;

-- Runtime gets function execution only; no direct access to either token table.
DO $$
BEGIN
 IF pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.kappa_gmail_recruitment_connections','SELECT')
 OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.kappa_gmail_recruitment_oauth_states','SELECT')
 THEN RAISE EXCEPTION 'Gmail runtime must not have direct token/state table access'; END IF;
END; $$;
 OR p_connection_id IS NULL
 OR p_google_account IS NULL OR pg_catalog.length(p_google_account) NOT BETWEEN 3 AND 320
 OR p_scopes IS DISTINCT FROM ARRAY['https://www.googleapis.com/auth/gmail.compose','https://www.googleapis.com/auth/gmail.readonly']::text[]
 OR p_access_ciphertext IS NULL OR p_refresh_ciphertext IS NULL
 OR pg_catalog.octet_length(p_access_ciphertext)=0 OR pg_catalog.octet_length(p_refresh_ciphertext)=0
 OR p_expires IS NULL OR p_expires<=pg_catalog.now() THEN RAISE EXCEPTION 'Invalid Gmail recruitment OAuth completion'; END IF;
 UPDATE public.kappa_gmail_recruitment_oauth_states SET consumed_at=pg_catalog.now()
 WHERE state_hash=p_state_hash::char(64) AND consumed_at IS NULL AND expires_at>pg_catalog.now()
 RETURNING user_id,tenant_id INTO v_user,v_tenant;
 IF v_user IS NULL OR v_tenant IS NULL THEN RAISE EXCEPTION 'OAuth state expired, consumed or invalid'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.tenant_memberships m JOIN public.app_users u ON u.id=m.user_id
 WHERE m.user_id=v_user AND m.tenant_id=v_tenant AND m.status='active' AND u.status='active' AND u.deleted_at IS NULL)
 THEN RAISE EXCEPTION 'User or tenant membership inactive'; END IF;
 INSERT INTO public.kappa_gmail_recruitment_connections(id,tenant_id,user_id,google_account,granted_scopes,
 access_token_ciphertext,refresh_token_ciphertext,token_expires_at,status,revoked_at,updated_at)
 VALUES(p_connection_id,v_tenant,v_user,pg_catalog.lower(p_google_account),p_scopes,p_access_ciphertext,
 p_refresh_ciphertext,p_expires,'active',NULL,pg_catalog.now())
 ON CONFLICT(tenant_id,user_id) DO UPDATE SET
 google_account=EXCLUDED.google_account,granted_scopes=EXCLUDED.granted_scopes,
 access_token_ciphertext=EXCLUDED.access_token_ciphertext,
 refresh_token_ciphertext=EXCLUDED.refresh_token_ciphertext,
 token_expires_at=EXCLUDED.token_expires_at,status='active',revoked_at=NULL,updated_at=pg_catalog.now();
 RETURN true;
END; $$;

CREATE OR REPLACE FUNCTION public.kappa_read_gmail_recruitment_token_for_session(p_session_hash text,p_tenant uuid)
RETURNS TABLE(connection_id uuid,google_account text,access_token_ciphertext bytea,refresh_token_ciphertext bytea,token_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_user uuid; v_tenant uuid;
BEGIN
 SELECT user_id,tenant_id INTO v_user,v_tenant FROM public.kappa_resolve_session_tenant_context(p_session_hash,p_tenant,false);
 IF v_user IS NULL OR v_tenant IS NULL THEN RETURN; END IF;
 RETURN QUERY SELECT c.id,c.google_account,c.access_token_ciphertext,c.refresh_token_ciphertext,c.token_expires_at
 FROM public.kappa_gmail_recruitment_connections c WHERE c.user_id=v_user AND c.tenant_id=v_tenant
 AND c.status='active' AND c.granted_scopes=ARRAY['https://www.googleapis.com/auth/gmail.compose','https://www.googleapis.com/auth/gmail.readonly']::text[];
END; $$;

CREATE OR REPLACE FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(
 p_session_hash text,p_tenant uuid,p_access_ciphertext bytea,p_refresh_ciphertext bytea,p_expires timestamptz
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_user uuid; v_tenant uuid; v_count integer;
BEGIN
 SELECT user_id,tenant_id INTO v_user,v_tenant FROM public.kappa_resolve_session_tenant_context(p_session_hash,p_tenant,false);
 IF v_user IS NULL OR v_tenant IS NULL OR p_access_ciphertext IS NULL OR p_expires<=pg_catalog.now() THEN RETURN false; END IF;
 UPDATE public.kappa_gmail_recruitment_connections SET access_token_ciphertext=p_access_ciphertext,
 refresh_token_ciphertext=COALESCE(p_refresh_ciphertext,refresh_token_ciphertext),token_expires_at=p_expires,updated_at=pg_catalog.now()
 WHERE user_id=v_user AND tenant_id=v_tenant AND status='active';
 GET DIAGNOSTICS v_count=ROW_COUNT; RETURN v_count=1;
END; $$;

REVOKE ALL ON FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_read_gmail_recruitment_token_for_session(text,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_recruitment_token_for_session(text,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz) TO kappa_api_oauth_executor;

DO $$
DECLARE is_superuser boolean; item text;
BEGIN
 SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
 FOREACH item IN ARRAY ARRAY[
 'public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer)',
 'public.kappa_read_gmail_recruitment_pkce_for_callback(text)',
 'public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz)',
 'public.kappa_read_gmail_recruitment_token_for_session(text,uuid)',
 'public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz)'
 ] LOOP EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO kappa_oauth_capability_owner',item::pg_catalog.regprocedure); END LOOP;
 IF NOT is_superuser THEN
  EXECUTE 'REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner';
  EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
 END IF;
END; $$;

-- Runtime gets function execution only; no direct access to either token table.
DO $$
BEGIN
 IF pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.kappa_gmail_recruitment_connections','SELECT')
 OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.kappa_gmail_recruitment_oauth_states','SELECT')
 THEN RAISE EXCEPTION 'Gmail runtime must not have direct token/state table access'; END IF;
END; $$;

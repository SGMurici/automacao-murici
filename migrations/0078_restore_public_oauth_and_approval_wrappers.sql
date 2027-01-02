CREATE OR REPLACE FUNCTION kappa_app.kappa_linkedin_publish_consent_is_granted_for_session(p_session_token_hash text,p_tenant_id uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$ DECLARE v_user_id uuid;v_decision text;v_version text; BEGIN IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$' OR p_tenant_id IS NULL THEN RETURN false; END IF; SELECT s.user_id INTO v_user_id FROM kappa_app.auth_sessions s JOIN kappa_app.app_users u ON u.id=s.user_id JOIN kappa_app.tenant_memberships m ON m.user_id=s.user_id AND m.tenant_id=p_tenant_id WHERE s.token_hash=p_session_token_hash::char(64) AND s.revoked_at IS NULL AND s.expires_at>pg_catalog.now() AND u.status='active' AND u.deleted_at IS NULL AND m.status='active' LIMIT 1; IF v_user_id IS NULL THEN RETURN false; END IF; SELECT c.decision,c.policy_version INTO v_decision,v_version FROM kappa_app.consent_events c WHERE c.user_id=v_user_id AND c.tenant_id=p_tenant_id AND c.purpose='linkedin-publish' ORDER BY c.decided_at DESC,c.id DESC LIMIT 1; RETURN COALESCE(v_decision='granted' AND v_version='1.0',false); END; $function$;

CREATE OR REPLACE FUNCTION kappa_app.kappa_consume_linkedin_oauth_state_denial(p_state_hash text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$ BEGIN IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$' THEN RETURN false; END IF; UPDATE kappa_app.client_linkedin_oauth_states SET consumed_at=pg_catalog.clock_timestamp() WHERE state_hash=p_state_hash::char(64) AND consumed_at IS NULL AND expires_at>pg_catalog.clock_timestamp(); RETURN FOUND; END; $function$;

CREATE OR REPLACE FUNCTION kappa_app.kappa_create_linkedin_publication_approval_for_session(p_session_token_hash text,p_tenant_id uuid,p_client_post_id uuid,p_content_hash text) RETURNS TABLE(authorized boolean,approval_id uuid,expires_at timestamptz) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $function$ DECLARE v_user_id uuid;v_tenant_id uuid;v_approval_id uuid;v_expires_at timestamptz; BEGIN IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$' OR p_tenant_id IS NULL OR p_client_post_id IS NULL OR p_content_hash IS NULL OR p_content_hash !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'Invalid LinkedIn publication approval request'; END IF; SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id FROM kappa_app.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) r; IF v_user_id IS NULL OR v_tenant_id IS NULL THEN RETURN QUERY SELECT false,NULL::uuid,NULL::timestamptz; RETURN; END IF; PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_user_id::text||':'||v_tenant_id::text||':'||p_client_post_id::text||':'||p_content_hash,0)); SELECT a.approval_id,a.expires_at INTO v_approval_id,v_expires_at FROM kappa_app.linkedin_publication_approvals a JOIN kappa_app.linkedin_publish_queue q ON q.approval_id=a.approval_id WHERE a.user_id=v_user_id AND a.tenant_id=v_tenant_id AND a.client_post_id=p_client_post_id AND a.content_hash=p_content_hash AND q.tenant_id=v_tenant_id AND q.requested_by_user_id=v_user_id AND q.client_post_id=p_client_post_id AND q.content_hash=p_content_hash AND a.consumed_at IS NOT NULL AND a.revoked_at IS NULL ORDER BY a.created_at DESC LIMIT 1; IF v_approval_id IS NULL THEN SELECT a.approval_id,a.expires_at INTO v_approval_id,v_expires_at FROM kappa_app.linkedin_publication_approvals a WHERE a.user_id=v_user_id AND a.tenant_id=v_tenant_id AND a.client_post_id=p_client_post_id AND a.content_hash=p_content_hash AND a.consumed_at IS NULL AND a.revoked_at IS NULL AND a.expires_at>pg_catalog.clock_timestamp() ORDER BY a.created_at DESC LIMIT 1 FOR UPDATE; END IF; IF v_approval_id IS NULL THEN SELECT a.approval_id,a.expires_at INTO v_approval_id,v_expires_at FROM kappa_app.linkedin_publication_approvals a JOIN kappa_app.linkedin_publish_queue q ON q.approval_id=a.approval_id WHERE a.user_id=v_user_id AND a.tenant_id=v_tenant_id AND a.client_post_id=p_client_post_id AND a.content_hash=p_content_hash AND q.tenant_id=v_tenant_id AND q.requested_by_user_id=v_user_id AND q.client_post_id=p_client_post_id AND q.content_hash=p_content_hash AND a.consumed_at IS NOT NULL AND a.revoked_at IS NULL ORDER BY a.created_at DESC LIMIT 1; END IF; IF v_approval_id IS NULL THEN INSERT INTO kappa_app.linkedin_publication_approvals AS a(tenant_id,user_id,client_post_id,content_hash,expires_at) VALUES(v_tenant_id,v_user_id,p_client_post_id,p_content_hash,pg_catalog.clock_timestamp()+INTERVAL '15 minutes') RETURNING a.approval_id,a.expires_at INTO v_approval_id,v_expires_at; END IF; RETURN QUERY SELECT true,v_approval_id,v_expires_at; END; $function$;

REVOKE ALL ON FUNCTION kappa_app.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION kappa_app.kappa_consume_linkedin_oauth_state_denial(text) FROM PUBLIC;

REVOKE ALL ON FUNCTION kappa_app.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION kappa_app.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION kappa_app.kappa_consume_linkedin_oauth_state_denial(text) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION kappa_app.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_create_linkedin_oauth_state_for_session($1,$2,$3,$4) $f$;

CREATE OR REPLACE FUNCTION public.kappa_linkedin_oauth_state_valid_for_callback(text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_linkedin_oauth_state_valid_for_callback($1) $f$;

CREATE OR REPLACE FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_complete_linkedin_oauth_for_state($1,$2,$3,$4,$5,$6,$7,$8,$9) $f$;

CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text) RETURNS TABLE(external_connection_id uuid) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT * FROM kappa_app.kappa_consume_linkedin_oauth_ticket_for_session($1,$2,$3) $f$;

CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid) RETURNS TABLE(external_connection_id uuid,external_account_id character varying,account_label character varying,granted_scopes text[],connection_status character varying,token_expires_at timestamptz,revoked_at timestamptz,updated_at timestamptz) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT * FROM kappa_app.kappa_read_linkedin_connection_status_for_session($1,$2) $f$;

CREATE OR REPLACE FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_revoke_linkedin_connection_for_session($1,$2,$3) $f$;

CREATE OR REPLACE FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_create_gmail_recruitment_oauth_state_for_session($1,$2,$3,$4,$5) $f$;

CREATE OR REPLACE FUNCTION public.kappa_read_gmail_recruitment_token_for_session(text,uuid) RETURNS TABLE(connection_id uuid,google_account text,access_token_ciphertext bytea,refresh_token_ciphertext bytea,token_expires_at timestamptz) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT * FROM kappa_app.kappa_read_gmail_recruitment_token_for_session($1,$2) $f$;

CREATE OR REPLACE FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_update_gmail_recruitment_tokens_for_session($1,$2,$3,$4,$5) $f$;

CREATE OR REPLACE FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(text) RETURNS TABLE(pkce_verifier_ciphertext bytea) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT * FROM kappa_app.kappa_read_gmail_recruitment_pkce_for_callback($1) $f$;

CREATE OR REPLACE FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_complete_gmail_recruitment_oauth_for_state($1,$2,$3,$4,$5,$6,$7) $f$;

CREATE OR REPLACE FUNCTION public.kappa_record_gmail_recruitment_draft_consent_for_session(text,uuid,text) RETURNS TABLE(decision text,policy_version text,event_sequence bigint,decided_at timestamptz) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT * FROM kappa_app.kappa_record_gmail_recruitment_draft_consent_for_session($1,$2,$3) $f$;

CREATE OR REPLACE FUNCTION public.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_linkedin_publish_consent_is_granted_for_session($1,$2) $f$;

CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_state_denial(text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT kappa_app.kappa_consume_linkedin_oauth_state_denial($1) $f$;

CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text) RETURNS TABLE(authorized boolean,approval_id uuid,expires_at timestamptz) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $f$ SELECT * FROM kappa_app.kappa_create_linkedin_publication_approval_for_session($1,$2,$3,$4) $f$;

REVOKE ALL ON FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_linkedin_oauth_state_valid_for_callback(text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_read_gmail_recruitment_token_for_session(text,uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_record_gmail_recruitment_draft_consent_for_session(text,uuid,text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_consume_linkedin_oauth_state_denial(text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_linkedin_oauth_state_valid_for_callback(text) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_read_linkedin_connection_status_for_session(text,uuid) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_revoke_linkedin_connection_for_session(text,uuid,uuid) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_create_gmail_recruitment_oauth_state_for_session(text,uuid,text,bytea,integer) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_recruitment_token_for_session(text,uuid) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_update_gmail_recruitment_tokens_for_session(text,uuid,bytea,bytea,timestamptz) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_read_gmail_recruitment_pkce_for_callback(text) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_complete_gmail_recruitment_oauth_for_state(text,uuid,text,text[],bytea,bytea,timestamptz) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_record_gmail_recruitment_draft_consent_for_session(text,uuid,text) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_linkedin_publish_consent_is_granted_for_session(text,uuid) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_consume_linkedin_oauth_state_denial(text) TO kappa_runtime;

GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text) TO kappa_runtime;

DO $verify$ DECLARE bad_count integer; BEGIN SELECT count(*) INTO bad_count FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname IN ('kappa_create_linkedin_oauth_state_for_session','kappa_linkedin_oauth_state_valid_for_callback','kappa_complete_linkedin_oauth_for_state','kappa_consume_linkedin_oauth_ticket_for_session','kappa_read_linkedin_connection_status_for_session','kappa_revoke_linkedin_connection_for_session','kappa_create_gmail_recruitment_oauth_state_for_session','kappa_read_gmail_recruitment_token_for_session','kappa_update_gmail_recruitment_tokens_for_session','kappa_read_gmail_recruitment_pkce_for_callback','kappa_complete_gmail_recruitment_oauth_for_state','kappa_record_gmail_recruitment_draft_consent_for_session','kappa_linkedin_publish_consent_is_granted_for_session','kappa_consume_linkedin_oauth_state_denial','kappa_create_linkedin_publication_approval_for_session') AND (NOT p.prosecdef OR NOT COALESCE(p.proconfig @> ARRAY['search_path=pg_catalog'],false) OR NOT pg_catalog.has_function_privilege('kappa_runtime',p.oid,'EXECUTE') OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f'::pg_catalog."char",p.proowner))) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')); IF bad_count<>0 THEN RAISE EXCEPTION '0078 wrapper ACL/security verification failed: %',bad_count; END IF; END; $verify$;

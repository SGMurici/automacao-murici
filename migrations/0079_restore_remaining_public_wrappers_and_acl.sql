-- Idempotent public wrappers for verified kappa_app implementations.
-- Signatures and result contracts were read from Neon production catalog and cross-checked against backend Python call sites.
-- No business logic is duplicated here; all authorization remains in the internal SECURITY DEFINER functions.

CREATE OR REPLACE FUNCTION public.kappa_create_admob_reward_intent_for_session(p_session_token_hash text,p_tenant_id uuid,p_client_request_id uuid,p_token_hash text,p_ad_unit_id text,p_reward_item text,p_reward_amount integer,p_credit_amount integer,p_ttl_seconds integer) RETURNS TABLE(authorized boolean,intent_id uuid,expires_at timestamptz,reason text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_create_admob_reward_intent_for_session($1,$2,$3,$4,$5,$6,$7,$8,$9)';
REVOKE ALL ON FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_apply_admob_ssv_reward(p_token_hash text,p_transaction_id text,p_ad_unit_id text,p_reward_item text,p_reward_amount integer,p_reward_timestamp bigint) RETURNS TABLE(applied boolean,balance integer,reason text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_apply_admob_ssv_reward($1,$2,$3,$4,$5,$6)';
REVOKE ALL ON FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_debit_paid_ai_credit_for_session(p_session_token_hash text,p_tenant_id uuid,p_client_request_id uuid,p_credits integer) RETURNS TABLE(debited boolean,balance integer,reason text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_debit_paid_ai_credit_for_session($1,$2,$3,$4)';
REVOKE ALL ON FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_refund_paid_ai_credit_for_session(p_session_token_hash text,p_tenant_id uuid,p_client_request_id uuid,p_credits integer) RETURNS TABLE(refunded boolean,balance integer,reason text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_refund_paid_ai_credit_for_session($1,$2,$3,$4)';
REVOKE ALL ON FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(p_session_token_hash text,p_tenant_id uuid) RETURNS TABLE(authorized boolean,balance integer,reason text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_get_paid_ai_credit_balance_for_session($1,$2)';
REVOKE ALL ON FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_record_ai_cost_event_for_session(p_session_token_hash text,p_tenant_id uuid,p_operation text,p_input_tokens integer,p_output_tokens integer,p_credits integer,p_estimated_cost_brl numeric) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_record_ai_cost_event_for_session($1,$2,$3,$4,$5,$6,$7)';
REVOKE ALL ON FUNCTION public.kappa_record_ai_cost_event_for_session(text,uuid,text,integer,integer,integer,numeric) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_record_ai_cost_event_for_session(text,uuid,text,integer,integer,integer,numeric) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_get_ai_cost_summary_for_session(p_session_token_hash text,p_tenant_id uuid) RETURNS TABLE(operation text,input_tokens bigint,output_tokens bigint,credits bigint,estimated_cost_brl numeric,calls bigint) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_get_ai_cost_summary_for_session($1,$2)';
REVOKE ALL ON FUNCTION public.kappa_get_ai_cost_summary_for_session(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_get_ai_cost_summary_for_session(text,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(p_session_token_hash text,p_tenant_id uuid) RETURNS TABLE(balance integer,ssv_credits_validated bigint) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_get_ai_cost_credit_summary_for_session($1,$2)';
REVOKE ALL ON FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(text,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_enqueue_android_sync_operation_for_session(p_session_token_hash text,p_tenant_id uuid,p_operation_id uuid,p_idempotency_key text,p_aggregate_type text,p_aggregate_id text,p_operation text,p_schema_version integer,p_payload_ciphertext bytea,p_payload_sha256 text,p_encryption_key_version smallint) RETURNS TABLE(outcome text,operation_id uuid,server_revision text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_enqueue_android_sync_operation_for_session($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)';
REVOKE ALL ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_get_android_sync_operation_status_for_session(p_session_token_hash text,p_tenant_id uuid,p_operation_id uuid) RETURNS TABLE(operation_id uuid,aggregate_type text,aggregate_id text,operation text,status text,last_error_code text,server_revision bigint,processed_at timestamptz) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_get_android_sync_operation_status_for_session($1,$2,$3)';
REVOKE ALL ON FUNCTION public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_sync_consent_events_for_session(p_session_hash text,p_tenant uuid,p_events jsonb) RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_sync_consent_events_for_session($1,$2,$3)';
REVOKE ALL ON FUNCTION public.kappa_sync_consent_events_for_session(text,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_sync_consent_events_for_session(text,uuid,jsonb) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_grant_signup_welcome_credits(p_user_id uuid,p_tenant_id uuid,p_signup_challenge_id uuid) RETURNS TABLE(granted boolean,balance integer,reason text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_grant_signup_welcome_credits($1,$2,$3)';
REVOKE ALL ON FUNCTION public.kappa_grant_signup_welcome_credits(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_grant_signup_welcome_credits(uuid,uuid,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(p_session_token_hash text,p_tenant_id uuid,p_approval_id uuid,p_connection_id uuid,p_content_hash text,p_media_sha256 text,p_idempotency_key uuid,p_has_media boolean) RETURNS TABLE(authorized boolean,publication_id uuid,publication_status text,access_token_ciphertext bytea,replayed boolean,linkedin_post_urn text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_begin_linkedin_immediate_publish_for_session($1,$2,$3,$4,$5,$6,$7,$8)';
REVOKE ALL ON FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(text,uuid,uuid,uuid,text,text,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(text,uuid,uuid,uuid,text,text,uuid,boolean) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_set_linkedin_immediate_publish_status(p_session_token_hash text,p_tenant_id uuid,p_publication_id uuid,p_status text,p_error_code text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_set_linkedin_immediate_publish_status($1,$2,$3,$4,$5)';
REVOKE ALL ON FUNCTION public.kappa_set_linkedin_immediate_publish_status(text,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_set_linkedin_immediate_publish_status(text,uuid,uuid,text,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_finish_linkedin_immediate_publish(p_session_token_hash text,p_tenant_id uuid,p_publication_id uuid,p_post_urn text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_finish_linkedin_immediate_publish($1,$2,$3,$4)';
REVOKE ALL ON FUNCTION public.kappa_finish_linkedin_immediate_publish(text,uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_finish_linkedin_immediate_publish(text,uuid,uuid,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(p_session_token_hash text,p_tenant_id uuid,p_publication_id uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_mark_linkedin_immediate_dispatch_intent($1,$2,$3)';
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(text,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(text,uuid,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_for_session(p_session_token_hash text,p_tenant_id uuid,p_client_post_id uuid,p_content_hash text,p_post_number integer,p_title text,p_content text,p_scheduled_for timestamptz) RETURNS TABLE(queue_id bigint,queue_status text,created boolean,idempotency_conflict boolean) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_create_linkedin_publication_for_session($1,$2,$3,$4,$5,$6,$7,$8)';
REVOKE ALL ON FUNCTION public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_list_linkedin_publications_for_session(p_session_token_hash text,p_tenant_id uuid,p_limit integer) RETURNS TABLE(authorized boolean,client_post_id uuid,queue_id bigint,queue_status text,scheduled_for timestamptz,linkedin_post_url text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_list_linkedin_publications_for_session($1,$2,$3)';
REVOKE ALL ON FUNCTION public.kappa_list_linkedin_publications_for_session(text,uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_list_linkedin_publications_for_session(text,uuid,integer) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(p_session_token_hash text,p_tenant_id uuid,p_queue_id bigint,p_decision text,p_linkedin_post_id text,p_linkedin_post_url text,p_evidence_note text) RETURNS TABLE(authorized boolean,resolved boolean,queue_status text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_resolve_linkedin_publication_uncertain_for_session($1,$2,$3,$4,$5,$6,$7)';
REVOKE ALL ON FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(text,uuid,bigint,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(text,uuid,bigint,text,text,text,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(p_session_token_hash text,p_tenant_id uuid,p_client_request_id uuid,p_monthly_limit integer,p_max_output_tokens integer,p_consent_version text) RETURNS TABLE(authorized boolean,reservation_id uuid,reason text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_reserve_linkedin_editorial_generation_for_session($1,$2,$3,$4,$5,$6)';
REVOKE ALL ON FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(text,uuid,uuid,integer,integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(text,uuid,uuid,integer,integer,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(p_session_token_hash text,p_tenant_id uuid,p_reservation_id uuid,p_status text,p_model text,p_input_tokens integer,p_output_tokens integer,p_total_tokens integer) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_finalize_linkedin_editorial_generation_for_session($1,$2,$3,$4,$5,$6,$7,$8)';
REVOKE ALL ON FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(text,uuid,uuid,text,text,integer,integer,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(text,uuid,uuid,text,text,integer,integer,integer) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_claim_android_sync_operation_for_worker() RETURNS TABLE(id uuid,tenant_id uuid,user_id uuid,operation_id uuid,aggregate_type text,aggregate_id text,operation text,schema_version integer,payload_ciphertext bytea,payload_sha256 text,encryption_key_version smallint,attempt_count integer) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_claim_android_sync_operation_for_worker()';
REVOKE ALL ON FUNCTION public.kappa_claim_android_sync_operation_for_worker() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_claim_android_sync_operation_for_worker() TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(p_operation_row_id uuid,p_base_revision bigint,p_domain_ciphertext bytea,p_domain_sha256 text,p_key_version smallint) RETURNS TABLE(outcome text,server_revision bigint,conflict_code text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_apply_android_sync_domain_operation_for_worker($1,$2,$3,$4,$5)';
REVOKE ALL ON FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_purge_android_sync_retention_for_worker() RETURNS TABLE(payloads_purged bigint,metadata_rows_purged bigint) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_purge_android_sync_retention_for_worker()';
REVOKE ALL ON FUNCTION public.kappa_purge_android_sync_retention_for_worker() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_purge_android_sync_retention_for_worker() TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_recover_expired_linkedin_publication_leases() RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_recover_expired_linkedin_publication_leases()';
REVOKE ALL ON FUNCTION public.kappa_recover_expired_linkedin_publication_leases() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_recover_expired_linkedin_publication_leases() TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_claim_linkedin_publication_for_worker(p_lease_token uuid,p_lease_seconds integer) RETURNS TABLE(queue_id bigint,tenant_id uuid,requested_by_user_id uuid,external_connection_id uuid,title text,content text,attempts integer,lease_token uuid,scheduled_for timestamptz) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_claim_linkedin_publication_for_worker($1,$2)';
REVOKE ALL ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication(p_queue_id bigint,p_lease_token uuid) RETURNS TABLE(external_connection_id uuid,tenant_id uuid,requested_by_user_id uuid,external_account_id varchar,granted_scopes text[],access_token_ciphertext bytea,token_expires_at timestamptz) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT * FROM kappa_app.kappa_read_linkedin_token_for_publication($1,$2)';
REVOKE ALL ON FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(p_queue_id bigint,p_lease_token uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_mark_linkedin_publication_dispatch_intent($1,$2)';
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(bigint,uuid) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_finalize_linkedin_publication_success(p_queue_id bigint,p_lease_token uuid,p_linkedin_post_id text,p_linkedin_post_url text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_finalize_linkedin_publication_success($1,$2,$3,$4)';
REVOKE ALL ON FUNCTION public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_publication_uncertain(p_queue_id bigint,p_lease_token uuid,p_error_code text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_mark_linkedin_publication_uncertain($1,$2,$3)';
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_retry_linkedin_publication(p_queue_id bigint,p_lease_token uuid,p_error_code text,p_delay_seconds integer) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_retry_linkedin_publication($1,$2,$3,$4)';
REVOKE ALL ON FUNCTION public.kappa_retry_linkedin_publication(bigint,uuid,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_retry_linkedin_publication(bigint,uuid,text,integer) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_fail_linkedin_publication(p_queue_id bigint,p_lease_token uuid,p_error_code text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_fail_linkedin_publication($1,$2,$3)';
REVOKE ALL ON FUNCTION public.kappa_fail_linkedin_publication(bigint,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_fail_linkedin_publication(bigint,uuid,text) TO kappa_runtime;

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(p_queue_id bigint,p_lease_token uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT kappa_app.kappa_mark_linkedin_reauthorization_required_for_publication($1,$2)';
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid) TO kappa_runtime;

-- Remove unintended PUBLIC execution from internal SECURITY DEFINER routines.
REVOKE ALL ON FUNCTION kappa_app.kappa_sync_consent_events_for_session(text,uuid,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION kappa_app.kappa_audit_android_sync_retention_policy_change() FROM PUBLIC;
REVOKE ALL ON FUNCTION kappa_app.kappa_prevent_consent_event_mutation() FROM PUBLIC;

-- Restore the historical narrow account-deletion capability exactly as defined in 0062.
-- Create it as the dedicated NOLOGIN capability owner; only the API identity executor receives EXECUTE.
GRANT kappa_identity_capability_owner TO CURRENT_USER WITH SET TRUE;
GRANT USAGE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT CREATE ON SCHEMA public TO kappa_identity_capability_owner;
GRANT SELECT (user_id,status,revoked_at),
      UPDATE (revoked_at)
    ON TABLE public.global_administrators
    TO kappa_identity_capability_owner;

SET ROLE kappa_identity_capability_owner;
CREATE OR REPLACE FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(
    p_user_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_status text;
    v_revoked_at timestamptz;
BEGIN
    SELECT ga.status,ga.revoked_at
      INTO v_status,v_revoked_at
      FROM public.global_administrators AS ga
     WHERE ga.user_id=p_user_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RETURN true;
    END IF;

    RETURN v_status='revoked' AND v_revoked_at IS NOT NULL;
END;
$function$;
REVOKE ALL ON FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid)
    TO kappa_api_identity_executor;
COMMENT ON FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid) IS
    'Atomically locks/checks a global-admin grant for account deletion; execution is restricted to the dedicated API identity executor.';
REVOKE CREATE ON SCHEMA public FROM kappa_identity_capability_owner;
RESET ROLE;
GRANT kappa_identity_capability_owner TO CURRENT_USER WITH SET FALSE;

-- Preserve the dedicated executor ACLs already present on the internal implementations.
GRANT EXECUTE ON FUNCTION public.kappa_apply_admob_ssv_reward(text,text,text,text,integer,bigint) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(text,uuid,uuid,uuid,text,text,uuid,boolean) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_create_admob_reward_intent_for_session(text,uuid,uuid,text,text,text,integer,integer,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_debit_paid_ai_credit_for_session(text,uuid,uuid,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_finalize_linkedin_editorial_generation_for_session(text,uuid,uuid,text,text,integer,integer,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_finish_linkedin_immediate_publish(text,uuid,uuid,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_ai_cost_credit_summary_for_session(text,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_ai_cost_summary_for_session(text,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_paid_ai_credit_balance_for_session(text,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_grant_signup_welcome_credits(uuid,uuid,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_list_linkedin_publications_for_session(text,uuid,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(text,uuid,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_record_ai_cost_event_for_session(text,uuid,text,integer,integer,integer,numeric) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_reserve_linkedin_editorial_generation_for_session(text,uuid,uuid,integer,integer,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_resolve_linkedin_publication_uncertain_for_session(text,uuid,bigint,text,text,text,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_set_linkedin_immediate_publish_status(text,uuid,uuid,text,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint) TO kappa_sync_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_android_sync_operation_for_worker() TO kappa_sync_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_purge_android_sync_retention_for_worker() TO kappa_sync_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_recover_expired_linkedin_publication_leases() TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_claim_linkedin_publication_for_worker(uuid,integer) TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_linkedin_token_for_publication(bigint,uuid) TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent(bigint,uuid) TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_finalize_linkedin_publication_success(bigint,uuid,text,text) TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_publication_uncertain(bigint,uuid,text) TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_retry_linkedin_publication(bigint,uuid,text,integer) TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_fail_linkedin_publication(bigint,uuid,text) TO kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_reauthorization_required_for_publication(bigint,uuid) TO kappa_linkedin_publish_worker_executor;

-- Restore the AdMob reward-intent status capability from migration 0071.
-- Its exact historical contract is retained; only moved tables/functions are qualified under kappa_app.
GRANT kappa_oauth_capability_owner TO CURRENT_USER WITH SET TRUE;
GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner;
SET ROLE kappa_oauth_capability_owner;
CREATE OR REPLACE FUNCTION public.kappa_get_admob_reward_intent_status_for_session(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_intent_id uuid
) RETURNS TABLE(
    authorized boolean,
    intent_status text,
    credited_amount integer,
    expires_at timestamptz,
    reason text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    v_user_id uuid;
    v_tenant_id uuid;
    v_status text;
    v_credit_amount integer;
    v_expires_at timestamptz;
BEGIN
    IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL OR p_intent_id IS NULL
    THEN
        RETURN QUERY SELECT false,NULL::text,NULL::integer,NULL::timestamptz,'invalid_request';
        RETURN;
    END IF;

    SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
      FROM kappa_app.kappa_resolve_session_tenant_context(
          p_session_token_hash,p_tenant_id,false
      ) AS r;
    IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
        RETURN QUERY SELECT false,NULL::text,NULL::integer,NULL::timestamptz,'unauthorized';
        RETURN;
    END IF;

    UPDATE kappa_app.kappa_admob_reward_intents AS i
       SET status='expired'
     WHERE i.id=p_intent_id
       AND i.tenant_id=v_tenant_id
       AND i.user_id=v_user_id
       AND i.status='pending'
       AND i.expires_at<=pg_catalog.now();

    SELECT i.status,i.credit_amount,i.expires_at
      INTO v_status,v_credit_amount,v_expires_at
      FROM kappa_app.kappa_admob_reward_intents AS i
     WHERE i.id=p_intent_id
       AND i.tenant_id=v_tenant_id
       AND i.user_id=v_user_id;

    IF NOT FOUND THEN
        RETURN QUERY SELECT true,NULL::text,NULL::integer,NULL::timestamptz,'not_found';
        RETURN;
    END IF;

    RETURN QUERY SELECT
        true,
        v_status,
        CASE WHEN v_status='credited' THEN v_credit_amount ELSE 0 END,
        v_expires_at,
        'ok'::text;
END;
$function$;
REVOKE ALL ON FUNCTION public.kappa_get_admob_reward_intent_status_for_session(text,uuid,uuid)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_get_admob_reward_intent_status_for_session(text,uuid,uuid)
    TO kappa_api_oauth_executor;
REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
RESET ROLE;
GRANT kappa_oauth_capability_owner TO CURRENT_USER WITH SET FALSE;

-- Restore the two historical key-rotation worker functions from migration 0069.
-- They operate on the current kappa_app domain-record table and remain restricted to the sync worker.
GRANT kappa_oauth_capability_owner TO CURRENT_USER WITH SET TRUE;
GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner;
SET ROLE kappa_oauth_capability_owner;
CREATE OR REPLACE FUNCTION public.kappa_read_android_sync_domain_record_for_rekey(
    p_target_key_version smallint
) RETURNS TABLE(
    tenant_id uuid,
    user_id uuid,
    aggregate_type text,
    aggregate_id text,
    server_revision bigint,
    payload_ciphertext bytea,
    payload_sha256 text,
    encryption_key_version smallint
)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
    SELECT record.tenant_id,record.user_id,record.aggregate_type::text,record.aggregate_id::text,
           record.server_revision,record.payload_ciphertext,record.payload_sha256::text,
           record.encryption_key_version
      FROM kappa_app.kappa_android_sync_domain_records AS record
     WHERE NOT record.is_deleted
       AND record.payload_ciphertext IS NOT NULL
       AND record.encryption_key_version <> p_target_key_version
       AND p_target_key_version IN (1,2)
     ORDER BY record.updated_at,record.tenant_id,record.aggregate_type,record.aggregate_id
     LIMIT 1
$function$;
CREATE OR REPLACE FUNCTION public.kappa_update_android_sync_domain_record_key_for_worker(
    p_tenant_id uuid,
    p_user_id uuid,
    p_aggregate_type text,
    p_aggregate_id text,
    p_server_revision bigint,
    p_old_key_version smallint,
    p_ciphertext bytea,
    p_sha256 text,
    p_new_key_version smallint
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $function$
DECLARE
    v_rows integer;
BEGIN
    IF p_tenant_id IS NULL OR p_user_id IS NULL
       OR p_aggregate_type NOT IN ('CAREER_PROFILE','COMPETENCY','CAREER_GOAL','APPLICATION')
       OR p_aggregate_id IS NULL OR p_server_revision <= 0
       OR p_old_key_version NOT IN (1,2) OR p_new_key_version NOT IN (1,2)
       OR p_old_key_version = p_new_key_version
       OR p_ciphertext IS NULL OR pg_catalog.octet_length(p_ciphertext) NOT BETWEEN 1 AND 90000
       OR p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$'
    THEN
        RAISE EXCEPTION 'Invalid Android sync rekey request';
    END IF;

    UPDATE kappa_app.kappa_android_sync_domain_records
       SET payload_ciphertext=p_ciphertext,payload_sha256=p_sha256,
           encryption_key_version=p_new_key_version,updated_at=pg_catalog.now()
     WHERE tenant_id=p_tenant_id AND user_id=p_user_id
       AND aggregate_type=p_aggregate_type AND aggregate_id=p_aggregate_id
       AND server_revision=p_server_revision
       AND encryption_key_version=p_old_key_version AND NOT is_deleted;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows=1;
END;
$function$;
REVOKE ALL ON FUNCTION public.kappa_read_android_sync_domain_record_for_rekey(smallint)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_update_android_sync_domain_record_key_for_worker(uuid,uuid,text,text,bigint,smallint,bytea,text,smallint)
    FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_read_android_sync_domain_record_for_rekey(smallint)
    TO kappa_sync_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_update_android_sync_domain_record_key_for_worker(uuid,uuid,text,text,bigint,smallint,bytea,text,smallint)
    TO kappa_sync_worker_executor;
REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
RESET ROLE;
GRANT kappa_oauth_capability_owner TO CURRENT_USER WITH SET FALSE;

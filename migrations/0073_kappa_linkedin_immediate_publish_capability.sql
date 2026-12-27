-- Immediate, tenant-bound LinkedIn publication capability.
-- Forward-only and additive. No DDL is executed by HTTP handlers.
DO $check$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='kappa_oauth_capability_owner'
    AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb AND NOT rolcreaterole
    AND NOT rolreplication AND NOT rolinherit AND NOT rolbypassrls)
  OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='kappa_api_oauth_executor'
    AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb AND NOT rolcreaterole
    AND NOT rolinherit AND NOT rolreplication AND NOT rolbypassrls)
  OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='kappa_linkedin_publish_worker_executor'
    AND NOT rolsuper AND NOT rolcanlogin AND NOT rolcreatedb AND NOT rolcreaterole
    AND NOT rolinherit AND NOT rolreplication AND NOT rolbypassrls)
  THEN RAISE EXCEPTION 'Required LinkedIn capability roles are missing or unsafe'; END IF;
  IF pg_catalog.to_regclass('public.app_users') IS NULL
    OR pg_catalog.to_regclass('public.tenant_memberships') IS NULL
    OR pg_catalog.to_regclass('public.linkedin_publication_approvals') IS NULL
    OR pg_catalog.to_regclass('public.external_connections') IS NULL
    OR pg_catalog.to_regprocedure('public.kappa_resolve_session_tenant_context(text,uuid,boolean)') IS NULL
  THEN RAISE EXCEPTION 'LinkedIn OAuth/editorial prerequisites are missing'; END IF;
END $check$;

DO $kappa$
DECLARE is_superuser boolean;
BEGIN
 SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
 IF NOT is_superuser THEN
   EXECUTE pg_catalog.format(
     'GRANT kappa_oauth_capability_owner TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE',
     CURRENT_USER
   );
   EXECUTE 'GRANT CREATE ON SCHEMA public TO kappa_oauth_capability_owner';
 END IF;
END;
$kappa$;

CREATE TABLE public.linkedin_immediate_publications (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  tenant_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE CASCADE,
  approval_id uuid NOT NULL REFERENCES public.linkedin_publication_approvals(approval_id) ON DELETE CASCADE,
  connection_id uuid NOT NULL REFERENCES public.external_connections(id) ON DELETE CASCADE,
  idempotency_key uuid NOT NULL,
  content_hash char(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  media_sha256 char(64) CHECK (media_sha256 IS NULL OR media_sha256 ~ '^[0-9a-f]{64}$'),
  status text NOT NULL CHECK (status IN
    ('queued_immediate','uploading_media','publishing','published','uncertain','failed')),
  linkedin_post_urn text,
  dispatch_intent_at timestamptz,
  error_code varchar(80),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  UNIQUE (tenant_id,user_id,idempotency_key),
  UNIQUE (approval_id)
);
CREATE INDEX linkedin_immediate_publications_owner_idx
 ON public.linkedin_immediate_publications(tenant_id,user_id,created_at DESC);
REVOKE ALL ON public.linkedin_immediate_publications FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
GRANT SELECT,INSERT,UPDATE ON public.linkedin_immediate_publications TO kappa_oauth_capability_owner;
GRANT UPDATE (updated_at) ON public.app_users TO kappa_oauth_capability_owner;
GRANT UPDATE (updated_at) ON public.tenant_memberships TO kappa_oauth_capability_owner;
ALTER TABLE public.linkedin_immediate_publications OWNER TO kappa_oauth_capability_owner;

CREATE OR REPLACE FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(
 p_session_token_hash text,p_tenant_id uuid,p_approval_id uuid,p_connection_id uuid,
 p_content_hash text,p_media_sha256 text,p_idempotency_key uuid,p_has_media boolean
) RETURNS TABLE(authorized boolean,publication_id uuid,publication_status text,
 access_token_ciphertext bytea,replayed boolean,linkedin_post_urn text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid; v_approval public.linkedin_publication_approvals%ROWTYPE;
 v_existing public.linkedin_immediate_publications%ROWTYPE; v_cipher bytea; v_scopes text[];
BEGIN
 IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
 OR p_tenant_id IS NULL OR p_approval_id IS NULL OR p_connection_id IS NULL
 OR p_content_hash IS NULL OR p_content_hash !~ '^[0-9a-f]{64}$'
 OR p_idempotency_key IS NULL
 OR (p_media_sha256 IS NOT NULL AND p_media_sha256 !~ '^[0-9a-f]{64}$')
 OR (p_has_media IS DISTINCT FROM (p_media_sha256 IS NOT NULL))
 THEN RAISE EXCEPTION 'Invalid immediate LinkedIn publication parameters'; END IF;

 SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
 FROM public.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) r;
 IF v_user_id IS NULL OR v_tenant_id IS NULL THEN
   RETURN QUERY SELECT false,NULL::uuid,NULL::text,NULL::bytea,false,NULL::text; RETURN;
 END IF;

 -- Match the 0059/0065 lock order: account and membership before provider connection.
 PERFORM u.id
 FROM public.app_users u
 JOIN public.tenant_memberships m ON m.user_id=u.id AND m.tenant_id=v_tenant_id
 WHERE u.id=v_user_id AND u.status='active' AND u.deleted_at IS NULL AND m.status='active'
 FOR SHARE OF u,m;
 IF NOT FOUND THEN RETURN QUERY SELECT false,NULL::uuid,'failed'::text,NULL::bytea,false,NULL::text; RETURN; END IF;

 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
   v_tenant_id::text||':'||v_user_id::text||':'||p_idempotency_key::text,0));
 SELECT * INTO v_existing FROM public.linkedin_immediate_publications
  WHERE tenant_id=v_tenant_id AND user_id=v_user_id AND idempotency_key=p_idempotency_key FOR UPDATE;
 IF FOUND THEN
   IF v_existing.approval_id<>p_approval_id OR v_existing.connection_id<>p_connection_id
     OR v_existing.content_hash<>p_content_hash OR v_existing.media_sha256 IS DISTINCT FROM p_media_sha256
   THEN RETURN QUERY SELECT false,v_existing.id,'failed'::text,NULL::bytea,true,NULL::text; RETURN; END IF;
   -- Never return a token or redispatch on replay. Pre-intent interruption is
   -- failed; after durable intent it is uncertain and requires reconciliation.
   IF v_existing.status IN ('queued_immediate','uploading_media','publishing') THEN
     -- A concurrent duplicate must not quarantine a live request. Only a
     -- stale reservation (five minutes without a state transition) is recovered.
     IF v_existing.updated_at>pg_catalog.clock_timestamp()-INTERVAL '5 minutes' THEN
       RETURN QUERY SELECT true,v_existing.id,v_existing.status,NULL::bytea,true,v_existing.linkedin_post_urn; RETURN;
     END IF;
     IF v_existing.dispatch_intent_at IS NULL THEN
       UPDATE public.linkedin_immediate_publications SET status='failed',
         error_code='dispatch_interrupted_pre_intent',updated_at=pg_catalog.clock_timestamp()
        WHERE id=v_existing.id;
       RETURN QUERY SELECT true,v_existing.id,'failed'::text,NULL::bytea,true,NULL::text; RETURN;
     END IF;
     UPDATE public.linkedin_immediate_publications SET status='uncertain',
       error_code='dispatch_interrupted_after_intent',updated_at=pg_catalog.clock_timestamp()
      WHERE id=v_existing.id;
     RETURN QUERY SELECT true,v_existing.id,'uncertain'::text,NULL::bytea,true,v_existing.linkedin_post_urn; RETURN;
   END IF;
   RETURN QUERY SELECT true,v_existing.id,v_existing.status,NULL::bytea,true,v_existing.linkedin_post_urn; RETURN;
 END IF;

 SELECT * INTO v_approval FROM public.linkedin_publication_approvals
  WHERE approval_id=p_approval_id FOR UPDATE;
 IF NOT FOUND OR v_approval.user_id<>v_user_id OR v_approval.tenant_id<>v_tenant_id
   OR v_approval.content_hash<>p_content_hash OR v_approval.revoked_at IS NOT NULL
   OR v_approval.consumed_at IS NOT NULL OR v_approval.expires_at<=pg_catalog.clock_timestamp()
 THEN RETURN QUERY SELECT false,NULL::uuid,'failed'::text,NULL::bytea,false,NULL::text; RETURN; END IF;

 SELECT c.access_token_ciphertext,c.granted_scopes INTO v_cipher,v_scopes
 FROM public.external_connections c
 WHERE c.id=p_connection_id AND c.user_id=v_user_id AND c.tenant_id=v_tenant_id
   AND c.provider='linkedin' AND c.connection_purpose IS NULL AND c.status='active'
   AND c.token_expires_at>pg_catalog.clock_timestamp()+INTERVAL '2 minutes'
   AND c.access_token_ciphertext IS NOT NULL
 FOR UPDATE;
 IF v_cipher IS NULL OR NOT ('w_member_social'=ANY(v_scopes)) THEN
   RETURN QUERY SELECT false,NULL::uuid,'failed'::text,NULL::bytea,false,NULL::text; RETURN;
 END IF;

 UPDATE public.linkedin_publication_approvals SET consumed_at=pg_catalog.clock_timestamp()
 WHERE approval_id=p_approval_id AND consumed_at IS NULL AND revoked_at IS NULL;
 IF NOT FOUND THEN RETURN QUERY SELECT false,NULL::uuid,'failed'::text,NULL::bytea,false,NULL::text; RETURN; END IF;

 INSERT INTO public.linkedin_immediate_publications(
  tenant_id,user_id,approval_id,connection_id,idempotency_key,content_hash,media_sha256,status
 ) VALUES(v_tenant_id,v_user_id,p_approval_id,p_connection_id,p_idempotency_key,
          p_content_hash,p_media_sha256,CASE WHEN p_has_media THEN 'uploading_media' ELSE 'publishing' END)
 RETURNING id INTO v_existing.id;
 RETURN QUERY SELECT true,v_existing.id,
   CASE WHEN p_has_media THEN 'uploading_media' ELSE 'publishing' END::text,v_cipher,false,NULL::text;
END $$;

CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(
 p_session_token_hash text,p_tenant_id uuid,p_publication_id uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
 IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
 OR p_tenant_id IS NULL OR p_publication_id IS NULL
 THEN RAISE EXCEPTION 'Invalid immediate dispatch intent'; END IF;
 SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
 FROM public.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) r;
 IF v_user_id IS NULL OR v_tenant_id IS NULL THEN RETURN false; END IF;
 PERFORM u.id FROM public.app_users u
 WHERE u.id=v_user_id AND u.status='active' AND u.deleted_at IS NULL
 FOR UPDATE OF u;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM m.user_id FROM public.tenant_memberships m
 WHERE m.user_id=v_user_id AND m.tenant_id=v_tenant_id AND m.status='active'
 FOR UPDATE OF m;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM c.id
 FROM public.linkedin_immediate_publications p
 JOIN public.linkedin_publication_approvals a ON a.approval_id=p.approval_id
   AND a.user_id=p.user_id AND a.tenant_id=p.tenant_id
   AND a.content_hash=p.content_hash AND a.consumed_at IS NOT NULL AND a.revoked_at IS NULL
 JOIN public.external_connections c ON c.id=p.connection_id
   AND c.user_id=p.user_id AND c.tenant_id=p.tenant_id
 WHERE p.id=p_publication_id AND p.user_id=v_user_id AND p.tenant_id=v_tenant_id
   AND p.status='publishing' AND p.dispatch_intent_at IS NULL
   AND c.provider='linkedin' AND c.connection_purpose IS NULL
   AND c.status='active' AND c.access_token_ciphertext IS NOT NULL
   AND c.token_expires_at>pg_catalog.clock_timestamp()+INTERVAL '2 minutes'
   AND 'w_member_social'=ANY(c.granted_scopes)
 FOR UPDATE OF a,c;
 IF NOT FOUND THEN RETURN false; END IF;
 UPDATE public.linkedin_immediate_publications
 SET dispatch_intent_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
 WHERE id=p_publication_id AND user_id=v_user_id AND tenant_id=v_tenant_id
   AND status='publishing' AND dispatch_intent_at IS NULL;
 RETURN FOUND;
END $$;

CREATE OR REPLACE FUNCTION public.kappa_set_linkedin_immediate_publish_status(
 p_session_token_hash text,p_tenant_id uuid,p_publication_id uuid,p_status text,p_error_code text DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
 IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
 OR p_publication_id IS NULL OR p_tenant_id IS NULL
 OR p_status NOT IN ('publishing','published','uncertain','failed')
 OR (p_error_code IS NOT NULL AND p_error_code !~ '^[a-z0-9_]{1,80}$')
 THEN RAISE EXCEPTION 'Invalid immediate publication transition'; END IF;
 SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
 FROM public.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) r;
 IF v_user_id IS NULL OR v_tenant_id IS NULL THEN RETURN false; END IF;
 UPDATE public.linkedin_immediate_publications
 SET status=p_status,error_code=p_error_code,updated_at=pg_catalog.clock_timestamp()
 WHERE id=p_publication_id AND tenant_id=v_tenant_id AND user_id=v_user_id
   AND ((p_status='publishing' AND status='uploading_media' AND dispatch_intent_at IS NULL)
     OR (p_status='failed' AND status IN ('publishing','uploading_media'))
     OR (p_status='uncertain' AND status IN ('publishing','uploading_media') AND dispatch_intent_at IS NOT NULL));
 RETURN FOUND;
END $$;

CREATE OR REPLACE FUNCTION public.kappa_finish_linkedin_immediate_publish(
 p_session_token_hash text,p_tenant_id uuid,p_publication_id uuid,p_post_urn text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $$
DECLARE v_user_id uuid; v_tenant_id uuid;
BEGIN
 IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{64}$'
 OR p_publication_id IS NULL OR p_tenant_id IS NULL
 OR p_post_urn IS NULL OR pg_catalog.length(p_post_urn) NOT BETWEEN 1 AND 512
 THEN RAISE EXCEPTION 'Invalid LinkedIn post result'; END IF;
 SELECT r.user_id,r.tenant_id INTO v_user_id,v_tenant_id
 FROM public.kappa_resolve_session_tenant_context(p_session_token_hash,p_tenant_id,false) r;
 IF v_user_id IS NULL OR v_tenant_id IS NULL THEN RETURN false; END IF;
 UPDATE public.linkedin_immediate_publications SET status='published',
  linkedin_post_urn=p_post_urn,error_code=NULL,updated_at=pg_catalog.clock_timestamp()
 WHERE id=p_publication_id AND tenant_id=v_tenant_id AND user_id=v_user_id
   AND status='publishing' AND dispatch_intent_at IS NOT NULL AND linkedin_post_urn IS NULL;
 RETURN FOUND;
END $$;

CREATE OR REPLACE FUNCTION public.kappa_guard_linkedin_immediate_publication_account_purge()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog
AS $guard$
BEGIN
 IF EXISTS (
   SELECT 1 FROM public.linkedin_immediate_publications p
   WHERE p.user_id=OLD.id AND p.dispatch_intent_at IS NOT NULL
     AND p.status IN ('publishing','uncertain')
 ) THEN
   RAISE EXCEPTION 'Account purge is blocked by an in-flight immediate LinkedIn publication';
 END IF;
 RETURN OLD;
END
$guard$;
ALTER FUNCTION public.kappa_guard_linkedin_immediate_publication_account_purge() OWNER TO kappa_oauth_capability_owner;
CREATE TRIGGER linkedin_immediate_publications_account_purge_guard
BEFORE DELETE ON public.app_users
FOR EACH ROW EXECUTE FUNCTION public.kappa_guard_linkedin_immediate_publication_account_purge();
REVOKE ALL ON FUNCTION public.kappa_guard_linkedin_immediate_publication_account_purge() FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(text,uuid,uuid,uuid,text,text,uuid,boolean) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(text,uuid,uuid) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_set_linkedin_immediate_publish_status(text,uuid,uuid,text,text) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
REVOKE ALL ON FUNCTION public.kappa_finish_linkedin_immediate_publish(text,uuid,uuid,text) FROM PUBLIC,kappa_linkedin_publish_worker_executor;
GRANT EXECUTE ON FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(text,uuid,uuid,uuid,text,text,uuid,boolean) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(text,uuid,uuid) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_set_linkedin_immediate_publish_status(text,uuid,uuid,text,text) TO kappa_api_oauth_executor;
GRANT EXECUTE ON FUNCTION public.kappa_finish_linkedin_immediate_publish(text,uuid,uuid,text) TO kappa_api_oauth_executor;
ALTER FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session(text,uuid,uuid,uuid,text,text,uuid,boolean) OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_mark_linkedin_immediate_dispatch_intent(text,uuid,uuid) OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_set_linkedin_immediate_publish_status(text,uuid,uuid,text,text) OWNER TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_finish_linkedin_immediate_publish(text,uuid,uuid,text) OWNER TO kappa_oauth_capability_owner;

DO $$
DECLARE f regprocedure; owner_name text; cfg text[]; secdef boolean;
BEGIN
 FOREACH f IN ARRAY ARRAY[
  'public.kappa_begin_linkedin_immediate_publish_for_session(text,uuid,uuid,uuid,text,text,uuid,boolean)'::regprocedure,
  'public.kappa_mark_linkedin_immediate_dispatch_intent(text,uuid,uuid)'::regprocedure,
  'public.kappa_set_linkedin_immediate_publish_status(text,uuid,uuid,text,text)'::regprocedure,
  'public.kappa_finish_linkedin_immediate_publish(text,uuid,uuid,text)'::regprocedure
 ] LOOP
  SELECT pg_catalog.pg_get_userbyid(proowner),proconfig,prosecdef
    INTO owner_name,cfg,secdef FROM pg_catalog.pg_proc WHERE oid=f;
  IF owner_name IS DISTINCT FROM 'kappa_oauth_capability_owner'
    OR secdef IS DISTINCT FROM true
    OR NOT COALESCE(cfg @> ARRAY['search_path=pg_catalog'],false)
    OR NOT pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
    OR pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
    OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
       (SELECT proacl FROM pg_catalog.pg_proc WHERE oid=f),
       pg_catalog.acldefault('f'::pg_catalog."char",(SELECT proowner FROM pg_catalog.pg_proc WHERE oid=f))
    )) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
  THEN RAISE EXCEPTION 'Immediate LinkedIn capability ACL invariant failed: %',f; END IF;
 END LOOP;
 IF pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.linkedin_immediate_publications','SELECT')
 OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.linkedin_immediate_publications','INSERT')
 OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.linkedin_immediate_publications','UPDATE')
 OR pg_catalog.has_table_privilege('kappa_api_oauth_executor','public.linkedin_immediate_publications','DELETE')
 OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor','public.linkedin_immediate_publications','SELECT')
 OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor','public.linkedin_immediate_publications','INSERT')
 OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor','public.linkedin_immediate_publications','UPDATE')
 OR pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor','public.linkedin_immediate_publications','DELETE')
 THEN RAISE EXCEPTION 'Runtime executors must not have direct immediate-publication table privileges'; END IF;
END $$;

DO $$
DECLARE f regprocedure := 'public.kappa_guard_linkedin_immediate_publication_account_purge()'::regprocedure;
        owner_name text; cfg text[]; secdef boolean;
BEGIN
 SELECT pg_catalog.pg_get_userbyid(proowner),proconfig,prosecdef
 INTO owner_name,cfg,secdef FROM pg_catalog.pg_proc WHERE oid=f;
 IF owner_name IS DISTINCT FROM 'kappa_oauth_capability_owner'
   OR secdef IS DISTINCT FROM true
   OR NOT COALESCE(cfg @> ARRAY['search_path=pg_catalog'],false)
   OR pg_catalog.has_function_privilege('kappa_api_oauth_executor',f,'EXECUTE')
   OR pg_catalog.has_function_privilege('kappa_linkedin_publish_worker_executor',f,'EXECUTE')
   OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
      (SELECT proacl FROM pg_catalog.pg_proc WHERE oid=f),
      pg_catalog.acldefault('f'::pg_catalog."char",(SELECT proowner FROM pg_catalog.pg_proc WHERE oid=f))
   )) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
 THEN RAISE EXCEPTION 'Immediate LinkedIn account-purge guard invariant failed'; END IF;
END $$;

DO $kappa$
DECLARE is_superuser boolean;
BEGIN
 SELECT rolsuper INTO is_superuser FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER;
 IF NOT is_superuser THEN
   REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner;
   EXECUTE pg_catalog.format('REVOKE kappa_oauth_capability_owner FROM %I',CURRENT_USER);
 END IF;
END;
$kappa$;

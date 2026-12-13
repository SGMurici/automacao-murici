-- LinkedIn-only publisher foundation.
-- This profile-specific migration intentionally does not create editorial_posts,
-- analytics tables, Google/Microsoft OAuth objects, or the legacy scheduler schema.
-- Prerequisites: identity baseline migrations and the controlled NOLOGIN roles.

ALTER TABLE public.external_connections
    ADD COLUMN IF NOT EXISTS connection_purpose varchar(24);

ALTER TABLE public.external_connections
    ADD CONSTRAINT external_connections_linkedin_profile_purpose_scope
    CHECK (provider <> 'linkedin' OR connection_purpose IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS uq_external_connections_non_gmail
    ON public.external_connections (tenant_id, provider, external_account_id)
    WHERE provider <> 'google_gmail';

CREATE UNIQUE INDEX IF NOT EXISTS uq_external_connections_id_tenant
    ON public.external_connections (id, tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_external_connections_id_tenant_user_provider
    ON public.external_connections (id, tenant_id, user_id, provider);

CREATE TABLE public.client_linkedin_oauth_states (
    state_hash char(64) PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT client_linkedin_oauth_state_expiry CHECK (expires_at > created_at),
    CONSTRAINT client_linkedin_oauth_state_membership
        FOREIGN KEY (tenant_id, user_id)
        REFERENCES public.tenant_memberships (tenant_id, user_id) ON DELETE CASCADE
);
CREATE INDEX client_linkedin_oauth_state_expiry_idx
    ON public.client_linkedin_oauth_states (expires_at);

CREATE TABLE public.client_linkedin_oauth_tickets (
    ticket_hash char(64) PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES public.app_users(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    external_connection_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    external_provider varchar(30) NOT NULL DEFAULT 'linkedin'
        CHECK (external_provider = 'linkedin'),
    CONSTRAINT client_linkedin_oauth_ticket_expiry CHECK (expires_at > created_at),
    CONSTRAINT client_linkedin_oauth_ticket_membership
        FOREIGN KEY (tenant_id, user_id)
        REFERENCES public.tenant_memberships (tenant_id, user_id) ON DELETE CASCADE,
    CONSTRAINT client_linkedin_oauth_ticket_connection_owner_provider
        FOREIGN KEY (external_connection_id, tenant_id, user_id, external_provider)
        REFERENCES public.external_connections (id, tenant_id, user_id, provider)
        ON DELETE CASCADE
);
CREATE INDEX client_linkedin_oauth_ticket_expiry_idx
    ON public.client_linkedin_oauth_tickets (expires_at);
CREATE INDEX client_linkedin_oauth_ticket_connection_idx
    ON public.client_linkedin_oauth_tickets (external_connection_id);

CREATE TABLE public.linkedin_publish_queue (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    client_post_id uuid,
    content_hash char(64),
    post_number integer,
    external_connection_id uuid,
    title text,
    content text NOT NULL,
    scheduled_for timestamptz NOT NULL,
    status varchar(30) NOT NULL DEFAULT 'agendado',
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    locked_at timestamptz,
    reconciliation_required_at timestamptz,
    published_at timestamptz,
    linkedin_post_id text,
    linkedin_post_url text,
    error_message text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT linkedin_publish_queue_connection_tenant_fkey
        FOREIGN KEY (external_connection_id, tenant_id)
        REFERENCES public.external_connections (id, tenant_id)
        ON DELETE SET NULL (external_connection_id)
);
CREATE UNIQUE INDEX linkedin_publish_queue_id_tenant_uidx
    ON public.linkedin_publish_queue (id, tenant_id);
CREATE UNIQUE INDEX linkedin_publish_queue_client_post_uidx
    ON public.linkedin_publish_queue (tenant_id, client_post_id)
    WHERE client_post_id IS NOT NULL;
CREATE UNIQUE INDEX linkedin_publish_queue_tenant_post_number_uidx
    ON public.linkedin_publish_queue (tenant_id, post_number)
    WHERE post_number IS NOT NULL
      AND status IN ('aguardando_conexao','agendado','processando','publicado','incerto');
CREATE INDEX linkedin_publish_queue_tenant_due_idx
    ON public.linkedin_publish_queue (tenant_id, scheduled_for, created_at)
    WHERE status IN ('agendado','aguardando_conexao');

CREATE OR REPLACE FUNCTION public.kappa_resolve_session_tenant_context(
    p_session_token_hash text,
    p_tenant_id uuid,
    p_require_recent_auth boolean DEFAULT false
) RETURNS TABLE(user_id uuid, tenant_id uuid, actor_role varchar(20))
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
BEGIN
    IF p_session_token_hash IS NULL
       OR p_session_token_hash !~ '^[0-9a-f]{64}$'
       OR p_tenant_id IS NULL THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT s.user_id, m.tenant_id, m.role::varchar(20)
      FROM public.auth_sessions AS s
      JOIN public.app_users AS u ON u.id = s.user_id
      JOIN public.tenant_memberships AS m ON m.user_id = s.user_id
     WHERE s.token_hash = p_session_token_hash::char(64)
       AND s.revoked_at IS NULL
       AND s.expires_at > pg_catalog.now()
       AND u.status = 'active'
       AND u.deleted_at IS NULL
       AND m.tenant_id = p_tenant_id
       AND m.status = 'active'
       AND (
           NOT p_require_recent_auth
           OR s.authenticated_at >= pg_catalog.now() - interval '15 minutes'
       );
END;
$fn$;

GRANT USAGE ON SCHEMA public TO kappa_oauth_capability_owner;
GRANT SELECT (token_hash, user_id, authenticated_at, expires_at, revoked_at)
    ON public.auth_sessions TO kappa_oauth_capability_owner;
GRANT SELECT (id, status, deleted_at)
    ON public.app_users TO kappa_oauth_capability_owner;
GRANT SELECT (tenant_id, user_id, role, status)
    ON public.tenant_memberships TO kappa_oauth_capability_owner;
REVOKE ALL ON FUNCTION public.kappa_resolve_session_tenant_context(text, uuid, boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.kappa_resolve_session_tenant_context(text, uuid, boolean)
    TO kappa_oauth_capability_owner;
ALTER FUNCTION public.kappa_resolve_session_tenant_context(text, uuid, boolean)
    OWNER TO kappa_oauth_capability_owner;

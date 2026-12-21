"""Privacy-preserving account-deletion request and receipt primitives.

This module queues deletion; it deliberately does not claim that data has been
purged until every configured system has independently confirmed completion.
"""
import hashlib
import secrets
import uuid


CONFIRMATION_PHRASE = "EXCLUIR MINHA CONTA"
RECEIPT_BYTES = 32
RECEIPT_TTL_DAYS = 90
DELETION_SYSTEMS = (
    "primary_database",
    "connected_providers",
    "app_storage",
    "backups",
    "legal_retention",
)


class DeletionAlreadyRequested(Exception):
    """An open deletion request already exists for this account."""


class AccountNotEligibleForDeletion(Exception):
    """The account is not active and cannot start a new deletion request."""


class GlobalAdministratorMustBeRevoked(Exception):
    """A platform-wide grant must be revoked before account deletion."""


def hash_deletion_receipt(receipt):
    if not isinstance(receipt, str) or len(receipt) < 32:
        raise ValueError("Comprovante de exclusão inválido.")
    return hashlib.sha256(receipt.encode("utf-8")).hexdigest()


def request_account_deletion(conn, user_id):
    """Lock account access, revoke all sessions and enqueue a deletion request.

    The raw receipt is returned once. Only its SHA-256 digest is persisted.
    The caller owns and commits the database transaction.
    """
    request_id = str(uuid.uuid4())
    receipt = secrets.token_urlsafe(RECEIPT_BYTES)
    receipt_hash = hash_deletion_receipt(receipt)

    with conn.cursor() as cur:
        cur.execute(
            "SELECT status FROM app_users WHERE id = %s FOR UPDATE",
            (user_id,),
        )
        user = cur.fetchone()
        if not user or user[0] != "active":
            if user and user[0] == "deletion_pending":
                raise DeletionAlreadyRequested()
            raise AccountNotEligibleForDeletion()

        # Lock and inspect the global-admin grant through a narrow
        # SECURITY DEFINER capability. The web runtime must not receive
        # UPDATE on global_administrators merely to issue SELECT ... FOR UPDATE.
        cur.execute(
            "SELECT kappa_is_global_admin_revoked_for_account_deletion(%s)",
            (user_id,),
        )
        if not cur.fetchone()[0]:
            raise GlobalAdministratorMustBeRevoked()

        cur.execute(
            """INSERT INTO account_deletion_requests
               (id, user_id, receipt_hash, status, requested_at,
                receipt_expires_at)
               VALUES (%s, %s, %s, 'requested', NOW(),
                       NOW() + (%s * INTERVAL '1 day'))""",
            (request_id, user_id, receipt_hash, RECEIPT_TTL_DAYS),
        )
        cur.executemany(
            """INSERT INTO account_deletion_steps (request_id, system_key)
               VALUES (%s, %s)""",
            [(request_id, system) for system in DELETION_SYSTEMS],
        )
        cur.execute(
            """UPDATE app_users
               SET status = 'deletion_pending', updated_at = NOW()
               WHERE id = %s AND status = 'active'""",
            (user_id,),
        )
        if cur.rowcount != 1:
            raise AccountNotEligibleForDeletion()

    # Revocation is part of the same transaction as the deletion request.
    import identity_core
    identity_core.revoke_all_sessions(conn, user_id)
    return {"request_id": request_id, "receipt": receipt}


def get_deletion_status(conn, receipt):
    """Return a minimal status view using the one-time deletion receipt."""
    try:
        receipt_hash = hash_deletion_receipt(receipt)
    except ValueError:
        return None

    with conn.cursor() as cur:
        cur.execute(
            """SELECT id, status, requested_at, started_at, completed_at
               FROM account_deletion_requests
               WHERE receipt_hash = %s
                 AND receipt_expires_at > NOW()""",
            (receipt_hash,),
        )
        request_row = cur.fetchone()
        if not request_row:
            return None
        cur.execute(
            """SELECT system_key, status, started_at, completed_at
               FROM account_deletion_steps
               WHERE request_id = %s
               ORDER BY system_key""",
            (request_row[0],),
        )
        steps = cur.fetchall()

    def iso(value):
        return value.isoformat() if value else None

    return {
        "request_id": str(request_row[0]),
        "status": request_row[1],
        "requested_at": iso(request_row[2]),
        "started_at": iso(request_row[3]),
        "completed_at": iso(request_row[4]),
        "steps": [
            {
                "system": row[0],
                "status": row[1],
                "started_at": iso(row[2]),
                "completed_at": iso(row[3]),
            }
            for row in steps
        ],
    }


def complete_deletion_step(
    conn, request_id, system_key, evidence_reference=None, not_applicable=False
):
    """Record an independently verified external deletion step.

    Completion requires an opaque evidence reference. Terminal states are
    immutable; repeating the same terminal result is idempotent. The caller
    owns the database transaction.
    """
    if system_key not in DELETION_SYSTEMS or system_key == "primary_database":
        raise ValueError("Etapa de exclusão inválida para confirmação externa.")
    if (
        not isinstance(evidence_reference, str)
        or not evidence_reference.strip()
        or len(evidence_reference) > 160
    ):
        raise ValueError("Referência de evidência obrigatória e inválida.")

    target_status = "not_applicable" if not_applicable else "completed"
    with conn.cursor() as cur:
        cur.execute(
            """SELECT s.status, s.evidence_reference, r.status
               FROM account_deletion_steps AS s
               JOIN account_deletion_requests AS r ON r.id = s.request_id
               WHERE s.request_id = %s AND s.system_key = %s
               FOR UPDATE OF s, r""",
            (request_id, system_key),
        )
        row = cur.fetchone()
        if not row:
            raise ValueError("Solicitação ou etapa de exclusão não encontrada.")

        current_status, current_evidence, request_status = row
        if request_status == "completed":
            raise ValueError("Solicitação de exclusão já concluída.")
        if current_status in {"completed", "not_applicable"}:
            if current_status == target_status and current_evidence == evidence_reference:
                return True
            raise ValueError("Etapa concluída não pode ser reclassificada.")
        if request_status not in {"requested", "processing", "blocked"}:
            raise ValueError("Solicitação não aceita novas confirmações de etapa.")

        cur.execute(
            """UPDATE account_deletion_steps
               SET status = %s, completed_at = NOW(),
                   evidence_reference = %s, failure_code = NULL
               WHERE request_id = %s AND system_key = %s
                 AND status IN ('pending', 'in_progress', 'blocked', 'failed')
               RETURNING id""",
            (target_status, evidence_reference, request_id, system_key),
        )
        if not cur.fetchone():
            raise ValueError("Etapa de exclusão não está em estado atualizável.")
        cur.execute(
            """UPDATE account_deletion_requests
               SET status = 'processing', started_at = COALESCE(started_at, NOW())
               WHERE id = %s AND status IN ('requested', 'blocked')""",
            (request_id,),
        )
    return True

def purge_android_sync_data_for_user(cur, user_id):
    """Erase sync inbox and encrypted domain snapshots before deleting an account."""
    cur.execute(
        """SELECT
               pg_catalog.to_regclass('public.kappa_android_sync_operations') IS NOT NULL,
               pg_catalog.to_regclass('public.kappa_android_sync_domain_records') IS NOT NULL"""
    )
    available = cur.fetchone()
    if not available:
        return
    if available[0]:
        cur.execute(
            "DELETE FROM public.kappa_android_sync_operations WHERE user_id = %s",
            (user_id,),
        )
    if available[1]:
        cur.execute(
            "DELETE FROM public.kappa_android_sync_domain_records WHERE user_id = %s",
            (user_id,),
        )


def process_primary_database_deletion(conn, request_id):
    """Purge known user-linked PostgreSQL identity data after external steps finish.

    The request receipt and minimal progress record remain as a non-identifying
    proof of execution. Shared tenants are preserved for their other members.
    """
    with conn.cursor() as cur:
        cur.execute(
            """SELECT user_id, status
               FROM account_deletion_requests
               WHERE id = %s
               FOR UPDATE""",
            (request_id,),
        )
        request_row = cur.fetchone()
        if not request_row:
            raise ValueError("Solicitação de exclusão não encontrada.")
        user_id, request_status = request_row
        if request_status == "completed":
            return True
        if not user_id:
            raise ValueError("Solicitação sem vínculo de usuário antes da conclusão.")

        cur.execute(
            """SELECT system_key, status, evidence_reference
               FROM account_deletion_steps
               WHERE request_id = %s""",
            (request_id,),
        )
        step_statuses = {
            row[0]: (row[1], row[2]) for row in cur.fetchall()
        }
        required_external = set(DELETION_SYSTEMS) - {"primary_database"}
        if any(
            step_statuses.get(system, (None, None))[0]
            not in {"completed", "not_applicable"}
            or not isinstance(step_statuses.get(system, (None, None))[1], str)
            or not step_statuses[system][1].strip()
            for system in required_external
        ):
            return False

        # Serialize the final purge against LinkedIn token reads. The worker
        # takes FOR SHARE on this same app_users row before recording dispatch
        # intent; account deletion takes FOR UPDATE first. If a dispatch is
        # already in flight or its provider outcome is uncertain, retain the
        # account data until reconciliation makes deletion safe.
        cur.execute(
            "SELECT status FROM app_users WHERE id = %s FOR UPDATE",
            (user_id,),
        )
        account_state = cur.fetchone()
        if not account_state or account_state[0] != "deletion_pending":
            raise ValueError("Conta não está bloqueada para exclusão.")

        cur.execute(
            """SELECT
                   pg_catalog.to_regclass('public.linkedin_publish_queue') IS NOT NULL,
                   EXISTS (
                       SELECT 1 FROM information_schema.columns
                        WHERE table_schema='public'
                          AND table_name='linkedin_publish_queue'
                          AND column_name='requested_by_user_id'
                   ),
                   EXISTS (
                       SELECT 1 FROM information_schema.columns
                        WHERE table_schema='public'
                          AND table_name='linkedin_publish_queue'
                          AND column_name='dispatch_intent_at'
                   )"""
        )
        queue_columns = cur.fetchone()
        has_queue_table = bool(queue_columns and queue_columns[0])
        has_linkedin_user_scope = bool(queue_columns and queue_columns[1])
        has_dispatch_intent = bool(queue_columns and queue_columns[2])
        if has_queue_table and not has_linkedin_user_scope:
            # A partially upgraded/legacy queue cannot attribute in-flight
            # publications to this user. Fail closed: retain the account while
            # any dispatching or uncertain publication exists for any user.
            cur.execute(
                """SELECT EXISTS (
                       SELECT 1 FROM public.linkedin_publish_queue
                        WHERE status IN ('processando','incerto')
                   )"""
            )
            if cur.fetchone()[0]:
                return False
        if has_linkedin_user_scope:
            if has_dispatch_intent:
                # Pre-dispatch leases are safe to cascade: the account lock
                # prevents token-read from crossing the dispatch boundary.
                # A durable intent or uncertain result must be reconciled first.
                in_flight_predicate = (
                    "status='incerto' OR "
                    "(status='processando' AND dispatch_intent_at IS NOT NULL)"
                )
            else:
                # Older queue schemas have no durable boundary; conservatively
                # retain any processing row until that schema is upgraded.
                in_flight_predicate = "status IN ('processando','incerto')"
            cur.execute(
                f"""SELECT EXISTS (
                        SELECT 1 FROM public.linkedin_publish_queue
                         WHERE requested_by_user_id = %s
                           AND ({in_flight_predicate})
                    )""",
                (user_id,),
            )
            if cur.fetchone()[0]:
                return False

        cur.execute(
            """SELECT identity_type, identity_lookup_hash
               FROM user_identities
               WHERE user_id = %s""",
            (user_id,),
        )
        identities = cur.fetchall()
        if identities:
            cur.executemany(
                """DELETE FROM otp_challenges
                   WHERE identity_type = %s AND identity_lookup_hash = %s""",
                identities,
            )

        cur.execute(
            "SELECT id FROM tenants WHERE tenant_type = 'personal' AND id IN "
            "(SELECT tenant_id FROM tenant_memberships WHERE user_id = %s)",
            (user_id,),
        )
        personal_tenant_ids = [row[0] for row in cur.fetchall()]

        # Preserve the global grant's audit trail, but remove the revoked
        # grant row before deleting its subject (migration 0012 uses RESTRICT).
        cur.execute(
            """SELECT status, revoked_at
               FROM global_administrators
               WHERE user_id = %s
               FOR UPDATE""",
            (user_id,),
        )
        global_grant = cur.fetchone()
        if global_grant:
            if global_grant[0] != "revoked" or global_grant[1] is None:
                raise GlobalAdministratorMustBeRevoked()
            cur.execute(
                """DELETE FROM global_administrators
                   WHERE user_id = %s
                     AND status = 'revoked'
                     AND revoked_at IS NOT NULL""",
                (user_id,),
            )
            if cur.rowcount != 1:
                raise GlobalAdministratorMustBeRevoked()

        # Remove account-scoped sync ciphertext and domain snapshots only after
        # all provider, app-storage, backup and legal-retention gates have completed.
        # The migration may not yet exist in older deployments, so resolve tables first.
        purge_android_sync_data_for_user(cur, user_id)

        # Remove user-attributed audit records rather than retaining metadata
        # that could identify the deleted account.
        cur.execute("DELETE FROM audit_events WHERE actor_user_id = %s", (user_id,))
        cur.execute("DELETE FROM app_users WHERE id = %s", (user_id,))
        if cur.rowcount != 1:
            raise ValueError("Registro de usuário não encontrado durante a exclusão.")

        if personal_tenant_ids:
            cur.execute(
                """DELETE FROM tenants AS t
                   WHERE t.id = ANY(%s)
                     AND t.tenant_type = 'personal'
                     AND NOT EXISTS (
                         SELECT 1 FROM tenant_memberships AS m
                         WHERE m.tenant_id = t.id
                     )""",
                (personal_tenant_ids,),
            )

        cur.execute(
            """UPDATE account_deletion_steps
               SET status = 'completed', completed_at = NOW(), failure_code = NULL
               WHERE request_id = %s AND system_key = 'primary_database'""",
            (request_id,),
        )
        cur.execute(
            """UPDATE account_deletion_requests
               SET status = 'completed', completed_at = NOW(), user_id = NULL,
                   failure_code = NULL
               WHERE id = %s""",
            (request_id,),
        )
    return True

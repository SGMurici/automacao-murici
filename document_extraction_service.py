"""Provider-neutral, no-persistence orchestration for document-to-career extraction.

The caller supplies a configured provider and transactional credit callbacks. Only
sanitized text is passed to the provider. Failed generation attempts are refunded
through the caller's idempotent ledger capability.
"""
import re
import uuid

from document_pii_sanitizer import sanitize_document_text


MAX_EXTRACTION_ITEMS = 50
MAX_FIELD_CHARS = 1200


class DocumentExtractionError(RuntimeError):
    def __init__(self, message, code="extraction_failed", refund_confirmed=None):
        super().__init__(message)
        self.code = code
        self.refund_confirmed = refund_confirmed


def _bounded_text(value, field_name, maximum=MAX_FIELD_CHARS):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise DocumentExtractionError(
            "O provedor retornou um campo de extração inválido.",
            code="invalid_provider_output",
        )
    sanitized_value = sanitize_document_text(value.strip()).text
    if not sanitized_value.strip():
        raise DocumentExtractionError(
            "O provedor retornou um campo sem conteúdo após a proteção de dados pessoais.",
            code="invalid_provider_output",
        )
    return sanitized_value


def validate_extraction_result(value):
    if not isinstance(value, dict) or set(value) != {"courses", "skills", "achievements"}:
        raise DocumentExtractionError(
            "O provedor retornou uma estrutura de extração inválida.",
            code="invalid_provider_output",
        )

    normalized = {}
    for collection in ("courses", "skills", "achievements"):
        entries = value[collection]
        if not isinstance(entries, list) or len(entries) > MAX_EXTRACTION_ITEMS:
            raise DocumentExtractionError(
                "A quantidade de itens extraídos é inválida.",
                code="invalid_provider_output",
            )
        normalized_entries = []
        for item in entries:
            if not isinstance(item, dict):
                raise DocumentExtractionError(
                    "Um item extraído possui formato inválido.",
                    code="invalid_provider_output",
                )
            if collection == "courses":
                allowed = {"name", "institution", "workload_hours", "completion_date", "summary"}
                if set(item) - allowed or "name" not in item:
                    raise DocumentExtractionError(
                        "Um curso extraído possui campos inválidos.",
                        code="invalid_provider_output",
                    )
                course = {"name": _bounded_text(item["name"], "name", 240)}
                for key in ("institution", "completion_date", "summary"):
                    if item.get(key) is not None:
                        course[key] = _bounded_text(item[key], key, 500)
                hours = item.get("workload_hours")
                if hours is not None and (
                    isinstance(hours, bool) or not isinstance(hours, int) or not 0 <= hours <= 10000
                ):
                    raise DocumentExtractionError(
                        "A carga horária extraída é inválida.",
                        code="invalid_provider_output",
                    )
                course["workload_hours"] = hours
                normalized_entries.append(course)
            elif collection == "skills":
                allowed = {"name", "level", "evidence"}
                if set(item) - allowed or "name" not in item:
                    raise DocumentExtractionError(
                        "Uma competência extraída possui campos inválidos.",
                        code="invalid_provider_output",
                    )
                skill = {"name": _bounded_text(item["name"], "name", 160)}
                for key in ("level", "evidence"):
                    if item.get(key) is not None:
                        skill[key] = _bounded_text(item[key], key, 500)
                normalized_entries.append(skill)
            else:
                allowed = {"statement", "evidence"}
                if set(item) - allowed or "statement" not in item:
                    raise DocumentExtractionError(
                        "Uma conquista extraída possui campos inválidos.",
                        code="invalid_provider_output",
                    )
                achievement = {"statement": _bounded_text(item["statement"], "statement", 500)}
                if item.get("evidence") is not None:
                    achievement["evidence"] = _bounded_text(item["evidence"], "evidence", 500)
                normalized_entries.append(achievement)
        normalized[collection] = normalized_entries
    return normalized


def extract_document_text(
    document_text,
    *,
    request_id,
    credits,
    provider,
    debit_credit,
    refund_credit,
):
    """Sanitize, debit once, call injected provider, and refund failed attempts.

    debit_credit(request_id, credits) must return a mapping with a debited flag.
    refund_credit(request_id, credits) must return a mapping with a refunded flag.
    The provider receives sanitized text only and must return the extraction object.
    """
    from document_pii_sanitizer import sanitize_document_text

    try:
        normalized_request_id = str(uuid.UUID(str(request_id)))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("request_id must be a valid UUID") from None
    if isinstance(credits, bool) or not isinstance(credits, int) or not 1 <= credits <= 1000:
        raise ValueError("credits must be between 1 and 1000")
    if not callable(provider) or not callable(debit_credit) or not callable(refund_credit):
        raise TypeError("provider and ledger callbacks must be callable")

    sanitized = sanitize_document_text(document_text)
    meaningful_text = re.sub(
        r"\[(?:ENDERECO|NOME|CPF|DOCUMENTO|EMAIL|TELEFONE|CEP|TERCEIRO)_REMOVIDO\]",
        " ",
        sanitized.text,
    )
    if not meaningful_text.strip():
        raise DocumentExtractionError(
            "Não há conteúdo profissional suficiente após a remoção de dados pessoais.",
            code="empty_sanitized_document",
        )

    try:
        debit_result = debit_credit(normalized_request_id, credits)
    except Exception:
        raise DocumentExtractionError(
            "Não foi possível reservar créditos para a extração.",
            code="credit_debit_failed",
        ) from None
    if not isinstance(debit_result, dict) or not debit_result.get("debited"):
        raise DocumentExtractionError(
            "Saldo de créditos insuficiente ou reserva não autorizada.",
            code="insufficient_credits",
        )
    if debit_result.get("reason") != "debited":
        # The ledger reports already_debited for a reused request UUID. Do not
        # call the provider again: that could duplicate a billable generation.
        raise DocumentExtractionError(
            "Esta solicitação já foi processada ou está em andamento. Use um novo identificador para uma nova extração.",
            code="duplicate_request",
        )

    try:
        # No original document text is passed beyond the deterministic sanitizer.
        raw_result = provider(sanitized.text)
        result = validate_extraction_result(raw_result)
    except Exception:
        try:
            refund_result = refund_credit(normalized_request_id, credits)
            refunded = isinstance(refund_result, dict) and bool(refund_result.get("refunded"))
        except Exception:
            refunded = False
        if not refunded:
            raise DocumentExtractionError(
                "A extração falhou e a devolução dos créditos aguarda reconciliação.",
                code="refund_pending",
                refund_confirmed=False,
            ) from None
        raise DocumentExtractionError(
            "A extração não foi concluída. Os créditos foram devolvidos.",
            code="provider_or_validation_failed",
            refund_confirmed=True,
        ) from None

    return {
        "request_id": normalized_request_id,
        "extraction": result,
        "redactions": dict(sanitized.redaction_counts),
        "redaction_total": sanitized.total_redactions,
        "charged_credits": credits,
        "stored_document": False,
        "provider_received_original_text": False,
    }

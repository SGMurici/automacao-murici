"""Bounded OpenAI Responses adapter for KAPPA LinkedIn editorial drafts.

This module performs text generation only. It does not persist, approve, schedule,
publish, or generate image files. The caller must authenticate the member/tenant
and supply only the minimum editorial context required for this request.
"""
import json
import os
import urllib.error
import urllib.request


API_URL = "https://api.openai.com/v1/responses"
DEFAULT_MODEL = "gpt-6-luna"
MAX_PROMPT_CHARS = 24000
MAX_OUTPUT_TOKENS = 8192
MAX_RESPONSE_BYTES = 512 * 1024
DEFAULT_TIMEOUT_SECONDS = 35
MAX_POSTS_PER_WEEK = 7
MAX_POST_LENGTH = 3000


class EditorialGenerationError(RuntimeError):
    """Sanitized provider/validation failure; never includes provider payloads."""


def _schema(posts_per_week):
    draft = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "sequence": {"type": "integer", "minimum": 1, "maximum": posts_per_week},
            "topic": {"type": "string", "minLength": 1, "maxLength": 160},
            "hook": {"type": "string", "minLength": 1, "maxLength": 240},
            "body": {"type": "string", "minLength": 1, "maxLength": MAX_POST_LENGTH},
            "image_prompt": {"type": "string", "minLength": 1, "maxLength": 1200},
            "personal_claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "statement": {"type": "string", "minLength": 1, "maxLength": 500},
                        "evidence_ids": {
                            "type": "array",
                            "items": {"type": "string", "minLength": 1, "maxLength": 160},
                        },
                    },
                    "required": ["statement", "evidence_ids"],
                },
            },
            "editorial_status": {"type": "string", "enum": ["Rascunho"]},
        },
        "required": [
            "sequence", "topic", "hook", "body", "image_prompt",
            "personal_claims", "editorial_status",
        ],
    }
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "drafts": {
                "type": "array",
                "minItems": posts_per_week,
                "maxItems": posts_per_week,
                "items": draft,
            }
        },
        "required": ["drafts"],
    }


def _extract_output_text(payload):
    if not isinstance(payload, dict):
        raise EditorialGenerationError("Resposta do provedor inválida.")
    if payload.get("status") == "incomplete" or payload.get("incomplete_details"):
        raise EditorialGenerationError("A geração foi interrompida antes de concluir o pacote.")
    for item in payload.get("output", []):
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        for part in item.get("content", []):
            if not isinstance(part, dict):
                continue
            if part.get("type") == "refusal":
                raise EditorialGenerationError("O provedor recusou a solicitação.")
            if part.get("type") == "output_text" and isinstance(part.get("text"), str):
                return part["text"]
    raise EditorialGenerationError("O provedor não retornou conteúdo editorial utilizável.")


def validate_drafts(drafts, posts_per_week, verified_evidence_ids):
    if not isinstance(drafts, list) or len(drafts) != posts_per_week:
        raise EditorialGenerationError("A quantidade de rascunhos retornada é inválida.")
    expected = set(range(1, posts_per_week + 1))
    sequences = [item.get("sequence") for item in drafts if isinstance(item, dict)]
    if len(sequences) != len(drafts) or set(sequences) != expected:
        raise EditorialGenerationError("A sequência dos rascunhos está incompleta ou duplicada.")

    topics = set()
    for item in drafts:
        topic = item.get("topic")
        if not isinstance(topic, str) or not topic.strip():
            raise EditorialGenerationError("Um rascunho não possui tema válido.")
        normalized_topic = topic.strip().casefold()
        if normalized_topic in topics:
            raise EditorialGenerationError("O pacote contém temas duplicados.")
        topics.add(normalized_topic)

        for field, limit in (("hook", 240), ("body", MAX_POST_LENGTH), ("image_prompt", 1200)):
            value = item.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise EditorialGenerationError("Um rascunho excedeu os limites de conteúdo.")

        if item.get("editorial_status") != "Rascunho":
            raise EditorialGenerationError("Conteúdo gerado só pode ser salvo como Rascunho.")

        claims = item.get("personal_claims")
        if not isinstance(claims, list):
            raise EditorialGenerationError("As afirmações pessoais retornadas são inválidas.")
        for claim in claims:
            if not isinstance(claim, dict) or not isinstance(claim.get("statement"), str):
                raise EditorialGenerationError("Uma afirmação pessoal possui formato inválido.")
            evidence_ids = claim.get("evidence_ids")
            if not isinstance(evidence_ids, list) or not evidence_ids:
                raise EditorialGenerationError("Afirmação pessoal sem evidência vinculada.")
            if any(not isinstance(value, str) or value not in verified_evidence_ids for value in evidence_ids):
                raise EditorialGenerationError("Afirmação pessoal referencia evidência não verificada.")

    return sorted(drafts, key=lambda item: item["sequence"])


def generate_weekly_drafts(
    prompt,
    posts_per_week,
    verified_evidence_ids,
    api_key=None,
    model=None,
    timeout=DEFAULT_TIMEOUT_SECONDS,
    opener=urllib.request.urlopen,
):
    """Generate one bounded weekly package; one HTTP attempt, no automatic retry."""
    if isinstance(posts_per_week, bool) or not isinstance(posts_per_week, int):
        raise ValueError("posts_per_week must be an integer")
    if not 1 <= posts_per_week <= MAX_POSTS_PER_WEEK:
        raise ValueError("posts_per_week must be between 1 and 7")
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > MAX_PROMPT_CHARS:
        raise ValueError("prompt is empty or exceeds the configured limit")
    if not isinstance(verified_evidence_ids, (list, tuple, set)):
        raise ValueError("verified_evidence_ids must be a collection")
    evidence_ids = {value for value in verified_evidence_ids if isinstance(value, str) and value}
    if len(evidence_ids) != len(verified_evidence_ids):
        raise ValueError("verified evidence identifiers must be non-empty strings")

    key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY")
    selected_model = model or os.environ.get("OPENAI_EDITORIAL_MODEL", DEFAULT_MODEL)
    if not isinstance(key, str) or not key.strip():
        raise EditorialGenerationError("Provedor de geração não configurado.")
    if not isinstance(selected_model, str) or not selected_model.strip() or len(selected_model) > 100:
        raise ValueError("Invalid editorial model configuration")

    body = {
        "model": selected_model,
        "store": False,
        "max_output_tokens": MAX_OUTPUT_TOKENS,
        "instructions": (
            "Você redige conteúdo educativo para LinkedIn em português brasileiro. "
            "Siga o prompt do usuário e retorne somente o objeto no schema solicitado. "
            "Não invente experiências, cargos, cursos, clientes, empregadores, resultados "
            "ou números pessoais. Afirmações pessoais devem citar exclusivamente IDs de "
            "evidências verificadas fornecidas no prompt. Conteúdo novo deve permanecer "
            "no estado Rascunho. Não escolha horários, não agende e não publique. "
            "O campo image_prompt é uma instrução visual, não uma imagem gerada."
        ),
        "input": prompt,
        "text": {
            "format": {
                "type": "json_schema",
                "name": "weekly_linkedin_drafts",
                "strict": True,
                "schema": _schema(posts_per_week),
            }
        },
    }
    encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        API_URL,
        data=encoded,
        headers={
            "Authorization": "Bearer " + key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with opener(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            status = getattr(response, "status", 200)
    except urllib.error.HTTPError as error:
        # Do not read or reflect provider error bodies; they may contain user content.
        raise EditorialGenerationError(
            "O provedor de geração recusou a solicitação (HTTP {}).".format(error.code)
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise EditorialGenerationError("O provedor de geração está temporariamente indisponível.") from None

    if status < 200 or status >= 300:
        raise EditorialGenerationError("O provedor de geração retornou uma resposta não aprovada.")
    if len(raw) > MAX_RESPONSE_BYTES:
        raise EditorialGenerationError("A resposta do provedor excedeu o limite permitido.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise EditorialGenerationError("O provedor retornou uma resposta inválida.") from None

    output_text = _extract_output_text(payload)
    try:
        result = json.loads(output_text)
    except json.JSONDecodeError:
        raise EditorialGenerationError("O provedor retornou conteúdo fora do formato esperado.") from None

    drafts = validate_drafts(result.get("drafts") if isinstance(result, dict) else None,
                             posts_per_week, evidence_ids)
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
    return {
        "model": selected_model,
        "drafts": drafts,
        "usage": {
            "input_tokens": usage.get("input_tokens") if isinstance(usage.get("input_tokens"), int) else None,
            "output_tokens": usage.get("output_tokens") if isinstance(usage.get("output_tokens"), int) else None,
            "total_tokens": usage.get("total_tokens") if isinstance(usage.get("total_tokens"), int) else None,
        },
        "provider_response_id": payload.get("id") if isinstance(payload.get("id"), str) else None,
        "stored_by_provider": False,
    }

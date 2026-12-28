"""Deterministic PII minimization for KAPPA document text before external AI processing.

This module is intentionally provider-neutral and does not persist source or sanitized
text. It redacts Brazilian identity/contact fields while preserving surrounding
career/education content for downstream extraction.
"""
from dataclasses import dataclass
import re


MAX_DOCUMENT_TEXT_CHARS = 200_000

_EMAIL = re.compile(r"(?i)(?<![\w.+-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+(?![\w.-])")
_CPF = re.compile(r"(?<!\d)\d{3}[.\s]?\d{3}[.\s]?\d{3}[-.\s]?\d{2}(?!\d)")
_PHONE = re.compile(
    r"(?<!\d)(?:\+?55[\s.-]*)?\(?[1-9][0-9]\)?[\s.-]*(?:9\d{4}|[2-8]\d{3})[\s.-]*\d{4}(?!\d)"
)
_CEP = re.compile(r"(?<!\d)\d{5}-?\d{3}(?!\d)")
_PHONE_LABELLED_LINE = re.compile(r"(?im)^\s*(?:telefone|celular|whatsapp|fone)\b[^\r\n]*$")
_CPF_LABELLED = re.compile(
    r"(?i)\bCPF\b\s*(?:n[ºo.]?\s*)?[:#-]?\s*\d{3}[.\s]?\d{3}[.\s]?\d{3}[-.\s]?\d{2}"
)
_RG_LABELLED = re.compile(r"(?im)^\s*(?:RG|Registro\s+Geral)\b[^\r\n]*$")
_WORK_CARD_LABELLED = re.compile(
    r"(?im)^\s*(?:CTPS|Carteira\s+de\s+Trabalho(?:\s+e\s+Previd[eê]ncia\s+Social)?|"
    r"PIS|PASEP|NIT)\b[^\r\n]*$"
)
_ADDRESS_LINE = re.compile(
    r"(?im)^\s*(?:endere[cç]o(?:\s+residencial)?|logradouro|rua|r\.|avenida|av\.?|"
    r"travessa|alameda|rodovia|estrada|bairro|cep|complemento|bloco|apto\.?|apartamento)\b"
    r"\s*[:#-]?[^\r\n]*"
)
_STREET_LINE = re.compile(
    r"(?im)^\s*(?:Rua|R\.|Avenida|Av\.?|Travessa|Alameda|Rodovia|Estrada)\s+"
    r"[^\r\n]*"
)
_NAME_LINE = re.compile(
    r"(?im)^\s*(?:nome(?:\s+completo)?|nome\s+do\s+titular|titular)\s*[:#-]\s*[^\r\n]*"
)
_RG_INLINE = re.compile(r"(?i)\bRG\b\s*(?:n[ºo.]?\s*)?[:#-]?\s*[0-9][0-9.\-/ ]{4,18}[0-9]")
_WORK_ID_INLINE = re.compile(
    r"(?i)\b(?:PIS|PASEP|NIT|CTPS)\b\s*(?:n[ºo.]?\s*)?[:#-]?\s*[0-9][0-9.\-/ ]{4,20}"
)
_THIRD_PARTY_LINE = re.compile(
    r"(?im)^\s*(?:recrutador(?:a)?|entrevistador(?:a)?|contato\s+(?:do\s+)?RH|"
    r"respons[aá]vel\s+(?:pelo\s+)?processo|gestor(?:a)?\s+(?:da\s+)?vaga|"
    r"terceiro|nome\s+do\s+recrutador)\s*[:#-]\s*[^\r\n]*"
)

@dataclass(frozen=True)
class SanitizedDocumentText:
    text: str
    redaction_counts: dict

    @property
    def total_redactions(self):
        return sum(self.redaction_counts.values())


def _valid_cpf(value):
    digits = re.sub(r"\D", "", value)
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    first = sum(int(digits[index]) * (10 - index) for index in range(9))
    first_digit = (first * 10) % 11
    first_digit = 0 if first_digit == 10 else first_digit
    if first_digit != int(digits[9]):
        return False
    second = sum(int(digits[index]) * (11 - index) for index in range(10))
    second_digit = (second * 10) % 11
    second_digit = 0 if second_digit == 10 else second_digit
    return second_digit == int(digits[10])


def sanitize_document_text(value):
    if not isinstance(value, str):
        raise TypeError("document text must be a string")
    if len(value) > MAX_DOCUMENT_TEXT_CHARS:
        raise ValueError("document text exceeds the configured limit")

    text = value.replace("\r\n", "\n").replace("\r", "\n")
    counts = {}

    def replace_pattern(name, pattern, replacement, predicate=None):
        nonlocal text
        matches = list(pattern.finditer(text))
        selected = [match for match in matches if predicate is None or predicate(match.group(0))]
        counts[name] = len(selected)
        if not selected:
            return
        pieces = []
        cursor = 0
        for match in selected:
            pieces.append(text[cursor:match.start()])
            pieces.append(replacement)
            cursor = match.end()
        pieces.append(text[cursor:])
        text = "".join(pieces)

    # Remove complete labelled identity/address lines before inline identifiers.
    replace_pattern("address", _ADDRESS_LINE, "[ENDERECO_REMOVIDO]")
    replace_pattern("street_address", _STREET_LINE, "[ENDERECO_REMOVIDO]")
    replace_pattern("third_party", _THIRD_PARTY_LINE, "[TERCEIRO_REMOVIDO]")
    replace_pattern("full_name", _NAME_LINE, "[NOME_REMOVIDO]")
    replace_pattern("cpf_labelled", _CPF_LABELLED, "[CPF_REMOVIDO]")
    replace_pattern("rg", _RG_LABELLED, "[DOCUMENTO_REMOVIDO]")
    replace_pattern("work_card", _WORK_CARD_LABELLED, "[DOCUMENTO_REMOVIDO]")
    # Inline fallbacks run after complete labelled-line removal to preserve CTPS series and suffixes.
    replace_pattern("rg_inline", _RG_INLINE, "[DOCUMENTO_REMOVIDO]")
    replace_pattern("work_id_inline", _WORK_ID_INLINE, "[DOCUMENTO_REMOVIDO]")
    replace_pattern("phone_labelled", _PHONE_LABELLED_LINE, "[TELEFONE_REMOVIDO]")

    replace_pattern("email", _EMAIL, "[EMAIL_REMOVIDO]")
    replace_pattern("cpf", _CPF, "[CPF_REMOVIDO]", predicate=_valid_cpf)
    replace_pattern("phone", _PHONE, "[TELEFONE_REMOVIDO]")
    replace_pattern("postal_code", _CEP, "[CEP_REMOVIDO]")

    # Remove empty redaction-only lines while retaining paragraph boundaries.
    text = re.sub(r"(?m)^\s*(?:\[ENDERECO_REMOVIDO\]\s*){2,}$", "[ENDERECO_REMOVIDO]", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return SanitizedDocumentText(text=text.strip(), redaction_counts=counts)

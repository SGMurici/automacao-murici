"""Provider-neutral transactional email adapter using authenticated SMTP.

This module never sends mail at import time. It requires explicit SMTP
configuration and enforces transport encryption. Exceptions are sanitized so
provider responses and credentials are not exposed to API callers or logs.
"""
import html
import json
import os
import re
import smtplib
import socket
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import make_msgid

from identity_lookup import normalize_identity


def normalize_email_address(value):
    return normalize_identity("email", value)


PURPOSE_SUBJECTS = {
    "signup": "Confirme seu e-mail",
    "login": "Seu código de acesso",
    "verify_identity": "Confirme sua identidade",
    "recovery": "Código de recuperação da conta",
}


class EmailDeliveryError(RuntimeError):
    """Definite pre-acceptance or provider-rejection failure; retry policy is safe."""

    def __init__(self, message="Falha na entrega de e-mail.", safe_code="smtp_delivery_failed"):
        super().__init__(message)
        self.safe_code = safe_code


class EmailDeliveryUncertain(EmailDeliveryError):
    """SMTP send phase failed without proving whether the provider accepted DATA."""


def _required_env(name):
    value = os.getenv(name, "").strip()
    if not value:
        raise EmailDeliveryError("Serviço de e-mail não configurado.", "smtp_config_missing")
    return value


def _bool_env(name, default):
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _smtp_config():
    host = _required_env("SMTP_HOST")
    try:
        sender = normalize_email_address(_required_env("SMTP_FROM"))
        port = int(os.getenv("SMTP_PORT", "587"))
        timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "5"))
    except (TypeError, ValueError):
        raise EmailDeliveryError("Configuração SMTP inválida.", "smtp_config_invalid") from None
    if not 1 <= port <= 65535 or not 1 <= timeout <= 30:
        raise EmailDeliveryError("Configuração SMTP inválida.")
    username = (os.getenv("SMTP_USERNAME", "").strip() or os.getenv("SMTP_USER", "").strip())
    password = os.getenv("SMTP_PASSWORD", "")
    if not username or not password:
        raise EmailDeliveryError("Credenciais SMTP incompletas.", "smtp_credentials_missing")
    use_ssl = _bool_env("SMTP_USE_SSL", False)
    use_tls = _bool_env("SMTP_USE_TLS", True)
    if use_ssl and use_tls:
        raise EmailDeliveryError("Configuração de transporte SMTP inválida.", "smtp_tls_configuration_invalid")
    if not use_ssl and not use_tls:
        raise EmailDeliveryError("SMTP exige transporte TLS.", "smtp_tls_configuration_invalid")
    return {
        "host": host,
        "port": port,
        "timeout": timeout,
        "sender": sender,
        "username": username,
        "password": password,
        "use_ssl": use_ssl,
        "use_tls": use_tls,
    }


def _brevo_api_config():
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    if not api_key:
        return None
    try:
        sender = normalize_email_address(_required_env("SMTP_FROM"))
    except (EmailDeliveryError, TypeError, ValueError):
        raise EmailDeliveryError("Serviço de e-mail não configurado.", "smtp_config_missing") from None
    return {"api_key": api_key, "sender": sender}


def validate_email_config():
    """Validate the selected provider settings without opening a network connection."""
    if os.getenv("BREVO_API_KEY", "").strip():
        _brevo_api_config()
    else:
        _smtp_config()
    return True


def _brevo_safe_error_code(exc):
    """Map Brevo HTTP/transport failures to bounded codes without provider details."""
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 401:
            return "brevo_api_401_unauthorized"
        if exc.code == 400:
            return "brevo_api_400_bad_request"
        return "brevo_api_http_error"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "brevo_api_timeout"
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return "brevo_api_timeout"
        return "brevo_api_http_error"
    return "brevo_api_http_error"


def _send_brevo_api(recipient, code, purpose, expires_minutes, config):
    message = build_otp_message(
        recipient, code, purpose, expires_minutes, sender=config["sender"]
    )
    text_content = message.get_content()
    escaped_body = html.escape(text_content).replace("\n", "<br>")
    html_content = (
        '<html><body><p>' + escaped_body + '</p></body></html>'
    )
    payload = {
        "sender": {"name": "KAPPA", "email": config["sender"]},
        "to": [{"email": recipient}],
        "subject": PURPOSE_SUBJECTS[purpose],
        "textContent": text_content,
        "htmlContent": html_content,
    }
    request = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "api-key": config["api_key"],
            "accept": "application/json",
            "content-type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status != 201:
                raise EmailDeliveryError(
                    "O provedor recusou a mensagem.", "brevo_api_http_error"
                )
            result = json.loads(response.read().decode("utf-8"))
        message_id = result.get("messageId") if isinstance(result, dict) else None
        if not isinstance(message_id, str) or not message_id:
            raise EmailDeliveryError(
                "Resposta inválida do provedor de e-mail.", "brevo_api_http_error"
            )
        return {"message_id": message_id}
    except urllib.error.HTTPError as exc:
        safe_code = _brevo_safe_error_code(exc)
        raise EmailDeliveryError(
            "O provedor recusou a mensagem.", safe_code
        ) from None
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        safe_code = _brevo_safe_error_code(exc)
        raise EmailDeliveryError(
            "Não foi possível concluir a entrega via API de e-mail.", safe_code
        ) from None


def build_otp_message(to_email, code, purpose, expires_minutes=10, sender=None):
    """Build a plain-text operational message without opening a network connection."""
    recipient = normalize_email_address(to_email)
    sender = normalize_email_address(sender or _required_env("SMTP_FROM"))
    if purpose not in PURPOSE_SUBJECTS:
        raise ValueError("Finalidade de e-mail inválida.")
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{8}", code, flags=re.ASCII):
        raise ValueError("Código de verificação inválido.")
    if isinstance(expires_minutes, bool) or not isinstance(expires_minutes, int) or not 1 <= expires_minutes <= 15:
        raise ValueError("Validade do código inválida.")

    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = PURPOSE_SUBJECTS[purpose]
    message["Message-ID"] = make_msgid()
    message.set_content(
        "Olá,\n\n"
        f"Seu código de verificação é: {code}\n\n"
        f"Ele expira em {expires_minutes} minutos. Se você não solicitou este código, "
        "ignore esta mensagem. Não compartilhe o código com ninguém.\n\n"
        "Esta é uma mensagem automática de autenticação. Não contém publicidade."
    )
    return message


def _smtp_safe_error_code(exc, phase):
    """Return a bounded SMTP diagnostic code; never include provider text or addresses."""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "smtp_535_auth_failed" if getattr(exc, "smtp_code", None) == 535 else "smtp_auth_rejected"
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return (
            "smtp_550_sender_or_account_inactive"
            if getattr(exc, "smtp_code", None) == 550
            else "smtp_sender_rejected"
        )
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "smtp_recipient_rejected"
    if isinstance(exc, ssl.SSLError) or phase == "starttls":
        return "smtp_tls_error"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "smtp_timeout"
    if isinstance(exc, smtplib.SMTPResponseException):
        code = getattr(exc, "smtp_code", None)
        if isinstance(code, int) and 400 <= code <= 599:
            return f"smtp_{code}_provider_rejected"
        return "smtp_provider_rejected"
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "smtp_connection_disconnected"
    if isinstance(exc, OSError):
        return "smtp_connection_error"
    if phase == "login":
        return "smtp_auth_error"
    return "smtp_provider_error"


def send_otp_email(to_email, code, purpose, expires_minutes=10):
    """Send one OTP email and expose only stable, non-sensitive diagnostics."""
    api_config = _brevo_api_config()
    recipient = normalize_email_address(to_email)
    if api_config is not None:
        return _send_brevo_api(recipient, code, purpose, expires_minutes, api_config)
    config = _smtp_config()
    message = build_otp_message(
        recipient, code, purpose, expires_minutes, sender=config["sender"]
    )

    client = None
    phase = "connect"
    try:
        context = ssl.create_default_context()
        if config["use_ssl"]:
            client = smtplib.SMTP_SSL(
                config["host"], config["port"], timeout=config["timeout"], context=context
            )
        else:
            client = smtplib.SMTP(config["host"], config["port"], timeout=config["timeout"])
            phase = "ehlo"
            client.ehlo()
            phase = "starttls"
            client.starttls(context=context)
            phase = "ehlo"
            client.ehlo()
        if config["username"]:
            phase = "login"
            client.login(config["username"], config["password"])
    except (smtplib.SMTPException, OSError, ssl.SSLError, TimeoutError) as exc:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
        safe_code = _smtp_safe_error_code(exc, phase)
        raise EmailDeliveryError(
            "Não foi possível preparar a conexão segura de e-mail.", safe_code
        ) from None

    try:
        try:
            phase = "send"
            refused = client.send_message(
                message, from_addr=config["sender"], to_addrs=[recipient]
            )
        except (smtplib.SMTPSenderRefused, smtplib.SMTPRecipientsRefused,
                smtplib.SMTPDataError, smtplib.SMTPResponseException) as exc:
            safe_code = _smtp_safe_error_code(exc, phase)
            raise EmailDeliveryError("O provedor recusou a mensagem.", safe_code) from None
        except Exception as exc:
            # A disconnect/timeout during DATA may occur after provider acceptance.
            # Preserve the no-duplicate rule and log only a bounded error category.
            safe_code = _smtp_safe_error_code(exc, phase)
            raise EmailDeliveryUncertain(
                "O provedor pode ter aceitado a mensagem; o envio não será repetido automaticamente.",
                safe_code,
            ) from None
        if refused:
            status = next(
                (item[0] for item in refused.values()
                 if isinstance(item, tuple) and item and isinstance(item[0], int)),
                None,
            )
            safe_code = (
                f"smtp_{status}_recipient_refused"
                if isinstance(status, int) and 400 <= status <= 599
                else "smtp_recipient_refused"
            )
            raise EmailDeliveryError("Provedor recusou o destinatário.", safe_code)
        return {"message_id": message["Message-ID"]}
    finally:
        if client is not None:
            try:
                client.quit()
            except Exception:
                pass

"""Provider-neutral transactional email adapter using authenticated SMTP.

This module never sends mail at import time. It requires explicit SMTP
configuration and enforces transport encryption. Exceptions are sanitized so
provider responses and credentials are not exposed to API callers or logs.
"""
import os
import re
import smtplib
import socket
import ssl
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


def validate_email_config():
    """Validate required SMTP settings without opening a network connection."""
    _smtp_config()
    return True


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
    config = _smtp_config()
    recipient = normalize_email_address(to_email)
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

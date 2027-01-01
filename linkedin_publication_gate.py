"""Central fail-closed gate for every LinkedIn publication dispatch path."""
import logging
import os

FLAG_NAME = "LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED"
logger = logging.getLogger("kappa.linkedin.publication_gate")


def linkedin_publication_enabled(environ=None):
    """Only an explicit normalized 'true' enables external publication."""
    source = os.environ if environ is None else environ
    value = source.get(FLAG_NAME)
    return isinstance(value, str) and value.strip() == "true"


def block_if_linkedin_publication_disabled(component):
    """Return True and emit an auditable warning when dispatch must be blocked."""
    if linkedin_publication_enabled():
        return False
    logger.warning(
        "linkedin_publication_blocked flag=%s component=%s reason=disabled_or_missing",
        FLAG_NAME,
        str(component)[:96],
    )
    return True


def log_legacy_publication_path_blocked(component):
    """Audit rejection of legacy paths that cannot prove human approval."""
    logger.warning(
        "linkedin_publication_blocked flag=%s component=%s reason=approval_capability_required",
        FLAG_NAME,
        str(component)[:96],
    )

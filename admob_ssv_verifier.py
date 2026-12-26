"""Cryptographic verification for Google AdMob rewarded SSV callbacks.

The signed query bytes and parameter order are preserved exactly as received.
Public keys are cached for less than Google's 24-hour maximum.
"""
import base64
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


AD_MOB_VERIFIER_KEYS_URL = "https://gstatic.com/admob/reward/verifier-keys.json"
_PUBLIC_KEY_CACHE_TTL_SECONDS = 23 * 60 * 60
_MAX_PUBLIC_KEYS_RESPONSE_BYTES = 64 * 1024
_MAX_SSV_QUERY_BYTES = 16 * 1024

_REQUIRED_PARAMETERS = {
    "ad_network",
    "ad_unit",
    "custom_data",
    "reward_amount",
    "reward_item",
    "timestamp",
    "transaction_id",
}
_ALLOWED_PARAMETERS = _REQUIRED_PARAMETERS | {"user_id", "signature", "key_id"}
_CUSTOM_DATA_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_TRANSACTION_ID_PATTERN = re.compile(r"^[0-9a-fA-F]{32,128}$")


class AdMobSSVError(ValueError):
    """A callback is malformed or fails cryptographic verification."""


class AdMobSSVKeyFetchError(RuntimeError):
    """The AdMob verifier-key service is temporarily unavailable."""


_public_key_cache = {}
_public_key_cache_loaded_at = 0.0
_public_key_cache_lock = threading.Lock()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def parse_admob_ssv_query(raw_query):
    if not isinstance(raw_query, bytes) or not raw_query or len(raw_query) > _MAX_SSV_QUERY_BYTES:
        raise AdMobSSVError("invalid_query_size")
    try:
        query = raw_query.decode("ascii")
    except UnicodeDecodeError as error:
        raise AdMobSSVError("invalid_query_encoding") from error

    parts = query.split("&")
    if len(parts) < 9:
        raise AdMobSSVError("missing_parameters")
    if not parts[-2].startswith("signature=") or not parts[-1].startswith("key_id="):
        raise AdMobSSVError("signature_parameters_not_last")
    if any(part.startswith("signature=") or part.startswith("key_id=") for part in parts[:-2]):
        raise AdMobSSVError("duplicate_signature_parameters")

    try:
        pairs = urllib.parse.parse_qsl(
            query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=20,
            encoding="utf-8",
            errors="strict",
        )
    except (ValueError, UnicodeDecodeError) as error:
        raise AdMobSSVError("malformed_query") from error

    parameters = {}
    for key, value in pairs:
        if key in parameters:
            raise AdMobSSVError("duplicate_parameter")
        parameters[key] = value

    if not _REQUIRED_PARAMETERS.issubset(parameters):
        raise AdMobSSVError("missing_parameters")
    if set(parameters) - _ALLOWED_PARAMETERS:
        # New Google parameters are covered by the signature but are not silently
        # accepted into the reward contract until the parser is reviewed.
        raise AdMobSSVError("unexpected_parameter")
    if not parameters.get("signature") or not parameters.get("key_id"):
        raise AdMobSSVError("missing_signature")

    custom_data = parameters["custom_data"]
    if not _CUSTOM_DATA_PATTERN.fullmatch(custom_data):
        raise AdMobSSVError("invalid_custom_data")
    transaction_id = parameters["transaction_id"]
    if not _TRANSACTION_ID_PATTERN.fullmatch(transaction_id):
        raise AdMobSSVError("invalid_transaction_id")
    if not parameters["ad_unit"] or len(parameters["ad_unit"]) > 128:
        raise AdMobSSVError("invalid_ad_unit")
    if not parameters["reward_item"] or len(parameters["reward_item"]) > 80:
        raise AdMobSSVError("invalid_reward_item")

    try:
        reward_amount = int(parameters["reward_amount"], 10)
        reward_timestamp = int(parameters["timestamp"], 10)
        key_id = int(parameters["key_id"], 10)
    except (TypeError, ValueError) as error:
        raise AdMobSSVError("invalid_numeric_parameter") from error
    if (
        not 1 <= reward_amount <= 1000
        or not 0 < reward_timestamp <= 9_223_372_036_854_775_807
        or key_id <= 0
    ):
        raise AdMobSSVError("invalid_numeric_parameter")
    if not re.fullmatch(r"[0-9]{1,24}", parameters["ad_network"]):
        raise AdMobSSVError("invalid_ad_network")

    signature_text = parameters["signature"]
    if not 8 <= len(signature_text) <= 256:
        raise AdMobSSVError("invalid_signature_length")
    padding = "=" * ((4 - len(signature_text) % 4) % 4)
    try:
        signature = base64.b64decode(
            (signature_text + padding).encode("ascii"),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, UnicodeEncodeError) as error:
        raise AdMobSSVError("invalid_signature_encoding") from error

    signature_marker = query.rfind("&signature=")
    if signature_marker < 0:
        raise AdMobSSVError("missing_signed_payload")
    signed_data = query[:signature_marker].encode("ascii")
    if not signed_data:
        raise AdMobSSVError("empty_signed_payload")

    return {
        "ad_network": parameters["ad_network"],
        "ad_unit": parameters["ad_unit"],
        "custom_data": custom_data,
        "reward_amount": reward_amount,
        "reward_item": parameters["reward_item"],
        "timestamp": reward_timestamp,
        "transaction_id": transaction_id,
        "key_id": key_id,
        "signature": signature,
        "signed_data": signed_data,
    }


def _fetch_public_keys():
    request = urllib.request.Request(
        AD_MOB_VERIFIER_KEYS_URL,
        headers={"Accept": "application/json", "User-Agent": "KAPPA-AdMob-SSV/1.0"},
        method="GET",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(request, timeout=6) as response:
            if response.status != 200:
                raise AdMobSSVKeyFetchError("admob_key_server_status")
            payload = response.read(_MAX_PUBLIC_KEYS_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise AdMobSSVKeyFetchError("admob_key_server_unavailable") from error

    if len(payload) > _MAX_PUBLIC_KEYS_RESPONSE_BYTES:
        raise AdMobSSVKeyFetchError("admob_key_response_too_large")
    try:
        document = json.loads(payload.decode("utf-8"))
        entries = document["keys"]
    except (UnicodeDecodeError, ValueError, KeyError, TypeError) as error:
        raise AdMobSSVKeyFetchError("admob_key_response_invalid") from error
    if not isinstance(entries, list) or not entries:
        raise AdMobSSVKeyFetchError("admob_key_set_empty")

    result = {}
    try:
        for entry in entries:
            key_id = int(entry["keyId"])
            encoded = entry["base64"]
            der = base64.b64decode(encoded, validate=True)
            public_key = serialization.load_der_public_key(der)
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise ValueError("non_ec_key")
            if public_key.curve.name != "secp256r1":
                raise ValueError("unexpected_curve")
            if key_id <= 0 or key_id in result:
                raise ValueError("duplicate_key_id")
            result[key_id] = public_key
    except (KeyError, TypeError, ValueError, UnsupportedAlgorithm) as error:
        raise AdMobSSVKeyFetchError("admob_key_set_invalid") from error
    if not result:
        raise AdMobSSVKeyFetchError("admob_key_set_empty")
    return result


def load_admob_public_keys(force_refresh=False):
    global _public_key_cache, _public_key_cache_loaded_at
    now = time.monotonic()
    with _public_key_cache_lock:
        cache_fresh = (
            bool(_public_key_cache)
            and now - _public_key_cache_loaded_at < _PUBLIC_KEY_CACHE_TTL_SECONDS
        )
        if cache_fresh and not force_refresh:
            return dict(_public_key_cache)
        keys = _fetch_public_keys()
        _public_key_cache = keys
        _public_key_cache_loaded_at = time.monotonic()
        return dict(_public_key_cache)


def verify_admob_ssv_query(raw_query):
    callback = parse_admob_ssv_query(raw_query)
    keys = load_admob_public_keys()
    public_key = keys.get(callback["key_id"])
    if public_key is None:
        keys = load_admob_public_keys(force_refresh=True)
        public_key = keys.get(callback["key_id"])
    if public_key is None:
        raise AdMobSSVError("unknown_key_id")
    try:
        public_key.verify(
            callback["signature"],
            callback["signed_data"],
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as error:
        raise AdMobSSVError("invalid_signature") from error
    callback.pop("signature", None)
    callback.pop("signed_data", None)
    return callback


def reset_admob_public_key_cache_for_tests():
    global _public_key_cache, _public_key_cache_loaded_at
    with _public_key_cache_lock:
        _public_key_cache = {}
        _public_key_cache_loaded_at = 0.0

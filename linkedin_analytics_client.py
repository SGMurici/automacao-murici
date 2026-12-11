"""Typed, fail-closed client for LinkedIn member post analytics.

This module deliberately has no database or Flask dependency. Tenant/session
authorization and encrypted-token retrieval belong to the KAPPA API boundary;
this adapter only calls the official LinkedIn endpoint and normalizes its
response. It is safe to enable only after the app has Community Management API
access and the member has granted r_member_postAnalytics.
"""
import json
import re
from datetime import date
import urllib.error
import urllib.parse
import urllib.request

from linkedin_http import open_no_redirect


ANALYTICS_URL = "https://api.linkedin.com/rest/memberCreatorPostAnalytics"
MAX_ANALYTICS_RESPONSE_BYTES = 256 * 1024
POST_URN_PATTERN = re.compile(r"^urn:li:(?:ugcPost|share):[0-9]{1,32}$")
API_VERSION_PATTERN = re.compile(r"^[0-9]{4}(?:0[1-9]|1[0-2])$")
TOTAL_METRICS = frozenset({
    "IMPRESSION",
    "MEMBERS_REACHED",
    "RESHARE",
    "REACTION",
    "COMMENT",
    "POST_SAVE",
    "POST_SEND",
    "LINK_CLICKS",
    "PREMIUM_CTA_CLICKS",
    "FOLLOWER_GAINED_FROM_CONTENT",
    "PROFILE_VIEW_FROM_CONTENT",
})
# Start with the documented daily breakdowns that are safe for a single-post
# request. Expand only when a versioned LinkedIn contract and tests support it.
DAILY_METRICS = frozenset({"RESHARE", "REACTION", "COMMENT"})


class LinkedInAnalyticsProviderError(RuntimeError):
    """Provider failure without leaking response bodies or bearer credentials."""

    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def _validate_request(access_token, api_version, metric_type, aggregation):
    if not isinstance(access_token, str) or not access_token or len(access_token) > 8192:
        raise ValueError("A valid LinkedIn access token is required")
    if not isinstance(api_version, str) or not API_VERSION_PATTERN.fullmatch(api_version):
        raise ValueError("LinkedIn API version must use YYYYMM with a valid month")
    if not isinstance(metric_type, str) or metric_type not in TOTAL_METRICS:
        raise ValueError("Unsupported LinkedIn member post metric")
    if not isinstance(aggregation, str) or aggregation not in {"TOTAL", "DAILY"}:
        raise ValueError("Aggregation must be TOTAL or DAILY")
    if aggregation == "DAILY" and metric_type not in DAILY_METRICS:
        raise ValueError("Daily aggregation is not enabled for this metric")


def _date_range_parameter(date_range):
    if date_range is None:
        return None
    if not isinstance(date_range, dict):
        raise ValueError("date_range must be an object")
    parts = []
    for edge in ("start", "end"):
        value = date_range.get(edge)
        if value is None:
            continue
        if not isinstance(value, dict):
            raise ValueError("date_range boundaries must be objects")
        year, month, day = value.get("year"), value.get("month"), value.get("day")
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (year, month, day)):
            raise ValueError("date_range requires integer year, month and day")
        if not 2000 <= year <= 2200:
            raise ValueError("date_range boundary is outside supported bounds")
        try:
            date(year, month, day)
        except ValueError:
            raise ValueError("date_range boundary is not a valid calendar date") from None
        parts.append(f"{edge}:(day:{day},month:{month},year:{year})")
    if not parts:
        return None
    return "(" + ",".join(parts) + ")"


def _metric_type(element):
    value = element.get("metricType")
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and len(value) == 1:
        nested = next(iter(value.values()))
        if isinstance(nested, str):
            return nested
    raise LinkedInAnalyticsProviderError("LinkedIn returned an invalid metric type")


def _target_entity(element):
    value = element.get("targetEntity")
    if not isinstance(value, dict):
        return None
    for kind in ("ugcPost", "share"):
        urn = value.get(kind)
        if isinstance(urn, str):
            return urn
    return None


def _normalize_response(payload, expected_post_urn=None):
    if not isinstance(payload, dict) or not isinstance(payload.get("elements"), list):
        raise LinkedInAnalyticsProviderError("LinkedIn returned an invalid analytics response")
    normalized = []
    for element in payload["elements"]:
        if not isinstance(element, dict):
            raise LinkedInAnalyticsProviderError("LinkedIn returned an invalid analytics element")
        metric = _metric_type(element)
        count = element.get("count")
        if (metric not in TOTAL_METRICS or isinstance(count, bool)
                or not isinstance(count, int) or not 0 <= count <= 9223372036854775807):
            raise LinkedInAnalyticsProviderError("LinkedIn returned an unsupported analytics value")
        target = _target_entity(element)
        if expected_post_urn is not None and target != expected_post_urn:
            raise LinkedInAnalyticsProviderError("LinkedIn analytics response does not match the requested post")
        normalized.append({
            "metric_type": metric,
            "count": count,
            "target_entity": target,
            "date_range": element.get("dateRange") if isinstance(element.get("dateRange"), dict) else None,
        })
    return normalized


def _request_analytics(access_token, api_version, query, expected_post_urn=None, timeout=15):
    request = urllib.request.Request(
        ANALYTICS_URL + "?" + query,
        headers={
            "Authorization": "Bearer " + access_token,
            "Linkedin-Version": api_version,
            "X-Restli-Protocol-Version": "2.0.0",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with open_no_redirect(request, timeout=timeout) as response:
            raw = response.read(MAX_ANALYTICS_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        raise LinkedInAnalyticsProviderError(
            f"LinkedIn analytics provider returned HTTP {error.code}", error.code
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise LinkedInAnalyticsProviderError("LinkedIn analytics provider is temporarily unavailable") from None
    if len(raw) > MAX_ANALYTICS_RESPONSE_BYTES:
        raise LinkedInAnalyticsProviderError("LinkedIn analytics response exceeded the size limit")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise LinkedInAnalyticsProviderError("LinkedIn analytics returned invalid JSON") from None
    return _normalize_response(payload, expected_post_urn=expected_post_urn)


def get_member_post_metric(access_token, api_version, post_urn, metric_type,
                           aggregation="TOTAL", date_range=None, timeout=15):
    """Read one post's metric; the token must belong to the post's author."""
    _validate_request(access_token, api_version, metric_type, aggregation)
    if not isinstance(post_urn, str) or not POST_URN_PATTERN.fullmatch(post_urn):
        raise ValueError("post_urn must be a LinkedIn share or ugcPost URN")
    date_range_value = _date_range_parameter(date_range)
    urn_kind = post_urn.split(":", 3)[2]
    # LinkedIn Rest.li entity finder uses "ugc" (not "ugcPost") for
    # urn:li:ugcPost identifiers; share URNs use "share".
    entity_kind = "ugc" if urn_kind == "ugcPost" else "share"
    encoded_urn = urllib.parse.quote(post_urn, safe="")
    entity_value = f"({entity_kind}:{encoded_urn})"
    query = f"q=entity&entity={entity_value}&queryType={metric_type}&aggregation={aggregation}"
    if date_range_value:
        query += "&dateRange=" + urllib.parse.quote(date_range_value, safe="(),:")
    return _request_analytics(
        access_token, api_version, query, expected_post_urn=post_urn, timeout=timeout
    )


def get_member_aggregate_metric(access_token, api_version, metric_type,
                                aggregation="TOTAL", date_range=None, timeout=15):
    """Read aggregate analytics for the authenticated member's own posts."""
    _validate_request(access_token, api_version, metric_type, aggregation)
    date_range_value = _date_range_parameter(date_range)
    query = f"q=me&queryType={metric_type}&aggregation={aggregation}"
    if date_range_value:
        query += "&dateRange=" + urllib.parse.quote(date_range_value, safe="(),:")
    return _request_analytics(access_token, api_version, query, timeout=timeout)

import io
import json
import unittest
from unittest.mock import patch

import linkedin_analytics_client as analytics


class LinkedInAnalyticsClientTests(unittest.TestCase):
    def _response(self, payload):
        response = io.BytesIO(json.dumps(payload).encode("utf-8"))
        return response

    def test_single_post_request_uses_restli_entity_finder_and_auth_headers(self):
        payload = {
            "elements": [{
                "metricType": {
                    "com.linkedin.adsexternalapi.memberanalytics.v1.CreatorPostAnalyticsMetricTypeV1": "REACTION"
                },
                "count": 7,
                "targetEntity": {"share": "urn:li:share:123456"},
            }]
        }
        with patch.object(analytics, "open_no_redirect", return_value=self._response(payload)) as opener:
            result = analytics.get_member_post_metric(
                "opaque-token", "202612", "urn:li:share:123456", "REACTION"
            )
        self.assertEqual(result[0]["metric_type"], "REACTION")
        self.assertEqual(result[0]["count"], 7)
        request = opener.call_args.args[0]
        self.assertIn("q=entity", request.full_url)
        self.assertIn("entity=(share:urn%3Ali%3Ashare%3A123456)", request.full_url)
        self.assertEqual(request.get_header("Authorization"), "Bearer opaque-token")
        self.assertEqual(request.get_header("Linkedin-version"), "202612")
        self.assertEqual(request.get_header("X-restli-protocol-version"), "2.0.0")
        self.assertEqual(opener.call_args.kwargs["timeout"], 15)

    def test_ugc_post_uses_ugc_restli_entity_kind(self):
        payload = {"elements": [{
            "metricType": "REACTION",
            "count": 4,
            "targetEntity": {"ugcPost": "urn:li:ugcPost:123456"},
        }]}
        with patch.object(analytics, "open_no_redirect", return_value=self._response(payload)) as opener:
            result = analytics.get_member_post_metric(
                "opaque-token", "202612", "urn:li:ugcPost:123456", "REACTION"
            )
        self.assertEqual(result[0]["count"], 4)
        self.assertIn(
            "entity=(ugc:urn%3Ali%3AugcPost%3A123456)",
            opener.call_args.args[0].full_url,
        )

    def test_aggregate_request_uses_me_finder(self):
        with patch.object(
            analytics, "open_no_redirect",
            return_value=self._response({"elements": [{"metricType": "IMPRESSION", "count": 42}]})
        ) as opener:
            result = analytics.get_member_aggregate_metric(
                "opaque-token", "202612", "IMPRESSION", aggregation="TOTAL"
            )
        self.assertEqual(result[0]["count"], 42)
        self.assertIn("q=me&queryType=IMPRESSION", opener.call_args.args[0].full_url)

    def test_daily_aggregation_rejects_unsupported_metric_before_http(self):
        with patch.object(analytics, "open_no_redirect") as opener:
            with self.assertRaisesRegex(ValueError, "Daily aggregation"):
                analytics.get_member_post_metric(
                    "opaque-token", "202612", "urn:li:share:123", "IMPRESSION",
                    aggregation="DAILY",
                )
        opener.assert_not_called()

    def test_rejects_non_string_metric_and_aggregation(self):
        with self.assertRaisesRegex(ValueError, "metric"):
            analytics.get_member_aggregate_metric("token", "202612", ["REACTION"])
        with self.assertRaisesRegex(ValueError, "Aggregation"):
            analytics.get_member_aggregate_metric("token", "202612", "REACTION", aggregation=[])

    def test_rejects_invalid_post_urn_and_api_version(self):
        with self.assertRaisesRegex(ValueError, "URN"):
            analytics.get_member_post_metric("token", "202612", "urn:li:person:123", "REACTION")
        with self.assertRaisesRegex(ValueError, "YYYYMM"):
            analytics.get_member_aggregate_metric("token", "202613", "REACTION")

    def test_rejects_provider_response_for_a_different_post(self):
        payload = {
            "elements": [{
                "metricType": "REACTION",
                "count": 2,
                "targetEntity": {"share": "urn:li:share:999"},
            }]
        }
        with patch.object(analytics, "open_no_redirect", return_value=self._response(payload)):
            with self.assertRaisesRegex(
                analytics.LinkedInAnalyticsProviderError, "does not match"
            ):
                analytics.get_member_post_metric(
                    "opaque-token", "202612", "urn:li:share:123", "REACTION"
                )

    def test_rejects_negative_boolean_and_unknown_metric_counts(self):
        for count in (-1, True, "7"):
            with self.subTest(count=count):
                with self.assertRaises(analytics.LinkedInAnalyticsProviderError):
                    analytics._normalize_response({
                        "elements": [{"metricType": "REACTION", "count": count}]
                    })

    def test_date_range_is_encoded_and_validated(self):
        payload = {"elements": [{"metricType": "REACTION", "count": 3}]}
        with patch.object(analytics, "open_no_redirect", return_value=self._response(payload)) as opener:
            analytics.get_member_aggregate_metric(
                "opaque-token", "202612", "REACTION", aggregation="DAILY",
                date_range={
                    "start": {"year": 2026, "month": 12, "day": 1},
                    "end": {"year": 2026, "month": 12, "day": 10},
                },
            )
        url = opener.call_args.args[0].full_url
        self.assertIn("dateRange=(start:(day:1,month:12,year:2026),end:(day:10,month:12,year:2026))", url)
        with self.assertRaisesRegex(ValueError, "date_range"):
            analytics.get_member_aggregate_metric(
                "opaque-token", "202612", "REACTION", date_range={"start": {"year": 2026}}
            )
        with self.assertRaisesRegex(ValueError, "calendar date"):
            analytics.get_member_aggregate_metric(
                "opaque-token", "202612", "REACTION",
                date_range={"start": {"year": 2026, "month": 2, "day": 30}},
            )

    def test_provider_http_error_does_not_reflect_response_body(self):
        import urllib.error

        error = urllib.error.HTTPError(
            analytics.ANALYTICS_URL, 403, "Forbidden", {}, io.BytesIO(b"private provider body")
        )
        with patch.object(analytics, "open_no_redirect", side_effect=error):
            with self.assertRaises(analytics.LinkedInAnalyticsProviderError) as caught:
                analytics.get_member_aggregate_metric("opaque-token", "202612", "REACTION")
        self.assertEqual(caught.exception.status_code, 403)
        self.assertNotIn("private provider body", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

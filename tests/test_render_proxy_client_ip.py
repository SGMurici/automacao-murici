import os
import unittest
from unittest.mock import patch

import app as application


class RenderTrustedProxyClientIpTests(unittest.TestCase):
    def resolve(self, remote_addr, forwarded_for, hops="3", cidrs="127.0.0.0/24"):
        headers = {"X-Forwarded-For": forwarded_for}
        with (
            patch.dict(
                os.environ,
                {"TRUSTED_PROXY_HOPS": hops, "TRUSTED_PROXY_CIDRS": cidrs},
                clear=False,
            ),
            application.app.test_request_context(
                "/",
                headers=headers,
                environ_base={"REMOTE_ADDR": remote_addr},
            ),
        ):
            return application.trusted_auth_client_ip()

    def test_trusts_loopback_gunicorn_peer_and_extracts_client_before_public_edges(self):
        self.assertEqual(
            self.resolve(
                "127.0.0.1",
                "198.51.100.25, 172.64.0.1, 127.0.0.1",
            ),
            "198.51.100.25",
        )

    def test_rejects_socket_peer_outside_explicit_allowlist(self):
        self.assertIsNone(
            self.resolve(
                "10.0.0.8",
                "198.51.100.25, 172.64.0.1, 10.0.0.8",
            )
        )

    def test_rejects_forwarded_chain_shorter_than_configured_depth(self):
        self.assertIsNone(
            self.resolve("127.0.0.1", "198.51.100.25, 127.0.0.1")
        )

    def test_rejects_invalid_forwarded_address(self):
        self.assertIsNone(
            self.resolve("127.0.0.1", "not-an-ip, 172.64.0.1, 127.0.0.1")
        )

    def test_rejects_invalid_hop_configuration(self):
        self.assertIsNone(
            self.resolve(
                "127.0.0.1",
                "198.51.100.25, 172.64.0.1, 127.0.0.1",
                hops="0",
            )
        )


if __name__ == "__main__":
    unittest.main()

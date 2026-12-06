"""Dedicated long-running OTP outbox process.

Run as a separate worker service, never inside the Flask web/scheduler process.
The process requires OTP_WORKER_DATABASE_URL and intentionally has no fallback
to the web application's DATABASE_URL.
"""
import logging
import os
import signal
import threading

import psycopg

import otp_email_outbox_worker


logger = logging.getLogger("kappa.otp.worker")


def load_settings(environ=None):
    env = os.environ if environ is None else environ
    database_url = env.get("OTP_WORKER_DATABASE_URL")
    if not database_url:
        raise ValueError("OTP_WORKER_DATABASE_URL is required; DATABASE_URL is not accepted")
    raw_interval = env.get("OTP_WORKER_POLL_INTERVAL_SECONDS", "2")
    try:
        poll_interval = int(raw_interval)
    except (TypeError, ValueError) as exc:
        raise ValueError("OTP_WORKER_POLL_INTERVAL_SECONDS must be an integer") from exc
    if not 1 <= poll_interval <= 60:
        raise ValueError("OTP_WORKER_POLL_INTERVAL_SECONDS must be between 1 and 60")
    return database_url, poll_interval


def run_forever(connection_factory, stop_event, poll_interval_seconds=2, run_once_fn=None):
    """Drain one item at a time; wait only when idle or after a DB failure."""
    execute = run_once_fn or otp_email_outbox_worker.run_once
    while not stop_event.is_set():
        try:
            stats = execute(connection_factory)
        except Exception:
            logger.exception("OTP worker iteration failed; delivery state remains lease-controlled")
            stop_event.wait(min(max(poll_interval_seconds * 5, poll_interval_seconds), 30))
            continue
        if not stats.get("claimed", 0):
            stop_event.wait(poll_interval_seconds)


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    try:
        database_url, poll_interval = load_settings()
    except ValueError as exc:
        logger.error("%s", exc)
        return 2

    stop_event = threading.Event()

    def request_stop(signum, frame):
        logger.info("Received shutdown signal; stopping OTP worker after current iteration")
        stop_event.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    connection_factory = lambda: psycopg.connect(database_url, connect_timeout=10)
    run_forever(connection_factory, stop_event, poll_interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

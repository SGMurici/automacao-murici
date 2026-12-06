# Dedicated OTP worker process

The Flask web/scheduler process must not execute OTP outbox delivery. OTP is owned by a separate worker process started with:

```bash
python otp_email_outbox_service.py
```

Required environment:
- `OTP_WORKER_DATABASE_URL`: connection URL for the dedicated OTP runtime login, not the web database owner.
- `OTP_WORKER_POLL_INTERVAL_SECONDS`: optional integer from 1 to 60; defaults to 2.
- Existing SMTP and OTP payload-encryption configuration required by the worker.

The process deliberately refuses to fall back to `DATABASE_URL`. The web scheduler reports `delegated_to_dedicated_worker` and continues cleanup/editorial scheduling without invoking OTP.

## Release gates

- Reconcile the actual OTP login and password-verifier provenance.
- Prove the login inherits only the OTP outbox executor and has no direct DML on OTP challenge/outbox or unrelated tables.
- Provision `OTP_WORKER_DATABASE_URL` only in the dedicated worker service's secret environment.
- Run the disposable PostgreSQL role tests and the full regression suite on PostgreSQL 16 and 18.7.
- Choose Render Background Worker versus scheduled execution only after comparing current plan pricing and required OTP delivery latency. No Render service or secret is created by this change.

Do not deploy this branch before migration history, worker role, SMTP configuration, and runtime principal are reconciled.


## Database principal validation

Every worker connection validates `session_user` and `current_user` before it can claim work. The only accepted login is `kappa_otp_worker_runtime_login`, with no superuser, database-creation, role-creation, or BYPASSRLS attributes. Its direct membership list must contain exactly `kappa_otp_outbox_worker_executor`. Any owner, web, scheduler, or broader principal is rejected and the connection is closed before outbox access.

The runtime identity check is a hard startup/connection gate; it is not a warning-only diagnostic.


## TLS and Neon membership reconciliation

The dedicated worker now forces `sslmode=require` before PostgreSQL authentication and confirms that the negotiated connection is encrypted before reading the runtime principal. The only plaintext opt-out is explicit in tests against the disposable local PostgreSQL service.

The current Neon homologation branch has the OTP runtime login granted to the OTP executor with `INHERIT TRUE, SET TRUE, ADMIN FALSE`. This is intentionally rejected by the worker. After the OTP migration and independent review, `ops/homologation/grant_otp_worker_membership.sql` can normalize the membership to `INHERIT TRUE, SET FALSE, ADMIN FALSE`. The script has not been executed; it is a release action, not part of CI.

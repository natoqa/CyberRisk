# Security

Tokens are short-lived HS256 JWTs bound to revocable PostgreSQL sessions. Refresh secrets are random, stored as hashes, rotated on use and scoped to an HttpOnly SameSite cookie. Login limits use HMAC buckets for the submitted account and address. Application actions enforce server-side permissions. Synchronized feeds use fixed upstream URLs, a validated envelope, no redirects and bounded retries. The service retains valid signals after failed requests.

CVE uploads are limited to UTF‑8 CSV with two approved columns and a 512 KiB body. CSV exports escape spreadsheet formula prefixes. React renders untrusted content as text and the assistant uses approved queries and a deterministic provider. Browser speech runs through browser APIs and the application retains the user-submitted text.

The database migration enforces audit append-only for row updates, deletions and truncation. It also freezes policy configuration, revision number and parent policy after creation. An infrastructure or database owner can alter triggers or backups. Use administrator-controlled role assignments, TLS and independent secret rotation for a shared instance.

The current deployment model targets a single application instance. Anonymous simulation rate windows are per process. The local Compose transport listens on loopback; shared browser deployments use HTTPS and secure cookies. An administrator provisions and updates access in the built-in identity module. Automatic recovery requires a separate email channel.

# Secure API Gateway / Auth Service

![CI](https://github.com/<your-username>/secure-api-gateway/actions/workflows/ci.yml/badge.svg)

A standalone authentication microservice built to demonstrate **secure-by-design backend engineering** — not just "an auth API that works," but one where every design decision is deliberate and traceable to a known security requirement (OWASP ASVS / OWASP Top 10).

Built with Django REST Framework + Simple JWT.

## Why this project exists

Most student portfolios show either "I can build APIs" or "I know security theory" (certs, CTF writeups). This project sits in the overlap: it's a working service where the security controls are the actual engineering, not a bolt-on afterthought.

## Core security features

| Feature | Implementation | Maps to |
|---|---|---|
| Password hashing | Argon2id (memory-hard), not just PBKDF2 | OWASP ASVS 2.4 |
| Password strength | Length ≥10, complexity (upper/lower/digit/special), common-password + similarity checks | OWASP ASVS 2.1 |
| Brute-force defense | Account locks after N failed attempts (default 5) for a cool-down window (default 15 min) | OWASP ASVS 2.2.1 |
| Rate limiting | Per-endpoint scoped throttles — login, register, password change, token refresh all have independent limits | OWASP API4:2023 |
| Token lifecycle | Short-lived access tokens (15 min) + rotating refresh tokens that are blacklisted after use | Limits blast radius of a leaked token |
| Logout / revocation | Refresh token blacklisting on logout — a "logged out" token is dead, not just ignored client-side | OWASP ASVS 3.3 |
| No username enumeration | Login returns an identical generic error for "no such user," "wrong password," and "account locked" | OWASP Top 10 A07 |
| Audit trail | Every auth-relevant event (login success/fail, lockout, logout, refresh, password change) is written to a queryable `AuditLog` table with IP + user-agent | Supports incident investigation / SOC-style review |
| Error handling | Unhandled exceptions never leak stack traces or internals to the client; they're logged server-side and return a generic 500 | OWASP Top 10 A05 |
| Transport security | HSTS, secure cookies, SSL redirect, `X-Frame-Options: DENY`, no-sniff — auto-enabled when `DEBUG=False` | OWASP ASVS 9 |
| Admin audit coverage | Django admin-site logins/logouts/failures are captured in the same audit trail as the API, via signals | Closes a common blind spot |

## API endpoints

| Method | Endpoint | Auth required | Throttle |
|---|---|---|---|
| POST | `/api/auth/register/` | No | 5/hour |
| POST | `/api/auth/login/` | No | 10/min |
| POST | `/api/auth/refresh/` | No (valid refresh token) | 20/min |
| POST | `/api/auth/logout/` | Yes | — |
| POST | `/api/auth/change-password/` | Yes | 5/hour |
| GET | `/api/auth/me/` | Yes | — |
| GET | `/api/audit/logs/` | Yes (admin/staff only) | — |

### Example: register + login

```bash
curl -X POST http://localhost:8000/api/auth/register/ \
  -H "Content-Type: application/json" \
  -d '{"username": "neha", "email": "neha@example.com", "password": "C0rrect!Horse9"}'

curl -X POST http://localhost:8000/api/auth/login/ \
  -H "Content-Type: application/json" \
  -d '{"username": "neha", "password": "C0rrect!Horse9"}'
# => {"access": "...", "refresh": "...", "user": {...}}
```

### Example: calling a protected endpoint

```bash
curl http://localhost:8000/api/auth/me/ \
  -H "Authorization: Bearer <access_token>"
```

### Example: reviewing the audit trail (admin only)

```bash
curl "http://localhost:8000/api/audit/logs/?event=login_failed&ip_address=203.0.113.7" \
  -H "Authorization: Bearer <admin_access_token>"
```

This is deliberately the closest thing this project has to a mini SIEM feed — filter by event type or IP to spot a brute-force pattern (many `login_failed` rows from one IP in a short window), the same instinct a SOC L1 analyst applies to real log data.

## Local setup

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env              # then edit SECRET_KEY at minimum

python manage.py migrate
python manage.py createsuperuser  # to access /admin/ and /api/audit/logs/
python manage.py runserver
```

## Running tests

```bash
python manage.py test accounts
```

15 tests cover: registration validation, login success/failure, account lockout after repeated failures, generic-error non-enumeration, refresh-token rotation + reuse rejection, logout blacklisting, password change, and audit-log access control (regular users get 403, admins get 200).

## Deployment

`render.yaml` is included for one-click deployment on Render (matches the same platform used for this author's other Django project). In production (`DEBUG=False`), HTTPS enforcement, HSTS, and secure cookies switch on automatically — no separate "prod settings" file to maintain and risk drifting out of sync.

A `Dockerfile` is also included if you'd rather run this anywhere else that speaks containers.

## Known simplifications (and what "real" would add)

Being upfront about this, since pretending a portfolio project is production-complete undercuts the credibility it's trying to build:

- **Lockout state lives on the User row.** Fine at this scale; at high write volume you'd move it to Redis with a TTL key instead, to avoid row contention on a hot user during an active brute-force attempt.
- **No email verification / password reset flow yet.** Deliberately scoped out to keep the core auth+security logic the focus; would be the natural next feature.
- **No MFA/TOTP.** Also a natural next step — the audit log and lockout scaffolding here would extend cleanly to log MFA challenge events too.
- **Rate limiting uses Django's cache framework** (in-memory by default). For multi-instance deployment behind a load balancer, this needs a shared backend (Redis) so limits are enforced globally, not per-instance.

## Tech stack

Django 5, Django REST Framework, Simple JWT (with the `token_blacklist` app enabled), Argon2 password hashing, WhiteNoise for static files, Gunicorn for serving, PostgreSQL in production / SQLite for local dev.

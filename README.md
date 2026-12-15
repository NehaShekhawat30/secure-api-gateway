# Secure API Gateway / Auth Service

![CI](https://github.com/NehaShekhawat30/secure-api-gateway/actions/workflows/ci.yml/badge.svg)

A Django REST Framework authentication service focused on secure-by-design backend engineering. It demonstrates authentication, token lifecycle management, abuse prevention, and auditability as application-level controls.

Built with Django REST Framework and Simple JWT.

## Security controls

| Area | Implementation |
|---|---|
| Password storage | Argon2id password hashing |
| Password validation | Length, complexity, common-password and similarity checks |
| Brute-force protection | Temporary account lockout after repeated failed attempts |
| Rate limiting | Endpoint-scoped throttles |
| Token lifecycle | Short-lived access tokens, refresh rotation and blacklist support |
| Logout | Refresh-token revocation |
| User enumeration | Generic authentication failure responses |
| Auditability | Authentication events with IP and user-agent context |
| Error handling | Generic client errors with server-side logging |
| Transport security | Production HTTPS, HSTS and secure-cookie settings |

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/auth/register/` | Register an account |
| POST | `/api/auth/login/` | Authenticate and obtain tokens |
| POST | `/api/auth/refresh/` | Refresh an access token |
| POST | `/api/auth/logout/` | Revoke refresh token |
| POST | `/api/auth/change-password/` | Change password |
| GET | `/api/auth/me/` | Retrieve current user |
| GET | `/api/audit/logs/` | Review audit events (staff/admin) |

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Run tests:
```bash
python manage.py test accounts
```

## Architecture decisions and limitations
- Lockout state currently lives on the user record; a shared Redis-backed store is more suitable for multi-instance deployment.
- Rate limiting uses Django's cache framework; multi-instance production deployments should use a shared cache.
- Email verification, password reset, and MFA are potential future extensions.

## Security note
This is an educational portfolio project, not a certified production identity provider. Review configuration, secrets, deployment settings, and dependencies before exposing an instance publicly.

## Author
**Neha Shekhawat** · [GitHub](https://github.com/NehaShekhawat30)

# xiongyong FastAPI backend

JWT authentication starter using FastAPI, SQLAlchemy, SQLite, Argon2id password hashing, short-lived access JWTs, and opaque rotating refresh tokens.

## Run locally

Python 3.11+ is recommended.

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `SECRET_KEY` in `.env` to a long random value before running. Then:

```bash
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/docs for interactive API docs.

## Endpoints

- POST `/api/v1/auth/register`
- POST `/api/v1/auth/login`
- POST `/api/v1/auth/refresh`
- POST `/api/v1/auth/logout` (send the refresh token in the request body)
- GET `/api/v1/auth/me` (Bearer access token)
- GET `/health`

## Security notes

- Passwords are hashed with Argon2id; plaintext passwords are never stored.
- Access tokens are signed HS256 JWTs and expire after 15 minutes by default.
- Refresh tokens are random opaque values. Only SHA-256 hashes are stored; refresh rotates and revokes the previous token.
- Change the local-only default secret and use HTTPS, rate limiting, secure client-side token storage, and Alembic migrations before production.
- This starter is a learning MVP, not yet production-hardened.

# RYDEX Shared Backend

## Important
This is a deployable MVP backend source, not a fully production-certified transport platform. Configure a real SMS provider, HTTPS hosting, database backups, monitoring, rate limiting, and legal/privacy requirements before public use.

## Setup
1. Python 3.11+
2. `pip install -r requirements.txt`
3. Set environment variables:
   - `RYDEX_SECRET_KEY` (random 32+ character secret)
   - `RYDEX_SETUP_SECRET` (one-time admin bootstrap secret)
   - `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` for SMS OTP
   - `CORS_ORIGINS` to the exact deployed app origins
4. Run `python app.py`
5. POST `/api/admin/bootstrap` once with `{setup_secret, phone, password}` to create the first admin.
6. Remove/rotate `RYDEX_SETUP_SECRET` after bootstrap.

For local development only, set `ALLOW_DEV_OTP=true`; OTP is printed to server logs. Never enable this in production.
SQLite is used for the starter. Use managed PostgreSQL for production and add migrations/backups.

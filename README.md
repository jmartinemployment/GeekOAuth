# GeekOAuth

Standalone OAuth 2.1 / OpenID Connect authorization server (.NET 10, OpenIddict 7, Dapper Identity).

## Solution

| Project | Role |
|---------|------|
| `GeekOAuth.Abstractions` | Contracts, `ApplicationUser`, interfaces |
| `GeekOAuth.Application` | Auth logic, audit, account services |
| `GeekOAuth.Infrastructure` | Dapper repositories, Identity store |
| `GeekOAuth.Server` | Host — OpenIddict, Razor UI, EF proto/l tables |

## Local run

```bash
dotnet build GeekOAuth.slnx
export DATABASE_URL="Host=localhost;Database=geek_oauth;Username=postgres;Password=postgres"
export ISSUER_URL="https://localhost:5001"
export CORS_ORIGINS="https://localhost:4200"
export CLIENT_SECRET_GEEKAPI="dev-geekapi-secret-min-32-chars!!"
export CLIENT_SECRET_GEEKWEBSITE="dev-website-secret-min-32-chars!!"

psql "$DATABASE_URL" -f src/GeekOAuth.Server/Data/identity_tables.sql
dotnet ef database update --project src/GeekOAuth.Server --context OpenIddictDbContext
dotnet run --project src/GeekOAuth.Server
```

In Development, email links are written to the console (no SMTP required).

## Railway deploy

Set **Root Directory** to repo root. **Start command:**

```bash
dotnet run --project src/GeekOAuth.Server --configuration Release
```

Required variables: `DATABASE_URL`, `ISSUER_URL`, `SIGNING_CERT_BASE64`, `CORS_ORIGINS`, `CLIENT_SECRET_GEEKAPI`, `CLIENT_SECRET_GEEKWEBSITE`, `DATA_PROTECTION_PURPOSE`, `TWO_FACTOR_ENCRYPTION_KEY` (32 random bytes, base64: `openssl rand -base64 32`; the app will not start without it, and to change it, move the old value to `TWO_FACTOR_ENCRYPTION_KEY_PREVIOUS` first, so enrolled authenticators and recovery codes keep working; a stored value under neither key fails closed: no code verifies for that account, and the log names the account).

Optional `GEEK_POS_CLIENT_SECRET`: makes `geek-pos-web` (the Geek-POS console) a confidential client with the `pos.admin` scope. The `geek-cater` machine client also holds `pos.charge` for Geek-POS. Optional `CLIENT_SECRET_GEEKPOS` seeds the `geek-pos` machine client with `accounting.integration`, so Geek-POS posts payment settlements to Geek-Accounting.

Optional Twilio (`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_VERIFY_SERVICE_SID`, `TWILIO_ALERT_SENDER`; all four or none): lets users confirm a phone number and get text alerts for password changes, 2FA turned off, recovery-code use and phone changes. The phone is never a sign-in or recovery factor. With none set the phone pages say they are unavailable.

Optional SMTP: `SMTP_HOST`, `SMTP_SUBMISSION_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`. Every account signs in with a second step: a code emailed after the password, or an authenticator app for anyone who sets one up from the login page's "Authenticator app" link. There is nothing to turn on. Sign-in therefore depends on mail going out; the log says at start whether it does. Without `SMTP_HOST` outside Development, new accounts are auto-confirmed and password reset is refused with an error (links are never written to the logs). In Development the links are logged instead of mailed.

After first deploy:

```bash
psql $DATABASE_URL -f src/GeekOAuth.Server/Data/identity_tables.sql
```

## Endpoints

| Path | Purpose |
|------|---------|
| `/.well-known/openid-configuration` | OIDC discovery |
| `/.well-known/jwks.json` | Signing keys |
| `/connect/authorize` | Authorization code + PKCE |
| `/connect/token` | Tokens |
| `/connect/userinfo` | User claims |
| `/connect/revoke` | Token revocation (OpenIddict) |
| `/connect/logout` | End session |
| `/Account/Register` | Create account |
| `/Account/ConfirmEmail` | Confirm email |
| `/health` | Health check |

## Tests

```bash
dotnet test GeekOAuth.slnx
```

- **Docker required** for full integration suite (Testcontainers PostgreSQL).
- Includes **PKCE authorization-code E2E** and **client_credentials** tests when Docker is running.
- Without Docker, structural tests still pass; Docker tests are skipped.

## First-time database setup

```bash
export DATABASE_URL="Host=localhost;Database=geek_oauth;Username=postgres;Password=postgres"
./scripts/dev-setup.sh
```

Copy `.env.example` to Railway variables or your shell for production deploy.

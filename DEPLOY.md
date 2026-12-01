# Deploy GeekOAuth to Railway

Production project: **GeekOAuth** (workspace: GeekBackend)  
Public URL: **https://auth.geekatyourspot.com**

## One-time setup

### 1. GitHub secret (for CI)

In the GitHub repo → Settings → Secrets → Actions, add `SONAR_TOKEN`. A push to `main` without it fails CI.

### 2. Signing certificate (required in Production)

```bash
./scripts/generate-signing-cert.sh auth.geekatyourspot.com > /tmp/signing.b64
railway variables set SIGNING_CERT_BASE64="$(cat /tmp/signing.b64)" --service GeekOAuth
rm /tmp/signing.b64
```

Use a proper CA-issued cert in production when available; rotate by updating the variable and redeploying.

### 3. Identity database tables (once per Postgres instance)

```bash
railway link --project GeekOAuth --environment production --service GeekOAuth
railway run bash -c 'psql "$DATABASE_URL" -f src/GeekOAuth.Server/Data/identity_tables.sql'
```

OpenIddict + DataProtection tables are created automatically on app startup via EF migrations.

## Deploy

### From GitHub (recommended)

Push to `main`. Railway's own GitHub connection builds and deploys that commit (service GeekOAuth → Settings → Source). There is no
deploy workflow: all 55 runs of the one that existed failed, the last because Railway refused its token, while Railway deployed the same commits by itself.

**Railway does not wait for CI** while **Wait for CI** is off in those settings, so a commit whose tests or SonarCloud quality gate fail is
deployed all the same. Run the tests before pushing.

### From CLI

```bash
cd GeekOAuth
railway link --project GeekOAuth --environment production --service GeekOAuth
railway up --detach
```

## Custom domain troubleshooting (Namecheap)

The app listens on port **8080** inside Railway (set in Railway Networking, not in DNS).

Public hostname is **`auth.geekatyourspot.com`** (not `oauth.geekatyourspot.com`).

If `https://auth.geekatyourspot.com/health` returns `404 Application not found`:

1. Railway → **GeekOAuth** → **Networking** → confirm custom domain `auth.geekatyourspot.com` (port **8080**).
2. Copy the **CNAME target Railway shows for that domain** (often `something.up.railway.app`, e.g. `mlrz6mwl.up.railway.app`).
3. In Namecheap **Advanced DNS**, set host **`auth`** → that exact CNAME. Do not guess from the service URL (`geekoauth-production.up.railway.app` is a different hostname).

Verify:

```bash
dig +short auth.geekatyourspot.com CNAME
curl -sS https://auth.geekatyourspot.com/health
curl -sS https://auth.geekatyourspot.com/.well-known/openid-configuration | jq -r .issuer
```

Expected issuer: `https://auth.geekatyourspot.com/`

If the CNAME is wrong or stale, remove and re-add the domain in Railway Networking and update Namecheap to the new target.

## Verify

```bash
curl -sS https://geekoauth-production.up.railway.app/health
curl -sS https://auth.geekatyourspot.com/health
curl -sS https://auth.geekatyourspot.com/.well-known/openid-configuration | jq .issuer
```

Expected issuer: `https://auth.geekatyourspot.com`

## CI / GitHub Actions

The CI workflow lives in `.github/workflows/` and runs on every push and pull request. It deploys nothing.

**One-time:** GitHub token must include `workflow` scope to push workflow files:

```bash
gh auth refresh -h github.com -s workflow,repo
./scripts/push-workflows.sh
```

CI runs `dotnet build`, the full test suite (Docker + PKCE E2E on `ubuntu-latest`) and SonarCloud, whose quality gate it waits for.

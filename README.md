# AegisAuth

AegisAuth is an educational FastAPI gateway demonstrating identity-aware access for people and machine clients. It combines OIDC browser sign-in, scoped OAuth 2.0 access tokens, Redis rate limiting, explainable browser-risk rules, and an interactive simulation lab.

> **Status:** Educational reference implementation. It has production-oriented controls, but it is not publicly deployed and has not completed external IdP, managed Redis, Postgres recovery, or production traffic validation. Do not treat it as a certified gateway or bot-detection product.

## System Overview

```mermaid
flowchart LR
    browser[Browser] -->|OIDC sign-in and telemetry| app[FastAPI gateway]
    app <-->|Authorization Code + PKCE| idp[OIDC provider]
    app -->|signed session cookie| browser

    service[M2M service] -->|Bearer JWT| app
    service -->|Client Credentials| idp
    app -->|JWKS lookup/cache| idp
    app -->|IP and client quotas| redis[(Redis)]

    app -->|real blocked events| db[(Postgres / local SQLite)]
    browser -->|simulation requests| app
    app -->|simulation events, separately typed| db
    db --> dashboard[Dashboard totals and hourly charts]
```

The identity provider authenticates users and issues machine tokens. AegisAuth is the relying party/resource server; it does not store production passwords or issue OAuth tokens. Cloudflare Bot Management is not integrated. Browser-risk decisions are a small, explainable heuristic, not proof of human identity.

## Request Flows

### Human Sign-In

```mermaid
sequenceDiagram
    actor User
    participant Browser
    participant App as FastAPI
    participant Redis
    participant IdP as OIDC provider

    User->>Browser: Open sign-in page
    Browser->>App: POST /auth/telemetry with CSRF token
    App->>Redis: Check browser IP quota
    App->>App: Score telemetry and store score in session
    App-->>Browser: Telemetry recorded
    Browser->>App: POST /auth/login with CSRF token
    App->>Redis: Check browser IP quota
    App->>App: Check CSRF, honeypot, fresh single-use telemetry, and risk threshold
    alt Honeypot filled, telemetry missing, or score over threshold
        App-->>Browser: 403 and record blocked event
    else Request accepted
        App->>IdP: Redirect with OIDC state, nonce, and S256 PKCE challenge
        IdP->>User: Authenticate user
        IdP-->>App: Authorization code
        App->>IdP: Exchange code using PKCE verifier
        App->>Redis: Register server-side session record
        App-->>Browser: Set signed session cookie
    end
```

The local demo login is a development-only shortcut. With OIDC enabled, users enter credentials only at the provider.

The signed cookie carries a session ID that must also exist in Redis (a per-process dictionary in local development without Redis). Sign-out deletes that record, so a copied cookie stops working immediately, and then redirects to the provider's `end_session_endpoint` when it advertises one.

### Machine-to-Machine Access

```mermaid
sequenceDiagram
    participant Client as M2M client
    participant IdP as Authorization server
    participant App as FastAPI resource server
    participant JWKS as JWKS endpoint
    participant Redis

    Client->>IdP: Client Credentials request
    IdP-->>Client: Signed access token
    Client->>App: GET /api/private with Bearer token
    App->>Redis: Apply pre-authentication IP quota
    App->>JWKS: Fetch keys on cache miss, expiry, or unknown kid
    App->>App: Verify RS256, issuer, audience, exp, and sub
    App->>App: Require api:read scope and resolve client identity
    App->>Redis: Apply authenticated client quota
    App-->>Client: Return 200, 401, 403, 429, or 503
```

The JWKS cache is per application process. Unknown `kid` refreshes have a cooldown; Redis uses server time for distributed sliding-window quotas.

### Browser Risk Gate

```mermaid
flowchart TD
    submit[Browser submits sign-in] --> ipquota{IP quota available?}
    ipquota -->|No| limited[429 with Retry-After]
    ipquota -->|Yes| csrf{CSRF token valid?}
    csrf -->|No| reject[Reject request]
    csrf -->|Yes| trap{Honeypot filled?}
    trap -->|Yes| block[403 and record real blocked event]
    trap -->|No| fresh{Fresh telemetry for this attempt?}
    fresh -->|No| block
    fresh -->|Yes| score[Use telemetry score]
    score --> threshold{Score reaches configured threshold?}
    threshold -->|Yes| block
    threshold -->|No| oidc[Continue to OIDC sign-in]
```

The score weights WebDriver, very fast submission, no observed interaction, empty plugins, and unusual viewport dimensions. Missing interaction is weak evidence because password managers may not emit pointer or keyboard events. Only a combined score above threshold, a filled honeypot, or absent telemetry blocks sign-in.

Telemetry is client-reported, so it is weak evidence: it must be submitted within 10 minutes of the attempt, is consumed by one attempt, and a claimed dwell time longer than the server has observed the form scores 100. A script that forges plausible values can still pass; rate limits and the identity provider remain the real controls.

### Simulation and Trace

```mermaid
flowchart LR
    controls[Scenario controls] --> single[POST /api/simulate/browser-risk]
    controls --> batch[POST /api/simulate/batch, 3-25 requests]
    single --> validate[Validate telemetry]
    batch --> validateBatch[Validate batch]
    validate --> singleRate[Apply browser IP quota]
    validateBatch --> batchRate[Apply browser IP quota]
    singleRate --> assess[Honeypot and risk policy]
    assess --> singleResult[Return decision, signals, backend trace]
    batchRate --> batchAssess[Assess each virtual request]
    batchAssess --> store[Persist simulation-only events]
    store --> batchResult[Return outcomes and backend trace]
    singleResult --> terminal[Request Trace panel]
    batchResult --> terminal
```

Single evaluations are ephemeral. Batches persist events using separate event types; neither contributes to real blocked-attempt totals. Batches are limited per IP and by a global quota shared by all callers (`SIMULATION_GLOBAL_BATCH_LIMIT`), and simulated events expire after `SIMULATION_EVENT_RETENTION_DAYS`. The terminal panel shows client-observed events and trace steps returned by the backend, not raw server logs.

## Local Development

Requires Python 3.12 or newer (CI and Vercel use 3.12, pinned in `.python-version`). Dependencies are locked in `uv.lock`. From the repository root:

```powershell
uv sync --extra dev
Copy-Item .env.example .env
```

Set `SESSION_SECRET` to a random local value and `DEMO_LOGIN_ENABLED=true` in `.env` to enable the visibly marked, one-click demo session. This is not authentication. Without an IdP, the simulator and dashboard still work; real sign-in and M2M validation remain unavailable.

```powershell
uv run uvicorn app.main:app --reload
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/). The page is written for non-technical visitors: a plain-language intro, then Try it (the risk simulator), Dashboard, and Sign in. Technical detail (the request trace and request lifecycle) sits in a collapsed "Under the hood" section, and each clue's technical name is in its tooltip. `/health/live` checks process liveness; `/health/ready` checks the local database and, in production, Redis.

### Optional Local Keycloak

Docker Compose starts the seeded local realm:

```powershell
docker compose up -d keycloak
```

Set these local-only values in `.env`, then restart FastAPI:

```dotenv
OIDC_ISSUER_URL=http://localhost:8080/realms/aegisauth
OIDC_METADATA_URL=http://localhost:8080/realms/aegisauth/.well-known/openid-configuration
OIDC_CLIENT_ID=aegisauth-web
OIDC_CLIENT_SECRET=local-web-client-secret
OIDC_REDIRECT_URI=http://localhost:8000/auth/callback
JWKS_URL=http://localhost:8080/realms/aegisauth/protocol/openid-connect/certs
JWT_AUDIENCE=aegisauth-api
DEMO_LOGIN_ENABLED=false
```

The realm includes `demo` / `local-demo-password`, fictional test users, and the `aegisauth-machine` service-account client. All fixture credentials are public and local-only; never reuse them outside development. The machine API is `GET /api/private` and requires the `api:read` scope.

## Configuration

| Variable | Purpose |
| --- | --- |
| `APP_ENV` | `development` or `production`; production enables strict startup checks. |
| `DEMO_LOGIN_ENABLED` | Development-only local sign-in shortcut; defaults to `false`. |
| `SESSION_SECRET` | High-entropy signing key for browser session cookies. |
| `SESSION_HTTPS_ONLY` | Must be `true` in production. |
| `OIDC_ISSUER_URL` | Expected issuer for human and machine identity tokens. |
| `OIDC_METADATA_URL` | OIDC discovery document URL for browser sign-in. |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | OIDC relying-party credentials. Configure both with metadata URL. |
| `OIDC_REDIRECT_URI` | Callback URL registered with the provider. |
| `OIDC_POST_LOGOUT_REDIRECT_URI` | Where the provider returns after sign-out; defaults to the callback's origin + `/`. Register it with the provider. |
| `JWKS_URL` | Trusted issuer's signing-key endpoint. |
| `JWT_AUDIENCE` | Audience required by the M2M resource server. |
| `DATABASE_URL` | Async SQLAlchemy URL. SQLite is development-only; production requires Postgres. |
| `REDIS_URL` | Rate-limit and session-revocation store; production requires `rediss://`. |
| `CRON_SECRET` | Bearer secret for `/internal/cron/retention`; required (16+ characters) on Vercel in production. |
| `LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, or `ERROR` for the JSON application logs. |
| `RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW_SECONDS` | Authenticated-client and browser quotas. |
| `M2M_IP_RATE_LIMIT_REQUESTS` | Pre-authentication M2M IP quota. |
| `SIMULATION_GLOBAL_BATCH_LIMIT` | Batch simulations allowed per window across all callers; defaults to 30. |
| `BROWSER_RISK_THRESHOLD` | Score at or above which browser sign-in is rejected. |
| `SECURITY_EVENT_RETENTION_DAYS` | Retention for all events; defaults to 90 days. |
| `SIMULATION_EVENT_RETENTION_DAYS` | Shorter retention for simulated events; defaults to 7 days. |

OIDC browser credentials may be omitted to host the public simulator. If configured, the OIDC client settings must be complete and HTTPS in production. M2M requires issuer, JWKS URL, and audience together.

## Production Operations

The Vercel build runs `alembic upgrade head` before deployment. Local development creates the SQLite schema automatically; production never calls `create_all`. Alembic migrations are versioned under `migrations/`.

Application logs are one JSON object per line on stdout, each with a `request_id` (also returned as `X-Request-ID`; a valid incoming value is reused). Every request writes an `http.request` line with method, path (no query string), status, duration, and client IP. Sign-in successes, blocks, callback failures, and sign-outs are logged as `auth.*` events, and successful sign-ins are also stored as `login_success` security events. Log-based metrics (for example, from Vercel log drains) are the intended metrics source; no metrics endpoint is exposed.

### Vercel

Vercel runs `app.main:app` as a single Python function; `[tool.vercel.scripts]` in `pyproject.toml` runs `alembic upgrade head` as the build step, so `DATABASE_URL` must be set for every environment that builds (including Preview, ideally with a separate database). Add Postgres (e.g. Neon) and TLS Redis (e.g. Upstash) from the Vercel Marketplace and set `APP_ENV=production`, `SESSION_HTTPS_ONLY=true`, `DEMO_LOGIN_ENABLED=false`, `SESSION_SECRET`, `DATABASE_URL`, `REDIS_URL`, `CRON_SECRET`, and any OIDC/M2M variables from [Configuration](#configuration). On Vercel, `X-Forwarded-For` is trusted automatically for client IPs. `sslmode`/`channel_binding` URL options are translated for asyncpg.

On Vercel, startup skips the Redis ping and the in-process retention loop because functions are short-lived. Instead, `vercel.json` schedules a daily Vercel Cron call to `/internal/cron/retention`, authenticated with `CRON_SECRET`. Elsewhere, a background task purges expired events at startup and every 24 hours.

The CI `deploy` job deploys `main` to production after all checks pass. It requires the `VERCEL_TOKEN`, `VERCEL_ORG_ID`, and `VERCEL_PROJECT_ID` repository secrets (IDs are in `.vercel/project.json` after `vercel link`). If you use it, disable Vercel's Git integration production deploys to avoid deploying twice. Protect `main` with a branch rule that requires the `checks` job so failing changes cannot merge.

Before exposing a deployment:

1. Provide Postgres, TLS Redis, a unique session secret, and HTTPS-only session cookies.
2. Register the exact OIDC callback and post-logout URLs. If enabling M2M, verify issuer, JWKS, audience, and `api:read` with the actual IdP.
3. Confirm the platform is the only trusted proxy path for forwarded IP headers; do not expose the origin directly when trusting forwarded headers.
4. Configure database backups and test restoration. The application purges events older than the configured retention period; choose that period to match your data policy.
5. Run CI, complete real IdP and Redis/Postgres integration checks, and inspect `/health/ready` before enabling traffic.

This repository is **not deployed to a public URL**. Keycloak, managed Redis, production Postgres, backup recovery, and real OIDC/M2M exchanges have not been verified in the hosted environment. Cloudflare Bot Management is a separate managed product and is not integrated; AegisAuth uses its own heuristic demo.

## Verification

```powershell
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
```

CI installs from `uv.lock` (`uv sync --locked`), audits the locked dependencies with `pip-audit`, runs `alembic upgrade head` against a disposable SQLite database, and executes the Playwright journey with Chromium. CodeQL scans Python, JavaScript, and workflow files, and Dependabot proposes weekly updates for the lockfile and GitHub Actions. To run the browser journey locally, start the app with `DEMO_LOGIN_ENABLED=true`, install Chromium with `uv run playwright install chromium`, set `PLAYWRIGHT_BASE_URL`, then run `uv run pytest -q tests/e2e`.

## References

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [OAuth 2.0 (RFC 6749)](https://www.rfc-editor.org/rfc/rfc6749), and [OAuth Security BCP (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700).
- [PKCE (RFC 7636)](https://www.rfc-editor.org/rfc/rfc7636), [JWT (RFC 7519)](https://www.rfc-editor.org/rfc/rfc7519), and [JWT BCP (RFC 8725)](https://www.rfc-editor.org/rfc/rfc8725).
- [Redis sorted sets](https://redis.io/docs/latest/develop/data-types/sorted-sets/), [SQLAlchemy asyncio](https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html), and [Alembic](https://alembic.sqlalchemy.org/).
- [Keycloak realm import/export](https://www.keycloak.org/server/importExport), [FastAPI on Vercel](https://vercel.com/docs/frameworks/backend/fastapi), and [Playwright for Python](https://playwright.dev/python/docs/intro).
- [Cloudflare Bot Management](https://developers.cloudflare.com/bots/get-started/bot-management/) describes a managed Enterprise product; AegisAuth does not use its scores or APIs.
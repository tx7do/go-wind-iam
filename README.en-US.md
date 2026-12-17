<div align="center">

# GoWind IAM

**The standalone identity provider of the go-wind family: standard OIDC / OAuth 2.0 · zero-adaptation onboarding · fully open source**

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go)](https://go.dev/)
[![OIDC](https://img.shields.io/badge/OIDC-Certified%20Flow-4B8BBE)](./docs/project_structure.md)
[![Tests](https://img.shields.io/badge/Tests-Passing-brightgreen)](./backend)
[![Last Commit](https://img.shields.io/github/last-commit/tx7do/go-wind-iam?style=flat-square)](https://github.com/tx7do/go-wind-iam/commits/main)
[![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square)](https://makeapullrequest.com)

**English** | [中文](./README.md) | [日本語](./README.ja-JP.md)

</div>

---

`go-wind-iam` is the unified identity provider (SSO) of the
[go-wind](https://github.com/tx7do/go-wind) ecosystem. Protocol conformance comes first —
the authorization-code + PKCE flow is implemented strictly to the OIDC spec, serving family
systems as well as letting third parties (Grafana / GitLab / Jenkins) join single sign-on
with zero adaptation code.

**Fully open source** (since 2026-12-17): there is no closed-source edition — everything lands
in this repository. The former Open-Core seams (`pkg/{license,protocol,directory,risk,branding}`)
remain as **modular extension points**, to be swapped for real implementations as needed.

## Highlights

- **The protocol is the product**: authorization code + PKCE, Discovery / JWKS / UserInfo,
  refresh rotation, back-channel logout — endpoints are hand-written on their spec paths, so
  third parties onboard purely via Discovery, with no integration code
- **The security semantics an IdP owes you**: TOTP second-factor login, centralized session
  management, an open-redirect guard and one-shot refresh rotation; every uncertain state is
  rejected rather than waved through
- **Authorization built in**: a full domain model of tenants / org units / users / roles /
  permissions / client applications, with an OPA engine authorizing on (path, method) policy
  snapshots, hot-reloaded on role changes and reconciled with the API surface
- **Two services, separable or combined**: `core` (protocol endpoints + identity domain core,
  deployed standalone on an auth domain for availability) and `admin` (console BFF, deployable
  on a low-traffic internal network); docker compose brings up a single-machine setup in one shot
- **SDKs first**: `sdk/go/iam` (OIDC client + Kratos middleware for server-side integration)
  and `sdk/web/iam` (PKCE SPA integration), both guarded by contract golden tests that fail
  on any field drift
- **Decoupled from go-wind-admin**: admin keeps local auth and can be configured to switch to
  this system (separable, or combined)

## Where to start

- **Just want it running**: jump to [Quick start](#quick-start) — docker compose brings up the
  dependencies and the Discovery document is served immediately.
- **Want to integrate your own app**: read [SDK integration](#sdk-integration) — ready-made
  clients exist for both Go servers and SPAs.
- **Want the design trade-offs**: read
  [docs/iam_products_analysis.md](./docs/iam_products_analysis.md) and
  [docs/project_structure.md](./docs/project_structure.md) — domain model, authorization
  semantics and seam design all live there.

## Repositories

| Platform | URL |
|----------|-----|
| GitHub | <https://github.com/tx7do/go-wind-iam> |
| Gitee | syncing |
| AtomGit | syncing |

## Quick start

### Requirements

| Tool | Version |
|------|---------|
| Go | 1.26+ |
| PostgreSQL | 12+ |
| Redis | 7+ |
| Docker + Compose | only for the single-machine setup |

### Start the backend

```bash
cd backend
make build                                      # buf generation + build
docker compose -f docker-compose.libs.yaml up -d # bring up PostgreSQL / Redis and friends

cd app/core/service  && go run ./cmd/server -c ./configs   # protocol endpoints :7790
cd app/admin/service && go run ./cmd/server -c ./configs   # console API :5600
```

Schemas are created by Ent auto-migration; default data (including the `admin` / `Abcd@1234`
administrator) is seeded on first boot against an empty database.

Verify:

```bash
curl http://localhost:7790/.well-known/openid-configuration
```

### Start the console frontend

```bash
cd frontend/admin
pnpm install && pnpm dev:antd    # :5888, proxied to :5600
```

### SDK integration

Server side (Go):

```go
conf := iam.Config{
	Issuer:       "https://auth.example.com",
	ClientID:     "my-app",
	ClientSecret: "your-secret",
	RedirectURI:  "https://my-app.example.com/callback",
	Scopes:       []string{"openid", "profile", "email"},
}
c, err := iam.New(ctx, conf)          // auto Discovery + JWKS prefetch
url, state := c.AuthURL(state)        // redirect to login
tokens, err := c.Exchange(ctx, code, verifier)
claims, err := c.VerifyIDToken(ctx, tokens.IDToken) // local JWKS verification, zero callbacks
```

SPAs use `@go-wind-iam/iam-sdk` (authorization code + PKCE, silent renewal); details in
[sdk/README.md](./sdk/README.md).

## Architecture at a glance

```
┌──────────────────────────────────────────────────────────────┐
│  Consumers: family systems (via SDK) · third parties          │
│             (Grafana / GitLab / Jenkins)                      │
└──────┬───────────────────────────────┬───────────────────────┘
       │ OIDC protocol endpoints        │ admin REST (console)
┌──────▼───────────────────────────────┴───────────────────────┐
│  core (protocol endpoints + identity domain core, own domain) │
│  /oauth2/v2/authorize · /token · /userinfo · /logout          │
│  /.well-known/openid-configuration · /jwks.json · login page   │
│  oidc_service · authn_service · identity_service              │
│  pkg/oidc (pure library) · OPA policy snapshots · audit · Asynq│
└──────▲───────────────────────────────────────────────────────┘
       │ gRPC (service discovery)
┌──────┴───────────────────────────────────────────────────────┐
│  admin (console BFF: tenants/users/orgs/roles/perms/clients)  │
└──────────────────────────────────────────────────────────────┘
```

## Where it sits in the GoWind family

| Project | Relationship |
|------|------|
| [go-wind](https://github.com/tx7do/go-wind) | Microservice kernel: this system follows its brick-box philosophy |
| [go-wind-admin](https://github.com/tx7do/go-wind-admin) | Admin scaffold: local auth by default, switchable to this system (`auth.mode: external-iam`) |

## Docs

Entry point: [docs/README.md](./docs/README.md)

| Doc | Topic |
|------|------|
| [iam_products_analysis.md](./docs/iam_products_analysis.md) | Competitive analysis: domain models, authorization semantics and protocol notes of mainstream IAM products, plus ten design takeaways |
| [project_structure.md](./docs/project_structure.md) | Project structure: positioning, seam boundaries, repository layout, data model and roadmap |
| [backend/AGENTS.md](./backend/AGENTS.md) | Backend conventions: layering, contract pipeline, CRUD workflow and pre-commit checklist |
| [sdk/README.md](./sdk/README.md) | SDK conventions: per-language choices, shared contract, integration overview |

## Roadmap

P0–P8 have shipped (dual-service skeleton, RBAC + OPA, OIDC provider, refresh rotation + TOTP,
both SDKs, back-channel logout, console plus notification/audit domains). Planned: WebAuthn/Passkey,
SAML 2.0 / CAS, LDAP and Feishu/DingTalk sync, adaptive risk scoring, white-labelling — all
landing on the existing extension points; see [docs/README.md](./docs/README.md).

## License

[MIT](./LICENSE)

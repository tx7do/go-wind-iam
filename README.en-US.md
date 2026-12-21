<div align="center">

<img src="docs/brand/vortex-tile.svg" width="120" alt="GoWind IAM" />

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

## Feature list

> Every console list page supports exporting under the current filters, as XLSX / CSV.

### Auth protocols & single sign-on

| Feature | Description |
|------|-----|
| OIDC provider | Authorization code + PKCE; Discovery / JWKS / UserInfo hand-written on their spec paths, with a built-in login page; third parties (Grafana / GitLab / Jenkins) onboard via Discovery alone, with zero adaptation code |
| Token endpoint hardening | One-shot refresh token rotation (replay revokes the whole chain), DPoP-Nonce challenges (Redis-backed, multi-replica shared, `dpop_nonce_required` switch), mTLS direct-connection fallback, RFC 7009 revocation endpoint |
| Token exchange | RFC 8693 Token Exchange: swap a verified access_token for a token on the target audience; refresh_token exchange supported |
| Back-channel logout | Logout notifications reach every integrated app over the back channel, and the centralized session is revoked with them |
| Federated login | Upstream IdPs: OIDC / OAuth2 (GitHub / GitLab / Google and other social logins) / SAML 2.0 SP — after callback signature verification, accounts are matched or auto-provisioned |
| M2M / token introspection | `client_credentials` machine-to-machine tokens (sub=client_id); RFC 7662 introspection (access/refresh); application-level custom claims injected into id_token / access_token (reserved keys never overwritten) |
| Device flow | RFC 8628 device authorization (smart TV / CLI / input-constrained devices): device requests a code → user approves on the built-in verification page → device polls for tokens, with slow_down throttling |
| Outbound SAML IdP | SP-initiated SSO: an application with `saml_config_json` is a registered SP — AuthnRequest validation, ACS allow-listing (anti-confusion), RSA-SHA256 signed assertions via auto-POST; IdP metadata at /saml/v2/metadata; IdP-initiated (unsolicited: RelayState = SP EntityID, SPRelayState passed through); SAML SLO receive side (session invalidation + participant propagation, Redis shared) |
| Dynamic client registration | RFC 7591 self-service client registration at /oauth2/v2/register (optional initial access token gate); RFC 7592 read/update/delete with the registration access token |
| CAS server | Apereo CAS 3.0: /cas/login (built-in login-page loopback) / validate / serviceValidate / p3/serviceValidate (attributes: uid, tenant_id, roles) / proxyValidate / logout; the service allow-list reuses registered applications, STs are one-shot with a 10s TTL |
| Social login presets + HRD | One-click endpoint/claim-mapping presets for mainstream IdPs (GitHub / Google / Gitee / Casdoor / Keycloak / Entra ID); a login name whose email suffix matches an IdP domain is routed there automatically |
| Pushed Authorization Requests | RFC 9126 PAR: the client POSTs authorization params first (client-authenticated) for a one-time request_uri; the browser continues via /authorize?request_uri= (other query params ignored when uri present, anti-smuggling) |
| CIBA backchannel auth | OpenID CIBA Core (poll delivery): bc-authorize (login_hint resolves email/mobile/username) -> auth_req_id -> the addressed user approves/denies on a logged-in consent page -> token endpoint polling (pending/slow_down/expired; issued tokens consumed once, replay-proof) |
| Single logout | OIDC Front-Channel Logout (iframe iss/sid per authorized RP) + Back-Channel Logout (logout_token POST); discovery declarations complete |
| Signing key rotation | JWKS dual-kid smooth rotation (new key signs, previous key verifies only) — enable by configuring the previous key file |
| API tokens | Scoped admin API tokens: one-time plaintext with at_ prefix (SHA-256 stored), scopes as API path patterns (exact / /* prefix / * wildcard), revocation takes effect immediately; create/enable/disable/delete in the admin console |
| RADIUS server | VPN / NAS / network-device PAP access: Access-Request → local credential verification → Access-Accept/Reject (authenticator.yaml `radius` section, disabled by default, shared secret required) |
| LDAP server | Legacy-system directory access (glauth's library): bind (`uid=<username>,ou=users,<base_dn>` or bare username + platform password; anonymous browse allowed) + search (uid/cn/mail entries, equality filters); writes are rejected (`ldap` section, disabled by default) |
| OTP code login | Email / mobile verification-code login running the full login state machine (risk / MFA / network policy on the same path); failure-count throttling in the code cache |

### Login & identity assurance

| Feature | Description |
|------|-----|
| Account authentication | Username/password login; transactional email verification codes (password reset, email rebinding, etc.) |
| TOTP MFA | Two-step login challenge; every uncertain state fails closed |
| WebAuthn / Passkey | Registration and assertion ceremonies for passwordless login |
| Login policies | Manage login restriction policies: target users, restriction type, mode, value and reason |
| Session management | Centralized sessions with online session listing and per-session force logout |
| Login risk scoring | Scoring-based risk policies (editable in the console, hot-reloaded), with a queryable risk event ledger; includes an impossible-travel signal (country change within the observation window) |
| Device fingerprint | A persistent device ID is reported with each login; the risk engine's "new device" check compares fingerprints first (UA only as fallback) and links with trusted-device tokens (skips MFA on hit) |
| Privilege elevation | JIT / PIM-style on-demand activation of privileged roles; auto-revoked on expiry, with reminders before it |
| Passkey-first login | Usernameless primary entry on the login page (discoverable credential user lookup) with sign-count anti-cloning |
| Password policy | Hot-reloadable strength rules; HIBP breach check (k-anonymity, fail-open on network errors); tenant-level policy overrides |
| IP network policy | Allow / deny CIDR at the login entry (deny hit or allow miss rejects; fail-open when config read fails) |
| SMS MFA factor | SMS code second factor: bind a phone number (code-verified enrollment) -> login challenge sends the code to the bound number -> token issued on verification; selectable alongside TOTP, SMS-only users unlock unbinding via password step-up |
| Login CAPTCHA | Cloudflare Turnstile / hCaptcha siteverify (config-driven, enforced for password logins when enabled); site_key served via the branding endpoint to render the widget; siteverify network failures fail open (availability first, brute-force guarded by login rate limiting) |
| Concurrent session cap | Configurable session.max_per_user (hot-reloaded); over-limit evicts the least recently active first — eviction rather than rejection, sign-in experience first |
| Session idle timeout | Configurable session.idle_timeout (lazy eviction, no background scanner); the fixed TTL remains the absolute ceiling, both take effect independently |
| Forced password change | After an admin reset (or initial password), the next login must complete a password change (must_change_password flag + global route guard); cleared by a self-service change or email-code recovery |
| Forced MFA policy | mfa_enforcement requires enrolling a second factor per tenant/role: unenrolled users get an enrollment flag in the login response and a global route guard forces the enrollment page; after enrollment the regular two-factor challenge applies |
| RT replay detection | Refresh token rotation + consumed-fingerprint archive: re-submitting a rotated RT is treated as a leak and revokes the whole family (attacker and legitimate client re-authenticate together) |
| OIDC Session Management | check_session_iframe (declared in discovery) + session state mirror cookie: RPs poll session state via a hidden iframe postMessage; an unreadable mirror conservatively reports changed (fail-safe) |

### Organization & authorization

| Feature | Description |
|------|-----|
| Tenants / orgs / users | Tenant management, org trees, users and positions; member invitations (invitation mail sent directly) |
| Roles / permissions | Role hierarchy, permission groups / points, menus and API management |
| RBAC + OPA | The OPA engine authorizes on (path, method) policy snapshots, hot-reloaded on role changes and reconciled with the API surface |
| ABAC condition narrowing | Condition-expression policies per permission point (merged by eval_order), applied as OPA narrowing with cache_ttl result caching |
| ReBAC relation tuples | Relation tuple management with batch import / export and reverse queries by object |
| Dynamic groups | Rule-engine-driven user groups; members join and leave automatically as rules evaluate |
| Client applications | Registration and management of OIDC / OAuth2 clients (integrated apps) |
| User custom attributes | JSON attribute column on sys_users, writable via console/API, consumable by apps (similar to Auth0 user_metadata) |
| My authorized apps | Users can view and revoke their own third-party app grants (consent-based) |
| Soft-delete recycle bin | Unified recycle bin for users / roles / tenants / applications with restore and hard delete; partial unique indexes prevent same-name rebuild conflicts |

### Directory & sync

| Feature | Description |
|------|-----|
| SCIM 2.0 inbound | RFC 7644 user / group endpoints — downstream systems manage identities over SCIM |
| SCIM outbound provisioning | Provision targets push user / group changes downstream with reconciliation (PUT when present, POST otherwise) |
| LDAP / AD sync | Directory connector pulls org units and users with an incremental watermark for resumable sync; results land in the operation audit log |
| SaaS directory connectors | Feishu / DingTalk / WeCom directory pulls (tenant access tokens, recursive department trees, paginated users, resigned/disabled mapping) — declare `"connector":"feishu"/"dingtalk"/"wecom"` in the identity-source config to onboard |

### Notifications & messaging

| Feature | Description |
|------|-----|
| Notification domain | Four-level management of channels / routing rules / templates / user preferences, delivered by event rules |
| In-app messages | Message categories, sending and recipient read tracking |
| Transactional mail | Verification codes, invitations and similar scenarios (template-rendered, sent directly) |

### Audit & logs

| Feature | Description |
|------|-----|
| Six audit log types | Login / operation / API / data access / permission change / policy evaluation — policy-evaluation logs carry trace_id for troubleshooting |
| Audit export | Each audit list exports XLSX / CSV under the current filters |

### Platform & system

| Feature | Description |
|------|-----|
| White-labelling | Login page and brand customization, effective per tenant |
| Hook events | Domain events dispatched as HTTP actions (including token.issued); dispatch history persisted and filterable by event type; per-app custom claims support template syntax referencing user attributes and extra_attributes (`{{.Email}}` / `{{.Custom.dept}}`) |
| Task scheduling | Asynq async tasks and periodic tasks (period gating), with queryable run logs |
| Dicts / languages / APIs | Data dictionaries (types + entries), language management, API registry |
| Personal center | Profile and credential management, password change |
| Console portal | Aggregated delivery of navigation menus, permission codes and initial context |
| Terraform provider | terraform-provider-gowind: gowind_application resource & data source (server-issued client_id, one-time secret stored in state, import by client_id) |
| Monitoring alerts | Metric alert rules (periodic scan) delivered over email / SMS / webhook / in-app message, with a delivery ledger |
| OIDC integration debugger | Per-app debug drawer: the server runs the real protocol chain (code issue → token exchange → userinfo → claims decode) as a timeline |
| Tenant config export/import | Realm-style snapshot: tenant whitelabel / org units / positions / roles (permission-code bindings) / applications / identity providers exported as one JSON; idempotent-upsert import (roles/applications/IdPs, dry-run validation), IdP credentials masked by default |
| Business metrics | /metrics exposes login attempt/duration and OIDC token issue/revoke counters (Prometheus text format, dependency-free registry; password/SSO/passkey/RADIUS entries all covered) |

---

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
| [terraform-provider-gowind/README.md](./terraform-provider-gowind/README.md) | Terraform provider: GoWind applications as code (resource / data source / usage examples) |

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/login.png" alt="Login" /><br/><sub>Built-in login: password + federated login entries + trusted device (30 days)</sub></td>
    <td width="50%"><img src="docs/screenshots/mfa-challenge.png" alt="Two-Factor" /><br/><sub>TOTP two-factor: dynamic code / backup code / Passkey</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/dashboard.png" alt="Console Overview" /><br/><sub>Console overview: resources / 7-day login trend & result distribution / recent logins & risk events</sub></td>
    <td><img src="docs/screenshots/users.png" alt="User Management" /><br/><sub>Users: multi-tenant org tree + create / batch import / invitations</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/roles.png" alt="Role Management" /><br/><sub>Roles & permissions: RBAC roles with ABAC condition policies / ReBAC tuples / dynamic groups / JIT elevation</sub></td>
    <td><img src="docs/screenshots/login-audit.png" alt="Login Audit" /><br/><sub>Login audit: risk level / geo & device fingerprint / full export</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/oidc-debug.png" alt="OIDC Integration Debugger" /><br/><sub>OIDC integration debugger (Applications page): one-click authorization-code flow simulation (code → token → userinfo → id_token claims) with per-step latency and protocol errors</sub></td>
    <td></td>
  </tr>
</table>

> More console pages (condition policies / relation tuples / dynamic groups / JIT elevation /
> event hooks / risk policy / periodic tasks / SCIM provisioning, etc.) live in
> [docs/screenshots/](./docs/screenshots/) and [docs/gap_analysis.md](./docs/gap_analysis.md).

## Roadmap

P0–P8 have shipped (dual-service skeleton, RBAC + OPA, OIDC provider, refresh rotation + TOTP,
both SDKs, back-channel logout, console plus notification/audit domains), followed by
WebAuthn/Passkey (including the usernameless passkey-first entry), SAML 2.0 SP / OAuth2 federated
login (social presets + HRD), SCIM 2.0 inbound + outbound provisioning, LDAP directory sync, ABAC
narrowing / ReBAC tuples, login risk scoring, white-labelling, JIT privilege elevation, the
soft-delete recycle bin, monitoring alerts, OTP code login (email / mobile), M2M tokens /
introspection / custom claims, device flow (RFC 8628), an outbound SAML IdP, dynamic client
registration (RFC 7591/7592), the Terraform provider (terraform-provider-gowind), a CAS 3.0
server, Feishu / DingTalk / WeCom directory connectors and device fingerprinting (risk
new-device detection). Further candidates (unscheduled) will land on the existing extension
points; see [docs/README.md](./docs/README.md).

## License

[MIT](./LICENSE)

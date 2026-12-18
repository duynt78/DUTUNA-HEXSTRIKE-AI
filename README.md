# DUTUNA HEXSTRIKE AI

Security-first AI security operations platform inspired by HexStrike's agent/tool orchestration model. This is a safe foundation, not a clone of HexStrike.

## Included in this starter
- Cloudflare Worker API with Cloudflare Access JWT verification
- D1 schema for users, assets, approvals, jobs, findings, tool registry and audit events
- RBAC (`admin`, `analyst`, `viewer`)
- Fail-closed asset scope policy
- MCP-compatible JSON-RPC endpoint with read-only tools
- Responsive Vietnamese dashboard for iPhone Safari and desktop
- AI analysis adapter placeholder; no automatic execution
- Sandbox adapter contract; no arbitrary shell or Python execution

## Safety defaults
- No unauthenticated API access.
- No arbitrary command execution.
- No network scanning, brute force, exploitation or credential testing.
- Tools operate only on assets registered and verified in D1.
- Only HTTPS assets on standard port are accepted.
- Redirects are not followed by the security-header audit.
- Any unknown scope, policy or identity is denied.
- AI can propose; a human must approve any future action that changes a system.
- The starter does not deploy paid products or enable billing.

## Architecture
Browser/PWA -> Cloudflare Access -> Worker API/MCP -> Policy Engine -> D1
                                                    -> AI adapter (analysis only)
                                                    -> future isolated executor (not enabled)

Cloudflare Workers is the control plane. Do not run arbitrary Linux tools inside a Worker.
If a future executor is required, deploy it separately with a dedicated low-privilege identity,
network egress restrictions, disposable filesystem, CPU/time quotas and signed one-time jobs.

## Setup
1. Create a NEW GitHub repository, for example `DUTUNA-HEXSTRIKE-AI`.
2. Create a NEW Cloudflare Worker and NEW D1 database. Do not reuse existing DUTUNA Workers or D1 databases.
3. Install Node.js LTS and run:
   ```bash
   npm install
   npx wrangler d1 create dutuna-hexstrike-db
   ```
4. Put the returned database UUID into `wrangler.toml`.
5. Configure Cloudflare Access for the Worker hostname. Set the JWT audience and team domain.
6. Set Worker variables:
   - `CF_ACCESS_TEAM_DOMAIN` e.g. `your-team.cloudflareaccess.com`
   - `CF_ACCESS_AUD`
   - `BOOTSTRAP_ADMIN_EMAIL` (exact email allowed as initial admin)
7. Apply schema:
   ```bash
   npx wrangler d1 migrations apply DB --remote
   ```
8. Deploy:
   ```bash
   npm run deploy
   ```
9. Open the hostname in Safari. Cloudflare Access handles login before the app loads.

## First admin
After the first authenticated request by `BOOTSTRAP_ADMIN_EMAIL`, the Worker inserts that email as `admin`.
Remove `BOOTSTRAP_ADMIN_EMAIL` after verifying the admin account is created.

## MCP
Endpoint: `POST /mcp`
Authentication: Cloudflare Access JWT in `CF-Access-JWT-Assertion` or `Authorization: Bearer <JWT>`.
The MCP surface exposes read-only tools:
- `dutuna_list_assets`
- `dutuna_get_asset_security_headers`
- `dutuna_list_findings`

This starter implements a minimal JSON-RPC MCP-compatible transport. Validate compatibility against the MCP client you intend to use before production rollout.

## Versions
- V1: identity, RBAC, asset inventory, audit, safe MCP tools.
- V2: AI-assisted triage and report generation; model output is untrusted and cannot execute tools.
- V3: signed tool registry and isolated executor adapters; each tool requires scope, risk label and human approval policy.
- V4: multi-agent orchestration, scheduled assessments, tenant isolation, governance and reporting.

## Cost control
Workers/D1 usage and Cloudflare product allowances can change. Check current plan limits before deployment.
The starter does not create R2, Workers AI, Containers, paid subscriptions, DNS records or custom domains.
Workers AI is optional and should be enabled only after confirming current availability/limits and explicitly binding it.

## Tests
```bash
npm install
npm test
```

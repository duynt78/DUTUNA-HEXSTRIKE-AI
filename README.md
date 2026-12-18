# DUTUNA HEXSTRIKE AI — V1 to V4

A defensive security operations control plane for **assets the operator owns or is explicitly authorized to assess**. Built for Cloudflare Workers + D1 + Cloudflare Access, with a responsive Vietnamese dashboard for iPhone Safari and desktop.

## Safety model

- Cloudflare Access JWT is verified against issuer, audience and the Access JWKS endpoint.
- Tenant membership and role are checked on every API/MCP request.
- Every asset is tenant-scoped; non-admins can only access assets they own.
- Only admin-verified HTTPS hostnames can be used by assessment tools.
- The agent's network assessment is limited to one HTTPS GET to the verified hostname's home page. Redirects are not followed; there is no crawling, port scan, brute force, exploit, credential test, shell or Python execution.
- AI output is untrusted advice. It cannot call tools, approve actions or execute remediation.
- Registry tools are declarative manifests signed with Ed25519. The runtime only accepts a fixed allowlist of built-in read-only handlers; a signature cannot introduce arbitrary code.
- Tool activation requires an unexpired approval from a different user. Approval is consumed once.
- Structured audit events are written to D1. Workers logs and traces are enabled.
- No paid Cloudflare product, custom domain, Workers AI binding or billing subscription is enabled by this repository.

## Architecture

```
iPhone Safari / Desktop
        |
Cloudflare Access (login + JWT)
        |
Dedicated Worker: dutuna-hexstrike-ai
        |-- Static Assets (public/)
        |-- RBAC + tenant policy
        |-- MCP JSON-RPC (read-only)
        |-- V2 evidence triage + reports
        |-- V3 signed registry + approval gates
        |-- V4 tenant memberships + multi-agent workflow
        |
Dedicated D1: dutuna-hexstrike-ai-db
```

## Version status in this branch

### V1 — Security Core
- Cloudflare Access JWT validation.
- Roles: admin, analyst, viewer.
- Asset registration with a per-asset DNS TXT ownership challenge; admin verification is fail-closed.
- Tenant-aware audit records.
- MCP read-only tools and safe header inspection.
- Health endpoint: `GET /api/health`.

### V2 — AI Analyst and Reports
- Evidence-based severity triage with confidence and defensive recommendations.
- Uses Workers AI only if an AI binding and model are explicitly configured.
- Without that binding, the engine is honestly reported as `rules-v1`; no model call or AI charge is made.
- Agent pipeline can perform one read-only HTTPS GET to an admin-verified hostname, store observed missing-header findings, analyze evidence and create a JSON report.
- No automated remediation.

### V3 — Tool Governance
- Tenant-scoped registry of signed Ed25519 manifests.
- Public key is supplied as a Wrangler secret; private signing key stays offline and never enters this repository.
- Only fixed handler IDs are accepted: `list_assets`, `get_headers`, `list_findings`.
- Extension names must begin `dutuna_ext_`.
- Tools start disabled. Activation/deactivation requires a pending approval, a different admin approver and one-time consumption.

### V4 — Multi-Agent and Multi-Tenant
- Tenant/workspace isolation for assets, findings, analyses, reports, audit events, agent runs, approvals and tool registry.
- Admin can create tenants and invite members by email.
- Membership roles are per tenant; tenant selection is supported with the `X-DUTUNA-TENANT` request header.
- Agents: scope, header-audit, triage, governance and report. The workflow is sequential and auditable, not autonomous command execution.

## API overview

| Method | Endpoint | Role / purpose |
|---|---|---|
| GET | `/api/health` | Public health |
| GET | `/api/me`, `/api/tenant`, `/api/capabilities` | Authenticated identity and capabilities |
| GET/POST | `/api/assets` | List/register assets |
| POST | `/api/admin/verify-asset` | Admin verifies/rejects asset |
| GET | `/api/findings` | Tenant-scoped findings |
| POST | `/api/ai/analyze` | Analyze stored evidence |
| POST | `/api/agents/run` | Run bounded multi-agent pipeline |
| GET | `/api/agents/runs` | Agent run history |
| GET | `/api/reports`, `/api/reports/:id` | List/read reports |
| GET/POST | `/api/approvals` | List/request approvals |
| POST | `/api/admin/approvals/:id` | Admin approve/reject (no self-approval) |
| GET/POST | `/api/tools`, `/api/admin/tools` | List/register signed tenant tools |
| POST | `/api/admin/tools/toggle` | Apply an approved, one-time tool toggle |
| GET/POST | `/api/admin/members` | List/invite tenant members |
| POST | `/api/admin/members/role` | Change a tenant member role |
| POST | `/api/admin/tenants` | Create a tenant/workspace |
| GET | `/api/audit` | Admin audit log |
| POST | `/mcp` | Authenticated MCP JSON-RPC |

## Local verification

Requires Node.js 22+.

```bash
npm install
npm run typecheck
npm test
npx wrangler deploy --dry-run
```

## New Cloudflare resources — deployment checklist

**Do not point this project at an existing DUTUNA Worker or D1 database.** The Wrangler file names a new Worker and a new D1 database. The D1 ID remains a placeholder until a dedicated database is available.

1. Create a dedicated D1 named `dutuna-hexstrike-ai-db` in the same Cloudflare account. Use the APAC location hint where available.
2. Replace `REPLACE_WITH_NEW_D1_DATABASE_ID` in `wrangler.toml` with that database UUID.
3. Enable Cloudflare Zero Trust / Access for the account in the dashboard. After deployment, open the new Worker > Settings > Domains & Routes and enable Cloudflare Access for its `workers.dev` URL; restrict the allow policy to the operator/admin email addresses.
4. Set `CF_ACCESS_TEAM_DOMAIN` and the application's `CF_ACCESS_AUD` in `wrangler.toml`. Set `BOOTSTRAP_ADMIN_EMAIL` to the exact initial administrator email.
5. Run `npx wrangler d1 migrations apply DB --remote` from this repository.
6. Set the Ed25519 public key using `npx wrangler secret put TOOL_REGISTRY_PUBLIC_KEY`. Optionally set `TOOL_REGISTRY_KEY_ID`.
7. Add GitHub Actions secrets `CLOUDFLARE_API_TOKEN` (Workers Scripts Edit + D1 Edit) and `CLOUDFLARE_ACCOUNT_ID`, then run the manual **Deploy dedicated Worker** workflow or deploy with `npx wrangler deploy`.
8. Sign in through Cloudflare Access, confirm the bootstrap admin role, then remove `BOOTSTRAP_ADMIN_EMAIL` from Worker vars and deploy again.
9. Invite analyst/viewer accounts from the Members panel.

### Ed25519 tool signing (V3)\n\nRun `npm run tool:keygen` on a trusted offline machine. Store only `public_key_raw_base64` in the Worker secret `TOOL_REGISTRY_PUBLIC_KEY`; keep `private_key_pkcs8_base64` offline. Create a manifest JSON with fields in this exact order: `name`, `version`, `description`, `risk_level`, `handler_id`. Sign it with `DUTUNA_TOOL_PRIVATE_KEY_PKCS8=<private-key> npm run tool:sign -- manifest.json`. Submit the resulting manifest and signature to the admin registry endpoint.\n\n### AI model activation (optional, not enabled by default)

To enable model-backed triage, first review current Workers AI availability and account limits. Only after approving that usage, add the Workers AI binding `AI` and an explicit `AI_MODEL` variable. Until then the product uses `rules-v1`, and its UI reports that the model is not configured.

### D1 free-tier budget note

Cloudflare's published Workers Free D1 allowance currently lists 10 databases per account, 5 million rows read/day, 100,000 rows written/day and 5 GB total storage. Exceeding daily read/write limits causes queries to fail until reset. The account currently has 10 D1 databases, so creating another dedicated D1 may require freeing a slot or confirming a paid plan. This project must not silently upgrade the account or delete another database.

## CI

GitHub Actions runs `npm install`, TypeScript typecheck and Vitest on pushes and pull requests. Deployment is intentionally separate from CI and requires an explicit Cloudflare credential and deployment action.

## Important limitations

- The current V2 fallback is deterministic evidence triage, not a generative model.
- Asset verification requires a DNS TXT proof at `_dutuna-verify.<hostname>`; the UI shows the exact record name and token. Admin verification checks the public DNS answer before setting `verified`.
- MCP transport is a minimal JSON-RPC implementation; validate protocol compatibility with the intended MCP client before production use.
- Reports are generated from stored evidence and the bounded header check, not from a full vulnerability scanner.

# Security policy

## Threat model
The application assumes that user input, AI output, MCP arguments, external HTTP responses and tool metadata are untrusted.

## Mandatory controls
- Cloudflare Access JWT issuer and audience validation.
- D1-backed user activation and RBAC.
- Verified asset ownership/authorization before any asset-specific tool call.
- Deny-by-default policy.
- Parameterized SQL only.
- No `eval`, shell, subprocess, dynamic imports or arbitrary code execution.
- No automatic action based solely on an AI recommendation.
- Audit denied and successful scope checks.
- No secret values in browser code or logs.

## Asset verification
The starter deliberately leaves proof-of-control verification as an administrator workflow. Before public multi-user operation, implement a challenge token using DNS TXT or an HTTPS well-known file and verify it server-side. Do not mark assets verified solely because a user submitted a hostname.

## Future executor requirements
Any executor must be a separate isolated service, not the Worker:
- one-shot signed task tickets with expiry and audience
- no inbound public endpoint without strong authentication
- outbound network allowlist and DNS/IP revalidation
- no host mounts or privileged containers
- read-only filesystem except a bounded temporary directory
- CPU, memory, wall-clock and output quotas
- tool-specific argument schemas and fixed binaries
- human approval for medium/high risk
- kill switch and complete audit trail

## Incident response
Disable the affected tool or user, revoke Cloudflare Access session/policy, preserve audit records and rotate any exposed credentials.

import { createRemoteJWKSet, jwtVerify } from "jose";
import type { Env, Identity, Role } from "./types";

const roleRank: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };
let jwksCache: ReturnType<typeof createRemoteJWKSet> | undefined;

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}

export function hasRole(identity: Identity, required: Role): boolean {
  return roleRank[identity.role] >= roleRank[required];
}

export async function authenticate(request: Request, env: Env): Promise<Identity | Response> {
  const token = request.headers.get("CF-Access-JWT-Assertion")
    || request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
  if (!token) return json({ error: "authentication_required" }, 401);
  if (!env.CF_ACCESS_TEAM_DOMAIN || !env.CF_ACCESS_AUD ||
      env.CF_ACCESS_TEAM_DOMAIN.startsWith("REPLACE_") || env.CF_ACCESS_AUD.startsWith("REPLACE_")) {
    return json({ error: "access_not_configured" }, 503);
  }
  try {
    const issuer = `https://${env.CF_ACCESS_TEAM_DOMAIN}`;
    jwksCache ??= createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`));
    const { payload } = await jwtVerify(token, jwksCache, { issuer, audience: env.CF_ACCESS_AUD });
    const email = String(payload.email || "").trim().toLowerCase();
    const sub = String(payload.sub || "");
    if (!email || !sub) return json({ error: "invalid_identity" }, 401);

    let user = await env.DB.prepare("SELECT id,email,role,active FROM users WHERE email = ?")
      .bind(email).first<{id:string;email:string;role:Role;active:number}>();

    if (!user && env.BOOTSTRAP_ADMIN_EMAIL &&
        email === env.BOOTSTRAP_ADMIN_EMAIL.trim().toLowerCase()) {
      const id = crypto.randomUUID();
      await env.DB.prepare("INSERT OR IGNORE INTO users(id,email,role,active) VALUES(?,?,?,1)")
        .bind(id, email, "admin").run();
      user = await env.DB.prepare("SELECT id,email,role,active FROM users WHERE email = ?")
        .bind(email).first<{id:string;email:string;role:Role;active:number}>();
    }
    if (!user || user.active !== 1) return json({ error: "user_not_authorized" }, 403);
    return { email, sub, role: user.role, userId: user.id };
  } catch {
    return json({ error: "invalid_or_expired_access_token" }, 401);
  }
}

export async function audit(env: Env, identity: Identity, action: string,
  resourceType: string, resourceId: string | null, outcome: "allowed"|"denied"|"success"|"error",
  detail: Record<string, unknown> = {}) {
  await env.DB.prepare(`INSERT INTO audit_events
    (id,actor_user_id,actor_email,action,resource_type,resource_id,outcome,detail_json)
    VALUES(?,?,?,?,?,?,?,?)`)
    .bind(crypto.randomUUID(), identity.userId, identity.email, action, resourceType,
      resourceId, outcome, JSON.stringify(detail)).run();
}

export function deny(message = "forbidden") {
  return json({ error: message }, 403);
}

import type { Env } from "./types";
import { authenticate, hasRole, audit } from "./security";
import { normalizeHostname } from "./policy";
import { handleMcp } from "./mcp";

const json = (data: unknown, status=200) => new Response(JSON.stringify(data), {
  status, headers:{ "content-type":"application/json; charset=utf-8", "cache-control":"no-store",
    "x-content-type-options":"nosniff", "referrer-policy":"no-referrer" }
});
const uuid = () => crypto.randomUUID();

async function api(request: Request, env: Env) {
  const auth = await authenticate(request, env);
  if (auth instanceof Response) return auth;
  const identity = auth;
  const url = new URL(request.url);
  if (url.pathname === "/api/me" && request.method === "GET")
    return json({email:identity.email,role:identity.role});

  if (url.pathname === "/api/health" && request.method === "GET")
    return json({ok:true,service:"dutuna-hexstrike-ai",version:"0.1.0"});

  if (url.pathname === "/api/assets" && request.method === "GET") {
    const rows = hasRole(identity,"admin")
      ? await env.DB.prepare("SELECT id,hostname,verification_status,created_at FROM assets ORDER BY created_at DESC LIMIT 100").all()
      : await env.DB.prepare("SELECT id,hostname,verification_status,created_at FROM assets WHERE owner_user_id=? ORDER BY created_at DESC LIMIT 100").bind(identity.userId).all();
    return json({assets:rows.results});
  }

  if (url.pathname === "/api/assets" && request.method === "POST") {
    if (!hasRole(identity,"analyst")) return json({error:"insufficient_role"},403);
    const body:any = await request.json().catch(()=>null);
    const hostname = normalizeHostname(String(body?.hostname || ""));
    if (!hostname) return json({error:"invalid_hostname_https_fqdn_required"},400);
    const id=uuid();
    try {
      await env.DB.prepare("INSERT INTO assets(id,owner_user_id,hostname,scheme,verification_status) VALUES(?,?,?,'https','pending')")
        .bind(id,identity.userId,hostname).run();
    } catch { return json({error:"asset_already_registered_or_invalid"},409); }
    await audit(env,identity,"asset_register","asset",id,"success",{hostname,verification_status:"pending"});
    return json({id,hostname,verification_status:"pending",message:"Asset created as pending. Admin verification is required before tools can access it."},201);
  }

  if (url.pathname === "/api/findings" && request.method === "GET") {
    const rows = hasRole(identity,"admin")
      ? await env.DB.prepare(`SELECT f.* FROM findings f ORDER BY created_at DESC LIMIT 100`).all()
      : await env.DB.prepare(`SELECT f.* FROM findings f JOIN assets a ON a.id=f.asset_id
        WHERE a.owner_user_id=? ORDER BY f.created_at DESC LIMIT 100`).bind(identity.userId).all();
    return json({findings:rows.results});
  }

  if (url.pathname === "/api/admin/verify-asset" && request.method === "POST") {
    if (!hasRole(identity,"admin")) return json({error:"admin_required"},403);
    const body:any=await request.json().catch(()=>null);
    if (body?.decision !== "verified" && body?.decision !== "rejected") return json({error:"invalid_decision"},400);
    const result=await env.DB.prepare(`UPDATE assets SET verification_status=?,verified_at=
      CASE WHEN ?='verified' THEN strftime('%Y-%m-%dT%H:%M:%fZ','now') ELSE NULL END WHERE id=?`)
      .bind(body.decision,body.decision,String(body.asset_id||"")).run();
    await audit(env,identity,"asset_verification","asset",String(body.asset_id||""),"success",{decision:body.decision});
    return json({success:!!result.meta.changes});
  }

  if (url.pathname === "/api/audit" && request.method === "GET") {
    if (!hasRole(identity,"admin")) return json({error:"admin_required"},403);
    const rows=await env.DB.prepare("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT 200").all();
    return json({events:rows.results});
  }
  return json({error:"not_found"},404);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url=new URL(request.url);
    if (url.pathname.startsWith("/api/") || url.pathname === "/mcp") {
      if (url.pathname === "/mcp") {
        const auth=await authenticate(request,env);
        if (auth instanceof Response) return auth;
        return handleMcp(request,env,auth);
      }
      try { return await api(request,env); }
      catch { return json({error:"internal_error"},500); }
    }
    return env.ASSETS.fetch(request);
  }
};

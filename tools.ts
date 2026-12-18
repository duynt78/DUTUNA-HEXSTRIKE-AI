import type { Env, Identity } from "./types";
import { hasRole, audit } from "./security";
import { requireVerifiedAsset } from "./policy";

const tools = [
  { name: "dutuna_list_assets", description: "List only assets visible to the authenticated user.", inputSchema: { type:"object", properties:{}, additionalProperties:false } },
  { name: "dutuna_get_asset_security_headers", description: "Read security response headers from a verified HTTPS asset. Read-only; redirects are not followed.", inputSchema: { type:"object", properties:{ asset_id:{type:"string"} }, required:["asset_id"], additionalProperties:false } },
  { name: "dutuna_list_findings", description: "List recorded findings for an asset visible to the authenticated user.", inputSchema: { type:"object", properties:{ asset_id:{type:"string"} }, required:["asset_id"], additionalProperties:false } }
];

export function listTools() { return tools; }

export async function callTool(env: Env, identity: Identity, name: string, args: any) {
  if (name === "dutuna_list_assets") {
    const rows = hasRole(identity,"admin")
      ? await env.DB.prepare("SELECT id,hostname,verification_status,created_at FROM assets ORDER BY created_at DESC LIMIT 100").all()
      : await env.DB.prepare("SELECT id,hostname,verification_status,created_at FROM assets WHERE owner_user_id=? ORDER BY created_at DESC LIMIT 100").bind(identity.userId).all();
    await audit(env, identity, name, "asset", null, "success");
    return rows.results;
  }
  if (name === "dutuna_get_asset_security_headers") {
    const asset = await requireVerifiedAsset(env, identity, String(args?.asset_id || ""));
    if (!asset) throw new Error("asset_not_verified_or_out_of_scope");
    const response = await fetch(`https://${asset.hostname}/`, {
      method: "GET", redirect: "manual",
      headers: { "User-Agent": "DUTUNA-Security-Audit/0.1 (authorized read-only header check)" },
      signal: AbortSignal.timeout(8000)
    });
    if (response.status >= 300 && response.status < 400) {
      await audit(env, identity, name, "asset", asset.id, "denied", { reason:"redirect_not_followed", status:response.status });
      throw new Error("redirect_not_followed");
    }
    const names = ["strict-transport-security","content-security-policy","x-content-type-options",
      "x-frame-options","referrer-policy","permissions-policy"];
    const headers: Record<string,string|null> = {};
    for (const h of names) headers[h] = response.headers.get(h);
    await audit(env, identity, name, "asset", asset.id, "success", { status:response.status });
    return { hostname:asset.hostname, http_status:response.status, headers,
      note:"Header presence only; absence is not proof of exploitability." };
  }
  if (name === "dutuna_list_findings") {
    const asset = await requireVerifiedAsset(env, identity, String(args?.asset_id || ""));
    if (!asset) throw new Error("asset_not_verified_or_out_of_scope");
    const rows = await env.DB.prepare(`SELECT id,source,status,severity,title,description,created_at
      FROM findings WHERE asset_id=? ORDER BY created_at DESC LIMIT 100`).bind(asset.id).all();
    await audit(env, identity, name, "asset", asset.id, "success");
    return rows.results;
  }
  throw new Error("tool_not_found");
}

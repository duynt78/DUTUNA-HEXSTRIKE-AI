import type { Env, Identity, Asset } from "./types";
import { hasRole, audit } from "./security";

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function normalizeHostname(input: string): string | null {
  try {
    const value = input.trim().toLowerCase();
    if (!value || value.includes("*") || value.includes("@") || value.includes("/") ||
        value.includes("\\") || value.includes(":")) return null;
    const url = new URL(`https://${value}`);
    const host = url.hostname.toLowerCase();
    if (url.port || url.username || url.password || !HOST_RE.test(host) ||
        host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return null;
    // Literal IPv4/IPv6 and local names are intentionally not accepted in this starter.
    if (/^[0-9.]+$/.test(host) || host.includes(":")) return null;
    return host;
  } catch { return null; }
}

export async function getVerifiedAsset(env: Env, identity: Identity, assetId: string): Promise<Asset | null> {
  const asset = await env.DB.prepare(
    "SELECT id,owner_user_id,hostname,scheme,verification_status FROM assets WHERE id=?"
  ).bind(assetId).first<Asset>();
  if (!asset || asset.verification_status !== "verified") return null;
  if (!hasRole(identity, "admin") && asset.owner_user_id !== identity.userId) return null;
  return asset;
}

export async function requireVerifiedAsset(env: Env, identity: Identity, assetId: string) {
  const asset = await getVerifiedAsset(env, identity, assetId);
  if (!asset) {
    await audit(env, identity, "asset_scope_check", "asset", assetId, "denied",
      { reason: "missing_unverified_or_out_of_scope" });
    return null;
  }
  await audit(env, identity, "asset_scope_check", "asset", assetId, "allowed");
  return asset;
}

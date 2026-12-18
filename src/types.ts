export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  CF_ACCESS_TEAM_DOMAIN: string;
  CF_ACCESS_AUD: string;
  BOOTSTRAP_ADMIN_EMAIL?: string;
  TOOL_REGISTRY_PUBLIC_KEY?: string;
  TOOL_REGISTRY_KEY_ID?: string;
  AI_MODEL?: string;
  AI?: { run(model: string, input: Record<string, unknown>): Promise<unknown> };
}
export type Role = "admin" | "analyst" | "viewer";
export interface Identity { email:string; sub:string; role:Role; userId:string; tenantId:string; }
export interface Asset { id:string; owner_user_id:string; tenant_id:string; hostname:string; scheme:"https"; verification_status:"pending"|"verified"|"rejected"; verification_token?:string|null; }

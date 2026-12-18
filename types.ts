export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  CF_ACCESS_TEAM_DOMAIN: string;
  CF_ACCESS_AUD: string;
  BOOTSTRAP_ADMIN_EMAIL?: string;
}
export type Role = "admin" | "analyst" | "viewer";
export interface Identity { email: string; sub: string; role: Role; userId: string; }
export interface Asset {
  id: string; owner_user_id: string; hostname: string; scheme: "https";
  verification_status: "pending" | "verified" | "rejected";
}

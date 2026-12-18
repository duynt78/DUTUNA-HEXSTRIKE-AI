import { createRemoteJWKSet, jwtVerify } from "jose";
import type { Env, Identity, Role } from "./types";
const roleRank:Record<Role,number>={viewer:1,analyst:2,admin:3};
let jwksCache:ReturnType<typeof createRemoteJWKSet>|undefined;
function json(data:unknown,status=200){return new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});}
export function hasRole(identity:Identity,required:Role){return roleRank[identity.role]>=roleRank[required];}
export async function authenticate(request:Request,env:Env):Promise<Identity|Response>{
 const token=request.headers.get("CF-Access-JWT-Assertion")||request.headers.get("Authorization")?.replace(/^Bearer\s+/i,"");
 if(!token)return json({error:"authentication_required"},401);
 if(!env.CF_ACCESS_TEAM_DOMAIN||!env.CF_ACCESS_AUD||env.CF_ACCESS_TEAM_DOMAIN.startsWith("REPLACE_")||env.CF_ACCESS_AUD.startsWith("REPLACE_"))return json({error:"access_not_configured"},503);
 try{
  const issuer=`https://${env.CF_ACCESS_TEAM_DOMAIN}`;jwksCache??=createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`));
  const {payload}=await jwtVerify(token,jwksCache,{issuer,audience:env.CF_ACCESS_AUD});
  const email=String(payload.email||"").trim().toLowerCase(),sub=String(payload.sub||"");
  if(!email||!sub)return json({error:"invalid_identity"},401);
  await env.DB.prepare("INSERT OR IGNORE INTO tenants(id,name,slug) VALUES('default','DUTUNA Workspace','default')").run();
  let user=await env.DB.prepare("SELECT id,email,role,active FROM users WHERE email=?").bind(email).first<{id:string;email:string;role:Role;active:number}>();
  if(!user&&env.BOOTSTRAP_ADMIN_EMAIL&&email===env.BOOTSTRAP_ADMIN_EMAIL.trim().toLowerCase()){
   await env.DB.prepare("INSERT OR IGNORE INTO users(id,email,role,active) VALUES(?,?,?,1)").bind(crypto.randomUUID(),email,"admin").run();
   user=await env.DB.prepare("SELECT id,email,role,active FROM users WHERE email=?").bind(email).first<{id:string;email:string;role:Role;active:number}>();
   if(user)await env.DB.prepare("INSERT OR IGNORE INTO tenant_memberships(tenant_id,user_id,role,active) VALUES('default',?,'admin',1)").bind(user.id).run();
  }
  if(!user||user.active!==1)return json({error:"user_not_authorized"},403);
  const requestedTenant=request.headers.get("X-DUTUNA-TENANT")?.trim();
  const membership=requestedTenant
   ?await env.DB.prepare("SELECT tenant_id,role,active FROM tenant_memberships WHERE tenant_id=? AND user_id=?").bind(requestedTenant,user.id).first<{tenant_id:string;role:Role;active:number}>()
   :await env.DB.prepare("SELECT tenant_id,role,active FROM tenant_memberships WHERE user_id=? AND active=1 ORDER BY CASE WHEN tenant_id='default' THEN 0 ELSE 1 END,created_at ASC LIMIT 1").bind(user.id).first<{tenant_id:string;role:Role;active:number}>();
  if(!membership||membership.active!==1)return json({error:"tenant_access_denied"},403);
  return {email,sub,role:membership.role,userId:user.id,tenantId:membership.tenant_id};
 }catch{return json({error:"invalid_or_expired_access_token"},401);}
}
export async function audit(env:Env,identity:Identity,action:string,resourceType:string,resourceId:string|null,outcome:"allowed"|"denied"|"success"|"error",detail:Record<string,unknown>={}){
 await env.DB.prepare("INSERT INTO audit_events(id,tenant_id,actor_user_id,actor_email,action,resource_type,resource_id,outcome,detail_json) VALUES(?,?,?,?,?,?,?,?,?)")
 .bind(crypto.randomUUID(),identity.tenantId,identity.userId,identity.email,action,resourceType,resourceId,outcome,JSON.stringify(detail)).run();
}
export function deny(message="forbidden"){return json({error:message},403);}
export function jsonResponse(data:unknown,status=200){return json(data,status);}

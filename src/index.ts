import type {Env,Identity,Role} from "./types";
import {authenticate,hasRole,audit,jsonResponse} from "./security";
import {normalizeHostname,requireVerifiedAsset} from "./policy";
import {handleMcp} from "./mcp";
import {persistAnalysis} from "./ai";
import {runAgentPipeline} from "./agents";
import {listRegistry,registerSignedTool,setToolEnabled} from "./registry";

const json=(data:unknown,status=200)=>jsonResponse(data,status);
const uuid=()=>crypto.randomUUID();
async function bodyOf(request:Request){return await request.json().catch(()=>null) as Record<string,unknown>|null;}
async function api(request:Request,env:Env,identity:Identity){
 const url=new URL(request.url),path=url.pathname,method=request.method;
 if(path==="/api/me"&&method==="GET")return json({email:identity.email,role:identity.role,user_id:identity.userId,tenant_id:identity.tenantId});
 if(path==="/api/health"&&method==="GET")return json({ok:true,service:"dutuna-hexstrike-ai",version:"0.2.0"});
 if(path==="/api/tenant"&&method==="GET"){
  const tenant=await env.DB.prepare("SELECT id,name,slug,created_at FROM tenants WHERE id=?").bind(identity.tenantId).first();
  return json({tenant});
 }
 if(path==="/api/tenants"&&method==="GET"){
  const rows=await env.DB.prepare("SELECT t.id,t.name,t.slug,m.role FROM tenant_memberships m JOIN tenants t ON t.id=m.tenant_id WHERE m.user_id=? AND m.active=1 ORDER BY t.name")
   .bind(identity.userId).all();
  return json({tenants:rows.results});
 }
 if(path==="/api/capabilities"&&method==="GET")return json({ai_enabled:!!(env.AI&&env.AI_MODEL),ai_model:env.AI&&env.AI_MODEL?env.AI_MODEL:null,tool_signing_configured:!!env.TOOL_REGISTRY_PUBLIC_KEY,agents_enabled:true,active_scanning:false,command_execution:false});
 if(path==="/api/tools"&&method==="GET")return json({tools:await listRegistry(env,identity),public_key_configured:!!env.TOOL_REGISTRY_PUBLIC_KEY});
 if(path==="/api/assets"&&method==="GET"){
  const rows=hasRole(identity,"admin")
   ?await env.DB.prepare("SELECT id,hostname,verification_status,verification_token,created_at FROM assets WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100").bind(identity.tenantId).all()
   :await env.DB.prepare("SELECT id,hostname,verification_status,verification_token,created_at FROM assets WHERE tenant_id=? AND owner_user_id=? ORDER BY created_at DESC LIMIT 100").bind(identity.tenantId,identity.userId).all();
  return json({assets:rows.results});
 }
 if(path==="/api/assets"&&method==="POST"){
  if(!hasRole(identity,"analyst"))return json({error:"insufficient_role"},403);
  const body=await bodyOf(request),hostname=normalizeHostname(String(body?.hostname||""));
  if(!hostname)return json({error:"invalid_hostname_https_fqdn_required"},400);
  const id=uuid(),verificationToken=crypto.randomUUID();
  try{await env.DB.prepare("INSERT INTO assets(id,tenant_id,owner_user_id,hostname,scheme,verification_status,verification_token) VALUES(?,?,?,?, 'https','pending',?)")
    .bind(id,identity.tenantId,identity.userId,hostname,verificationToken).run();}
  catch{return json({error:"asset_already_registered_or_invalid"},409);}
  await audit(env,identity,"asset_register","asset",id,"success",{hostname,verification_status:"pending"});
  return json({id,hostname,verification_status:"pending",verification:{record_type:"TXT",record_name:"_dutuna-verify."+hostname,record_value:verificationToken}},201);
 }
 if(path==="/api/findings"&&method==="GET"){
  const rows=hasRole(identity,"admin")
   ?await env.DB.prepare("SELECT f.* FROM findings f WHERE f.tenant_id=? ORDER BY f.created_at DESC LIMIT 100").bind(identity.tenantId).all()
   :await env.DB.prepare("SELECT f.* FROM findings f JOIN assets a ON a.id=f.asset_id AND a.tenant_id=f.tenant_id WHERE f.tenant_id=? AND a.owner_user_id=? ORDER BY f.created_at DESC LIMIT 100").bind(identity.tenantId,identity.userId).all();
  return json({findings:rows.results});
 }
 if(path==="/api/admin/verify-asset"&&method==="POST"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const body=await bodyOf(request),decision=body?.decision;
  if(decision!=="verified"&&decision!=="rejected")return json({error:"invalid_decision"},400);
  const id=String(body?.asset_id||"");
  const asset=await env.DB.prepare("SELECT hostname,verification_token,verification_status FROM assets WHERE id=? AND tenant_id=?")
   .bind(id,identity.tenantId).first<{hostname:string;verification_token:string|null;verification_status:string}>();
  if(!asset||asset.verification_status!=="pending"||!asset.verification_token)return json({error:"asset_not_pending_or_challenge_missing"},404);
  if(decision==="verified"){
   const dnsUrl=new URL("https://cloudflare-dns.com/dns-query");
   dnsUrl.searchParams.set("name","_dutuna-verify."+asset.hostname);
   dnsUrl.searchParams.set("type","TXT");
   let answers:string[]=[];
   try{
    const dnsResponse=await fetch(dnsUrl,{headers:{accept:"application/dns-json"},signal:AbortSignal.timeout(5000)});
    if(dnsResponse.ok){
     const dnsBody=await dnsResponse.json() as {Answer?:Array<{data?:string}>};
     answers=(dnsBody.Answer||[]).map(a=>String(a.data||"").replaceAll('"',"").replaceAll("\\\\",""));
    }
   }catch{/* fail closed */}
   if(!answers.includes(asset.verification_token))return json({error:"dns_txt_challenge_not_found",record_name:"_dutuna-verify."+asset.hostname},409);
  }
  const result=await env.DB.prepare("UPDATE assets SET verification_status=?,verification_method=?,verified_at=CASE WHEN ?='verified' THEN strftime('%Y-%m-%dT%H:%M:%fZ','now') ELSE NULL END WHERE id=? AND tenant_id=? AND verification_status='pending'")
   .bind(decision,decision==="verified"?"dns_txt":"admin_rejected",decision,id,identity.tenantId).run();
  await audit(env,identity,"asset_verification","asset",id,result.meta.changes?"success":"denied",{decision,method:decision==="verified"?"dns_txt":"admin_rejected"});
  return json({success:!!result.meta.changes,verification_method:decision==="verified"?"dns_txt":null});
 }
 if(path==="/api/audit"&&method==="GET"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const rows=await env.DB.prepare("SELECT * FROM audit_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT 200").bind(identity.tenantId).all();
  return json({events:rows.results});
 }

 if(path==="/api/ai/analyze"&&method==="POST"){
  if(!hasRole(identity,"analyst"))return json({error:"analyst_required"},403);
  const body=await bodyOf(request),assetId=String(body?.asset_id||"");
  const asset=await requireVerifiedAsset(env,identity,assetId);if(!asset)return json({error:"asset_not_verified_or_out_of_scope"},403);
  const rows=await env.DB.prepare("SELECT id,title,description,severity,evidence_json FROM findings WHERE asset_id=? AND tenant_id=? ORDER BY created_at DESC LIMIT 100")
   .bind(assetId,identity.tenantId).all<{id:string;title:string;description:string;severity:string;evidence_json:string}>();
  const analyses=[];
  for(const f of rows.results){let evidence:Record<string,unknown>={};try{evidence=JSON.parse(f.evidence_json||"{}");}catch{}
   analyses.push(await persistAnalysis(env,identity,assetId,f.id,{title:f.title,description:f.description,severity:f.severity,evidence}));
  }
  await audit(env,identity,"ai_analysis","asset",assetId,"success",{count:analyses.length});
  return json({engine:env.AI&&env.AI_MODEL?"workers-ai-with-safe-fallback":"rules-v1",analyses});
 }
 if(path==="/api/agents/run"&&method==="POST"){
  if(!hasRole(identity,"analyst"))return json({error:"analyst_required"},403);
  const body=await bodyOf(request),assetId=String(body?.asset_id||"");
  try{return json(await runAgentPipeline(env,identity,assetId),201);}
  catch(e){return json({error:e instanceof Error?e.message:"agent_pipeline_failed"},400);}
 }
 if(path==="/api/agents/runs"&&method==="GET"){
  const rows=await env.DB.prepare("SELECT id,asset_id,status,summary,created_at,completed_at FROM agent_runs WHERE tenant_id=? ORDER BY created_at DESC LIMIT 50")
   .bind(identity.tenantId).all();return json({runs:rows.results});
 }
 if(path==="/api/reports"&&method==="GET"){
  const rows=await env.DB.prepare("SELECT id,asset_id,title,format,created_at,created_by FROM reports WHERE tenant_id=? ORDER BY created_at DESC LIMIT 50")
   .bind(identity.tenantId).all();return json({reports:rows.results});
 }
 const reportMatch=path.match(/^\/api\/reports\/([a-f0-9-]+)$/i);
 if(reportMatch&&method==="GET"){
  const report=await env.DB.prepare("SELECT id,asset_id,title,format,report_json,created_at FROM reports WHERE id=? AND tenant_id=?")
   .bind(reportMatch[1],identity.tenantId).first();
  return report?json({report}):json({error:"report_not_found"},404);
 }

 if(path==="/api/approvals"&&method==="GET"){
  const rows=await env.DB.prepare("SELECT id,requested_by,action_type,request_json,status,decided_by,expires_at,created_at,decided_at FROM governance_approvals WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100")
   .bind(identity.tenantId).all();return json({approvals:rows.results});
 }
 if(path==="/api/approvals"&&method==="POST"){
  if(!hasRole(identity,"analyst"))return json({error:"analyst_required"},403);
  const body=await bodyOf(request),actionType=String(body?.action_type||"");
  if(actionType!=="tool.enable")return json({error:"unsupported_approval_action"},400);
  const requestData=body?.request as Record<string,unknown>|undefined;
  const name=String(requestData?.tool_name||"");
  const enabled=requestData?.enabled;
  if(!/^[a-z][a-z0-9_]{2,63}$/.test(name)||typeof enabled!=="boolean")return json({error:"invalid_approval_request"},400);
  const id=uuid(),expiresAt=new Date(Date.now()+24*60*60*1000).toISOString();
  await env.DB.prepare("INSERT INTO governance_approvals(id,tenant_id,requested_by,action_type,request_json,status,expires_at) VALUES(?,?,?,'tool.enable',?,'pending',?)")
   .bind(id,identity.tenantId,identity.userId,JSON.stringify({tool_name:name,enabled}),expiresAt).run();
  await audit(env,identity,"approval_request","approval",id,"success",{action_type:actionType,tool_name:name,enabled});
  return json({id,status:"pending",expires_at:expiresAt},201);
 }
 const approvalMatch=path.match(/^\/api\/admin\/approvals\/([a-f0-9-]+)$/i);
 if(approvalMatch&&method==="POST"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const body=await bodyOf(request),decision=body?.decision;
  if(decision!=="approved"&&decision!=="rejected")return json({error:"invalid_decision"},400);
  const result=await env.DB.prepare("UPDATE governance_approvals SET status=?,decided_by=?,decided_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND tenant_id=? AND status='pending' AND requested_by<>? AND expires_at>strftime('%Y-%m-%dT%H:%M:%fZ','now')")
   .bind(decision,identity.userId,approvalMatch[1],identity.tenantId,identity.userId).run();
  await audit(env,identity,"approval_decision","approval",approvalMatch[1],result.meta.changes?"success":"denied",{decision});
  return json({success:!!result.meta.changes,reason:result.meta.changes?undefined:"approval_not_pending_expired_or_self_approval"});
 }
 if(path==="/api/admin/tools"&&method==="GET"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  return json({tools:await listRegistry(env,identity),public_key_configured:!!env.TOOL_REGISTRY_PUBLIC_KEY});
 }
 if(path==="/api/admin/tools"&&method==="POST"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const body=await bodyOf(request);
  try{const result=await registerSignedTool(env,identity,body?.manifest as never,String(body?.signature||""));return json(result,201);}
  catch(e){return json({error:e instanceof Error?e.message:"tool_registration_failed"},400);}
 }
 if(path==="/api/admin/tools/toggle"&&method==="POST"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const body=await bodyOf(request);
  try{return json(await setToolEnabled(env,identity,String(body?.name||""),body?.enabled===true,String(body?.approval_id||"")));}
  catch(e){return json({error:e instanceof Error?e.message:"tool_toggle_failed"},400);}
 }

 if(path==="/api/admin/members"&&method==="GET"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const rows=await env.DB.prepare("SELECT u.id,u.email,m.role,m.active,m.created_at FROM tenant_memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=? ORDER BY u.email")
   .bind(identity.tenantId).all();return json({members:rows.results});
 }
 if(path==="/api/admin/members"&&method==="POST"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const body=await bodyOf(request),email=String(body?.email||"").trim().toLowerCase(),role=String(body?.role||"viewer") as Role;
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!["admin","analyst","viewer"].includes(role))return json({error:"invalid_member"},400);
  await env.DB.prepare("INSERT OR IGNORE INTO users(id,email,role,active) VALUES(?,?,?,1)").bind(uuid(),email,role).run();
  const user=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first<{id:string}>();
  if(!user)return json({error:"member_create_failed"},500);
  await env.DB.prepare("INSERT INTO tenant_memberships(tenant_id,user_id,role,active) VALUES(?,?,?,1) ON CONFLICT(tenant_id,user_id) DO UPDATE SET role=excluded.role,active=1")
   .bind(identity.tenantId,user.id,role).run();
  await audit(env,identity,"member_invite","user",user.id,"success",{email,role});
  return json({email,role,status:"invited_on_next_access_login"},201);
 }
 if(path==="/api/admin/members/role"&&method==="POST"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const body=await bodyOf(request),userId=String(body?.user_id||""),role=String(body?.role||"") as Role;
  if(!["admin","analyst","viewer"].includes(role)||userId===identity.userId)return json({error:"invalid_role_change"},400);
  const result=await env.DB.prepare("UPDATE tenant_memberships SET role=? WHERE tenant_id=? AND user_id=?")
   .bind(role,identity.tenantId,userId).run();
  await audit(env,identity,"member_role_change","user",userId,result.meta.changes?"success":"denied",{role});
  return json({success:!!result.meta.changes});
 }
 if(path==="/api/admin/tenants"&&method==="POST"){
  if(identity.role!=="admin")return json({error:"admin_required"},403);
  const body=await bodyOf(request),name=String(body?.name||"").trim(),slug=String(body?.slug||"").trim().toLowerCase();
  if(name.length<2||name.length>100||!/^[a-z0-9][a-z0-9-]{1,40}$/.test(slug))return json({error:"invalid_tenant"},400);
  const id=uuid();
  try{await env.DB.prepare("INSERT INTO tenants(id,name,slug) VALUES(?,?,?)").bind(id,name,slug).run();}
  catch{return json({error:"tenant_slug_already_exists"},409);}
  await env.DB.prepare("INSERT INTO tenant_memberships(tenant_id,user_id,role,active) VALUES(?,?, 'admin',1)").bind(id,identity.userId).run();
  await audit(env,identity,"tenant_create","tenant",id,"success",{slug});
  return json({id,name,slug},201);
 }
 return json({error:"not_found"},404);
}
export default {
 async fetch(request:Request,env:Env):Promise<Response>{
  const url=new URL(request.url);
  if(url.pathname==="/api/health"&&request.method==="GET")return json({ok:true,service:"dutuna-hexstrike-ai",version:"0.2.0"});
  if(url.pathname.startsWith("/api/")||url.pathname==="/mcp"){
   try{
    const identity=await authenticate(request,env);if(identity instanceof Response)return identity;
    if(url.pathname==="/mcp")return handleMcp(request,env,identity);
    return await api(request,env,identity);
   }catch(error){
    console.error(JSON.stringify({message:"request_failed",path:url.pathname,error:error instanceof Error?error.message:"unknown_error"}));
    return json({error:"internal_error"},500);
   }
  }
  return env.ASSETS.fetch(request);
 }
};

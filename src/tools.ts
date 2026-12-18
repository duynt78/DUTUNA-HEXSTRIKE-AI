import type {Env,Identity} from "./types";
import {hasRole,audit} from "./security";
import {requireVerifiedAsset} from "./policy";
import {verifyManifest} from "./registry";

const builtins=[
 {name:"dutuna_list_assets",description:"List only assets visible to the authenticated user.",inputSchema:{type:"object",properties:{},additionalProperties:false},handler:"list_assets"},
 {name:"dutuna_get_asset_security_headers",description:"Read response security headers from a verified HTTPS asset. Read-only; redirects are not followed.",inputSchema:{type:"object",properties:{asset_id:{type:"string"}},required:["asset_id"],additionalProperties:false},handler:"get_headers"},
 {name:"dutuna_list_findings",description:"List recorded findings for a verified asset visible to the authenticated user.",inputSchema:{type:"object",properties:{asset_id:{type:"string"}},required:["asset_id"],additionalProperties:false},handler:"list_findings"}
];
export async function listTools(env:Env,identity:Identity){
 const rows=await env.DB.prepare("SELECT name,version,description,risk_level,enabled,manifest_json,signature,handler_id FROM tenant_tool_registry WHERE tenant_id=? AND enabled=1 AND risk_level='read_only'").bind(identity.tenantId).all<{name:string;version:string;description:string;risk_level:string;enabled:number;manifest_json:string;signature:string;handler_id:string}>();
 const dynamic:Array<{name:string;description:string;inputSchema:Record<string,unknown>;handler:string}>=[];
 for(const row of rows.results){
  if(!row.manifest_json||!row.signature)continue;
  try{
   const manifest=JSON.parse(row.manifest_json);
   if(await verifyManifest(env,manifest,row.signature)&&manifest.handler_id===row.handler_id&&manifest.name===row.name&&manifest.version===row.version&&manifest.description===row.description&&manifest.risk_level===row.risk_level){
    const inputSchema:Record<string,unknown>=row.handler_id==="list_assets"?{type:"object",properties:{},additionalProperties:false}:{type:"object",properties:{asset_id:{type:"string"}},required:["asset_id"],additionalProperties:false};
    dynamic.push({name:row.name,description:row.description,inputSchema,handler:row.handler_id});
   }
  }catch{/* invalid registry entries remain unavailable */}
 }
 return [...builtins,...dynamic].map(({name,description,inputSchema})=>({name,description,inputSchema}));
}
export async function callTool(env:Env,identity:Identity,name:string,args:Record<string,unknown>={}){
 let handler=builtins.find(t=>t.name===name)?.handler;
 if(!handler){
  const row=await env.DB.prepare("SELECT name,version,description,manifest_json,signature,handler_id,risk_level,enabled FROM tenant_tool_registry WHERE tenant_id=? AND name=?").bind(identity.tenantId,name)
   .first<{name:string;version:string;description:string;manifest_json:string;signature:string;handler_id:string;risk_level:string;enabled:number}>();
  if(!row||row.enabled!==1||row.risk_level!=="read_only"||!row.manifest_json||!row.signature)throw new Error("tool_not_available");
  const manifest=JSON.parse(row.manifest_json);
  if(!await verifyManifest(env,manifest,row.signature)||manifest.handler_id!==row.handler_id||manifest.name!==row.name||manifest.version!==row.version||manifest.description!==row.description||manifest.risk_level!==row.risk_level)throw new Error("tool_signature_invalid");
  handler=row.handler_id;
 }
 if(handler==="list_assets"){
  const rows=hasRole(identity,"admin")
   ?await env.DB.prepare("SELECT id,hostname,verification_status,created_at FROM assets WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100").bind(identity.tenantId).all()
   :await env.DB.prepare("SELECT id,hostname,verification_status,created_at FROM assets WHERE tenant_id=? AND owner_user_id=? ORDER BY created_at DESC LIMIT 100").bind(identity.tenantId,identity.userId).all();
  await audit(env,identity,name,"asset",null,"success");return rows.results;
 }
 if(handler==="get_headers"){
  const asset=await requireVerifiedAsset(env,identity,String(args.asset_id||""));if(!asset)throw new Error("asset_not_verified_or_out_of_scope");
  const response=await fetch(`https://${asset.hostname}/`,{method:"GET",redirect:"manual",headers:{"User-Agent":"DUTUNA-Security-Audit/1.0 (authorized read-only header check)"},signal:AbortSignal.timeout(8000)});
  if(response.status>=300&&response.status<400){await audit(env,identity,name,"asset",asset.id,"denied",{reason:"redirect_not_followed",status:response.status});throw new Error("redirect_not_followed");}
  const names=["strict-transport-security","content-security-policy","x-content-type-options","x-frame-options","referrer-policy","permissions-policy"];
  const headers:Record<string,string|null>={};for(const h of names)headers[h]=response.headers.get(h);
  await audit(env,identity,name,"asset",asset.id,"success",{status:response.status});
  return {hostname:asset.hostname,http_status:response.status,headers,note:"Header presence only; absence is not proof of exploitability."};
 }
 if(handler==="list_findings"){
  const asset=await requireVerifiedAsset(env,identity,String(args.asset_id||""));if(!asset)throw new Error("asset_not_verified_or_out_of_scope");
  const rows=await env.DB.prepare("SELECT id,source,status,severity,title,description,evidence_json,created_at FROM findings WHERE asset_id=? AND tenant_id=? ORDER BY created_at DESC LIMIT 100").bind(asset.id,identity.tenantId).all();
  await audit(env,identity,name,"asset",asset.id,"success");return rows.results;
 }
 throw new Error("tool_handler_not_allowlisted");
}

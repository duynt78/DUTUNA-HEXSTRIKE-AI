import type {Env,Identity} from "./types";
import {audit} from "./security";
export interface ToolManifest {name:string;version:string;description:string;risk_level:"read_only"|"low"|"medium"|"high";handler_id:"list_assets"|"get_headers"|"list_findings";}
const allowedHandlers=new Set(["list_assets","get_headers","list_findings"]);
function decodeBase64(value:string){const binary=atob(value);return Uint8Array.from(binary,c=>c.charCodeAt(0));}
export async function verifyManifest(env:Env,manifest:ToolManifest,signature:string){
 if(!manifest||typeof manifest!=="object"||!env.TOOL_REGISTRY_PUBLIC_KEY||!signature||!allowedHandlers.has(manifest.handler_id))return false;
 try{
  const key=await crypto.subtle.importKey("raw",decodeBase64(env.TOOL_REGISTRY_PUBLIC_KEY),{name:"Ed25519"},false,["verify"]);
  return await crypto.subtle.verify({name:"Ed25519"},key,decodeBase64(signature),new TextEncoder().encode(JSON.stringify(manifest)));
 }catch{return false;}
}
export async function registerSignedTool(env:Env,identity:Identity,manifest:ToolManifest,signature:string){
 if(!manifest||typeof manifest!=="object"||typeof manifest.name!=="string"||typeof manifest.version!=="string"||
 typeof manifest.description!=="string"||!/^dutuna_ext_[a-z0-9_]{1,48}$/.test(manifest.name.trim())||
 !manifest.version||manifest.description.length>500||!["read_only","low","medium","high"].includes(manifest.risk_level)||
 !allowedHandlers.has(manifest.handler_id))throw new Error("invalid_tool_manifest");
 if(!await verifyManifest(env,manifest,signature))throw new Error("invalid_tool_signature");
 const name=manifest.name.trim();
 await env.DB.prepare(`INSERT INTO tenant_tool_registry(tenant_id,name,version,description,risk_level,enabled,requires_approval,manifest_json,signature,key_id,handler_id,updated_at)
 VALUES(?,?,?,?,?,0,1,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
 ON CONFLICT(tenant_id,name) DO UPDATE SET version=excluded.version,description=excluded.description,risk_level=excluded.risk_level,
 enabled=0,requires_approval=1,manifest_json=excluded.manifest_json,signature=excluded.signature,key_id=excluded.key_id,
 handler_id=excluded.handler_id,updated_at=excluded.updated_at`)
 .bind(identity.tenantId,name,manifest.version,manifest.description,manifest.risk_level,JSON.stringify(manifest),signature,env.TOOL_REGISTRY_KEY_ID||"primary",manifest.handler_id).run();
 await audit(env,identity,"tenant_tool_registry_register","tool",name,"success",{risk_level:manifest.risk_level,enabled:false});
 return {name,enabled:false,requires_approval:true};
}
export async function listRegistry(env:Env,identity:Identity){
 const rows=await env.DB.prepare("SELECT name,version,description,risk_level,enabled,requires_approval,key_id,handler_id,updated_at FROM tenant_tool_registry WHERE tenant_id=? ORDER BY name").bind(identity.tenantId).all();
 return rows.results;
}
export async function setToolEnabled(env:Env,identity:Identity,name:string,enabled:boolean,approvalId:string){
 const approval=await env.DB.prepare("SELECT id,status,action_type,request_json,expires_at FROM governance_approvals WHERE id=? AND tenant_id=?")
 .bind(approvalId,identity.tenantId).first<{id:string;status:string;action_type:string;request_json:string;expires_at:string}>();
 if(!approval||approval.status!=="approved"||approval.action_type!=="tool.enable"||new Date(approval.expires_at).getTime()<=Date.now())throw new Error("valid_approved_tool_enable_request_required");
 const request=JSON.parse(approval.request_json);
 if(request.tool_name!==name||request.enabled!==enabled)throw new Error("approval_scope_mismatch");
 const tool=await env.DB.prepare("SELECT name,manifest_json,signature,handler_id FROM tenant_tool_registry WHERE tenant_id=? AND name=?").bind(identity.tenantId,name).first<{name:string;manifest_json:string;signature:string;handler_id:string}>();
 if(!tool||!tool.manifest_json||!tool.signature)throw new Error("signed_tool_not_found");
 const manifest=JSON.parse(tool.manifest_json) as ToolManifest;
 if(!await verifyManifest(env,manifest,tool.signature)||manifest.handler_id!==tool.handler_id||manifest.name!==tool.name)throw new Error("tool_signature_invalid");
 const result=await env.DB.batch([
  env.DB.prepare("UPDATE tenant_tool_registry SET enabled=?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE tenant_id=? AND name=? AND EXISTS (SELECT 1 FROM governance_approvals WHERE id=? AND tenant_id=? AND status='approved' AND expires_at>strftime('%Y-%m-%dT%H:%M:%fZ','now'))").bind(enabled?1:0,identity.tenantId,name,approvalId,identity.tenantId),
  env.DB.prepare("UPDATE governance_approvals SET status='consumed',decided_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND tenant_id=? AND status='approved'").bind(approvalId,identity.tenantId)
 ]);
 if(!result[0].meta.changes||!result[1].meta.changes)throw new Error("approval_already_consumed_or_expired");
 await audit(env,identity,"tenant_tool_registry_toggle","tool",name,"success",{enabled,approval_id:approvalId});
 return {enabled:!!enabled,changes:result[0].meta.changes};
}

import type {Env,Identity} from "./types";
import {requireVerifiedAsset} from "./policy";
import {persistAnalysis} from "./ai";
import {audit} from "./security";
export async function runAgentPipeline(env:Env,identity:Identity,assetId:string){
 const asset=await requireVerifiedAsset(env,identity,assetId);if(!asset)throw new Error("asset_not_verified_or_out_of_scope");
 const runId=crypto.randomUUID();
 await env.DB.prepare("INSERT INTO agent_runs(id,tenant_id,asset_id,status,initiated_by) VALUES(?,?,?,'running',?)")
 .bind(runId,identity.tenantId,assetId,identity.userId).run();
 const step=async(name:string,output:unknown,status:"completed"|"failed"|"skipped"="completed")=>env.DB.prepare("INSERT INTO agent_steps(id,run_id,tenant_id,agent_name,status,output_json) VALUES(?,?,?,?,?,?)")
 .bind(crypto.randomUUID(),runId,identity.tenantId,name,status,JSON.stringify(output)).run();
 try{
  await step("scope-agent",{asset_id:assetId,hostname:asset.hostname,scope:"verified_https_asset"});
  // One explicitly requested, read-only HTTPS GET. No crawling, redirects, ports or payloads.
  try{
   const response=await fetch(`https://${asset.hostname}/`,{method:"GET",redirect:"manual",headers:{"User-Agent":"DUTUNA-Authorized-Header-Audit/1.0"},signal:AbortSignal.timeout(7000)});
   if(response.status>=300&&response.status<400){
    await step("header-audit-agent",{status:"skipped",reason:"redirect_not_followed",http_status:response.status},"skipped");
   }else{
    const checks=[["content-security-policy","Content-Security-Policy","medium"],["strict-transport-security","Strict-Transport-Security","low"],["x-content-type-options","X-Content-Type-Options","low"],["x-frame-options","X-Frame-Options","low"],["referrer-policy","Referrer-Policy","low"],["permissions-policy","Permissions-Policy","info"]] as const;
    const missing=[];
    for(const [header,label,severity] of checks){
     if(!response.headers.get(header)){
      missing.push(label);
      const title=`Missing security header: ${label}`;
      const exists=await env.DB.prepare("SELECT id FROM findings WHERE tenant_id=? AND asset_id=? AND source='header-audit' AND title=? LIMIT 1").bind(identity.tenantId,assetId,title).first<{id:string}>();
      if(!exists)await env.DB.prepare("INSERT INTO findings(id,tenant_id,asset_id,source,status,severity,title,description,evidence_json) VALUES(?,?,?,'header-audit','verified',?,?,?,?)")
       .bind(crypto.randomUUID(),identity.tenantId,assetId,severity,title,`The HTTPS response did not include ${label}. Header absence alone does not prove exploitability.`,JSON.stringify({url:`https://${asset.hostname}/`,method:"GET",http_status:response.status,header,observed:false})).run();
     }
    }
    await step("header-audit-agent",{status:"completed",method:"single_https_get",http_status:response.status,missing_headers:missing,redirects_followed:0});
   }
  }catch(error){await step("header-audit-agent",{status:"failed",reason:error instanceof Error?error.message:"network_error"},"failed");}
  const findings=await env.DB.prepare("SELECT id,title,description,severity,evidence_json FROM findings WHERE asset_id=? AND tenant_id=? ORDER BY created_at DESC LIMIT 100")
   .bind(assetId,identity.tenantId).all<{id:string;title:string;description:string;severity:string;evidence_json:string}>();
  const analyses=[];
  for(const finding of findings.results){
   let evidence:Record<string,unknown>={};try{evidence=JSON.parse(finding.evidence_json||"{}");}catch{}
   analyses.push(await persistAnalysis(env,identity,assetId,finding.id,{title:finding.title,description:finding.description,severity:finding.severity,evidence}));
  }
  await step("triage-agent",{analyzed:analyses.length,engine:env.AI&&env.AI_MODEL?"workers-ai-or-fallback":"rules-v1"});
  const counts=analyses.reduce((acc,item)=>{acc[item.severity]=(acc[item.severity]||0)+1;return acc;},{} as Record<string,number>);
  await step("governance-agent",{severity_counts:counts,human_review_required:true,actions_executed:0});
  const report={asset:{id:asset.id,hostname:asset.hostname},generated_at:new Date().toISOString(),summary:{findings:findings.results.length,analyses:analyses.length,severity_counts:counts},analyses,limitations:["Only stored evidence was analyzed.","No active scan, exploit, command or remediation was executed.","Human validation is required before remediation."]};
  const reportId=crypto.randomUUID();
  await env.DB.prepare("INSERT INTO reports(id,tenant_id,asset_id,title,format,report_json,created_by) VALUES(?,?,?,'Security assessment report','json',?,?)")
   .bind(reportId,identity.tenantId,assetId,JSON.stringify(report),identity.userId).run();
  await step("report-agent",{report_id:reportId,format:"json"});
  await env.DB.prepare("UPDATE agent_runs SET status='completed',summary=?,completed_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?")
   .bind(`Analyzed ${analyses.length} stored findings; generated report ${reportId}`,runId).run();
  await audit(env,identity,"agent_pipeline_run","asset",assetId,"success",{run_id:runId,report_id:reportId});
  return {run_id:runId,report_id:reportId,status:"completed",analyses,report};
 }catch(error){
  await env.DB.prepare("UPDATE agent_runs SET status='failed',summary=?,completed_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?")
   .bind(error instanceof Error?error.message:"agent_pipeline_failed",runId).run();
  await audit(env,identity,"agent_pipeline_run","asset",assetId,"error",{run_id:runId});
  throw error;
 }
}

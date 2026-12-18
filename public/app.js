const $ = (selector) => document.querySelector(selector);
let currentUser = null;
let cachedAssets = [];
let selectedTenant = localStorage.getItem("dutunaTenant") || "";

const escapeHtml = (value) => String(value ?? "").replace(/[&<>"']/g, (c) =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c]);

const toast = (message) => {
  const node=$("#toast"); node.textContent=message; node.classList.add("show");
  window.setTimeout(()=>node.classList.remove("show"),2800);
};
async function api(path,options={}){
 const response=await fetch(path,{...options,headers:{"content-type":"application/json",...(selectedTenant?{"X-DUTUNA-TENANT":selectedTenant}:{}),...(options.headers||{})},credentials:"same-origin"});
 let data={};try{data=await response.json();}catch{}
 if(!response.ok&&response.status===403&&data.error==="tenant_access_denied"&&selectedTenant){selectedTenant="";localStorage.removeItem("dutunaTenant");return api(path,options);}\n if(!response.ok)throw new Error(data.error||`HTTP ${response.status}`);
 return data;
}
function showTab(name){
 document.querySelectorAll(".tab").forEach(b=>b.classList.toggle("active",b.dataset.tab===name));
 document.querySelectorAll(".panel").forEach(p=>p.classList.toggle("active",p.id===name));
}
document.querySelectorAll(".tab").forEach(b=>b.addEventListener("click",()=>showTab(b.dataset.tab)));

function renderAssets(assets){
 $("#assetList").innerHTML=assets.length?assets.map(a=>{
  const verify=currentUser?.role==="admin"&&a.verification_status==="pending"
   ?`<div class="item-actions"><button class="btn small" data-asset-id="${escapeHtml(a.id)}" data-decision="verified">Kiểm tra TXT & xác minh</button><button class="btn secondary small" data-asset-id="${escapeHtml(a.id)}" data-decision="rejected">Từ chối</button></div>`:"";
  const run=["admin","analyst"].includes(currentUser?.role)&&a.verification_status==="verified"
   ?`<button class="btn secondary small" data-run-asset="${escapeHtml(a.id)}">Phân tích</button>`:"";
  return `<div class="item"><div class="item-main"><b>${escapeHtml(a.hostname)}</b><small>${escapeHtml(a.id)}</small>${a.verification_status==="pending"&&a.verification_token?`<small>DNS TXT: _dutuna-verify.${escapeHtml(a.hostname)} = ${escapeHtml(a.verification_token)}</small>`:""}</div><span class="status ${escapeHtml(a.verification_status)}">${escapeHtml(a.verification_status)}</span><div class="item-actions">${verify}${run}</div></div>`;
 }).join(""):'<div class="empty">Chưa có tài sản.</div>';
 $("#agentAsset").innerHTML='<option value="">Chọn tài sản đã xác minh</option>'+assets.filter(a=>a.verification_status==="verified").map(a=>`<option value="${escapeHtml(a.id)}">${escapeHtml(a.hostname)}</option>`).join("");
}
async function loadReports(){
 try{const data=await api("/api/reports");
 $("#reportList").innerHTML=data.reports.length?data.reports.map(r=>`<div class="item"><div class="item-main"><b>${escapeHtml(r.title)}</b><small>${escapeHtml(r.asset_id||"Tổng hợp")} · ${new Date(r.created_at).toLocaleString("vi-VN")}</small></div><button class="btn secondary small" data-report-id="${escapeHtml(r.id)}">Mở báo cáo</button></div>`).join(""):'<div class="empty">Chưa có báo cáo.</div>';
 }catch(e){$("#reportList").innerHTML=`<div class="empty">${escapeHtml(e.message)}</div>`;}
}
async function loadRuns(){
 try{const data=await api("/api/agents/runs");$("#agentRuns").innerHTML=data.runs.length?data.runs.map(r=>`<div class="item"><div class="item-main"><b>${escapeHtml(r.status)} · ${escapeHtml(r.id.slice(0,8))}</b><small>${escapeHtml(r.summary||r.asset_id)} · ${new Date(r.created_at).toLocaleString("vi-VN")}</small></div></div>`).join(""):'<div class="empty">Chưa có lần chạy Agent.</div>';}catch(e){$("#agentRuns").innerHTML=`<div class="empty">${escapeHtml(e.message)}</div>`;}
}
async function loadApprovals(){
 try{const data=await api("/api/approvals");$("#approvalList").innerHTML=data.approvals.length?data.approvals.map(a=>{
  let req={};try{req=JSON.parse(a.request_json||"{}");}catch{}
  const actions=currentUser?.role==="admin"&&a.status==="pending"?`<div class="item-actions"><button class="btn small" data-approval-id="${escapeHtml(a.id)}" data-decision="approved" data-tool="${escapeHtml(req.tool_name||"")}" data-enabled="${String(req.enabled===true)}">Phê duyệt</button><button class="btn secondary small" data-approval-id="${escapeHtml(a.id)}" data-decision="rejected">Từ chối</button></div>`:"";
  return `<div class="item"><div class="item-main"><b>${escapeHtml(a.action_type)} · ${escapeHtml(a.status)}</b><small>${escapeHtml(req.tool_name||"")} · Hết hạn: ${new Date(a.expires_at).toLocaleString("vi-VN")}</small></div>${actions}</div>`;
 }).join(""):'<div class="empty">Không có yêu cầu phê duyệt.</div>';}catch(e){$("#approvalList").innerHTML=`<div class="empty">${escapeHtml(e.message)}</div>`;}
}
async function loadMembers(){
 if(currentUser?.role!=="admin"){ $("#memberForm").hidden=true; $("#tenantForm").hidden=true; $("#memberList").innerHTML='<div class="empty">Chỉ Admin mới xem được danh sách thành viên.</div>';return;}
 try{$("#memberForm").hidden=false;$("#tenantForm").hidden=false;const data=await api("/api/admin/members");$("#memberList").innerHTML=data.members.map(m=>`<div class="item"><div class="item-main"><b>${escapeHtml(m.email)}</b><small>${escapeHtml(m.role)} · ${m.active?"Active":"Inactive"}</small></div></div>`).join("")||'<div class="empty">Chưa có thành viên.</div>';}catch(e){$("#memberList").innerHTML=`<div class="empty">${escapeHtml(e.message)}</div>`;}
}
async function loadTools(){
 try{const data=await api("/api/tools");$("#toolList").innerHTML=data.tools.length?data.tools.map(t=>{
  const action=currentUser?.role!=="viewer"?`<button class="btn secondary small" data-request-tool="${escapeHtml(t.name)}" data-enabled="${String(!t.enabled)}">${t.enabled?"Yêu cầu tắt":"Yêu cầu bật"}</button>`:"";
  return `<div class="item"><div class="item-main"><b>${escapeHtml(t.name)}</b><small>${escapeHtml(t.risk_level)} · v${escapeHtml(t.version)} · ${t.enabled?"Enabled":"Disabled"}</small></div>${action}</div>`;
 }).join(""):'<div class="empty">Chưa đăng ký công cụ có chữ ký.</div>'; }catch(e){$("#toolList").innerHTML=`<div class="empty">${escapeHtml(e.message)}</div>`;}
}
async function load(){
 try{
  const [me,assets,findings,caps,tenantData]=await Promise.all([api("/api/me"),api("/api/assets"),api("/api/findings"),api("/api/capabilities"),api("/api/tenants")]);
  currentUser=me;cachedAssets=assets.assets;\n  if(!selectedTenant){selectedTenant=me.tenant_id;localStorage.setItem("dutunaTenant",selectedTenant);}\n  $("#tenantSelect").innerHTML=tenantData.tenants.map(t=>`<option value="${escapeHtml(t.id)}">${escapeHtml(t.name)} · ${escapeHtml(t.role)}</option>`).join("");\n  $("#tenantSelect").value=me.tenant_id;
  $("#connection").textContent="● Đã xác thực";$("#connection").style.color="var(--green)";
  $("#identity").textContent=`${me.email} · ${me.role} · Workspace: ${me.tenant_id}`;
  $("#assetCount").textContent=assets.assets.length;$("#findingCount").textContent=findings.findings.length;
  $("#findingList").innerHTML=findings.findings.length?findings.findings.map(f=>`<div class="item"><div class="item-main"><b>${escapeHtml(f.title)}</b><small>${escapeHtml(f.source)} · ${escapeHtml(f.status)}</small></div><span class="status">${escapeHtml(f.severity)}</span></div>`).join(""):'<div class="empty">Chưa có phát hiện được ghi nhận.</div>';
  renderAssets(assets.assets);
  $("#aiMode").textContent=caps.ai_enabled?`Workers AI: ${caps.ai_model}. Kết quả chỉ là khuyến nghị, cần người kiểm tra.`:"AI model chưa được cấu hình. Hệ thống hiện dùng rules-v1 để phân loại bằng chứng; chưa phát sinh phí AI.";
  await Promise.all([loadReports(),loadRuns(),loadApprovals(),loadMembers(),loadTools()]);
 }catch(e){$("#connection").textContent="Chưa xác thực";$("#identity").textContent=e.message;$("#assetList").innerHTML='<div class="empty">Cần đăng nhập qua Cloudflare Access để sử dụng.</div>';}
}
$("#assetForm").addEventListener("submit",async e=>{e.preventDefault();try{const result=await api("/api/assets",{method:"POST",body:JSON.stringify({hostname:$("#hostname").value.trim()})});$("#hostname").value="";toast(`Đã thêm ${result.hostname}; chờ Admin xác minh.`);await load();}catch(err){toast(err.message);}});
$("#assetList").addEventListener("click",async e=>{
 const verify=e.target.closest("button[data-asset-id][data-decision]");
 if(verify){const decision=verify.dataset.decision;if(!confirm(decision==="verified"?"Xác minh tài sản này?":"Từ chối tài sản này?"))return;verify.disabled=true;try{const r=await api("/api/admin/verify-asset",{method:"POST",body:JSON.stringify({asset_id:verify.dataset.assetId,decision})});if(!r.success)throw new Error("asset_not_updated");toast(decision==="verified"?"Đã xác minh quyền sở hữu qua DNS TXT.":"Đã từ chối tài sản.");await load();}catch(err){toast(err.message);verify.disabled=false;}return;}
 const run=e.target.closest("button[data-run-asset]");if(run){$("#agentAsset").value=run.dataset.runAsset;showTab("agents");await runPipeline();}
});
async function runPipeline(){
 const assetId=$("#agentAsset").value;if(!assetId){toast("Chọn một tài sản đã xác minh.");return;}
 $("#runAgents").disabled=true;$("#runAgents").textContent="Đang phân tích…";
 try{const r=await api("/api/agents/run",{method:"POST",body:JSON.stringify({asset_id:assetId})});toast(`Hoàn tất. Đã tạo báo cáo ${r.report_id.slice(0,8)}`);await Promise.all([loadRuns(),loadReports()]);showTab("reports");}catch(e){toast(e.message);}finally{$("#runAgents").disabled=false;$("#runAgents").textContent="Chạy quy trình phân tích";}
}
$("#runAgents").addEventListener("click",runPipeline);
$("#reportList").addEventListener("click",async e=>{const b=e.target.closest("button[data-report-id]");if(!b)return;try{const r=await api(`/api/reports/${encodeURIComponent(b.dataset.reportId)}`);$("#reportDetail").hidden=false;$("#reportDetail").textContent=JSON.stringify(JSON.parse(r.report.report_json),null,2);}catch(err){toast(err.message);}});
$("#approvalList").addEventListener("click",async e=>{
 const b=e.target.closest("button[data-approval-id][data-decision]");if(!b)return;
 if(!confirm(b.dataset.decision==="approved"?"Phê duyệt yêu cầu này?":"Từ chối yêu cầu này?"))return;
 b.disabled=true;try{
  const r=await api(`/api/admin/approvals/${encodeURIComponent(b.dataset.approvalId)}`,{method:"POST",body:JSON.stringify({decision:b.dataset.decision})});
  if(!r.success)throw new Error(r.reason||"approval_failed");
  if(b.dataset.decision==="approved"&&b.dataset.tool){
   const toggle=await api("/api/admin/tools/toggle",{method:"POST",body:JSON.stringify({name:b.dataset.tool,enabled:b.dataset.enabled==="true",approval_id:b.dataset.approvalId})});
   toast(`Đã phê duyệt và cập nhật công cụ: ${toggle.enabled?"bật":"tắt"}.`);
  }else toast("Đã ghi nhận quyết định.");
  await Promise.all([loadApprovals(),loadTools()]);
 }catch(err){toast(err.message);b.disabled=false;}
});
$("#toolList").addEventListener("click",async e=>{
 const b=e.target.closest("button[data-request-tool]");if(!b)return;
 try{const enabled=b.dataset.enabled==="true";const r=await api("/api/approvals",{method:"POST",body:JSON.stringify({action_type:"tool.enable",request:{tool_name:b.dataset.requestTool,enabled}})});toast(`Đã gửi yêu cầu phê duyệt ${r.id.slice(0,8)}`);await loadApprovals();}catch(err){toast(err.message);}
});
 $("#tenantSelect").addEventListener("change",e=>{selectedTenant=e.target.value;localStorage.setItem("dutunaTenant",selectedTenant);load();});\n$("#tenantForm").addEventListener("submit",async e=>{e.preventDefault();try{const r=await api("/api/admin/tenants",{method:"POST",body:JSON.stringify({name:$("#tenantName").value.trim(),slug:$("#tenantSlug").value.trim()})});selectedTenant=r.id;localStorage.setItem("dutunaTenant",selectedTenant);toast("Đã tạo workspace.");await load();}catch(err){toast(err.message);}});\n$("#memberForm").addEventListener("submit",async e=>{e.preventDefault();try{const r=await api("/api/admin/members",{method:"POST",body:JSON.stringify({email:$("#memberEmail").value.trim(),role:$("#memberRole").value})});toast(`Đã mời ${r.email} vào workspace.`);$("#memberEmail").value="";await loadMembers();}catch(err){toast(err.message);}});
$("#refresh").addEventListener("click",load);
$("#refreshReports").addEventListener("click",loadReports);
$("#refreshApprovals").addEventListener("click",loadApprovals);
$("#refreshMembers").addEventListener("click",loadMembers);
load();

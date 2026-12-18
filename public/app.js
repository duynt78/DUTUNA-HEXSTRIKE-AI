const $ = (selector) => document.querySelector(selector);

const toast = (message) => {
  const node = $("#toast");
  node.textContent = message;
  node.classList.add("show");
  window.setTimeout(() => node.classList.remove("show"), 2600);
};

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "content-type": "application/json", ...(options.headers || {}) },
    credentials: "same-origin"
  });
  let data = {};
  try { data = await response.json(); } catch {}
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[character]);
}

function showTab(name) {
  document.querySelectorAll(".tab").forEach((button) =>
    button.classList.toggle("active", button.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((panel) =>
    panel.classList.toggle("active", panel.id === name));
}

document.querySelectorAll(".tab").forEach((button) =>
  button.addEventListener("click", () => showTab(button.dataset.tab)));

async function load() {
  try {
    const [me, assets, findings] = await Promise.all([
      api("/api/me"), api("/api/assets"), api("/api/findings")
    ]);
    $("#connection").textContent = "● Đã xác thực";
    $("#connection").style.color = "var(--green)";
    $("#identity").textContent = `${me.email} · Vai trò: ${me.role}`;
    $("#assetCount").textContent = assets.assets.length;
    $("#findingCount").textContent = findings.findings.length;

    $("#assetList").innerHTML = assets.assets.length
      ? assets.assets.map((asset) => {
          const verifyActions = me.role === "admin" && asset.verification_status === "pending"
            ? `<div class="item-actions">
                <button class="btn small" data-asset-id="${escapeHtml(asset.id)}" data-decision="verified">Xác minh</button>
                <button class="btn secondary small" data-asset-id="${escapeHtml(asset.id)}" data-decision="rejected">Từ chối</button>
              </div>`
            : "";
          return `<div class="item">
            <div class="item-main"><b>${escapeHtml(asset.hostname)}</b><small>${escapeHtml(asset.id)}</small></div>
            <span class="status ${escapeHtml(asset.verification_status)}">${escapeHtml(asset.verification_status)}</span>
            ${verifyActions}
          </div>`;
        }).join("")
      : '<div class="empty">Chưa có tài sản. Thêm tên miền bạn sở hữu để bắt đầu.</div>';

    $("#findingList").innerHTML = findings.findings.length
      ? findings.findings.map((finding) => `<div class="item">
          <div class="item-main"><b>${escapeHtml(finding.title)}</b>
          <small>${escapeHtml(finding.source)} · ${escapeHtml(finding.status)}</small></div>
          <span class="status">${escapeHtml(finding.severity)}</span>
        </div>`).join("")
      : '<div class="empty">Chưa có phát hiện được ghi nhận.</div>';
  } catch (error) {
    $("#connection").textContent = "Chưa xác thực";
    $("#identity").textContent = error.message;
    $("#assetList").innerHTML = '<div class="empty">Cần đăng nhập qua Cloudflare Access để sử dụng.</div>';
  }
}

$("#assetForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const hostname = $("#hostname").value.trim();
    const result = await api("/api/assets", {
      method: "POST", body: JSON.stringify({ hostname })
    });
    toast(`Đã thêm ${result.hostname}; đang chờ xác minh`);
    $("#hostname").value = "";
    await load();
  } catch (error) { toast(error.message); }
});

$("#assetList").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-asset-id][data-decision]");
  if (!button) return;
  const decision = button.dataset.decision;
  const assetId = button.dataset.assetId;
  const label = decision === "verified" ? "xác minh" : "từ chối";
  if (!window.confirm(`Bạn chắc chắn muốn ${label} tài sản này?`)) return;
  button.disabled = true;
  try {
    const result = await api("/api/admin/verify-asset", {
      method: "POST", body: JSON.stringify({ asset_id: assetId, decision })
    });
    if (!result.success) throw new Error("asset_not_updated");
    toast(decision === "verified" ? "Đã xác minh tài sản" : "Đã từ chối tài sản");
    await load();
  } catch (error) {
    toast(error.message);
    button.disabled = false;
  }
});

$("#refresh").addEventListener("click", load);
load();

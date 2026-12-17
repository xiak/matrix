"use strict";
const el = (id) => document.getElementById(id);
const names = { success: "成功", failure: "失败", denied: "拒绝" };
const errors = {
  invalid: "请检查空间、来源、筛选条件和导出范围。",
  denied: "访问被拒绝。请核对会话、权限、申请状态和有效期。",
  conflict: "状态已变化，请重新确认。",
  integrity_failure: "核验发现异常，已停止展示和导出。",
  index_pending: "检索或签名核验尚未完成，请稍后重试。"
};
let cursor = "";
let current;
let revision = 0;
function notify(id, value, error = false) {
  el(id).textContent = value;
  el(id).dataset.error = String(error);
}
function reset() {
  revision++;
  cursor = "";
  current = null;
  el("results").hidden = true;
  el("rows").replaceChildren();
  el("request").disabled = true;
  el("approve").disabled = true;
  el("detail").textContent = "";
  notify("notice", "");
  notify("message", "");
}
async function api(path, body) {
  const space = el("space").value.trim();
  const token = el("token").value.trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(space) || !token) throw new Error("请先填写企业空间和访问令牌。");
  const response = await fetch("/v1/workspaces/" + encodeURIComponent(space) + path, {
    method: body ? "POST" : "GET", redirect: "error", credentials: "omit", cache: "no-store",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined
  });
  const result = await response.json();
  if (!response.ok) throw new Error(errors[result.error] || "服务暂时不可用，请稍后重试。");
  return result;
}
function run(fn) {
  return async (event) => {
    event.preventDefault();
    const version = ++revision;
    const apply = (commit) => { if (version === revision) commit(); };
    try {
      await fn(apply);
    } catch (error) {
      if (version !== revision) return;
      reset();
      notify(el("export").open ? "message" : "notice", error instanceof TypeError ? "连接失败，请重新查询。" : error.message, true);
    }
  };
}
function filter() {
  const result = {};
  for (const key of ["source", "action", "actorRef", "targetRef", "outcome", "from", "before"]) {
    const value = el(key).value.trim();
    if (value) result[key] = ["from", "before"].includes(key) ? new Date(value).toISOString() : value;
  }
  return result;
}
function show(page, scope) {
  current = scope;
  cursor = page.next || "";
  el("next").disabled = !cursor;
  el("rows").replaceChildren();
  for (const { receipt, event } of page.rows) {
    const row = document.createElement("tr");
    for (const item of [receipt.sequence, new Date(event.occurredAt).toLocaleString("zh-CN"), event.eventId, event.actorRef, event.action, event.targetRef, names[event.outcome]]) {
      const cell = document.createElement("td");
      cell.textContent = item;
      row.append(cell);
    }
    el("rows").append(row);
  }
  el("through").textContent = page.through;
  el("visible").textContent = page.visibleThrough;
  el("verified").textContent = page.verifiedThrough;
  el("total").textContent = page.matched;
  el("counts").textContent = Object.entries(names).map(([key, label]) => label + " " + (page.outcomes[key] || 0)).join(" · ");
  el("results").hidden = false;
  const complete = page.through === page.visibleThrough && page.through === page.verifiedThrough;
  el("request").disabled = !complete || !page.matched;
  notify("notice", complete ? (page.matched ? "当前范围的记录已核验。" : "当前范围没有匹配记录。") : "检索或签名进度落后。统计仅覆盖可查范围，暂不能导出。", !complete);
}
function search(next) {
  return run(async (apply) => {
    const scope = filter();
    const page = await api("/search", { filter: scope, limit: 20, cursor: next ? cursor : "" });
    apply(() => show(page, scope));
  });
}
function order() {
  const id = el("order").value.trim();
  if (!/^[a-f0-9]{48}$/.test(id)) throw new Error("请输入有效的申请编号。");
  return "/exports/" + id;
}
el("search").onsubmit = search(false);
el("search").oninput = reset;
el("next").onclick = search(true);
el("clear").onclick = () => {
  el("search").reset();
  el("order").value = "";
  reset();
  notify("notice", "本页会话已清除。");
};
el("openExport").onclick = () => el("export").showModal();
el("order").oninput = () => {
  revision++;
  el("approve").disabled = true;
  el("detail").textContent = "";
  notify("message", "");
};
el("request").onclick = run(async (apply) => {
  const result = await api("/exports", current);
  apply(() => {
    el("order").value = result.id;
    el("approve").disabled = true;
    el("detail").textContent = "";
    el("export").showModal();
    notify("message", "已申请 " + result.count + " 条，截止序号 " + result.through + "。请在 " + new Date(result.expiresAt).toLocaleTimeString("zh-CN") + " 前完成审批和下载。");
  });
});
el("preview").onclick = run(async (apply) => {
  const result = await api(order());
  apply(() => {
    const q = result.request;
    el("detail").textContent = "申请人 " + q.requestedBy.subject + "，共 " + q.count + " 条，截止序号 " + q.through + "。筛选范围 " + JSON.stringify(q.filter);
    el("approve").disabled = Boolean(result.approvedBy);
    notify("message", result.approvedBy ? "已批准。" : "请核对申请人和导出范围。");
  });
});
el("approve").onclick = run(async (apply) => {
  await api(order() + "/approve", { confirm: true });
  apply(() => {
    el("approve").disabled = true;
    notify("message", "已批准，请由申请人下载。");
  });
});
el("download").onclick = run(async (apply) => {
  const data = await api(order() + "/download", {});
  apply(() => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(data)], { type: "application/json" }));
    link.download = "audit-" + data.manifest.order.request.id + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    notify("message", "已生成签名证据文件，申请编号已使用。");
  });
});
window.addEventListener("pagehide", () => el("clear").click());

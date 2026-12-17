"use strict";
const el = id => document.getElementById(id);
const forms = [...document.forms];
const tabs = document.querySelectorAll("[data-tab]");
const states = { active: "使用中", suspended: "已暂停", retained: "保留中", purged: "已清除" };
let token = "";
let view = "login";

function report(text, failed = false) {
  el("message").dataset.failed = String(failed);
  el("message").textContent = text;
}

async function send(path, payload, key, method = "POST") {
  const headers = {};
  if (key) headers.Authorization = "Bearer " + key;
  if (payload) headers["Content-Type"] = "application/json";
  const response = await fetch("/v1/" + path, {
    method, headers, body: payload ? JSON.stringify(payload) : undefined,
    credentials: "omit", redirect: "error"
  });
  if (!response.ok) {
    const reasons = {400: "输入格式不正确，请检查后重试。", 403: "身份、邀请或访问权限无效。", 409: "状态或版本冲突，请先查看企业状态。"};
    throw new Error(reasons[response.status] || "服务暂不可用，请稍后重试。");
  }
  return response.status === 204 ? {} : await response.json();
}

function show(id) {
  view = id;
  report("");
  for (const f of forms) {
    f.reset();
    f.hidden = f.getAttribute("id") !== id;
  }
  updateFields();
  el("current").hidden = id !== "current";
  if (id !== "current") el("identity").textContent = "";
  el("title").textContent = {login:"登录企业",join:"加入企业",admin:"管理企业",current:"已登录"}[id];
  for (const t of tabs) {
    if (t.dataset.tab === id) t.setAttribute("aria-current", "page");
    else t.removeAttribute("aria-current");
  }
}

const fields = el("admin").elements;
function updateFields() {
  const action = fields.action.value;
  const visible = {name: action === "open", subject: ["invite","revoke"].includes(action),
                   version: ["pause","resume","exit","purge"].includes(action)};
  for (const [name, active] of Object.entries(visible)) {
    fields[name].required = active;
    fields[name].parentElement.hidden = !active;
  }
  el("help").textContent = ({
    exit: "仅可退出已暂停的企业。退出后不能恢复登录。",
    purge: "仅可清除已过保留期的企业。成员数据将永久删除。",
    invite: "重新邀请将使上一个未使用的邀请码失效。",
    revoke: "撤权立即终止成员的所有会话。"
  })[action] || "";
  report("");
}
fields.action.onchange = updateFields;

async function admin(data) {
  const root = "enterprises/" + data.id;
  const action = data.action;
  if (["purge","exit","revoke"].includes(action) &&
      !confirm("请确认对企业 " + data.id + " 执行“" + fields.action.selectedOptions[0].textContent + "”。")) return;
  let result;
  if (action === "read") result = await send(root, null, data.operator, "GET");
  else if (action === "open") result = await send("enterprises", {id:data.id,name:data.name}, data.operator);
  else if (action === "invite" || action === "revoke") {
    result = await send(root + (action === "invite" ? "/invitations" : "/revocations"), {subject:data.subject}, data.operator);
    report(result.invitation ? "请安全交付一次性邀请码\n" + result.invitation : "已撤销成员访问权。");
    return;
  } else result = await send(root + "/lifecycle", {action,version:Number(data.version)}, data.operator);
  fields.version.value = result.version;
  report([result.id, result.name, states[result.state], "版本 " + result.version].filter(Boolean).join(" · ") +
    (result.retainUntil ? "\n保留截止 " + new Date(result.retainUntil).toLocaleString() : ""));
}

async function refresh() {
  const s = await send("session", null, token, "GET");
  show("current");
  el("identity").textContent = [s.enterprise,s.subject,s.audience].join(" · ");
  report("验证通过，有效期至 " + new Date(s.expiresAt).toLocaleTimeString());
}

async function run(call) {
  const buttons = document.querySelectorAll("button");
  for (const b of buttons) b.disabled = true;
  report("");
  try { await call(); }
  catch (e) {
    if (view === "current") {token = ""; show("login");}
    report(e instanceof TypeError ? "连接中断，请重新验证。" : e.message, true);
  } finally { for (const b of buttons) b.disabled = false; }
}

async function leave(to) {
  const previous = token;
  token = "";
  show(to);
  if (previous) await send("session", null, previous, "DELETE");
}

for (const b of tabs) b.onclick = () => run(() => leave(b.dataset.tab));
el("refresh").onclick = () => run(refresh);
el("logout").onclick = () => run(() => leave("login"));
for (const f of forms) f.onsubmit = event => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(f));
  if (view !== "admin") f.reset();
  run(async () => {
    if (view === "admin") return admin(data);
    if (view === "join") {
      await send("enroll",data);
      show("login");
      report("邀请已接受，请登录。");
      return;
    }
    token = (await send("login",data)).token;
    await refresh();
  });
};
window.addEventListener("pagehide", () => { token=""; show("login"); });

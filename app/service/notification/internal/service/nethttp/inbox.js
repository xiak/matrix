"use strict";
const el = (id) => document.getElementById(id);
const state = {
  pending: "待投递",
  retry: "自动重试中",
  dead: "死信",
  delivered: "已投递",
};
let token = "",
  seq = 0;
function clear() {
  seq++;
  token = "";
  el("credential").value = el("reference").value = "";
  el("login").hidden = false;
  el("inbox").hidden = el("logout").hidden = true;
  el("list").replaceChildren();
  el("status").textContent = "";
}
async function load(id = "", replay = false) {
  const n = ++seq;
  try {
    const res = await fetch(
      "/v1/messages" +
        (id ? "/" + encodeURIComponent(id) : "") +
        (replay ? "/replay" : ""),
      {
        headers: { Authorization: "Bearer " + token },
        method: replay ? "POST" : "GET",
        credentials: "omit",
        redirect: "error",
      },
    );
    if (!res.ok) throw res.status;
    const data = await res.json();
    if (n !== seq) return;
    el("login").hidden = true;
    el("inbox").hidden = el("logout").hidden = false;
    el("list").replaceChildren();
    el("status").textContent = data ? "" : "暂无消息";
    for (const r of id ? [data] : data || []) {
      const box = document.createElement("article");
      const info = document.createElement("div");
      const title = document.createElement("h3");
      title.textContent = r.title;
      const detail = document.createElement("small");
      detail.textContent = [
        r.id,
        { email: "电子邮件", webhook: "Webhook", inbox: "站内信" }[r.channel],
        new Date(r.accepted).toLocaleString(),
        "投递 " + r.attempts + " 次",
      ].join(" · ");
      info.append(title, detail);
      const status = document.createElement("b");
      status.textContent = state[r.state];
      box.append(info, status);
      if (r.state === "dead") {
        status.className = "dead";
        const b = document.createElement("button");
        b.textContent = "重新投递";
        b.onclick = () => {
          if (confirm("使用原投递标识重试这条消息？")) {
            el("reference").value = r.id;
            load(r.id, true);
          }
        };
        box.append(b);
      }
      el("list").append(box);
    }
  } catch (e) {
    if (n !== seq) return;
    if (e === 403) clear();
    el("list").replaceChildren();
    el("status").textContent =
      {
        403: "当前订阅不可用，请核对权限。",
        404: "找不到这条消息。",
        409: "状态已变化，请刷新核对。",
      }[e] || "服务暂时不可用，请稍后重试。";
  }
}
el("login").onsubmit = (e) => {
  e.preventDefault();
  token = el("credential").value;
  el("credential").value = "";
  load();
};
el("find").onsubmit = (e) => {
  e.preventDefault();
  load(el("reference").value);
};
el("logout").onclick = clear;
window.addEventListener("pagehide", clear);

"use strict";
const el = (id) => document.getElementById(id);
const states = {
  verified: "已验收",
  draft: "草稿",
  review: "待审核",
  published: "可订阅",
  closed: "已停售",
  retired: "已退役",
  new: "未订阅",
  active: "使用中",
  paused: "已暂停",
  cancelled: "已退订",
};
const actions = {
  submit: "提交审核",
  approve: "审核发布",
  reject: "驳回",
  close: "停售",
  retire: "退役",
  subscribe: "订阅",
  pause: "暂停",
  resume: "恢复",
  upgrade: "变更至",
  rollback: "回退至",
  finalize: "完成升级",
  cancel: "退订",
};
let session = "",
  generation = 0,
  revision = 0;
function node(parent, tag, text, style = "") {
  const n = document.createElement(tag);
  n.textContent = text;
  n.className = style;
  parent.append(n);
  return n;
}
function clear() {
  generation++;
  session = "";
  el("credential").value = "";
  el("results").replaceChildren();
  el("summary").textContent = "";
  el("studio").hidden = el("logout").hidden = true;
  el("access").hidden = false;
  el("status").textContent = "";
  el("decision").close();
}
async function request(body, suffix = "") {
  const r = await fetch("/v1/products" + suffix, {
    method: body ? "POST" : "GET",
    credentials: "omit",
    redirect: "error",
    headers: {
      Authorization: "Bearer " + session,
      "Content-Type": "application/json",
    },
    body: body && JSON.stringify(body),
  });
  if (!r.ok) throw r.status;
  return r;
}
async function refresh(cmd) {
  const current = ++generation;
  el("status").textContent = "正在核验权限和版本…";
  el("results").inert = true;
  try {
    if (cmd) await request(cmd);
    if (generation !== current) return;
    const data = await (await request()).json();
    if (generation !== current) return;
    revision = data.revision;
    el("access").hidden = true;
    el("logout").hidden = el("studio").hidden = false;
    draw(data);
    el("status").textContent = cmd ? "操作已记录，当前状态已更新。" : "";
  } catch (code) {
    if (generation !== current) return;
    if (code === 403 || code === 401) clear();
    el("status").textContent =
      code === 409
        ? "版本已变化或仍有依赖，请刷新并检查。"
        : code === 403 || code === 401
          ? "会话已失效或缺少权限，请重新登录。"
          : "暂时无法确认状态，请刷新后核对。";
  } finally {
    if (current === generation) el("results").inert = false;
  }
}
function button(parent, type, key, binding = "", fingerprint = "") {
  const label =
    actions[type] +
    (["subscribe", "upgrade", "rollback"].includes(type)
      ? " " + key.split("/").pop()
      : "");
  const b = node(
    parent,
    "button",
    label,
    ["approve", "submit", "subscribe"].includes(type) ? "primary" : "",
  );
  b.onclick = () => {
    const d = el("decision");
    el("action").textContent = label;
    const effect = {
      cancel: "将停止投递并保留历史，此订阅无法恢复。",
      close: "原订阅仍可继续使用。",
      retire: "存在消费或回退依赖时无法退役。",
      pause: "暂停期间不可调用服务。",
    };
    el("detail").textContent = [
      binding,
      key,
      effect[type] || "操作将记录在版本历史中。",
    ]
      .filter(Boolean)
      .join(" · ");
    const command = { revision, action: type, key, binding, fingerprint };
    const current = generation;
    d.returnValue = "";
    d.onclose = () => {
      if (d.returnValue === "yes" && generation === current) refresh(command);
    };
    d.showModal();
  };
}
function draft(box, key, v) {
  const form = node(box, "form", "", "pool");
  const fields = node(form, "div", "", "fields");
  const title = node(node(fields, "label", "产品名称"), "input", "");
  Object.assign(title, {
    required: true,
    maxLength: 48,
    value: v.spec.name || v.product,
  });
  const quota = node(node(fields, "label", "每分钟调用上限"), "input", "");
  Object.assign(quota, {
    type: "number",
    required: true,
    min: 1,
    max: v.perMinute,
    value: v.spec.quota || v.perMinute,
  });
  node(
    form,
    "small",
    "上限不能超过已验收的 " +
      v.perMinute.toLocaleString("zh-CN") +
      " 次。修改后请先保存，再提交审核。",
  );
  node(
    form,
    "button",
    v.state === "draft" ? "保存修改" : "保存草稿",
    "primary",
  );
  form.onsubmit = (event) => {
    event.preventDefault();
    refresh({
      action: "draft",
      revision,
      key,
      fingerprint: v.fingerprint,
      spec: { name: title.value.trim(), quota: quota.valueAsNumber },
    });
  };
  form.oninput = () => {
    for (const b of box.querySelectorAll(":scope > button")) b.disabled = true;
  };
}
function contract(box, v) {
  node(
    box,
    "p",
    (v.plan === "trial" ? "试验规格" : v.plan) +
      " · 每分钟 " +
      (v.spec?.quota || v.perMinute).toLocaleString("zh-CN") +
      " 次 · ¥" +
      (v.priceMinor / 100).toFixed(2) +
      " / " +
      v.bundle.toLocaleString("zh-CN") +
      " " +
      (v.unit === "message" ? "条消息" : v.unit) +
      "（试验报价）",
  );
  const details = node(box, "details", "");
  node(details, "summary", "接口与支持");
  for (const line of [
    v.endpoint,
    v.input + " → " + v.output,
    v.interfaceDigest,
    v.provider + " · " + v.support + " · 支持至 " + v.supportUntil.slice(0, 10),
  ])
    node(details, "small", line);
}
const channels = { inbox: "站内信", webhook: "Webhook", email: "邮件" };
const price = (minor) => "¥" + (minor / 100).toFixed(2);
const money = (nano) => "¥" + (nano / 1e9).toFixed(6);

function showBill(box, { quote: q, bill: b }) {
  node(box, "h3", channels[q.channel] + " · " + q.order.id);
  node(
    box,
    "small",
    q.order.release +
      " · " +
      q.order.binding +
      " · " +
      q.order.profile +
      " · " +
      q.terms.tariff.cpu.version,
  );
  const row = node(box, "div", "", "fields");
  function metric(label, value) {
    const cell = node(row, "div", "");
    node(cell, "small", label);
    node(cell, "div", value, "amount");
  }
  metric("锁定报价", price(q.priceMinor));
  metric("预估成本", money(q.estimated.totalNano));
  if (!b) {
    node(box, "p", "等待采集端提交完整的万条投递回执。稍后用同一编号查询。");
    return;
  }
  const { usage, expense, margin } = b;
  const guard = margin.assessment;
  metric("核算成本", money(expense.totalNano));
  metric(
    "毛利率",
    ((100 * margin.grossNano) / margin.revenueNano).toFixed(2) + "%",
  );
  const alert = [];
  if (guard.overBudget) alert.push("成本超过预算");
  if (guard.belowTarget) alert.push("毛利率低于目标");
  node(
    box,
    "p",
    [
      alert.join("，"),
      "毛利 " + money(margin.grossNano),
      "目标 " + guard.targetBps / 100 + "%",
      "预算 " + price(guard.budgetMinor),
      "下次建议底价 " + price(guard.recommendedMinimumMinor),
    ]
      .filter(Boolean)
      .join(" · "),
    alert.length ? "budget-alert" : "",
  );
  const detail = node(box, "div", "", "pool");
  for (const [name, amount] of [
    ["投递期间资源", expense.activeNano],
    ["闲置容量", expense.idleNano],
    ["渠道费", expense.channelNano],
    ["出网", expense.egressNano],
    ["值守与人工处理", expense.laborNano],
  ]) {
    const line = node(detail, "div", "", "bar");
    node(line, "span", name);
    node(line, "strong", money(amount));
  }
  node(
    detail,
    "small",
    "已投递 " +
      usage.delivered.toLocaleString("zh-CN") +
      " 条 · 尝试 " +
      usage.attempts.toLocaleString("zh-CN") +
      " 次 · 出网 " +
      usage.sentBytes.toLocaleString("zh-CN") +
      " 字节 · 预留 " +
      (usage.reservedMs / 1000).toFixed(2) +
      " 秒",
  );
}
function economics(root, data) {
  node(root, "h2", "消息成本与报价");
  const box = node(root, "section", "");
  node(
    box,
    "p",
    "成本中心 " + data.costCenter + " · 每 10,000 条成功投递 · 人民币",
  );
  node(
    box,
    "small",
    "内部试算采用配置费率，锁定报价不会改动客户合同或产生扣款。",
  );
  const form = node(box, "form", "");
  const fields = node(form, "div", "", "fields");
  const id = node(node(fields, "label", "核算编号"), "input", "");
  Object.assign(id, {
    required: true,
    maxLength: 64,
    pattern: "[a-zA-Z0-9][a-zA-Z0-9._\\-]{0,63}",
    placeholder: "输入新编号或查询历史",
  });
  const plans = (data.bundles || []).sort((a, b) =>
    a.profile.localeCompare(b.profile),
  );
  const select = node(node(fields, "label", "订阅与规格"), "select", "");
  for (const p of plans) {
    node(
      select,
      "option",
      [
        channels[p.channel],
        p.profile,
        p.binding,
        p.release,
        price(p.priceMinor),
      ].join(" · "),
    );
  }
  const buttons = node(form, "div", "", "bar");
  node(buttons, "button", "查询核算单");
  const lock = node(buttons, "button", "锁定试算报价", "primary");
  lock.disabled = select.disabled = plans.length === 0;
  const output = node(box, "div", "");
  output.setAttribute("aria-live", "polite");
  form.oninput = () => {
    output.replaceChildren();
    lock.disabled = select.selectedIndex < 0;
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    const current = ++generation;
    const create = event.submitter === lock;
    const p = plans[select.selectedIndex];
    const order = create
      ? {
          id: id.value,
          binding: p.binding,
          profile: p.profile,
          release: p.release,
        }
      : undefined;
    output.replaceChildren();
    el("status").textContent = "正在核对成本中心权限…";
    root.inert = true;
    try {
      const result = await (
        await request(
          order,
          "/bundle-quotes" + (create ? "" : "/" + encodeURIComponent(id.value)),
        )
      ).json();
      if (current !== generation) return;
      const original = result.quote.order;
      select.selectedIndex = plans.findIndex(
        (plan) =>
          plan.profile === original.profile &&
          plan.binding === original.binding &&
          plan.release === original.release &&
          plan.priceMinor === result.quote.priceMinor,
      );
      lock.disabled = select.selectedIndex < 0;
      showBill(output, result);
      el("status").textContent = "";
    } catch (code) {
      if (current !== generation) return;
      if (code === 401 || code === 403) clear();
      el("status").textContent =
        code === 409
          ? "核算编号已使用，请查询原单。"
          : code === 404
            ? "没有找到可查看的核算单。"
            : code === 403 || code === 401
              ? "会话已失效或缺少权限。"
              : "核对失败，请用原编号查询后再试。";
    } finally {
      if (current === generation) root.inert = false;
    }
  };
}
function draw(data) {
  const root = el("results");
  root.replaceChildren();
  const builds = Object.entries(data.builds).sort(),
    subs = data.connections || [];
  el("summary").textContent =
    "版本 " +
    builds.length +
    "　消费关系 " +
    subs.length +
    "　·　记录 " +
    revision;
  if (data.costCenter) {
    if (!data.author && !data.reviewer && subs.length === 0) {
      el("summary").textContent =
        "成本中心 " +
        data.costCenter +
        "　·　可选规格 " +
        (data.bundles?.length || 0);
    }
    economics(root, data);
  }
  if (data.author || data.reviewer) {
    node(root, "h2", "产品版本");
    node(
      root,
      "p",
      "选择已验收的托管应用，配置公开名称与限额。审核通过后，获授权的团队可按版本订阅。",
      "intro",
    );
    if (!builds.length) node(root, "p", "暂无已验收的应用修订。");
    const grid = node(root, "div", "", "pair");
    for (const [key, candidate] of builds) {
      const v = { ...candidate, ...candidate.contract };
      const box = node(grid, "section", "");
      const heading = node(box, "div", "", "release-heading");
      node(heading, "h3", (v.spec.name || v.product) + "　" + v.version);
      node(heading, "span", states[v.state], "placement");
      node(
        box,
        "small",
        v.provider + " / " + v.product + "　·　" + v.environment,
      );
      contract(box, v);
      node(
        box,
        "p",
        "托管应用 " +
          v.application +
          " · " +
          Object.keys(v.bindings || {})
            .map((k) => ({ redis: "Redis", rabbitmq: "RabbitMQ" })[k] || k)
            .join(" + "),
      );
      const d = node(box, "details", "");
      node(d, "summary", "验收与资源绑定");
      node(d, "small", v.evidence + " · 有效至 " + v.expires.slice(0, 10));
      node(d, "small", v.artifactDigest);
      for (const [k, id] of Object.entries(v.bindings || {}))
        node(d, "small", k + " · " + id);
      for (const k of v.requires || []) node(d, "small", "开通依赖 " + k);
      if (v.author)
        node(
          box,
          "small",
          "提交人 " + v.author + (v.reviewer ? " · 审核人 " + v.reviewer : ""),
        );
      if (v.state === "review" && !v.canReview)
        node(box, "small", "等待另一位授权审核人确认。");
      if (data.author && ["verified", "draft"].includes(v.state))
        draft(box, key, v);
      const action = {
        draft: "submit",
        published: "close",
        closed: "retire",
      }[v.state];
      if (data.author && action) button(box, action, key, "", v.fingerprint);
      if (v.canReview)
        for (const type of ["approve", "reject"])
          button(box, type, key, "", v.fingerprint);
    }
  }
  if (subs.length) node(root, "h2", "我的订阅");
  for (const s of subs) {
    const box = node(root, "section", "");
    node(box, "span", states[s.state], "placement");
    node(
      box,
      "h3",
      s.options[s.release]?.title ||
        Object.values(s.options)[0]?.title ||
        s.product,
    );
    node(box, "p", s.consumer + " / " + s.tenant);
    node(box, "small", s.id + " · " + s.environment);
    for (const [key, v] of Object.entries(s.options).sort()) {
      const item = node(box, "div", "", "pool");
      node(
        item,
        "strong",
        v.version + (s.release === key ? " · 当前锁定" : ""),
      );
      contract(item, v);
      if (s.state === "new") button(item, "subscribe", key, s.id);
      if (s.state === "active" && key !== s.release)
        button(item, s.previous === key ? "rollback" : "upgrade", key, s.id);
    }
    if (["active", "paused"].includes(s.state)) {
      if (s.previous && s.state === "active")
        button(box, "finalize", s.release, s.id);
      button(box, s.state === "paused" ? "resume" : "pause", s.release, s.id);
      button(box, "cancel", s.release, s.id);
    }
  }
}
el("login").onsubmit = (e) => {
  e.preventDefault();
  session = el("credential").value;
  el("credential").value = "";
  refresh();
};
el("refresh").onclick = () => refresh();
el("logout").onclick = clear;
window.addEventListener("pagehide", clear);

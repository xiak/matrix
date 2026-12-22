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
  draining: "退订排空中",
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
      cancel:
        "将停止接收新消息并保留历史。启用弹性投递池的订阅会先排空已接收消息。退订后无法恢复。",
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

function proportion(margin) {
  return margin.revenueNano
    ? ((100 * margin.grossNano) / margin.revenueNano).toFixed(2) + "%"
    : "暂无收入";
}
function showShare(box, binding, member, allocation) {
  const panel = node(box, "div", "", "pool");
  node(
    panel,
    "h3",
    binding +
      (member.active
        ? " · 每万条 " + price(member.priceMinor)
        : " · 仅保留容量"),
  );
  if (member.perMinute)
    node(
      panel,
      "small",
      "预留 " +
        member.perMinute.toLocaleString("zh-CN") +
        " 条/分钟" +
        (member.active ? "" : " · 暂停或保留回退"),
    );
  node(
    panel,
    "p",
    (member.active ? "每万条预估成本 " : "本期预留成本预估 ") +
      money(member.estimated.totalNano),
  );
  if (member.rate) {
    const r = member.rate;
    node(
      panel,
      "p",
      "容量保底 " +
        money(r.capacityHourlyNano) +
        "/小时" +
        (member.active
          ? " · 最低消费 " + price(r.minimumHourlyMinor) + "/小时"
          : ""),
    );
    if (member.active)
      node(
        panel,
        "small",
        "每万条变动费用 " +
          price(r.variableMinor) +
          "，已含在按量价中。保底按本期时长折算，只补差额。",
      );
    node(
      panel,
      "small",
      "计划窗口试算收入 " + money(member.forecastRevenueNano),
    );
  }
  if (!allocation) return;
  const { load, expense, margin } = allocation;
  if (allocation.charge) {
    const c = allocation.charge;
    node(panel, "p", "计费时长 " + (c.reservedMs / 1000).toFixed(3) + " 秒");
    node(
      panel,
      "small",
      "按量 " +
        money(c.usageNano) +
        " · 容量补差 " +
        money(c.capacityTopUpNano) +
        " · 最低消费补差 " +
        money(c.minimumTopUpNano),
    );
  }
  node(
    panel,
    "p",
    "成功 " +
      load.delivered.toLocaleString("zh-CN") +
      " 条 · 尝试 " +
      load.attempts.toLocaleString("zh-CN") +
      " 次 · 出网 " +
      load.sentBytes.toLocaleString("zh-CN") +
      " 字节",
  );
  node(
    panel,
    "strong",
    "本期成本 " +
      money(expense.totalNano) +
      " · 收入 " +
      money(margin.revenueNano),
  );
  node(
    panel,
    "p",
    "毛利 " +
      money(margin.grossNano) +
      " · " +
      (margin.revenueNano ? "毛利率 " : "") +
      proportion(margin) +
      " · 目标 " +
      margin.assessment.targetBps / 100 +
      "%",
  );
  node(
    panel,
    "small",
    "投递资源 " +
      money(expense.activeNano) +
      " · 闲置 " +
      money(expense.idleNano) +
      " · 渠道 " +
      money(expense.channelNano) +
      " · 出网 " +
      money(expense.egressNano) +
      " · 人工 " +
      money(expense.laborNano),
  );
  if (expense.warmNano || expense.migrationNano || expense.networkNano)
    node(
      panel,
      "small",
      "预热分摊 " +
        money(expense.warmNano || 0) +
        " · 迁移运行 " +
        money(expense.migrationNano || 0) +
        " · 站间传输 " +
        money(expense.networkNano || 0),
    );
  const a = margin.assessment;
  if (a.belowTarget || a.overBudget)
    node(
      panel,
      "p",
      [
        a.belowTarget
          ? margin.revenueNano
            ? "毛利率低于目标"
            : "有成本且无收入"
          : "",
        a.overBudget
          ? load.delivered
            ? "每万条折算成本超过预算"
            : "成本超过预算"
          : "",
      ]
        .filter(Boolean)
        .join(" · "),
      "budget-alert",
    );
}
function statements(root, bindings) {
  node(root, "h2", "我的通知分账");
  const panel = node(root, "section", "");
  const form = node(panel, "form", "", "fields");
  const select = node(node(form, "label", "订阅"), "select", "");
  for (const name of bindings) node(select, "option", name);
  const id = node(node(form, "label", "核算编号"), "input", "");
  Object.assign(id, {
    required: true,
    maxLength: 64,
    pattern: "[a-zA-Z0-9][a-zA-Z0-9._\\-]{0,63}",
  });
  node(form, "button", "查询分账单", "primary");
  const output = node(panel, "div", "");
  output.setAttribute("aria-live", "polite");
  form.oninput = () => output.replaceChildren();
  form.onsubmit = async (event) => {
    event.preventDefault();
    const current = ++generation;
    output.replaceChildren();
    root.inert = true;
    try {
      const path =
        "/bundle-quotes/" +
        encodeURIComponent(id.value) +
        "/shares/" +
        encodeURIComponent(select.value);
      const result = await (await request(undefined, path)).json();
      if (current !== generation) return;
      node(output, "h3", channels[result.channel] + " · " + result.profile);
      node(
        output,
        "small",
        new Date(result.from).toLocaleString("zh-CN") +
          " 至 " +
          new Date(result.until).toLocaleString("zh-CN") +
          " · 内部试算，人民币",
      );
      showShare(output, result.binding, result, result.allocation);
    } catch (code) {
      if (current !== generation) return;
      if (code === 403 || code === 401) {
        clear();
        el("status").textContent = "请重新登录。";
        return;
      }
      node(
        output,
        "p",
        code === 404 ? "没有可查看的已结算记录。" : "分账查询失败，请重试。",
      );
    } finally {
      if (current === generation) root.inert = false;
    }
  };
}
function showBill(box, { quote: q, bill: b }) {
  node(box, "h3", channels[q.channel] + " · " + q.order.id);
  node(
    box,
    "small",
    q.order.release +
      " · " +
      (q.pool?.occupancy.id || q.order.binding) +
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
  if (q.pool) {
    node(box, "h3", "按订阅分摊");
    for (const [id, v] of Object.entries(q.pool.members).sort())
      showShare(box, id, v, b?.allocations[id]);
  }
  const committed = q.pool?.commitment;
  if (committed) {
    metric("计划窗口报价", money(q.pool.forecastRevenueNano));
    if (b) metric("本期结算收入", money(b.margin.revenueNano));
  } else
    metric(q.pool ? "各活跃订阅一万条合计" : "锁定报价", price(q.priceMinor));
  metric("预估成本", money(q.estimated.totalNano));
  if (!b) {
    node(box, "p", "等待采集端提交完整的投递回执。稍后用同一编号查询。");
    return;
  }
  const { usage, expense, margin } = b;
  const guard = margin.assessment;
  metric("核算成本", money(expense.totalNano));
  metric("毛利率", proportion(margin));
  const alert = [];
  if (guard.overBudget) alert.push("成本超过预算");
  if (guard.belowTarget) alert.push("毛利率低于目标");
  node(
    box,
    "p",
    [
      alert.length && q.pool
        ? "订阅预警 · " + alert.join("，")
        : alert.join("，"),
      "毛利 " + money(margin.grossNano),
      "目标 " + guard.targetBps / 100 + "%",
      "预算 " + price(guard.budgetMinor),
      committed ? "" : "下次建议底价 " + price(guard.recommendedMinimumMinor),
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
    ...(usage.transit
      ? [
          ["目标站预热", expense.warmNano || 0],
          ["迁移运行", expense.migrationNano || 0],
          ["站间传输", expense.networkNano || 0],
        ]
      : []),
  ]) {
    const line = node(detail, "div", "", "bar");
    node(line, "span", name);
    node(line, "strong", money(amount));
  }
  if (usage.transit) {
    const link = usage.transit;
    node(
      detail,
      "small",
      "目标站 " +
        link.site +
        " · 发出 " +
        link.sentBytes.toLocaleString("zh-CN") +
        " 字节 · 收到 " +
        link.receivedBytes.toLocaleString("zh-CN") +
        " 字节",
    );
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
  for (const p of data.pools || []) {
    const cap = p.capacity.limits["messages-per-minute"],
      used = p.load.used?.["messages-per-minute"] || 0;
    const row = node(box, "div", "", "pool");
    node(row, "h3", "共享通知池 · " + p.id);
    node(row, "small", p.release);
    node(
      row,
      "p",
      "已预留 " +
        p.load.members +
        " / " +
        p.capacity.maxMembers +
        " 个订阅 · " +
        used.toLocaleString("zh-CN") +
        " / " +
        cap.toLocaleString("zh-CN") +
        " 条/分钟",
    );
    const bar = node(row, "progress", "");
    bar.max = cap;
    bar.value = used;
    bar.setAttribute("aria-label", "通知吞吐配额使用量");
    if (p.dispatch) {
      const pools = p.reservations || [];
      node(
        row,
        "p",
        "已分配投递池 " +
          pools.length +
          " / " +
          p.dispatch.maxPools +
          " · 空闲 " +
          p.dispatch.idleSeconds +
          " 秒后休眠",
      );
      if (p.dispatch.leadMillis) {
        node(
          row,
          "p",
          "预测预热 · 提前 " +
            p.dispatch.leadMillis / 1000 +
            " 秒 · 单订阅峰值阈值 " +
            p.dispatch.burstPerSecond +
            " 条/秒。以下为合同预留，临时分池不改变预留和报价。",
        );
      }
      pools.forEach((load, i) =>
        node(
          row,
          "p",
          "投递池 " +
            (i + 1) +
            " · " +
            load.members +
            " 个预留席位 · " +
            load.used["messages-per-minute"].toLocaleString("zh-CN") +
            " / " +
            p.dispatch.perPool.limits["messages-per-minute"].toLocaleString(
              "zh-CN",
            ) +
            " 条/分钟",
        ),
      );
    }
  }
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
        p.binding || (p.commitment ? "共享池 · 按量与保底" : "共享池合计"),
        p.release,
        p.commitment
          ? "计划报价 " + money(p.forecastRevenueNano)
          : price(p.priceMinor),
      ].join(" · "),
    );
  }
  const preview = node(form, "p", "");
  function previewRate() {
    const p = plans[select.selectedIndex],
      rate = p?.commitment;
    preview.hidden = !rate;
    preview.textContent = rate
      ? "整池容量保底 " +
        price(rate.poolHourlyMinor) +
        "/小时 · 每个活跃订阅最低消费 " +
        price(rate.minimumHourlyMinor) +
        "/小时 · 计划预留 " +
        (p.reservedMs / 1000).toLocaleString("zh-CN") +
        " 秒。按实际时长结算，按量费用抵扣保底。"
      : "";
  }
  previewRate();
  const buttons = node(form, "div", "", "bar");
  node(buttons, "button", "查询核算单");
  const lock = node(buttons, "button", "锁定试算报价", "primary");
  lock.disabled = select.disabled = plans.length === 0;
  const output = node(box, "div", "");
  output.setAttribute("aria-live", "polite");
  form.oninput = () => {
    output.replaceChildren();
    lock.disabled = select.selectedIndex < 0;
    previewRate();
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
          plan.forecastRevenueNano === result.quote.pool?.forecastRevenueNano &&
          plan.priceMinor === result.quote.priceMinor,
      );
      previewRate();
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
  if (data.statements?.length) {
    el("summary").textContent = "获授权的订阅 " + data.statements.length;
    statements(root, data.statements);
  }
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
    if (s.state === "draining")
      node(
        box,
        "p",
        "正在排空已接收的消息，排空后自动释放容量。若有死信，请在通知中心重放。",
      );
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

"use strict";
const byId = (id) => document.getElementById(id);
const make = (tag, text, cls) => {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (cls) item.className = cls;
  return item;
};
const names = {
  client: "客户应用",
  tenancy: "企业入驻",
  "business-audit": "业务审计",
  enterprises: "企业数",
  retentionHours: "租户记录保留小时",
  eventsPerDay: "每日事件数",
  typicalBytes: "典型事件字节",
  maxEventBytes: "单条最大字节",
  eventsPerSecond: "峰值事件 / 秒",
  peakSeconds: "峰值持续秒数",
  onlineDays: "在线天数",
  retentionDays: "审计留存天数",
  concurrentQueries: "查询并发",
  maxExport: "导出上限（条）",
  maxPending: "最大待投递数",
};
const unit = (k) => names[k] || k;
const currency = (value) =>
  new Intl.NumberFormat("zh-CN", {
    style: "currency",
    currency: "CNY",
    maximumFractionDigits: 2,
  }).format(value);
function grid(titles, rows) {
  const t = make("table");
  const h = t.createTHead().insertRow();
  for (const title of titles) h.append(make("th", title));
  const body = t.createTBody();
  for (const row of rows) {
    const line = body.insertRow();
    for (const value of row) line.insertCell().textContent = value;
  }
  return t;
}
function field(title, input) {
  const label = make("label", title);
  label.append(input);
  return label;
}
function select(options, initial) {
  const el = make("select");
  options.forEach(([k, v]) => el.add(new Option(v, k)));
  el.value = initial;
  return el;
}
function number(v, min = 0, max = Number.MAX_SAFE_INTEGER, step = 1) {
  const el = make("input");
  Object.assign(el, { type: "number", required: true, min, max, step, value: v });
  return el;
}
function button(text, action, style = "") {
  const b = make("button", text, style);
  b.type = "button";
  b.addEventListener("click", () => run(action));
  return b;
}
let token = "",
  workspace,
  busy = false,
  controller,
  revision = 0;
const api = async (path, body) => {
  const response = await fetch("/v1/" + path, {
    method: body ? "POST" : "GET",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    body: body ? JSON.stringify(body) : undefined,
    signal: controller.signal,
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "unavailable");
  return data;
};
const messages = {
  forbidden: "当前会话未获授权或已失效。",
  not_found: "报价不可用，请核对编号与账号。",
  invalid_requirement: "请填全需求，核对事件大小、在线天数和保留期限。",
  outside_joint_evidence: "这组规格或峰值时长缺少联合验收依据，请调整规格或转人工评估。",
  amount_out_of_range: "数量或金额超出可计算范围。",
  selection_changed: "方案或报价已发生变化，请重新评估并使用新编号。",
  offer_unavailable: "当前地区、隔离方式或价格不可用。",
};
async function run(action) {
  if (busy) return;
  busy = true;
  controller = new AbortController();
  const mark = revision;
  byId("status").textContent = "正在核验…";
  document.querySelectorAll("button:not(#reset)").forEach((b) => (b.disabled = true));
  try {
    await action(mark);
    if (mark === revision) byId("status").textContent = "";
  } catch (e) {
    if (e.name !== "AbortError" && mark === revision) {
      byId("status").textContent = messages[e.message] || "操作未确认，请刷新后核对回执。";
      byId("status").scrollIntoView({ block: "nearest" });
    }
  } finally {
    busy = false;
    document.querySelectorAll("button:not(#reset)").forEach((b) => (b.disabled = false));
  }
}
const demand = {};
const variants = [];
function invalidate() {
  revision++;
  controller?.abort();
  byId("results").replaceChildren();
  byId("offer").replaceChildren();
  byId("offer").hidden = true;
  byId("status").textContent = "";
}
function clear() {
  invalidate();
  token = "";
  workspace = undefined;
  byId("credential").value = "";
  byId("lookup").value = "";
  ["requirements", "options", "context"].forEach((id) => byId(id).replaceChildren());
  byId("studio").hidden = byId("reset").hidden = true;
  byId("access").hidden = false;
  variants.length = 0;
  byId("quote").value = "";
  for (const key of Object.keys(demand)) delete demand[key];
  byId("budget").value = "25";
}
window.addEventListener("pagehide", clear);
byId("reset").onclick = clear;
byId("role").onchange = () => {
  const buyer = byId("role").value === "buyer";
  byId("reference").hidden = !buyer;
  byId("lookup").required = buyer;
};
byId("login").onsubmit = (event) => {
  event.preventDefault();
  if (busy) return;
  token = byId("credential").value.trim();
  byId("credential").value = "";
  byId("reset").hidden = false;
  run(async (mark) => {
    if (byId("role").value === "sa") {
      const w = await api("workbench");
      if (mark !== revision) return;
      workspace = w;
      showDesign();
    } else {
      const sheet = await api("solutions/" + encodeURIComponent(byId("lookup").value));
      if (mark !== revision) return;
      showSheet(sheet, true);
    }
    byId("access").hidden = true;
  });
};
function topology(identity) {
  const box = make("div", undefined, "graph");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 432 144");
  svg.setAttribute("aria-hidden", "true");
  const add = (name, props, text) => {
    const el = document.createElementNS(svg.namespaceURI, name);
    for (const [attr, v] of Object.entries(props)) el.setAttribute(attr, v);
    if (text) el.textContent = text;
    svg.append(el);
  };
  add("path", {
    d: "M122 72H143V31H169 M163 26L169 31L163 36 M143 72V112H294 M288 107L294 112L288 117",
  });
  add("path", {
    class: "active",
    d:
      identity === "enterprise"
        ? "M277 31H350V93 M344 87L350 93L356 87"
        : "M70 91V133H276V120H294 M288 115L294 120L288 125",
  });
  for (const [x, y, k] of [
    [14, 53, "client"],
    [169, 12, "tenancy"],
    [294, 93, "business-audit"],
  ]) {
    add("rect", { x, y, width: 108, height: 38, rx: 7 });
    add("text", { x: x + 54, y: y + 24 }, unit(k));
  }
  box.append(svg);
  return box;
}
function product(panel, offer, i) {
  const group = make("div");
  group.append(make("h3", unit(offer.product) + " · " + offer.revision));
  const mode = select(
    [
      ["recommend", "按需求推荐"],
      ["preset", "使用预设"],
      ["custom", "自选规格"],
    ],
    i ? "custom" : "recommend",
  );
  const profile = select(
    offer.profiles.map((p) => [p.id, p.id]),
    offer.profiles[0].id,
  );
  const inputs = make("div", undefined, "fields");
  const values = {};
  function update() {
    profile.disabled = mode.value === "recommend";
    inputs.replaceChildren();
    if (mode.value !== "custom") return;
    for (const [k, l] of Object.entries(offer.profiles.find((p) => p.id === profile.value).limits)) {
      const input = number(i ? l.max : l.preset, l.min, l.max, l.step);
      values[k] = input;
      inputs.append(field(unit(k), input));
    }
  }
  mode.onchange = profile.onchange = update;
  update();
  const pair = make("div", undefined, "fields");
  pair.append(field("选型方式", mode), field("已验证档位", profile));
  group.append(pair, inputs);
  panel.append(group);
  return () => {
    const choice = { mode: mode.value };
    if (mode.value !== "recommend") choice.profile = profile.value;
    if (mode.value === "custom")
      choice.selection = Object.fromEntries(
        Object.entries(values)
          .filter(([, v]) => v.isConnected)
          .map(([k, v]) => [k, v.valueAsNumber]),
      );
    return choice;
  };
}
function showDesign() {
  const t = workspace.template;
  byId("studio").hidden = false;
  byId("context").replaceChildren(
    ...[
      workspace.alias,
      "sandbox · " + t.region + " · " + t.isolation,
      t.version + " / " + workspace.period,
      "目标毛利率 " + workspace.targetBps / 100 + "%",
    ].map((x) => make("span", x)),
  );
  byId("quote").value = "proposal-" + crypto.randomUUID().slice(0, 12);
  const defaults = {
    enterprises: 1,
    retentionHours: 24,
    eventsPerDay: 1,
    typicalBytes: 169,
    maxEventBytes: 1024,
    eventsPerSecond: 1,
    peakSeconds: 1,
    onlineDays: 7,
    retentionDays: 30,
    concurrentQueries: 1,
    maxExport: 0,
  };
  for (const [k, v] of Object.entries(defaults)) {
    const input = number(v, k === "maxExport" ? 0 : 1);
    demand[k] = input;
    byId("requirements").append(field(unit(k), input));
  }
  for (let i = 0; i < 2; i++) {
    const panel = make("section");
    panel.append(make("h2", i ? "方案 B · 预留增长" : "方案 A · 满足当前需求"));
    const box = make("div");
    const identity = select(
      [
        ["application", "客户应用"],
        ["enterprise", "企业入驻服务"],
      ],
      i ? "enterprise" : "application",
    );
    const draw = () =>
      box.replaceChildren(
        topology(identity.value),
        grid(
          ["前置", "消费者", "关系"],
          [
            ["客户应用", "企业入驻", "开通企业"],
            ["客户应用", "业务审计", "操作事件"],
            [identity.selectedOptions[0].text, "业务审计", "身份来源 · 虚线"],
          ],
        ),
      );
    identity.onchange = draw;
    draw();
    panel.append(box, field("审计事件的身份来源", identity));
    const line = (k) =>
      product(
        panel,
        workspace.offers.find((o) => o.product === k),
        i,
      );
    const tenant = line("tenancy"),
      audit = line("business-audit");
    variants.push(() => ({ identity: identity.value, tenancy: tenant(), audit: audit() }));
    byId("options").append(panel);
  }
}
function bill(plan, box) {
  box.append(
    make("p", currency(plan.monthlyMinor / 100) + " / 月", "amount"),
    make(
      "p",
      plan.budgetDeltaMinor > 0
        ? "超出预算 " + currency(plan.budgetDeltaMinor / 100)
        : "预算余额 " + currency(-plan.budgetDeltaMinor / 100),
      plan.budgetDeltaMinor > 0 ? "warning" : "",
    ),
    make("small", "税前试验价 · " + plan.evidence),
    grid(
      ["产品", "档位", "月报价"],
      plan.items.map((it) => [
        unit(it.product),
        it.selected.profile,
        currency(it.selected.totalMinor / 100),
      ]),
    ),
  );
  const raw = plan.rawBytes;
  box.append(
    make(
      "p",
      "原始事件量（字节） · 每日 " + raw.daily + " / 在线 " + raw.online + " / 留存 " + raw.retained,
    ),
  );
  const details = make("details");
  details.append(make("summary", "核对规格、价格版本与逐项金额"));
  for (const item of plan.items) {
    details.append(
      make("h3", unit(item.product) + " · " + item.revision + " / " + item.rateVersion),
      grid(
        ["规格", "数量", "单价", "净额"],
        item.selected.lines.map((l) => [
          unit(l.dimension),
          l.quantity,
          currency(l.priceMinor / 100),
          currency(l.netMinor / 100),
        ]),
      ),
    );
  }
  box.append(details);
}
byId("configure").oninput = invalidate;
byId("configure").onchange = invalidate;
byId("configure").onsubmit = (event) => {
  event.preventDefault();
  if (busy) return;
  invalidate();
  const t = workspace.template;
  const brief = {
    template: t.version,
    region: t.region,
    isolation: t.isolation,
    recovery: "best-effort",
    environment: "sandbox",
    needs: Object.fromEntries(Object.entries(demand).map(([k, v]) => [k, v.valueAsNumber])),
    budgetMinor: Math.round(byId("budget").valueAsNumber * 100),
  };
  const options = variants.map((read) => read());
  run(async (mark) => {
    const results = await api("workbench/compare", { brief, options });
    if (mark !== revision) return;
    results.forEach((r, i) => {
      const box = make("section");
      box.append(make("h2", i ? "方案 B" : "方案 A"));
      bill(r.plan, box);
      box.append(
        make("h3", "内部成本 · 模拟费率 / " + r.period),
        grid(
          ["产品", "预估成本", "建议底价", "预警"],
          r.resources.map((x) => [
            unit(x.product),
            currency(x.forecast.totalNano / 1e9),
            currency(x.assessment.recommendedMinimumMinor / 100),
            [x.assessment.overBudget ? "成本超预算" : "", x.assessment.belowTarget ? "毛利不足" : ""]
              .filter(Boolean)
              .join(" · ") || "正常",
          ]),
        ),
        make(
          "p",
          "成本 " +
            currency(r.costNano / 1e9) +
            " · 毛利 " +
            currency(r.grossNano / 1e9) +
            (r.plan.monthlyMinor
              ? " · " + ((100 * r.grossNano) / (r.plan.monthlyMinor * 1e7)).toFixed(2) + "%"
              : " · 无收入"),
        ),
        make(
          "small",
          "相对方案 " +
            (i ? "A" : "B") +
            " 的月报价差额 " +
            currency((r.plan.monthlyMinor - results[1 - i].plan.monthlyMinor) / 100),
        ),
      );
      const cost = make("details");
      cost.append(
        make("summary", "查看资源与内部用量假设"),
        grid(
          ["资源", "计量单位", "月数量", "成本"],
          r.resources.flatMap((x) =>
            x.forecast.items.map((y) => [
              unit(x.product) + " · " + y.service,
              y.unit,
              y.quantity,
              currency(y.nano / 1e9),
            ]),
          ),
        ),
      );
      box.append(
        cost,
        button(
          "生成方案 " + (i ? "B" : "A") + " 客户报价",
          async (active) => {
            const sheet = await api("solutions", {
              brief,
              option: options[i],
              id: byId("quote").value,
              digest: r.digest,
            });
            if (active === revision) showSheet(sheet, false);
          },
          "primary",
        ),
      );
      byId("results").append(box);
    });
    byId("results").scrollIntoView({ block: "nearest" });
  });
};
function showSheet(sheet, buyer) {
  const box = byId("offer");
  box.hidden = false;
  box.replaceChildren(
    make("h2", "客户报价 · " + sheet.id),
    make(
      "p",
      "有效至 " +
        new Date(sheet.expires).toLocaleString("zh-CN") +
        " · " +
        sheet.plan.brief.environment +
        " / " +
        sheet.plan.brief.template,
    ),
    topology(sheet.plan.option.identity),
  );
  bill(sheet.plan, box);
  box.append(
    make("small", "仅确认试验规格，不发起真实采购、扣费或开通。"),
    button("导出客户清单", async () => {
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(sheet, null, 2)], { type: "application/json" }),
      );
      const link = make("a");
      link.href = url;
      link.download = "matrix-" + sheet.id + ".json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
    }),
  );
  if (buyer) {
    const confirm = button(
      "确认两项试验规格",
      async (mark) => {
        const result = await api("solutions/" + encodeURIComponent(sheet.id) + "/accept", {
          fingerprint: sheet.fingerprint,
        });
        if (mark !== revision) return;
        confirm.replaceWith(
          make("strong", "已确认 · " + new Date(result.confirmed).toLocaleString("zh-CN")),
        );
      },
      "primary",
    );
    box.append(confirm);
  }
  box.scrollIntoView({ block: "nearest" });
}

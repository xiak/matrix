import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { SessionProvider, useSession } from "@/features/auth/application/SessionProvider";
import type { IamRepository } from "@/features/auth/repositories/iamRepository";
import { AUDIT_API_VERSION } from "../domain/audit";
import { AuditWorkspace } from "./AuditWorkspace";

const evidenceDigest = `sha256:${"a".repeat(64)}`;
const hash = (character: string) => `sha256:${character.repeat(64)}`;

function evidencePage(fields: Record<string, unknown>, scope: { tenantId: string } | { installationId: string } = { tenantId: "organization-test" }) {
  return { apiVersion: AUDIT_API_VERSION, kind: "AuditRecordPage", ...scope, records: [{
    apiVersion: AUDIT_API_VERSION, kind: "AuditRecord", source: "IAM", sequence: 42,
    event: { apiVersion: AUDIT_API_VERSION, kind: "AuditEvent", eventId: "event-attachment", ...scope,
      actor: { type: "USER", id: "principal-auditor" }, action: "iam.policy-attachment.created", target: { kind: "POLICY_ATTACHMENT", id: "attachment-example" },
      result: "SUCCEEDED", requestDigest: hash("1"), requestId: "request-attachment", correlationId: "correlation-attachment",
      occurredAt: "2026-10-09T01:02:03.000000Z", ...fields },
    contentDigest: hash("2"), previousHash: hash("3"), recordHash: hash("4"), ingestedAt: "2026-10-09T01:02:04.000000Z", retention: "INDEFINITE"
  }] };
}

function LiveAudit({ platform }: { platform: boolean }) {
  const session = useSession();
  return session.phase === "authenticated" ? <AuditWorkspace platform={platform} tenantId={session.current?.session.organizationId} /> : <button onClick={() => void session.login("auditor", "synthetic-audit-password")}>start fixture session</button>;
}

async function renderLiveEvidence(fields: Record<string, unknown>, pages: unknown[] = [evidencePage(fields)], platform = false) {
  const repository: IamRepository = {
    async login() { return { outcome: "AUTHENTICATED", credential: "synthetic-audit-session", mustChangePassword: false,
      session: { id: "session-audit-fixture", organizationId: "organization-test", principalId: "principal-auditor", status: "ACTIVE",
        issuedAt: "2026-10-09T01:00:00Z", expiresAt: "2099-10-09T02:00:00Z" } }; },
    async changePassword() {}, async logout() {}
  };
  const fetchMock = vi.fn();
  for (const page of pages) fetchMock.mockResolvedValueOnce(new Response(JSON.stringify(page), { status: 200, headers: { "Content-Type": "application/json" } }));
  vi.stubGlobal("fetch", fetchMock);
  const user = userEvent.setup();
  render(<LocaleProvider><SessionProvider repository={repository}><LiveAudit platform={platform} /></SessionProvider></LocaleProvider>);
  await user.click(screen.getByRole("button", { name: "start fixture session" }));
  return { user, fetchMock };
}

afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.unstubAllGlobals();
});

describe("AuditWorkspace", () => {
  it("identifies platform audit scope without printing the installation identifier in the directory or detail", async () => {
    const installationId = "mxi-0123456789abcdef0123456789abcdef";
    const { user, fetchMock } = await renderLiveEvidence({}, [evidencePage({}, { installationId })], true);
    const record = await screen.findByRole("button", { name: "iam.policy-attachment.created" });
    expect(fetchMock.mock.calls[0]![0]).toContain("/platform/records:query");
    expect(document.body.textContent).not.toContain(installationId);
    await user.click(record);
    expect(screen.getByText("当前平台")).toBeTruthy();
    expect(document.body.textContent).not.toContain(installationId);
    expect(screen.getByText("request-attachment")).toBeTruthy();
  });

  it.each([true, false])("renders live facts with optional authority evidence present=%s", async present => {
    const { user, fetchMock } = await renderLiveEvidence(present ? { authorityEvidenceDigest: evidenceDigest } : {});
    const table = await screen.findByRole("table", { name: "审计记录" });
    expect(new Headers(fetchMock.mock.calls[0]![1].headers).get("Authorization")).toBe("Bearer synthetic-audit-session");
    await user.click(within(table).getByRole("button", { name: "iam.policy-attachment.created" }));
    expect(screen.getByRole("heading", { level: 1, name: "审计记录 #42" })).toBeTruthy();
    expect(screen.getByText(hash("1"))).toBeTruthy();
    if (present) {
      expect(screen.getByText("授权证据摘要")).toBeTruthy();
      expect(screen.getByText(evidenceDigest)).toBeTruthy();
      expect(screen.getByText("事件所记录证据的摘要，不是当前授权许可。")).toBeTruthy();
    } else {
      expect(screen.queryByText("授权证据摘要")).toBeNull();
      expect(screen.queryByText(evidenceDigest)).toBeNull();
    }
    expect(screen.queryByText("审计服务返回了不符合契约的数据，页面已拒绝展示。")).toBeNull();
  });

  it.each([
    { authorityEvidenceDigest: "sha256:short" },
    { authorityEvidenceDigest: null },
    { authorityEvidenceDigest: evidenceDigest, authorityProof: "synthetic-hidden-evidence" }
  ])("rejects malformed or unsupported live evidence without rendering raw values %#", async fields => {
    await renderLiveEvidence(fields);
    expect(await screen.findByText("本页有 1 条记录未通过数据校验，已隐藏。")).toBeTruthy();
    expect(screen.queryByText("没有匹配的审计记录")).toBeNull();
    const table = screen.getByRole("table", { name: "审计记录" });
    expect(within(table).getAllByRole("columnheader")).toHaveLength(4);
    expect(within(table).queryByRole("cell")).toBeNull();
    expect(screen.queryByText("授权证据摘要")).toBeNull();
    expect(screen.queryByText("synthetic-hidden-evidence")).toBeNull();
    expect(screen.queryByText("sha256:short")).toBeNull();
  });

  it("keeps valid rows interactive and pages through a completely unreadable page using the server cursor", async () => {
    const page = evidencePage({});
    const good = page.records[0]!;
    const bad = { ...good, event: { ...good.event, unexpected: "hidden-payload" } };
    const cursor = `v1.${"a".repeat(18)}.${"b".repeat(43)}`;
    const nextCursor = `v1.${"c".repeat(18)}.${"d".repeat(43)}`;
    const { user, fetchMock } = await renderLiveEvidence({}, [
      { ...page, records: [bad, { ...good, sequence: 40 }], omittedRecordCount: 1, nextCursor: cursor },
      { ...page, records: [bad], nextCursor },
      { ...page, records: [{ ...good, sequence: 20 }] }
    ]);
    expect(await screen.findByText("本页有 2 条记录未通过数据校验，已隐藏。")).toBeTruthy();
    await user.click(within(screen.getByRole("table")).getByRole("button", { name: good.event.action }));
    expect(screen.getByRole("heading", { name: "审计记录 #40" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "返回审计记录" }));
    await user.click(screen.getByRole("button", { name: "下一页" }));
    await screen.findByText("本页有 1 条记录未通过数据校验，已隐藏。");
    expect(JSON.parse(fetchMock.mock.calls[1]![1].body).cursor).toBe(cursor);
    expect(screen.queryByText("没有匹配的审计记录")).toBeNull();
    expect(screen.queryByText("hidden-payload")).toBeNull();
    await user.click(screen.getByRole("button", { name: "下一页" }));
    await screen.findByRole("table");
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body).cursor).toBe(nextCursor);
    expect(screen.queryByText(/未通过数据校验/)).toBeNull();
  });

  it("requests the selected audit size from the first page without carrying the old cursor or counting it as a filter", async () => {
    const page = evidencePage({});
    const nextCursor = "v1." + "a".repeat(18) + "." + "b".repeat(43);
    const { user, fetchMock } = await renderLiveEvidence({}, [{ ...page, nextCursor }, page, page, page]);
    await user.click(await screen.findByRole("button", { name: "下一页" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "上一页" })).toHaveProperty("disabled", false));
    const size = screen.getByRole("combobox", { name: "每页条数" });
    expect(size.textContent).toBe("10");
    await user.click(size);
    await user.click(screen.getByRole("option", { name: "20" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
    expect(JSON.parse(fetchMock.mock.calls[1]![1].body)).toMatchObject({ pageSize: 10, cursor: nextCursor });
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body)).toEqual({ pageSize: 20 });
    expect(screen.getByRole("button", { name: "上一页" })).toHaveProperty("disabled", true);
    await user.click(screen.getByRole("button", { name: "查询条件" }));
    await user.click(screen.getByRole("button", { name: "重置" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(4));
    expect(JSON.parse(fetchMock.mock.calls[3]![1].body)).toEqual({ pageSize: 20 });
  });

  it("suggests exact events locally and starts a new first page only on commit or clear", async () => {
    const page = evidencePage({});
    const action = page.records[0]!.event.action;
    const nextCursor = "v1." + "a".repeat(18) + "." + "b".repeat(43);
    const { user, fetchMock } = await renderLiveEvidence({}, [{ ...page, nextCursor }, page, page, page]);
    await user.click(await screen.findByRole("button", { name: "下一页" }));
    await screen.findByText("第 2 页 · 1 条记录");
    const table = screen.getByRole("table");
    const search = screen.getByRole("combobox", { name: "事件代码" });
    await user.type(search, "unknown-event{Enter}");
    expect(screen.getByText("未找到匹配的事件")).toBeTruthy();
    await user.keyboard("{Escape}");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await user.type(search, "attachment.cre");
    expect(screen.getByRole("option", { name: action })).toBeTruthy();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await user.keyboard("{Enter}");
    await screen.findByText("第 1 页 · 1 条记录");
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body)).toEqual({ pageSize: 10, action });
    expect(screen.getByRole("table")).toBe(table);
    await user.click(screen.getByRole("button", { name: "清除事件" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(4));
    expect(JSON.parse(fetchMock.mock.calls[3]![1].body)).toEqual({ pageSize: 10 });
  });

  it("keeps a fixed time bound through pagination and discards unsubmitted edits", async () => {
    const page = evidencePage({});
    const nextCursor = "v1." + "a".repeat(18) + "." + "b".repeat(43);
    const { user, fetchMock } = await renderLiveEvidence({}, [page, { ...page, nextCursor }, page, page]);
    await screen.findByText("第 1 页 · 1 条记录");
    const start = Date.now();
    await user.click(screen.getByRole("button", { name: "时间范围" }));
    await user.click(screen.getByRole("menuitemradio", { name: "近 24 小时" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "下一页" })).toHaveProperty("disabled", false));
    const { from } = JSON.parse(fetchMock.mock.calls[1]![1].body);
    expect(Date.parse(from)).toBeGreaterThanOrEqual(start - 86_400_000);
    expect(Date.parse(from)).toBeLessThanOrEqual(Date.now() - 86_400_000);
    const button = screen.getByRole("button", { name: /查询条件.*已应用 1 项/ });
    await user.click(button);
    const panel = within(screen.getByRole("dialog", { name: "查询条件" }));
    await user.type(panel.getByLabelText("操作者 ID"), "unsaved{Escape}");
    expect(document.activeElement).toBe(button);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await user.click(screen.getByRole("button", { name: "下一页" }));
    await screen.findByText("第 2 页 · 1 条记录");
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body)).toEqual({ pageSize: 10, from, cursor: nextCursor });
    await user.click(screen.getByRole("button", { name: "清空筛选" }));
    await screen.findByText("第 1 页 · 1 条记录");
    expect(JSON.parse(fetchMock.mock.calls[3]![1].body)).toEqual({ pageSize: 10 });
  });

  it("keeps the previous window and page number together while a later page loads", async () => {
    const first = evidencePage({});
    const { user, fetchMock } = await renderLiveEvidence({}, [
      { ...first, nextCursor: `v1.${"a".repeat(18)}.${"b".repeat(43)}` }
    ]);
    let finish!: (value: Response) => void;
    fetchMock.mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }));
    const table = await screen.findByRole("table");
    const summary = screen.getByText("第 1 页 · 1 条记录");
    const next = screen.getByRole("button", { name: "下一页" });
    await user.click(next);
    expect(await screen.findByText("正在更新当前结果…")).toBeTruthy();
    expect(screen.getByText("第 1 页 · 1 条记录")).toBe(summary);
    expect(next.getAttribute("aria-busy")).toBe("true");
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(within(table).getByRole("button", { name: first.records[0]!.event.action }).hasAttribute("disabled")).toBe(true);
    finish(new Response(JSON.stringify({ ...first, records: [{ ...first.records[0]!, sequence: 39 }] })));
    expect(await screen.findByText("第 2 页 · 1 条记录")).toBeTruthy();
    expect(screen.getByRole("table")).toBe(table);
    expect(within(table).getByText(/#39/)).toBeTruthy();
  });

  it("keeps valid rows visible when the continuation is unusable", async () => {
    await renderLiveEvidence({}, [{ ...evidencePage({}), nextCursor: "invalid" }]);
    expect(await screen.findByRole("table")).toBeTruthy();
    expect(screen.getByText(/下一页的分页信息无效/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "下一页" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("keeps the route chrome stable while paging an opaque tenant cursor", async () => {
    const user = userEvent.setup();
    render(<LocaleProvider><AuditWorkspace preview /></LocaleProvider>);

    expect(screen.getByRole("heading", { level: 1, name: "审计记录" })).toBeTruthy();
    const scopeHelp = screen.getByText("审计记录的可见范围");
    const disclosure = scopeHelp.closest("details")!;
    expect(disclosure.open).toBe(false);
    await user.click(scopeHelp);
    expect(within(disclosure).getByText(/当前 IAM 会话确定租户范围/)).toBeTruthy();
    await user.click(scopeHelp);
    expect(disclosure.open).toBe(false);
    const table = await screen.findByRole("table", { name: "审计记录" });
    expect(within(table).getAllByRole("row")).toHaveLength(11);
    expect(within(table).getAllByRole("columnheader").map((cell) => cell.textContent)).toEqual(["事件", "操作者", "目标资源", "结果"]);
    expect(within(table).getByRole("button", { name: "audit.records.read" })).toBeTruthy();
    expect(within(table).getByText("用户密钥 key-audit-preview")).toBeTruthy();
    expect(screen.getByText(/已接受不等于异步操作完成/)).toBeTruthy();
    expect(screen.queryByRole("searchbox")).toBeNull();
    expect(screen.queryByLabelText("开始时间")).toBeNull();
    expect(screen.getByRole("button", { name: "查询条件" }).getAttribute("aria-expanded")).toBe("false");
    expect(screen.getByText(/当前租户：org-xiak/)).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "下一页" }));
    await waitFor(() => expect(screen.getByText("第 2 页 · 2 条记录")).toBeTruthy());
    expect(within(screen.getByRole("table", { name: "审计记录" })).getAllByRole("row")).toHaveLength(3);
  });

  it("opens record evidence and chain verification in the content region", async () => {
    const user = userEvent.setup();
    render(<LocaleProvider><AuditWorkspace preview /></LocaleProvider>);
    const table = await screen.findByRole("table", { name: "审计记录" });
    const opener = within(table).getByRole("button", { name: "audit.records.read" });
    expect(within(opener).getByText("principal-auditor")).toBeTruthy();
    expect(opener.querySelector("time")?.dateTime).toBeTruthy();

    await user.click(opener);
    expect(screen.getByText("principal-auditor")).toBeTruthy();
    expect(screen.getByRole("heading", { level: 1, name: /审计记录 #114/ })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "请求与授权证据", selected: true })).toBeTruthy();
    await user.click(screen.getByRole("tab", { name: "哈希链证据" }));
    expect(within(screen.getByRole("tabpanel", { name: "哈希链证据" })).getByText("记录哈希")).toBeTruthy();
    expect(screen.getByText(/来源服务记录该事件已按自身语义完成/)).toBeTruthy();
    const source = screen.getByText("事件来源").closest("div")!;
    expect(within(source).getByText("AUDIT")).toBeTruthy();
    expect(within(source).getByText("audit.records.read")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "返回审计记录" }));
    expect(await screen.findByRole("table", { name: "审计记录" })).toBeTruthy();
    expect(document.activeElement).toBe(within(screen.getByRole("table", { name: "审计记录" })).getByRole("button", { name: "audit.records.read" }));

    await user.click(screen.getByRole("button", { name: "校验完整性" }));
    expect(screen.getByRole("heading", { level: 1, name: "审计链完整性校验" })).toBeTruthy();
    expect(screen.getByText(/显式读取操作/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "开始校验" }));
    expect(await screen.findByText("已校验到当前链尾")).toBeTruthy();
    expect(screen.getByText("1–114")).toBeTruthy();
  });

  it("clears the verified range when either verification input changes", async () => {
    const user = userEvent.setup();
    render(<LocaleProvider><AuditWorkspace preview /></LocaleProvider>);
    await screen.findByRole("table", { name: "审计记录" });
    await user.click(screen.getByRole("button", { name: "校验完整性" }));
    const verify = screen.getByRole("button", { name: "开始校验" });
    await user.click(verify);
    expect(await screen.findByText("1–114")).toBeTruthy();

    const start = screen.getByRole("spinbutton", { name: "起始序列" });
    await user.clear(start);
    expect(screen.queryByText("已校验到当前链尾")).toBeNull();
    expect(screen.queryByText("1–114")).toBeNull();
    await user.type(start, "2");
    await user.click(verify);
    expect(await screen.findByText("2–114")).toBeTruthy();

    const limit = screen.getByRole("spinbutton", { name: "最大校验记录数" });
    await user.clear(limit);
    await user.type(limit, "2");
    expect(screen.queryByText("已校验到当前链尾")).toBeNull();
    expect(screen.queryByText("2–114")).toBeNull();
    await user.click(verify);
    expect(await screen.findByText("2–3")).toBeTruthy();
  });

  it("keeps the requested range fixed until the audit service replies", async () => {
    const { user, fetchMock } = await renderLiveEvidence({});
    await screen.findByRole("table", { name: "审计记录" });
    await user.click(screen.getByRole("button", { name: "校验完整性" }));
    let respond!: (response: Response) => void;
    fetchMock.mockReturnValueOnce(new Promise<Response>((resolve) => { respond = resolve; }));
    await user.click(screen.getByRole("button", { name: "开始校验" }));
    const inputs = screen.getAllByRole<HTMLInputElement>("spinbutton");
    expect(inputs).toHaveLength(2);
    expect(inputs.every((input) => input.disabled)).toBe(true);
    respond(new Response("{}", { status: 503 }));
    await screen.findByRole("alert");
    expect(inputs.every((input) => !input.disabled)).toBe(true);
    expect(screen.queryByText("已校验到当前链尾")).toBeNull();
  });

  it("explains every audit result without turning evidence into a business outcome", async () => {
    const user = userEvent.setup();
    render(<LocaleProvider><AuditWorkspace preview /></LocaleProvider>);
    await screen.findByRole("table", { name: "审计记录" });
    const cases = [
      { action: "audit.records.read", occurrence: 0, meaning: /不证明相关异步业务的最终结果/ },
      { action: "iam.authorization.decided", occurrence: 0, meaning: /不证明产品已执行请求/ },
      { action: "paas.deployment.created", occurrence: 0, meaning: /不证明 Operation 已完成/ },
      { action: "iam.authorization.decided", occurrence: 1, meaning: /不证明目标资源存在与否/ }
    ] as const;
    for (const item of cases) {
      const table = screen.getByRole("table", { name: "审计记录" });
      await user.click(within(table).getAllByRole("button", { name: item.action })[item.occurrence]!);
      expect(screen.getByText(item.meaning)).toBeTruthy();
      await user.click(screen.getByRole("button", { name: "返回审计记录" }));
      await screen.findByRole("table", { name: "审计记录" });
    }
  });

  it("rejects a preview verification range that starts after the current chain tail", async () => {
    const user = userEvent.setup();
    render(<LocaleProvider><AuditWorkspace preview /></LocaleProvider>);
    await screen.findByRole("table", { name: "审计记录" });

    await user.click(screen.getByRole("button", { name: "校验完整性" }));
    const fromSequence = screen.getByRole("spinbutton", { name: "起始序列" });
    await user.clear(fromSequence);
    await user.type(fromSequence, "115");
    await user.click(screen.getByRole("button", { name: "开始校验" }));

    expect((await screen.findByRole("alert")).textContent).toContain("审计服务返回了不符合契约的数据，页面已拒绝展示。");
    expect(screen.queryByText("已校验到当前链尾")).toBeNull();
  });

  it("keeps pasted audit IDs intact and never broadens an invalid filter", async () => {
    const { user, fetchMock } = await renderLiveEvidence({}, [evidencePage({}), evidencePage({})]);
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: "查询条件" }));
    const actor = screen.getByLabelText("操作者 ID");
    const submit = screen.getByRole("button", { name: "查询" });
    for (const invalid of ["   ", "principal auditor", "a".repeat(129)]) {
      await user.clear(actor);
      await user.click(actor);
      await user.paste(invalid);
      await user.click(submit);
      expect(screen.getByRole("alert").textContent).toContain("操作者 ID");
      expect(fetchMock).toHaveBeenCalledTimes(1);
    }
    await user.clear(actor);
    await user.paste("  principal-auditor  ");
    const key = "k".repeat(128);
    await user.click(screen.getByLabelText("AccessKey ID（可选）"));
    await user.paste(` ${key} `);
    await user.click(submit);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(JSON.parse(fetchMock.mock.calls[1]![1].body).actor).toEqual({
      type: "USER", id: "principal-auditor", accessKeyId: key
    });
  });

  it("collects complete role-session lineage before querying", async () => {
    const user = userEvent.setup();
    render(<LocaleProvider><AuditWorkspace preview /></LocaleProvider>);
    await screen.findByRole("table", { name: "审计记录" });

    await user.click(screen.getByRole("button", { name: "查询条件" }));
    await user.click(screen.getByRole("combobox", { name: "操作者类型" }));
    await user.click(screen.getByRole("option", { name: "角色会话" }));
    expect(screen.getByLabelText("角色会话 ID")).toBeTruthy();
    expect(screen.getByRole("combobox", { name: "角色来源类型" })).toBeTruthy();

    await user.click(screen.getByLabelText("操作者 ID"));
    await user.paste("role-deployer");
    await user.click(screen.getByRole("button", { name: "查询" }));
    expect((await screen.findByRole("alert")).textContent).toContain("请同时填写操作者 ID、角色会话 ID 和角色来源 ID");

    await user.click(screen.getByLabelText("角色会话 ID"));
    await user.paste(" role-session-preview ");
    await user.click(screen.getByLabelText("角色来源 ID"));
    await user.paste(" principal-developer ");
    await user.click(screen.getByRole("button", { name: "查询" }));
    await waitFor(() => expect(screen.getByText("第 1 页 · 1 条记录")).toBeTruthy());
    const matches = within(screen.getByRole("table", { name: "审计记录" }));
    expect(matches.getByRole("cell", { name: /^role-deployer/ })).toBeTruthy();
    expect(within(matches.getByRole("button", { name: "paas.deployment.created" })).getByText("role-deployer")).toBeTruthy();
    expect(screen.queryByLabelText("角色会话 ID")).toBeNull();
    const filterTrigger = screen.getByRole("button", { name: /查询条件.*已应用 1 项/ });
    expect(filterTrigger.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(filterTrigger);
  });
});

describe("EventTimeline", () => {
  const fact = { action: "devops.pipeline-run.completed", requestId: "trace", result: "SUCCEEDED", resourceId: "orders-build",
    occurredAt: "2026-12-01T12:00:00Z", outcome: "CANCELLED", reason: "CANCELLED" };
  const window = { tenantId: "organization-test", kind: "AuditTimelinePage", entries: [fact] };

  it("uses the shared footer to change timeline size and restart opaque cursors", async () => {
    const nextCursor = "t1." + "a".repeat(48);
    const { user, fetchMock } = await renderLiveEvidence({}, [evidencePage({}), { ...window, nextCursor }, window, window]);
    await user.click(await screen.findByRole("button", { name: "操作时间线" }));
    await screen.findByText(fact.resourceId);
    await user.click(screen.getByRole("button", { name: "下一页" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "上一页" })).toHaveProperty("disabled", false));
    await user.click(screen.getByRole("combobox", { name: "每页条数" }));
    await user.click(screen.getByRole("option", { name: "50" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(4));
    expect(JSON.parse(fetchMock.mock.calls[1]![1].body)).toEqual({ pageSize: 10 });
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body)).toEqual({ pageSize: 10, cursor: nextCursor });
    expect(JSON.parse(fetchMock.mock.calls[3]![1].body)).toEqual({ pageSize: 50 });
  });

  it("keeps a verified file prefix separate from a source gap and clears it on scope changes", async () => {
    const site = { name: "orders", tenantId: window.tenantId, state: "ACTIVE", revision: 3, epoch: 1, source: "a".repeat(32),
      certificateFingerprint: "1".repeat(64), receipt: "5".repeat(64), position: 1, coverage: "GAP", canApprove: false, canRequest: false,
      canRevoke: true, verified: false, recent: [{ sequence: 1, occurredAt: fact.occurredAt, receivedAt: fact.occurredAt,
        requestId: "b".repeat(32), method: "POST", status: 202 }] };
    const { user } = await renderLiveEvidence({}, [evidencePage({}), { ...window, sitesEnabled: true }, site,
      { ...site, verified: true }, { ...site, name: "foreign", tenantId: "another-account" }]);
    await user.click(await screen.findByRole("button", { name: "操作时间线" }));
    const field = await screen.findByLabelText("站点来源名称");
    await user.type(field, "orders");
    await user.click(screen.getByRole("button", { name: "查看站点状态" }));
    await user.click(await screen.findByRole("button", { name: "核验接收记录" }));
    await screen.findByText(/已核验前 1 条/);
    expect(screen.getByText("存在未核实缺口")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "批准站点接入" })).toBeNull();
    await user.clear(field);
    expect(screen.queryByText(/已核验前/)).toBeNull();
    await user.type(field, "foreign");
    await user.click(screen.getByRole("button", { name: "查看站点状态" }));
    await screen.findByText(/无法核对站点/);
    expect(screen.queryByText("b".repeat(32))).toBeNull();
  });

  it("distinguishes recording a cancellation from a successful run and restricts the preview author", async () => {
    const { user, fetchMock } = await renderLiveEvidence({}, [evidencePage({}), window, {
      tenantId: window.tenantId, producer: "PAAS", state: "PREVIEWED", revision: 3, eventType: "com.xiak.matrix.installation.ready.v1",
      subscription: "default", subscriptions: ["default"], eventTypes: [{ type: "com.xiak.matrix.installation.ready.v1", label: "ready" }], route: { id: "private", epoch: 1, digest: "a".repeat(64), durable: false }, routes: [{ id: "private", epoch: 1, digest: "a".repeat(64), durable: false }], ratePerSecond: 20, canReplay: false,
      destination: "timeline.v1", canOperate: true, canApprove: false, deliveries: [], more: false
    }]);
    await user.click(await screen.findByRole("button", { name: "操作时间线" }));
    await screen.findByText(/流水线终态 · CANCELLED/);
    expect(screen.queryByText("SUCCEEDED")).toBeNull();
    await user.click(screen.getByRole("button", { name: "查看订阅状态" }));
    await screen.findByText(/待审批/);
    expect(screen.queryByRole("button", { name: "批准此规则" })).toBeNull();
    expect(JSON.parse(fetchMock.mock.calls[2]![1].body)).toEqual({ command: "status", producer: "PAAS", subscription: "default" });
  });

  it("does not silently rebind an approved subscription when a route is replaced", async () => {
    const approved = { id: "regional", epoch: 1, digest: "b".repeat(64), durable: true };
    const { user } = await renderLiveEvidence({}, [evidencePage({}), window, {
      tenantId: window.tenantId, producer: "PAAS", state: "ACTIVE", revision: 5, eventType: "com.xiak.matrix.installation.ready.v1",
      subscription: "default", subscriptions: ["default"], eventTypes: [{ type: "com.xiak.matrix.installation.ready.v1", label: "ready" }], route: approved, routes: [{ ...approved, epoch: 2 }],
      ratePerSecond: 20, canReplay: true, destination: "timeline.v1", canOperate: true, canApprove: false, deliveries: [], more: false
    }]);
    await user.click(await screen.findByRole("button", { name: "操作时间线" }));
    await screen.findByText(/流水线终态 · CANCELLED/);
    await user.click(screen.getByRole("button", { name: "查看订阅状态" }));
    await screen.findByText(/已批准的投递路径不可用/);
    expect(screen.getByText(/regional · v1 · 持久中转/)).toBeTruthy();
    for (const name of ["收取新事件", "创建回放"]) {
      expect(screen.getByRole("button", { name }).hasAttribute("disabled")).toBe(true);
    }
    for (const name of ["暂停", "撤销订阅"]) {
      expect(screen.getByRole("button", { name }).hasAttribute("disabled")).toBe(false);
    }
  });

  it("keeps failed deliveries distinct from a read-only rebuild and requests a scoped approval", async () => {
    const event = { type: "com.xiak.matrix.installation.created.v1", source: "urn:matrix:source:p", subject: "service-installations/orders", data: { result: "ACCEPTED" } };
    const status = { tenantId: window.tenantId, producer: "PAAS", state: "ACTIVE", revision: 5, eventType: event.type, source: event.source,
      subscription: "billing", subscriptions: ["billing", "default"], eventTypes: [{ type: event.type, label: "created" }], route: { id: "regional", epoch: 1, digest: "a".repeat(64), durable: true }, routes: [{ id: "regional", epoch: 1, digest: "a".repeat(64), durable: true }], ratePerSecond: 10, canReplay: true,
      destination: "timeline.v1", canOperate: true, canApprove: false, more: false,
      deliveries: [{ id: "delivery-42", state: "DEAD", event, attempts: 3, failure: "RETRY_EXHAUSTED", canRedrive: false, canApproveRedrive: false }]
    };
    const awaiting = { ...status, deliveries: [{ ...status.deliveries[0], redrive: "REQUESTED" }] };
    const { user, fetchMock } = await renderLiveEvidence({}, [evidencePage({}), window, status, awaiting]);
    await user.click(await screen.findByRole("button", { name: "操作时间线" }));
    const name = await screen.findByLabelText("订阅名称");
    await user.clear(name);
    await user.type(name, "billing");
    await user.click(screen.getByRole("button", { name: "查看订阅状态" }));
    await screen.findByText("重试次数已用尽");
    expect(screen.queryByRole("button", { name: "投递" })).toBeNull();
    expect(screen.getByRole("button", { name: "创建回放" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "申请补发" }));
    await screen.findByText("补发待审批");
    expect(JSON.parse(fetchMock.mock.calls[3]![1].body)).toMatchObject({ subscription: "billing", command: "requestRedrive", deliveryId: "delivery-42", revision: 5 });
    expect(screen.queryByRole("button", { name: "批准补发" })).toBeNull();
    await user.clear(name);
    expect(screen.queryByText("补发待审批")).toBeNull();
  });

  it.each([{ ...window, tenantId: "other" }, { ...window, entries: [{ ...fact, outcome: undefined }] }])("refuses foreign or incomplete results", async (page) => {
    const { user } = await renderLiveEvidence({}, [evidencePage({}), page]);
    await user.click(await screen.findByRole("button", { name: "操作时间线" }));
    await screen.findByText(/无法获取时间线/);
    expect(screen.queryByText("orders-build")).toBeNull();
    expect(screen.queryByRole("button", { name: "查看订阅状态" })).toBeNull();
  });
});

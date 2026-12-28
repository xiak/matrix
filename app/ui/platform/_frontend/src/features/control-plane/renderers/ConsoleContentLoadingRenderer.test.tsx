import { cleanup, render, screen, within } from "@testing-library/react";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { afterEach, describe, expect, it } from "vitest";
import type { ControlPlaneRouteSelection } from "../domain/selection";
import { ConsoleContentLoadingRenderer } from "./ConsoleContentLoadingRenderer";

afterEach(cleanup);

describe("ConsoleContentLoadingRenderer", () => {
  it.each([
    { selection: { section: "overview" }, role: "article", name: "最近服务实例" },
    { selection: { section: "catalog" }, role: "region", name: "产品目录" },
    { selection: { section: "quotas" }, role: "region", name: "服务配额" },
    { selection: { section: "regions" }, role: "region", name: "区域与节点" },
    { selection: { section: "applications" }, role: "article", name: "应用目录" },
    { selection: { section: "resources" }, role: "article", name: "统一资源列表" },
    { selection: { section: "installations" }, role: "article", name: "组织服务实例" },
    { selection: { section: "operations" }, role: "article", name: "操作与任务" },
    { selection: { section: "messages" }, role: "article", name: "消息中心" },
    { selection: { section: "devops", view: "pipelines" }, role: "article", name: "最近流水线" },
    { selection: { section: "devops", view: "environments" }, role: "region", name: "交付环境" },
    { selection: { section: "observability", view: "health" }, role: "article", name: "服务健康" },
    { selection: { section: "observability", view: "alerts" }, role: "article", name: "当前告警" },
    { selection: { section: "logs" }, role: "article", name: "最近日志" },
    { selection: { section: "logs", view: "search" }, role: "article", name: "检索分析" },
    { selection: { section: "logs", view: "topics" }, role: "article", name: "日志主题" },
    { selection: { section: "logs", view: "collection" }, role: "article", name: "采集配置" },
    { selection: { section: "audit" }, role: "article", name: "审计记录" },
    { selection: { section: "access" }, role: "article", name: "概览" },
    { selection: { section: "access", view: "policies" }, role: "article", name: "策略" }
  ] as const)("keeps the $name destination region stable while painting only its data placeholder", ({ selection, role, name }) => {
    render(<LocaleProvider><ConsoleContentLoadingRenderer label={`正在打开${name}…`} selection={selection as ControlPlaneRouteSelection} /></LocaleProvider>);

    const region = screen.getByRole(role, { name });
    const status = within(region).getByRole("status");
    expect(status.getAttribute("aria-label") ?? status.querySelector("[data-visible]")?.textContent).toBe(`正在打开${name}…`);
    expect(status.querySelector("[aria-hidden]")).not.toBeNull();
  });

  it("keeps the cloud overview identity stable instead of showing database loading chrome", () => {
    render(<LocaleProvider><ConsoleContentLoadingRenderer experience label="正在打开控制台总览…" selection={{ section: "overview" }} /></LocaleProvider>);

    expect(screen.getByRole("heading", { level: 2, name: "欢迎使用 Matrix Cloud" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "最近服务实例" })).toBeNull();
    const status = screen.getByRole("status");
    expect(status.querySelector("[data-visible]")?.textContent).toBe("正在打开控制台总览…");
    expect(status.querySelector("[aria-hidden]")).not.toBeNull();
    expect(screen.getByText("常用产品")).toBeTruthy();
    expect(screen.getByText("最近资源")).toBeTruthy();
    expect(screen.getByText("待处理事项")).toBeTruthy();
  });
});

import { act, cleanup, fireEvent, render, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "@/i18n/LocaleProvider";
import { SessionProvider, useSession } from "../application/SessionProvider";
import { previewCredential, previewIamRepository, resetPreviewEnvironment } from "../repositories/previewIamRepository";
import { OwnSessionsPage } from "./OwnSessionsPage";

function Harness() {
  const session = useSession();
  return session.current
    ? <OwnSessionsPage />
    : <button onClick={() => { void session.login("admin", "preview"); }}>进入体验</button>;
}

afterEach(async () => {
  cleanup();
  localStorage.clear();
  await previewIamRepository.logout(previewCredential);
  resetPreviewEnvironment();
});

describe("OwnSessionsPage", () => {
  it("keeps the session table and controls mounted while only its rows load", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const originalList = previewIamRepository.sessions!.list;
    const repository = {
      ...previewIamRepository,
      sessions: {
        ...previewIamRepository.sessions!,
        list: vi.fn(async (credential: string, after?: string) => {
          await gate;
          return originalList(credential, after);
        })
      }
    };
    const screen = render(<LocaleProvider><SessionProvider repository={repository}><Harness /></SessionProvider></LocaleProvider>);
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "进入体验" })));

    const loadingTable = await screen.findByRole("table", { name: "有效登录会话" });
    expect(loadingTable.getAttribute("aria-busy")).toBe("true");
    expect(within(loadingTable).getByRole("columnheader", { name: "会话 ID" })).toBeTruthy();
    expect(within(loadingTable).getByRole("columnheader", { name: "操作" })).toBeTruthy();
    expect(loadingTable.querySelectorAll('tbody tr[aria-hidden="true"]')).toHaveLength(3);
    expect(screen.getByRole("button", { name: "上一页" })).toHaveProperty("disabled", true);
    expect(screen.getByRole("button", { name: "下一页" })).toHaveProperty("disabled", true);

    await act(async () => release());
    expect(await screen.findByText("session-ux-preview-002")).toBeTruthy();
    expect(screen.getByRole("table", { name: "有效登录会话" })).toBe(loadingTable);
    expect(loadingTable.querySelector('tbody tr[aria-hidden="true"]')).toBeNull();
  });

  it("renders fixed semantics immediately and revokes only a confirmed other session", async () => {
    const screen = render(<LocaleProvider><SessionProvider repository={previewIamRepository}><Harness /></SessionProvider></LocaleProvider>);
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "进入体验" })));
    expect(screen.getByRole("heading", { name: "登录会话" })).toBeTruthy();
    expect(screen.getByText(/会话不是物理设备/)).toBeTruthy();
    await waitFor(() => expect(screen.getByText("session-ux-preview-002")).toBeTruthy());

    const table = screen.getByRole("table", { name: "有效登录会话" });
    expect(table.getAttribute("data-mobile-layout")).toBe("grid");
    expect(screen.getByRole("columnheader", { name: "会话 ID" })).toBeTruthy();
    expect(screen.queryByRole("columnheader", { name: /IP/ })).toBeNull();
    expect(screen.queryByRole("columnheader", { name: /最近活动/ })).toBeNull();
    const currentRow = screen.getByText("session-ux-preview").closest("tr");
    expect(currentRow).not.toBeNull();
    expect([...currentRow!.cells].map((cell) => cell.getAttribute("data-label"))).toEqual(["会话 ID", "签发时间", "到期时间", "状态", "操作"]);
    expect(currentRow!.cells).toHaveLength(within(table).getAllByRole("columnheader").length);
    expect(within(currentRow!).getByRole("button", { name: /退出当前会话/ })).toBeTruthy();

    const otherRow = screen.getByText("session-ux-preview-002").closest("tr");
    expect(otherRow).not.toBeNull();
    const inspect = within(otherRow!).getByRole("button", { name: "会话 ID session-ux-preview-002" });
    fireEvent.click(inspect);
    expect(inspect.getAttribute("aria-expanded")).toBe("true");
    const detail = otherRow!.nextElementSibling!;
    expect(detail.querySelector("code")?.textContent).toBe("session-ux-preview-002");
    expect([...detail.querySelectorAll("time")].map(time => time.dateTime)).toEqual(["2026-09-08T03:30:00Z", "2099-09-08T03:30:00Z"]);
    fireEvent.click(inspect);
    expect(inspect.getAttribute("aria-expanded")).toBe("false");
    expect(table.contains(detail)).toBe(false);
    fireEvent.click(within(otherRow!).getByRole("button", { name: "结束会话" }));
    const confirmation = within(otherRow!).getByRole("group", { name: "确认结束登录会话" });
    expect(within(confirmation).getByText("session-ux-preview-002")).toBeTruthy();
    const cancel = within(otherRow!).getByRole("button", { name: "取消" });
    await waitFor(() => expect(document.activeElement).toBe(cancel));
    fireEvent.keyDown(cancel, { key: "Escape" });
    const endSession = within(otherRow!).getByRole("button", { name: "结束会话" });
    expect(document.activeElement).toBe(endSession);
    fireEvent.click(endSession);
    expect(screen.getByText("结束后，该会话的后续受保护请求会被拒绝。")).toBeTruthy();
    await act(async () => fireEvent.click(within(otherRow!).getByRole("button", { name: "确认结束" })));
    await waitFor(() => expect(screen.queryByText("session-ux-preview-002")).toBeNull());
    expect(screen.getByText("登录会话已结束。")).toBeTruthy();
  });

  it("keeps the bulk action stable and confirms it inline before preserving the current session", async () => {
    const screen = render(<LocaleProvider><SessionProvider repository={previewIamRepository}><Harness /></SessionProvider></LocaleProvider>);
    const user = userEvent.setup();
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "进入体验" })));
    await waitFor(() => expect(screen.getByText("session-ux-preview-003")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "更多操作" }));
    await user.click(screen.getByRole("menuitem", { name: "结束其他会话" }));
    const cancel = screen.getByRole("button", { name: "取消" });
    await waitFor(() => expect(document.activeElement).toBe(cancel));
    await user.click(cancel);
    expect(screen.getByRole("button", { name: "更多操作" })).toBe(document.activeElement);
    expect(screen.getByText("session-ux-preview-003")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "更多操作" }));
    await user.click(screen.getByRole("menuitem", { name: "结束其他会话" }));
    expect(screen.getByText("保留当前会话，结束其余登录会话？")).toBeTruthy();
    expect(screen.getByText(/包括后续分页中的会话/)).toBeTruthy();
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "确认结束其他会话" })));
    await waitFor(() => expect(screen.queryByText("session-ux-preview-003")).toBeNull());
    expect(screen.getByText("session-ux-preview")).toBeTruthy();
    expect(screen.getByText("已结束 2 个其他登录会话，当前会话保留。")).toBeTruthy();
  });
});

import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { LocaleProvider, localeStorageKey } from "@/i18n/LocaleProvider";
import { UserReference } from "./UserReference";

const id = "principal-" + "x".repeat(106);
afterEach(() => {
  cleanup();
  localStorage.removeItem(localeStorageKey);
  vi.restoreAllMocks();
});

it("keeps IDs out of the row, copies the exact value and restores keyboard focus", async () => {
  const user = userEvent.setup();
  const row = vi.fn();
  const write = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue(undefined);
  render(<LocaleProvider><div onClick={row}>
    <UserReference userId={id} username="alice" label="审批人" />
  </div></LocaleProvider>);
  expect(document.body.textContent).not.toContain(id);
  const trigger = screen.getByRole("button", { name: /审批人.*alice/ });
  await user.tab();
  await user.keyboard("{Enter}");
  const popup = screen.getByRole("dialog");
  expect(within(popup).getByText(id)).toBeTruthy();
  expect(document.activeElement).toBe(within(popup).getByRole("button", { name: "复制 ID" }));
  await user.keyboard(" ");
  expect(write).toHaveBeenCalledWith(id);
  expect(await within(popup).findByText("已复制")).toBeTruthy();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(trigger);
  expect(row).not.toHaveBeenCalled();
});

it("handles denied clipboard access, identity changes, an absent name and outside clicks", async () => {
  localStorage.setItem(localeStorageKey, "en");
  const user = userEvent.setup();
  vi.spyOn(navigator.clipboard, "writeText").mockRejectedValue(new Error("denied"));
  const view = (userId: string) => <LocaleProvider>
    <UserReference userId={userId} />
    <button>Outside</button>
  </LocaleProvider>;
  const { rerender } = render(view(id));
  await user.click(screen.getByText("View user ID"));
  await user.click(screen.getByRole("button", { name: "Copy ID" }));
  expect((await screen.findByRole("status")).textContent).toContain("manually");
  expect(screen.getByText(id)).toBeTruthy();
  rerender(view("another-id"));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.body.textContent).not.toContain(id);
  await user.click(screen.getByText("View user ID"));
  expect(screen.getByText("another-id")).toBeTruthy();
  await user.click(screen.getByText("Outside"));
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("does not attach an old copy result to another identity or to a reopened panel", async () => {
  const user = userEvent.setup();
  let done!: () => void;
  vi.spyOn(navigator.clipboard, "writeText").mockReturnValue(new Promise<void>((resolve) => { done = resolve; }));
  render(<LocaleProvider>
    <UserReference userId={id} username="first" />
    <UserReference userId="second-id" username="second" iconOnly />
  </LocaleProvider>);
  await user.click(screen.getByText("first"));
  await user.click(screen.getByRole("button", { name: "复制 ID" }));
  await user.click(screen.getByRole("button", { name: /second/ }));
  done();
  await waitFor(() => expect(screen.getByRole("dialog").textContent).toContain("second-id"));
  expect(screen.queryByText("已复制")).toBeNull();
  expect(screen.queryByText(id)).toBeNull();
});

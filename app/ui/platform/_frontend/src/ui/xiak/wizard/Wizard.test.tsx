import { useState } from "react";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { Button, Wizard } from "../index";

afterEach(cleanup);

it("keeps cancel separate from submit and blocks repeat submits while the editor is busy", async () => {
  const cancel = vi.fn();
  const submit = vi.fn();
  const user = userEvent.setup();
  function Editor({ busy = false }) {
    return <Wizard.Page title="Draft" busy={busy} onSubmit={submit} hint="Review required" actions={<>
      <Button variant="secondary" disabled={busy} onClick={cancel}>Cancel</Button>
      <Button type="submit" loading={busy}>Save</Button>
    </>}>
      <input aria-label="Title" />
    </Wizard.Page>;
  }
  const { rerender } = render(<Editor />);
  const form = screen.getByRole("form", { name: "Draft" });
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(cancel).toHaveBeenCalledOnce();
  expect(submit).not.toHaveBeenCalled();
  await user.type(screen.getByLabelText("Title"), "Draft{Enter}");
  expect(submit).toHaveBeenCalledWith(form);
  rerender(<Editor busy />);
  const save = screen.getByRole("button", { name: "Save" });
  expect(save.getAttribute("aria-busy")).toBe("true");
  await user.click(save);
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(submit).toHaveBeenCalledOnce();
  expect(cancel).toHaveBeenCalledOnce();
});

it.each([false, true])("focuses the current heading and separates step navigation from submission (preview=%s)", async (withPreview) => {
  const submitted = vi.fn();
  function Example() {
    const [step, setStep] = useState(0);
    const steps = [{ id: "identity", label: "Identity" }, { id: "review", label: "Review" }];
    return <Wizard
      label="Create identity"
      steps={steps}
      currentStep={step}
      onStepChange={setStep}
      title={steps[step]!.label}
      aside={withPreview && <aside aria-label="Preview">{steps[step]!.label}</aside>}
      onSubmit={(event) => { event.preventDefault(); submitted(); setStep(1); }}
      actions={<Button type="submit">Next</Button>}
    ><input aria-label="Name" /></Wizard>;
  }
  const user = userEvent.setup();
  render(<Example />);
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Identity" }));
  expect((screen.getByRole("button", { name: "Review" }) as HTMLButtonElement).disabled).toBe(true);
  await user.type(screen.getByLabelText("Name"), "Example{Enter}");
  expect(submitted).toHaveBeenCalledTimes(1);
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Review" }));
  if (withPreview) expect(screen.getByRole("complementary", { name: "Preview" }).textContent).toBe("Review");
  await user.click(screen.getByRole("button", { name: "Identity" }));
  expect(submitted).toHaveBeenCalledTimes(1);
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Identity" }));
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Example");
});

it("disables step navigation and form fields while saving", () => {
  render(<Wizard label="Create" steps={[{ id: "one", label: "First" }, { id: "two", label: "Second" }]} currentStep={1} title="Second" onStepChange={vi.fn()} busy onSubmit={vi.fn()} actions={<Button disabled>Saving</Button>}><input aria-label="Name" /></Wizard>);
  expect((screen.getByRole("button", { name: "First" }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByLabelText("Name").closest("fieldset")?.disabled).toBe(true);
});

it("keeps frozen-request progress read-only without pretending a settled unknown result is loading", async () => {
  const retry = vi.fn();
  render(<Wizard label="Create" steps={[{ id: "one", label: "Identity" }, { id: "two", label: "Review" }]} currentStep={1} title="Result unknown" onSubmit={(event) => event.preventDefault()} actions={<Button onClick={retry}>Retry original request</Button>}><p>Original input remains frozen.</p></Wizard>);
  expect((screen.getByRole("button", { name: "Identity" }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByRole("form", { name: "Create" }).getAttribute("aria-busy")).not.toBe("true");
  await userEvent.setup().click(screen.getByRole("button", { name: "Retry original request" }));
  expect(retry).toHaveBeenCalledTimes(1);
});

it("announces the outcome with one heading and retires the editing progress and hint", () => {
  function Example({ done }: { done: boolean }) {
    return <Wizard
      label="Create group"
      steps={[{ id: "input", label: "Details" }, { id: "review", label: "Review" }]}
      currentStep={1}
      completed={done}
      title={done ? "Group created" : "Review"}
      progressLabel="Step 2 of 2"
      hint="Check the account"
      onSubmit={(event) => event.preventDefault()}
      actions={<Button>{done ? "View group" : "Create"}</Button>}
    >{done ? "No policies were attached" : "Readers"}</Wizard>;
  }
  const { rerender } = render(<Example done={false} />);
  const heading = screen.getByRole("heading", { name: "Review" });
  expect(heading.getAttribute("aria-description")).toBe("Step 2 of 2");
  expect(document.activeElement).toBe(heading);
  expect(screen.getByRole("navigation", { name: "Create group" })).toBeTruthy();
  expect(screen.getByText("Check the account")).toBeTruthy();
  screen.getByRole("button", { name: "Create" }).focus();
  rerender(<Example done />);
  const outcome = screen.getByRole("heading", { name: "Group created" });
  expect(document.activeElement).toBe(outcome);
  expect(outcome.hasAttribute("aria-description")).toBe(false);
  expect(screen.queryByRole("navigation")).toBeNull();
  expect(screen.queryByText("Check the account")).toBeNull();
  expect(screen.getByRole("status").textContent).toBe("No policies were attached");
  expect(screen.getByRole("button", { name: "View group" })).toBeTruthy();
});

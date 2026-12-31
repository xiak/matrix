import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ActionMenu, Alert, App, Badge, Button, Checkbox, ChoiceGroup, Dialog, FormField, Input, NativeSelect, Radio, RadioGroup, SearchInput, Select, Switch, Table, TablePagination, useCursorPagination, TableActions, TableSelectionCell, TagEditor, TextArea, TableHistoryProvider, useTableHistory } from "../index";

afterEach(cleanup);
describe("shared themed controls", () => {
  it("isolates resource scopes and rejects late publication after an invalidating command", () => {
    const slot = Symbol("pipelines");
    const scope = {};
    let invalidate!: () => void;
    let finish!: () => void;
    const subscribe = (clear: () => void) => { invalidate = clear; return () => {}; };
    function Directory({ project }: { project: string }) {
      const visit = useTableHistory<number, string>(slot, true, project);
      return <button onClick={() => {
        visit.remember(3, "verified");
        finish = () => visit.remember(4, "late");
      }}>{visit.position ?? 1} · {visit.display ?? "cold"}</button>;
    }
    const app = (project?: string) => <TableHistoryProvider scope={scope} subscribe={subscribe}>
      {project && <Directory project={project} />}</TableHistoryProvider>;
    const ui = render(app("east"));
    fireEvent.click(screen.getByText("1 · cold"));
    ui.rerender(app("west"));
    expect(screen.getByText("1 · cold")).toBeTruthy();
    ui.rerender(app("east"));
    expect(screen.getByText("3 · verified")).toBeTruthy();
    ui.rerender(app());
    invalidate();
    finish();
    ui.rerender(app("east"));
    expect(screen.getByText("1 · cold")).toBeTruthy();
  });

  it("expires old table values independently of position and discards both when the verified scope changes", () => {
    const directory = Symbol("directory");
    function List() {
      const visit = useTableHistory<number, string>(directory);
      return <button onClick={() => visit.remember(4, "West")}>{visit.position ?? 1} · {visit.display ?? "Loading"}</button>;
    }
    const scope = {};
    const page = (visible: boolean, owner = scope) =>
      <TableHistoryProvider scope={owner}>{visible && <List />}</TableHistoryProvider>;
    vi.useFakeTimers();
    try {
      const view = render(page(true));
      fireEvent.click(screen.getByText("1 · Loading"));
      view.rerender(page(false));
      vi.advanceTimersByTime(5_000);
      view.rerender(page(true));
      expect(screen.getByText("4 · West")).toBeTruthy();
      view.rerender(page(false));
      vi.advanceTimersByTime(120_000);
      view.rerender(page(true));
      fireEvent.click(screen.getByText("4 · Loading"));
      view.rerender(page(true, {}));
      expect(screen.getByText("1 · Loading")).toBeTruthy();
      view.rerender(page(true));
      expect(screen.getByText("1 · Loading")).toBeTruthy();
    } finally { vi.useRealTimers(); }
  });

  it("names sections independently of their actions and scopes disabled fields to the section", async () => {
    const user = userEvent.setup();
    const change = vi.fn();
    function Editor({ locked }: { locked: boolean }) {
      return <form aria-label="Pipeline">
        <FormField.Section title="Executor" disabled={locked} actions={<Button onClick={change}>Change</Button>}>
          <FormField label="Name"><Input name="executor" defaultValue="runner" /></FormField>
        </FormField.Section>
        <FormField.Section title="Review"><Checkbox name="grant" defaultChecked>Confirm</Checkbox></FormField.Section>
      </form>;
    }
    const { rerender } = render(<Editor locked />);
    const form = screen.getByRole<HTMLFormElement>("form", { name: "Pipeline" });
    const group = within(screen.getByRole("group", { name: "Executor" }));
    const button = group.getByRole("button", { name: "Change" });
    expect(group.getByRole("heading", { name: "Executor" })).toBeTruthy();
    await user.click(button);
    expect(change).not.toHaveBeenCalled();
    expect(new FormData(form).has("executor")).toBe(false);
    expect(new FormData(form).has("grant")).toBe(true);
    rerender(<Editor locked={false} />);
    await user.click(button);
    expect(change).toHaveBeenCalledOnce();
    expect(new FormData(form).get("executor")).toBe("runner");
  });

  it("names field groups and keeps help and errors associated with the right control", () => {
    render(<form><FormField.Group legend="Tenant">
      <FormField id="tenant" label="Name"><Input id="tenant" /></FormField>
    </FormField.Group><FormField.Group legend="Owner">
      <FormField id="owner" label="Name" hint="Enter a name" error="Required" replaceHintOnError>
        <Input id="owner" aria-describedby="owner-error" />
      </FormField>
    </FormField.Group></form>);
    const tenant = within(screen.getByRole("group", { name: "Tenant" }));
    const owner = within(screen.getByRole("group", { name: "Owner" }));
    expect(tenant.getByRole("textbox", { name: "Name" })).not.toBe(owner.getByRole("textbox", { name: "Name" }));
    expect(owner.getByRole("textbox", { description: "Required" })).toBe(owner.getByLabelText("Name"));
    expect(tenant.queryByRole("alert")).toBeNull();
  });

  it("links implicit fields to their own feedback and retains independent descriptions after correction", async () => {
    const user = userEvent.setup();
    function Fields({ error }: { error?: string }) {
      return <form aria-label="Draft">
        <p id="scope">UTC</p>
        <FormField label="Version" hint="Enter a release" error={error} replaceHintOnError>
          <Input name="version" required aria-describedby="scope" />
        </FormField>
        <FormField label="Description" hint="Plain text"><TextArea name="notes" /></FormField>
        <FormField label="Source" error={error}><NativeSelect name="source" required><option>main</option></NativeSelect></FormField>
      </form>;
    }
    const { rerender } = render(<Fields />);
    const version = screen.getByRole("textbox", { name: "Version", description: "Enter a release UTC" });
    const notes = screen.getByRole("textbox", { description: "Plain text" });
    await user.type(version, "v1");
    rerender(<Fields error="Invalid value" />);
    expect(screen.getByRole("textbox", { description: "Invalid value UTC" })).toBe(version);
    const select = screen.getByRole("combobox", { description: "Invalid value" });
    expect(select.getAttribute("aria-invalid")).toBe("true");
    expect(version.getAttribute("aria-invalid")).toBe("true");
    expect(notes.hasAttribute("aria-invalid")).toBe(false);
    expect(new Set(screen.getAllByRole("alert").map(error => error.id)).size).toBe(2);
    rerender(<Fields />);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("textbox", { description: "Enter a release UTC" })).toBe(version);
    expect(version.hasAttribute("aria-invalid")).toBe(false);
    expect(select.hasAttribute("aria-describedby")).toBe(false);
    expect(document.activeElement).toBe(version);
    expect(new FormData(select.closest("form")!).get("version")).toBe("v1");
  });

  it("preserves local date and second precision while switching from a hint to an error", () => {
    function PlanWindow({ error }: { error?: string }) {
      return <form aria-label="Plan">
        <FormField.Group columns={2}>
          <FormField.DateTime name="start" label="Start" min="2000-01-01T00:00:00" required hint="UTC" error={error} />
          <FormField.DateTime name="end" label="End" disabled />
        </FormField.Group>
      </form>;
    }
    const { rerender } = render(<PlanWindow />);
    const start = screen.getByLabelText("Start") as HTMLInputElement;
    expect(start.id).not.toBe(screen.getByLabelText("End").id);
    expect(document.getElementById(start.getAttribute("aria-describedby")!)?.textContent).toBe("UTC");
    expect(start.validity.valueMissing).toBe(true);
    fireEvent.change(start, { target: { value: "1999-12-31T23:59:59" } });
    expect(start.validity.rangeUnderflow).toBe(true);
    fireEvent.change(start, { target: { value: "2026-12-31T23:59:59" } });
    expect(start.validity.valid).toBe(true);
    rerender(<PlanWindow error="Outside the release window" />);
    expect(screen.getByLabelText("Start")).toBe(start);
    expect(start.getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByRole("alert").id).toBe(start.getAttribute("aria-describedby"));
    expect(start.value).toMatch(/^2026-12-31T23:59:59(?:\.000)?$/);
    expect([...new FormData(start.form!)]).toEqual([["start", start.value]]);
  });

  it("locks only the submitting action, retains its name and releases it on retry", async () => {
    const user = userEvent.setup(), save = vi.fn();
    const { rerender } = render(<Button loading onClick={save}>Save</Button>);
    const action = screen.getByRole("button", { name: "Save" });
    expect(action.getAttribute("aria-busy")).toBe("true");
    await user.click(action);
    expect(save).not.toHaveBeenCalled();
    rerender(<Button disabled onClick={save}>Save</Button>);
    expect(action.hasAttribute("aria-busy")).toBe(false);
    await user.click(action);
    expect(save).not.toHaveBeenCalled();
    rerender(<Button onClick={save}>Save</Button>);
    await user.click(action);
    expect(save).toHaveBeenCalledTimes(1);
  });

  it("keeps native form submission, validity and reset behavior for directory choices", async () => {
    const user = userEvent.setup();
    render(<form><FormField label="Project"><NativeSelect name="project" required>
      <option value="">Choose</option><option value="team">Team</option>
    </NativeSelect></FormField></form>);
    const select = screen.getByRole("combobox", { name: "Project" }) as HTMLSelectElement;
    expect(select.checkValidity()).toBe(false);
    await user.selectOptions(select, "team");
    expect(new FormData(select.form!).get("project")).toBe("team");
    select.form!.reset();
    expect(select.checkValidity()).toBe(false);
  });

  it("leaves Escape to the IME and to the enclosing surface once search is empty", async () => {
    const user = userEvent.setup(), escape = vi.fn();
    function Directory() {
      const [value, setValue] = useState("redis");
      return <div onKeyDown={escape}><SearchInput aria-label="Search" value={value}
        onChange={e => setValue(e.target.value)} clearAction={{ label: "Clear", onClear: () => setValue("") }} /></div>;
    }
    render(<Directory />);
    const search = screen.getByRole("searchbox") as HTMLInputElement;
    search.focus();
    fireEvent.keyDown(search, { key: "Escape", isComposing: true });
    expect(search.value).toBe("redis");
    expect(screen.getByRole("button", { name: "Clear" })).toBeTruthy();
    escape.mockClear();
    await user.keyboard("{Escape}");
    expect(search.value).toBe("");
    expect(document.activeElement).toBe(search);
    expect(escape).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Clear" })).toBeNull();
    await user.keyboard("{Escape}");
    expect(escape).toHaveBeenCalledOnce();
  });

  it("keeps table selection mixed state keyboard-operable without making the row itself an action", async () => {
    const user = userEvent.setup(), select = vi.fn();
    render(<Table aria-label="Users"><thead><tr><TableSelectionCell header label="Select this page" checked="mixed" onChange={select} /><th>Name</th></tr></thead><tbody><tr><td /><td>admin</td></tr></tbody></Table>);
    const checkbox = screen.getByRole("checkbox", { name: "Select this page" }) as HTMLInputElement;
    expect(checkbox.indeterminate).toBe(true);
    expect(checkbox.getAttribute("aria-checked")).toBe("mixed");
    checkbox.focus();
    await user.keyboard(" ");
    expect(select).toHaveBeenCalledWith(true);
  });
  it("keeps the page-selection label in the opt-in stacked table header", async () => {
    const user = userEvent.setup(), select = vi.fn();
    render(<Table aria-label="Policies" mobileLayout="stack"><thead><tr><TableSelectionCell header label="Select page policies" checked={false} onChange={select} /><th scope="col">Policy</th></tr></thead><tbody><tr><td /><td>Reader</td></tr></tbody></Table>);
    const table = screen.getByRole("table", { name: "Policies" });
    expect(table.getAttribute("data-mobile-layout")).toBe("stack");
    const checkbox = within(table).getByRole("checkbox", { name: "Select page policies" });
    expect(checkbox.parentElement?.textContent).toBe("Select page policies");
    await user.click(checkbox.parentElement!);
    expect(select).toHaveBeenCalledWith(true);
  });
  it("expands the chosen record without invoking its action, selecting it or losing focus on Escape", async () => {
    const user = userEvent.setup(), select = vi.fn(), open = vi.fn();
    render(<Table aria-label="Accounts" compact={["main", "summary", "status", "detail", "detail"]}>
      <thead><Table.Row header>
        <TableSelectionCell header label="Select page" checked={false} onChange={select} />
        <th>Name</th><th>Region</th><th>State</th><th>Owner</th><th>Created</th>
      </Table.Row></thead>
      <tbody>{["alpha", "beta"].map(name => <Table.Row key={name} detailLabel={`Details for ${name}`} onClick={open}>
        <TableSelectionCell label={name} checked={name === "beta"} onChange={select} />
        <td><Table.PrimaryAction onClick={open}>{name}</Table.PrimaryAction></td>
        <><td>West</td><td>Active</td></>
        <td data-label="Owner"><a href={`/users/${name}`}>{name} owner</a></td>
        <td data-label="Created">Today</td>
      </Table.Row>)}</tbody>
    </Table>);
    const toggle = screen.getByRole("button", { name: "Details for beta" });
    await user.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByRole("button", { name: "Details for alpha" }).getAttribute("aria-expanded")).toBe("false");
    const fields = toggle.getAttribute("aria-controls")!.split(" ").map(id => document.getElementById(id)?.textContent);
    expect(fields).toEqual(["beta owner", "Today"]);
    screen.getByRole("link", { name: "beta owner" }).focus();
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect((screen.getByRole("checkbox", { name: "beta" }) as HTMLInputElement).checked).toBe(true);
    expect(select).not.toHaveBeenCalled();
    expect(open).not.toHaveBeenCalled();
  });
  it("keeps the header and selection gutter while loading, without interactive placeholder rows", () => {
    render(<Table aria-label="Accounts" compact={["main", "detail", "status"]}>
      <thead><Table.Row header>
        <TableSelectionCell header label="Select page" disabled checked={false} onChange={vi.fn()} />
        <th>Name</th><th>Owner</th><th>State</th>
      </Table.Row></thead>
      <tbody><Table.LoadingRows columns={["selection", "identity", "text", "status"]} rows={2} /></tbody>
    </Table>);
    expect(screen.getAllByRole("columnheader")).toHaveLength(4);
    expect(screen.queryByRole("button", { hidden: true })).toBeNull();
    const table = screen.getByRole("table") as HTMLTableElement;
    const columnRoles = (row: HTMLTableRowElement) => Array.from(row.cells, cell => cell.dataset.track);
    for (const row of Array.from(table.tBodies[0]!.rows)) {
      expect(columnRoles(row)).toEqual(columnRoles(table.tHead!.rows[0]!));
      expect(row.getAttribute("aria-hidden")).toBe("true");
    }
  });
  it("preserves a long policy identifier for assistive technology and copying", () => {
    const name = "MatrixAdministratorAccess";
    render(<Table.PrimaryAction>{name}</Table.PrimaryAction>);
    expect(screen.getByRole("button", { name }).textContent).toBe(name);
  });
  it("keeps primary row navigation semantic for buttons and links", async () => {
    const user = userEvent.setup(), open = vi.fn();
    render(<><Table.PrimaryAction onClick={open}>admin</Table.PrimaryAction><Table.PrimaryAction asChild><a href="/policies/reader">Reader</a></Table.PrimaryAction></>);
    const button = screen.getByRole("button", { name: "admin" });
    expect((button as HTMLButtonElement).type).toBe("button");
    await user.click(button);
    expect(open).toHaveBeenCalledOnce();
    expect(screen.getByRole("link", { name: "Reader" }).getAttribute("href")).toBe("/policies/reader");
  });
  it("pages a controlled collection and preserves the caller's size change contract", async () => {
    const user = userEvent.setup(), size = vi.fn(), prepare = vi.fn();
    function Pages() {
      const [page, setPage] = useState(1);
      return <Table.Footer><TablePagination page={page} pages={2} pageSize={10} pageSizes={[10, 40, 20]}
        onPageChange={setPage} onPageSizeChange={size} onPageSizeFocus={prepare}
        labels={{ summary: `Page ${page} of 2`, pageSize: "Page size", previous: "Previous page", next: "Next page" }} /></Table.Footer>;
    }
    render(<Pages />);
    expect((screen.getByRole("button", { name: "Previous page" }) as HTMLButtonElement).disabled).toBe(true);
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByRole("status").textContent).toBe("Page 2 of 2");
    expect((screen.getByRole("button", { name: "Next page" }) as HTMLButtonElement).disabled).toBe(true);
    expect(prepare).not.toHaveBeenCalled();
    const picker = screen.getByRole("combobox", { name: "Page size" });
    await user.click(picker);
    expect(prepare).toHaveBeenCalledWith(40);
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(picker);
    expect(size).not.toHaveBeenCalled();
    await user.keyboard("{ArrowDown}");
    await user.click(screen.getByRole("option", { name: "20" }));
    expect(size).toHaveBeenCalledWith(20);
  });
  it("keeps the summary and marks just the requested pagination control as busy", () => {
    const next = vi.fn();
    const footer = (pendingStep?: "next" | "size") => <TablePagination mode="cursor" pageSize={10}
      labels={{ summary: "Page 3", pageSize: "Size", previous: "Previous", next: "Next" }}
      onPageSizeChange={vi.fn()} previous={vi.fn()} next={next} pendingStep={pendingStep} />;
    const view = render(footer());
    const step = screen.getByRole("button", { name: "Next" });
    const size = screen.getByRole("combobox", { name: "Size" });
    const summary = screen.getByText("Page 3");
    fireEvent.click(step);
    view.rerender(footer("next"));
    expect(step.getAttribute("aria-busy")).toBe("true");
    expect(size.hasAttribute("aria-busy")).toBe(false);
    expect(screen.getByText("Page 3")).toBe(summary);
    fireEvent.click(step);
    expect(next).toHaveBeenCalledOnce();
    view.rerender(footer("size"));
    expect(size.getAttribute("aria-busy")).toBe("true");
    expect(step.hasAttribute("aria-busy")).toBe(false);
    view.rerender(footer());
    expect(step).toHaveProperty("disabled", false);
    expect(size.hasAttribute("aria-busy")).toBe(false);
    expect(screen.queryByRole("progressbar")).toBeNull();
  });

  it("uses the same footer contract for opaque cursor directories without inventing totals", async () => {
    const user = userEvent.setup(), first = vi.fn(), next = vi.fn(), resize = vi.fn();
    render(<Table.Footer note="Server cursor"><TablePagination mode="cursor" pageSize={10} onPageSizeChange={resize}
      labels={{ summary: "Page 3", pageSize: "Page size", previous: "First page", next: "Next page" }}
      previous={first} next={next} /></Table.Footer>);
    const footer = screen.getByText("Server cursor").parentElement!;
    expect(within(footer).getByRole("status").textContent).toBe("Page 3");
    await user.click(within(footer).getByRole("combobox", { name: "Page size" }));
    await user.click(screen.getByRole("option", { name: "20" }));
    expect(resize).toHaveBeenCalledWith(20);
    expect(within(footer).getByText("Server cursor")).toBeTruthy();
    await user.click(within(footer).getByRole("button", { name: "First page" }));
    await user.click(within(footer).getByRole("button", { name: "Next page" }));
    expect(first).toHaveBeenCalledOnce();
    expect(next).toHaveBeenCalledOnce();
  });
  it("splits authorized windows without dropping a partial page and restarts on resize", async () => {
    const user = userEvent.setup(), read = vi.fn();
    function Directory() {
      const [index, setIndex] = useState(0);
      function visit(nextIndex: number) { read(nextIndex); setIndex(nextIndex); }
      const windows = [Array.from({ length: 23 }, (_, i) => i + 1), [], [24]];
      const pagination = useCursorPagination({
        index, first: () => visit(0), previous: () => visit(index - 1),
        next: index < 2 ? () => visit(index + 1) : undefined
      }).paginate(windows[index]!);
      return <><div data-testid="items">{pagination.rows.join(",")}</div>
        <TablePagination {...pagination.controls} labels={{ summary: "Page " + pagination.page,
          pageSize: "Page size", previous: "Previous", next: "Next" }} /></>;
    }
    render(<Directory />);
    const click = (name: string) => user.click(screen.getByRole("button", { name }));
    const rows = () => screen.getByTestId("items").textContent;
    expect(rows()).toBe("1,2,3,4,5,6,7,8,9,10");
    await click("Next");
    expect(rows()).toBe("11,12,13,14,15,16,17,18,19,20");
    await click("Next");
    expect(rows()).toBe("21,22,23");
    expect(read).not.toHaveBeenCalled();
    await click("Next");
    expect(rows()).toBe("");
    await click("Next");
    expect(rows()).toBe("24");
    expect(screen.getByRole("status").textContent).toBe("Page 5");
    expect(screen.getByRole("button", { name: "Next" })).toHaveProperty("disabled", true);
    await click("Previous");
    await click("Previous");
    expect(rows()).toBe("21,22,23");
    expect(screen.getByRole("status").textContent).toBe("Page 3");
    await click("Next");
    await user.click(screen.getByRole("combobox", { name: "Page size" }));
    await user.click(screen.getByRole("option", { name: "20" }));
    expect(rows()?.split(",")).toHaveLength(20);
    expect(screen.getByRole("status").textContent).toBe("Page 1");
    expect(read.mock.calls).toEqual([[1], [2], [1], [0], [1], [0]]);
  });
  it("returns focus to a stable table command after its menu opens a dialog", async () => {
    const user = userEvent.setup();
    function Commands() {
      const [open, setOpen] = useState(false);
      return <><TableActions label="More actions" hint="Select a row" selectionLabel="1 selected" clearLabel="Clear" onClear={() => {}} actions={[{ id: "review", label: "Review access", onSelect: () => setOpen(true) }]} />
        <Dialog open={open} title="Review" closeLabel="Close review" onClose={() => setOpen(false)}>Selected policy</Dialog></>;
    }
    render(<Commands />);
    const trigger = screen.getByRole("button", { name: "More actions" });
    expect(screen.getByRole("status").compareDocumentPosition(trigger) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(trigger.getAttribute("title")).toBeNull();
    await user.click(trigger);
    await user.click(screen.getByRole("menuitem", { name: "Review access" }));
    expect(screen.getByRole("dialog", { name: "Review" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Close review" }));
    expect(document.activeElement).toBe(trigger);
  });
  it("keeps compact page actions keyboard accessible with disabled reasons and separated destructive commands", async () => {
    const user = userEvent.setup(), edit = vi.fn(), remove = vi.fn();
    render(<ActionMenu label="Page actions" iconOnly actions={[
      { id: "edit", label: "Edit", disabledReason: "Read-only policy", onSelect: edit },
      { id: "copy", label: "Copy", onSelect: edit },
      { id: "delete", label: "Delete", danger: true, onSelect: remove },
    ]} />);
    const trigger = screen.getByRole("button", { name: "Page actions" });
    trigger.focus();
    await user.keyboard("{ArrowDown}");
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("menuitem", { name: "Copy" })));
    expect(screen.getByRole("menuitem", { name: "Edit" }).getAttribute("aria-disabled")).toBe("true");
    const danger = screen.getByRole("menuitem", { name: "Delete" });
    expect(danger.getAttribute("data-danger")).toBe("true");
    expect(danger.previousElementSibling?.getAttribute("role")).toBe("separator");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    expect(screen.queryByRole("menu")).toBeNull();
    expect(edit).not.toHaveBeenCalled();
    expect(remove).not.toHaveBeenCalled();
  });
  it("distinguishes descriptive badges from actual state without dropping their text", () => {
    render(<><Badge>Custom policy</Badge><Badge status="warning">Needs review</Badge></>);
    expect(screen.getByText("Custom policy").hasAttribute("data-status")).toBe(false);
    expect(screen.getByText("Needs review").getAttribute("data-status")).toBe("warning");
  });
  it("edits bounded metadata tags without losing other rows and exposes validation", async () => {
    const user = userEvent.setup();
    function Tags() {
      const [tags, setTags] = useState([{ key: "team", value: "platform" }]);
      const invalid = tags.some((tag) => !tag.key.trim());
      return <TagEditor value={tags} onChange={setTags} limit={2} error={invalid ? "Enter a key" : undefined} labels={{
        key: (index) => "Key " + index, value: (index) => "Value " + index, remove: (index) => "Remove " + index,
        add: "Add tag", empty: "No tags", count: tags.length + "/2"
      }} />;
    }
    render(<Tags />);
    await user.click(screen.getByRole("button", { name: "Add tag" }));
    expect(screen.getByRole("button", { name: "Add tag" }).hasAttribute("disabled")).toBe(true);
    const key = screen.getByLabelText("Key 2");
    expect(key.getAttribute("aria-invalid")).toBe("true");
    expect(document.getElementById(key.getAttribute("aria-describedby")!)?.textContent).toBe("Enter a key");
    await user.type(key, "environment");
    await user.type(screen.getByLabelText("Value 2"), "staging");
    expect(screen.queryByRole("alert")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Remove 1" }));
    expect((screen.getByLabelText("Key 1") as HTMLInputElement).value).toBe("environment");
    expect((screen.getByLabelText("Value 1") as HTMLInputElement).value).toBe("staging");
    expect(screen.getByRole("button", { name: "Add tag" }).hasAttribute("disabled")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Remove 1" }));
    expect(screen.getByText("No tags")).toBeTruthy();
  });
  it("keeps fields, hints and validation exposed through native form semantics", async () => {
    const user = userEvent.setup();
    render(<form>
      <FormField id="name" hint="Use a unique name" label="Name"><Input aria-describedby="name-hint" id="name" invalid required /></FormField>
      <FormField id="draft-name" label="Draft name"><Input id="draft-name" aria-required="true" /></FormField>
      <FormField id="description" label="Description"><TextArea id="description" aria-invalid /></FormField>
      <FormField label="Region"><Select aria-required="true" defaultValue="a" name="region" options={[{ value: "a", label: "Region A" }, { value: "b", label: "Region B" }]} /></FormField>
    </form>);
    const input = screen.getByLabelText("Name") as HTMLInputElement;
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveProperty("required", true);
    expect(screen.getByRole("textbox", { name: "Draft name" }).getAttribute("aria-required")).toBe("true");
    expect(screen.getByRole("textbox", { name: "Description" }).getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByRole("combobox", { name: "Region" }).getAttribute("aria-required")).toBe("true");
    expect(input.getAttribute("aria-invalid")).toBe("true");
    expect(document.getElementById(input.getAttribute("aria-describedby")!)?.textContent).toBe("Use a unique name");
    await user.click(screen.getByRole("combobox", { name: "Region" }));
    expect(screen.getByRole("listbox", { name: "Region" })).toBeTruthy();
    await user.click(screen.getByRole("option", { name: "Region B" }));
    expect(screen.getByRole("combobox", { name: "Region" }).textContent).toBe("Region B");
    expect(new FormData(input.form!).get("region")).toBe("b");
  });
  it("clears a controlled search and returns focus without losing its ref", async () => {
    const user = userEvent.setup();
    function Search() {
      const [value, setValue] = useState("matrix");
      return <SearchInput aria-label="Search" clearAction={value ? { label: "Clear search", onClear: () => setValue("") } : undefined} onChange={(e) => setValue(e.target.value)} value={value} />;
    }
    render(<Search />);
    const search = screen.getByRole("searchbox");
    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect((search as HTMLInputElement).value).toBe("");
    expect(document.activeElement).toBe(search);
    expect(screen.queryByRole("button")).toBeNull();
  });
  it("accepts an immediate reopen after dismissing a picker without changing the choice", async () => {
    const user = userEvent.setup(), change = vi.fn();
    render(<Select aria-label="Team" options={[{ value: "a", label: "A" }, { value: "b", label: "B" }]} onValueChange={change} />);
    const trigger = screen.getByRole("combobox", { name: "Team" });
    await user.click(trigger);
    await user.keyboard("{Escape}");
    await user.click(trigger);
    expect(screen.getByRole("listbox")).toBeTruthy();
    expect(change).not.toHaveBeenCalled();
    await user.click(screen.getByRole("option", { name: "B" }));
    expect(change).toHaveBeenCalledExactlyOnceWith("b");
  });

  it("keeps a long directory navigable and drops options removed between opens", async () => {
    const user = userEvent.setup({ delay: null });
    const commit = vi.fn();
    const options = Array.from({ length: 136 }, (_, index) => ({
      value: String(index), label: `Read application ${index}`, disabled: index === 135
    }));
    const view = (count: number) => <App role="region" aria-label="Console"><App.Base role="main">
      <Select aria-label="Policy" value="0" onValueChange={commit} options={options.slice(0, count)} />
    </App.Base></App>;
    const { rerender } = render(view(options.length));
    const picker = screen.getByRole("combobox", { name: "Policy" });
    await user.click(picker);
    expect(within(screen.getByRole("region", { name: "Console" })).getByRole("listbox")).toBeTruthy();
    expect(within(screen.getByRole("main")).queryByRole("listbox")).toBeNull();
    await user.keyboard("{End}");
    expect(document.activeElement?.textContent).toBe("Read application 134");
    await user.keyboard("{Escape}");
    expect(commit).not.toHaveBeenCalled();
    rerender(view(70));
    await user.click(picker);
    expect(screen.queryByText("Read application 134")).toBeNull();
    await user.keyboard("{End}{Enter}");
    expect(commit).toHaveBeenCalledExactlyOnceWith("69");
    expect(document.activeElement).toBe(picker);
  });

  it("cycles matching choices, skips disabled ends and closes when authorization changes", async () => {
    const user = userEvent.setup({ delay: null });
    const commit = vi.fn();
    const options = [
      { value: "hidden", label: "Account", disabled: true }, { value: "audit", label: "Audit" },
      { value: "api", label: "API" }, { value: "billing", label: "Billing" }, { value: "blocked", label: "Blocked", disabled: true }
    ];
    const control = (disabled: boolean) => <Select aria-label="Service" value="billing" disabled={disabled} onValueChange={commit} options={options} />;
    const { rerender } = render(control(false));
    const trigger = screen.getByRole("combobox", { name: "Service" });
    await user.click(trigger);
    await user.keyboard("a");
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "Audit" }));
    await user.keyboard("ap");
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "API" }));
    await user.keyboard("{End}{ArrowDown}");
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "Audit" }));
    await user.keyboard("{Home}{ArrowUp}");
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "Billing" }));
    rerender(control(true));
    rerender(control(false));
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(commit).not.toHaveBeenCalled();
  });

  it("keeps the first arrow after pointer entry and cancels without committing on immediate reopen", async () => {
    const user = userEvent.setup({ delay: null });
    const commit = vi.fn();
    render(<Select aria-label="Zone" defaultValue="b" onValueChange={commit} options={[
      { value: "a", label: "Alpha" }, { value: "b", label: "Beta" }, { value: "c", label: "Charlie" }
    ]} />);
    const trigger = screen.getByRole("combobox", { name: "Zone" });
    await user.click(trigger);
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "Beta" }));
    await user.keyboard("{ArrowDown}");
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("option", { name: "Charlie" })));
    await user.keyboard("{Escape}");
    await user.click(trigger);
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "Beta" }));
    expect(commit).not.toHaveBeenCalled();
  });

  it("opens at the selected option, skips disabled choices and returns keyboard focus", async () => {
    const user = userEvent.setup();
    render(<Select aria-label="Region" defaultValue="b" options={[{ value: "a", label: "Alpha", disabled: true }, { value: "b", label: "Beta" }, { value: "c", label: "Charlie" }]} />);
    const trigger = screen.getByRole("combobox", { name: "Region" });
    trigger.focus();
    await user.keyboard("{ArrowDown}");
    expect(trigger.getAttribute("aria-haspopup")).toBe("listbox");
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("option", { name: "Beta" })));
    expect(screen.getByRole("option", { name: "Beta" }).getAttribute("aria-selected")).toBe("true");
    await user.keyboard("{Home}");
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "Beta" }));
    await user.keyboard("c{Enter}");
    expect(trigger.textContent).toBe("Charlie");
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    await user.keyboard("{ArrowUp}{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(trigger));
  });
  it("searches descriptions without selecting disabled items or committing a filter on dismissal", async () => {
    const user = userEvent.setup();
    const commit = vi.fn();
    render(<Select aria-label="Choice" onValueChange={commit} defaultValue="a"
      filter={{ label: "Find", clear: "Clear", empty: "No matches" }}
      options={[{ value: "a", label: "First" }, { value: "b", label: "Second", description: "ref-42", disabled: true },
        { value: "c", label: "Third", description: "ref-43", shortLabel: "43" }]} />);
    const trigger = screen.getByRole("combobox", { name: "Choice" });
    await user.click(trigger);
    const input = screen.getByRole("combobox", { name: "Find" });
    expect(document.activeElement).toBe(input);
    await user.type(input, "none{Enter}");
    expect(screen.getByRole("status").textContent).toBe("No matches");
    await user.click(screen.getByRole("button", { name: "Clear" }));
    await user.keyboard("ref{Escape}");
    expect(document.activeElement).toBe(trigger);
    expect(commit).not.toHaveBeenCalled();
    await user.click(trigger);
    await user.keyboard("REF-{Enter}");
    expect(commit).toHaveBeenCalledWith("c");
    expect(trigger.textContent).toBe("43");
  });
  it("keeps a dropdown inside a native dialog and dismisses only that dropdown", async () => {
    const user = userEvent.setup();
    const close = vi.fn();
    render(<App><App.Base><Dialog open title="Create user" closeLabel="Close form" onClose={close}>
      <div data-surface="shell"><Select aria-label="Role" defaultValue="" options={[{ value: "", label: "No grant" }, { value: "reader", label: "Reader" }]} /></div>
    </Dialog></App.Base></App>);
    const trigger = screen.getByRole("combobox", { name: "Role" });
    await user.click(trigger);
    const list = screen.getByRole("listbox");
    expect(list.closest("dialog")).toBe(screen.getByRole("dialog"));
    expect(list.getAttribute("data-surface")).toBe("shell");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(close).not.toHaveBeenCalled();
    await waitFor(() => expect(document.activeElement).toBe(trigger));
  });
  it.each([false, true])("closes a select on Tab (backwards: %s) so keyboard users can continue through the form", async (shift) => {
    const user = userEvent.setup();
    render(<><Input aria-label="Before" /><Select aria-label="Region" defaultValue="a" options={[{ value: "a", label: "Alpha" }, { value: "b", label: "Beta" }]} /><Input aria-label="After" /></>);
    const trigger = screen.getByRole("combobox", { name: "Region" });
    trigger.focus();
    await user.keyboard("{ArrowDown}");
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("option", { name: "Alpha" })));
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(screen.getByRole("option", { name: "Beta" }));
    await user.tab({ shift });
    expect(screen.queryByRole("listbox")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    expect(trigger.textContent).toBe("Beta");
    await user.tab({ shift });
    expect(document.activeElement).toBe(screen.getByRole("textbox", { name: shift ? "Before" : "After" }));
  });
  it("keeps the committed value when Escape cancels an explored option", async () => {
    const user = userEvent.setup();
    const onValueChange = vi.fn();
    render(<Select aria-label="Region" defaultValue="a" onValueChange={onValueChange} options={[{ value: "a", label: "Alpha" }, { value: "b", label: "Beta" }]} />);
    const trigger = screen.getByRole("combobox", { name: "Region" });
    await user.click(trigger);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("option", { name: "Alpha" })));
    await user.keyboard("{ArrowDown}{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    expect(trigger.textContent).toBe("Alpha");
    expect(onValueChange).not.toHaveBeenCalled();
  });
  it("allows outside focus and never opens a disabled dropdown", async () => {
    const user = userEvent.setup();
    const options = [{ value: "a", label: "Alpha" }];
    render(<><Select aria-label="Available" options={options} /><Input aria-label="Name" /><Select aria-label="Disabled" disabled options={options} /></>);
    await user.click(screen.getByRole("combobox", { name: "Disabled" }));
    expect(screen.queryByRole("listbox")).toBeNull();
    await user.click(screen.getByRole("combobox", { name: "Available" }));
    expect(screen.getByRole("listbox")).toBeTruthy();
    const input = screen.getByRole("textbox", { name: "Name" });
    await user.click(input);
    expect(screen.queryByRole("listbox")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(input));
  });
  it("preserves required validation, empty values and native form reset", async () => {
    const user = userEvent.setup();
    const submit = vi.fn((event: React.FormEvent) => event.preventDefault());
    render(<form aria-label="Configuration" onSubmit={submit}>
      <Select aria-label="Region" name="region" placeholder="Choose a region" required options={[{ value: "a", label: "Alpha" }, { value: "b", label: "Beta" }]} />
      <Button type="submit">Save</Button><Button type="reset">Reset</Button>
    </form>);
    const trigger = screen.getByRole("combobox", { name: "Region" });
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(submit).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(trigger);
    expect(trigger.getAttribute("aria-invalid")).toBe("true");
    await user.click(trigger);
    await user.click(screen.getByRole("option", { name: "Beta" }));
    expect(trigger.getAttribute("aria-invalid")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(submit).toHaveBeenCalledOnce();
    expect(new FormData(screen.getByRole("form") as HTMLFormElement).get("region")).toBe("b");
    await user.click(screen.getByRole("button", { name: "Reset" }));
    expect(trigger.textContent).toBe("Choose a region");
    expect(new FormData(screen.getByRole("form") as HTMLFormElement).get("region")).toBe("");
  });
  it("keeps native radio exclusivity, checkbox toggling and disabled behavior", async () => {
    const user = userEvent.setup();
    function Choices() {
      const [value, setValue] = useState("dark");
      return <><RadioGroup label="Theme" onValueChange={setValue} options={[{ value: "dark", label: "Dark" }, { value: "light", label: "Light" }]} value={value} />
        <Checkbox name="confirm">I understand</Checkbox><Checkbox disabled>Unavailable</Checkbox></>;
    }
    render(<Choices />);
    await user.click(screen.getByRole("radio", { name: "Light" }));
    expect((screen.getByRole("radio", { name: "Dark" }) as HTMLInputElement).checked).toBe(false);
    expect((screen.getByRole("radio", { name: "Light" }) as HTMLInputElement).checked).toBe(true);
    await user.click(screen.getByRole("checkbox", { name: "I understand" }));
    expect((screen.getByRole("checkbox", { name: "I understand" }) as HTMLInputElement).checked).toBe(true);
    await user.click(screen.getByRole("checkbox", { name: "Unavailable" }));
    expect((screen.getByRole("checkbox", { name: "Unavailable" }) as HTMLInputElement).checked).toBe(false);
  });
  it("keeps switches keyboard accessible and honors group disabling and native form values", async () => {
    const user = userEvent.setup(), submit = vi.fn();
    function Settings({ locked }: { locked: boolean }) {
      const [required, setRequired] = useState(false);
      return <form aria-label="Plan" onSubmit={submit}>
        <ChoiceGroup legend="Checks" disabled={locked}>
          <Switch name="required" checked={required} onChange={event => setRequired(event.currentTarget.checked)}>Require plan</Switch>
        </ChoiceGroup>
      </form>;
    }
    const { rerender } = render(<Settings locked={false} />);
    const control = screen.getByRole("switch", { name: "Require plan" }) as HTMLInputElement;
    const values = () => [...new FormData(control.form!)];
    await user.click(screen.getByText("Require plan"));
    expect(values()).toEqual([["required", "on"]]);
    await user.keyboard("[Space]");
    expect(control.checked).toBe(false);
    expect(values()).toEqual([]);
    await user.keyboard("[Space]");
    rerender(<Settings locked />);
    await user.click(screen.getByText("Require plan"));
    expect(control.checked).toBe(true);
    expect(values()).toEqual([]);
    expect(submit).not.toHaveBeenCalled();
  });
  it("allows selecting a radio or a checkbox by its description without losing the group name", async () => {
    const user = userEvent.setup();
    render(<form aria-label="Sources"><ChoiceGroup legend="Repositories">
      <Radio name="repo" value="a" defaultChecked>First</Radio>
      <Radio name="repo" value="b" description="Branch two">Second</Radio>
      <Checkbox name="check" value="compile" description="Build package">Compile</Checkbox>
    </ChoiceGroup></form>);
    expect(screen.getByRole("group", { name: "Repositories" })).toBeTruthy();
    await user.click(screen.getByText("Branch two"));
    await user.click(screen.getByText("Build package"));
    expect([...new FormData(screen.getByRole("form") as HTMLFormElement)]).toEqual([["repo", "b"], ["check", "compile"]]);
  });
  it("styles a real link as a button without nesting interactive elements", async () => {
    const onClick = vi.fn((event: React.MouseEvent) => event.preventDefault());
    const user = userEvent.setup();
    render(<Button asChild><a href="/console/" onClick={onClick}>Dashboard</a></Button>);
    const link = screen.getByRole("link", { name: "Dashboard" });
    expect(screen.queryByRole("button")).toBeNull();
    expect(link.getAttribute("href")).toBe("/console/");
    await user.click(link);
    expect(onClick).toHaveBeenCalledTimes(1);
  });
  it("keeps tables native and scrollable, with status announcements separate from data", () => {
    render(<><Table aria-label="Resources"><thead><tr><th scope="col">Name</th></tr></thead><tbody><tr><td>PostgreSQL</td></tr></tbody></Table><Alert status="danger">Could not save</Alert><Alert status="success">Saved</Alert></>);
    const table = screen.getByRole("table", { name: "Resources" });
    expect(within(table).getByRole("columnheader", { name: "Name" }).getAttribute("scope")).toBe("col");
    expect(screen.getByRole("region", { name: "Resources" }).tabIndex).toBe(0);
    expect(screen.getByRole("alert").textContent).toContain("Could not save");
    expect(screen.getByRole("status").textContent).toContain("Saved");
  });
  it("binds folded fields to the same header, placeholder and record tracks on refresh", () => {
    const directory = (loading: boolean) => {
      const columns = Table.columns({
        name: { label: "Job", shape: "identity" },
        owner: { label: "Owner", shape: "text", foldAt: "narrow" },
        date: { label: "Created", shape: "date", foldAt: "compact" },
        status: { label: "State", shape: "status" }
      });
      return <Table aria-label="Jobs" mobileLayout="grid">{columns.head}
        <tbody>{loading ? columns.loadingRows(2) : <tr>
          <td {...columns.cell("name")}>Deploy<Table.Compact at="narrow"><small>Team A</small></Table.Compact></td>
          <td {...columns.cell("owner")}>Team A</td>
          <td {...columns.cell("date")}>Today</td>
          <td {...columns.cell("status")}>Ready</td>
        </tr>}</tbody>
      </Table>;
    };
    const page = render(directory(true));
    const table = screen.getByRole("table", { name: "Jobs" }) as HTMLTableElement;
    const header = table.tHead;
    const visibleAt = (row: HTMLTableRowElement, folded: string[]) =>
      [...row.cells].filter(cell => !folded.includes(cell.dataset.foldAt ?? "")).map(cell => cell.dataset.label ?? cell.textContent);
    for (const loading of [true, false, true]) {
      page.rerender(directory(loading));
      expect(table.tHead).toBe(header);
      expect(table.rows.length).toBe(loading ? 3 : 2);
      for (const row of table.rows) {
        expect(visibleAt(row, [])).toEqual(["Job", "Owner", "Created", "State"]);
        expect(visibleAt(row, ["compact"])).toEqual(["Job", "Owner", "State"]);
        expect(visibleAt(row, ["compact", "narrow"])).toEqual(["Job", "State"]);
      }
    }
  });
  it.each(["stack", "grid"] as const)("shares one column header between placeholders and records in %s tables", layout => {
    const directory = (pending: boolean) => <Table aria-label="Jobs" mobileLayout={layout} aria-busy={pending}>
      <Table.Head labels={["Job", "State"]} />
      <tbody>{pending ? <Table.LoadingRows rows={3} columns={["identity", "status"]} /> :
        ["A", "B", "C"].map(job => <tr key={job}><td>{job}</td><td>Ready</td></tr>)}</tbody>
    </Table>;
    const page = render(directory(true));
    const table = screen.getByRole("table", { name: "Jobs" }) as HTMLTableElement;
    const header = table.tHead;
    expect(within(table).getAllByRole("columnheader").map(node => node.textContent)).toEqual(["Job", "State"]);
    expect(within(table).queryByRole("cell")).toBeNull();
    expect([...table.rows].map(row => row.cells.length)).toEqual([2, 2, 2, 2]);
    page.rerender(directory(false));
    expect(screen.getByRole("table", { name: "Jobs" })).toBe(table);
    expect(table.tHead).toBe(header);
    expect(within(table).getAllByRole("row")).toHaveLength(4);
    expect(within(table).getAllByRole("columnheader")).toHaveLength(2);
    expect([...table.rows].map(row => row.cells.length)).toEqual([2, 2, 2, 2]);
  });
  it("keeps compact column metadata paired with the native header", () => {
    render(<Table aria-label="Policy sources" mobileLayout="stack"><thead><tr><th scope="col">Policy</th><th scope="col">Source</th></tr></thead><tbody><tr><td data-label="Policy">Read logs</td><td data-label="Source">Release group</td></tr></tbody></Table>);
    const table = screen.getByRole("table", { name: "Policy sources" });
    expect(table.getAttribute("data-mobile-layout")).toBe("stack");
    expect(within(table).getByText("Read logs").getAttribute("data-label")).toBe("Policy");
    expect(within(table).getByText("Release group").getAttribute("data-label")).toBe("Source");
    expect(within(table).getAllByRole("columnheader").map((header) => header.getAttribute("scope"))).toEqual(["col", "col"]);
  });
});

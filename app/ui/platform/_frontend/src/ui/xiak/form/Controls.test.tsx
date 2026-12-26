import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ActionMenu, Alert, Badge, Button, Checkbox, Dialog, FormField, Input, NativeSelect, RadioGroup, SearchInput, Select, Table, TablePagination, TableActions, TableSelectionCell, TagEditor, TextArea } from "../index";

afterEach(cleanup);
describe("shared themed controls", () => {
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
    const user = userEvent.setup(), size = vi.fn();
    function Pages() {
      const [page, setPage] = useState(1);
      return <Table.Footer><TablePagination page={page} pages={2} pageSize={10} onPageChange={setPage} onPageSizeChange={size} labels={{ summary: `Page ${page} of 2`, pageSize: "Page size", previous: "Previous page", next: "Next page" }} /></Table.Footer>;
    }
    render(<Pages />);
    expect((screen.getByRole("button", { name: "Previous page" }) as HTMLButtonElement).disabled).toBe(true);
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByRole("status").textContent).toBe("Page 2 of 2");
    expect((screen.getByRole("button", { name: "Next page" }) as HTMLButtonElement).disabled).toBe(true);
    await user.click(screen.getByRole("combobox", { name: "Page size" }));
    await user.click(screen.getByRole("option", { name: "20" }));
    expect(size).toHaveBeenCalledWith(20);
  });
  it("uses the same footer contract for opaque cursor directories without inventing totals", async () => {
    const user = userEvent.setup(), first = vi.fn(), next = vi.fn();
    render(<Table.Footer note="Server cursor"><TablePagination mode="cursor" summary="Page 3" previous={{ label: "First page", disabled: false, onClick: first }} next={{ label: "Next page", disabled: false, onClick: next }} /></Table.Footer>);
    const footer = screen.getByText("Server cursor").parentElement!;
    expect(within(footer).getByRole("status").textContent).toBe("Page 3");
    expect(within(footer).queryByRole("combobox")).toBeNull();
    expect(within(footer).getByText("Server cursor")).toBeTruthy();
    await user.click(within(footer).getByRole("button", { name: "First page" }));
    await user.click(within(footer).getByRole("button", { name: "Next page" }));
    expect(first).toHaveBeenCalledOnce();
    expect(next).toHaveBeenCalledOnce();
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
    const view = (count: number) => <Select aria-label="Policy" value="0" onValueChange={commit} options={options.slice(0, count)} />;
    const { rerender } = render(view(options.length));
    const picker = screen.getByRole("combobox", { name: "Policy" });
    await user.click(picker);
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
  it("keeps a dropdown inside a native dialog and dismisses only that dropdown", async () => {
    const user = userEvent.setup();
    const close = vi.fn();
    render(<Dialog open title="Create user" closeLabel="Close form" onClose={close}>
      <div data-surface="shell"><Select aria-label="Role" defaultValue="" options={[{ value: "", label: "No grant" }, { value: "reader", label: "Reader" }]} /></div>
    </Dialog>);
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
  it("keeps stacked mobile tables native and gives every compact value its column label", () => {
    render(<Table aria-label="Policy sources" mobileLayout="stack"><thead><tr><th scope="col">Policy</th><th scope="col">Source</th></tr></thead><tbody><tr><td data-label="Policy">Read logs</td><td data-label="Source">Release group</td></tr></tbody></Table>);
    const table = screen.getByRole("table", { name: "Policy sources" });
    expect(table.getAttribute("data-mobile-layout")).toBe("stack");
    expect(within(table).getByText("Read logs").getAttribute("data-label")).toBe("Policy");
    expect(within(table).getByText("Release group").getAttribute("data-label")).toBe("Source");
    expect(within(table).getAllByRole("columnheader").map((header) => header.getAttribute("scope"))).toEqual(["col", "col"]);
  });
});

import { useState } from "react";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ExpandableFilters, TableToolbar, type TableToolbarLabels } from "./TableToolbar";

afterEach(cleanup);
const labels: TableToolbarLabels = { filters: "Filters", clearSearch: "Clear search", clearFilters: "Clear filters", removeFilter: (label) => "Remove " + label };
function Collection() {
  const [query, setQuery] = useState("");
  const [state, setState] = useState("all");
  const [type, setType] = useState("all");
  return <TableToolbar labels={labels} search={{ label: "Search users", value: query, onChange: setQuery }} filters={[
    { id: "state", label: "State", value: state, onChange: setState, options: [{ value: "all", label: "All states" }, { value: "active", label: "Active" }] },
    { id: "type", label: "Type", value: type, onChange: setType, options: [{ value: "all", label: "All types" }, { value: "subuser", label: "Subuser" }] }
  ]} status={`${state}/${type}/${query}`} />;
}

describe("TableToolbar collection search", () => {
  it("stages a filter set until apply and dismisses the innermost menu first", async () => {
    const user = userEvent.setup();
    const apply = vi.fn();
    const options = [{ value: "", label: "All" }, { value: "live", label: "Live" }];
    render(<>
      <ExpandableFilters label="Filters" applyLabel="Apply" clearLabel="Clear" onApply={apply}
        fields={[{ id: "state", label: "State", value: "", defaultValue: "", options },
          { id: "type", label: "Type", value: "", defaultValue: "", options }]} />
      <button>Outside</button>
    </>);
    const trigger = screen.getByRole("button", { name: "Filters" });
    const state = () => screen.getByRole("combobox", { name: "State" });
    expect(screen.queryByRole("dialog")).toBeNull();
    await user.click(trigger);
    expect(document.activeElement).toBe(state());
    await user.click(state());
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(state());
    await user.click(state());
    await user.click(screen.getByRole("option", { name: "Live" }));
    await user.keyboard("{Escape}");
    expect(document.activeElement).toBe(trigger);
    await user.click(trigger);
    expect(state().textContent).toBe("All");
    await user.click(screen.getByRole("button", { name: "Outside" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(apply).not.toHaveBeenCalled();
    await user.click(trigger);
    for (const select of screen.getAllByRole("combobox")) {
      await user.click(select);
      await user.click(screen.getByRole("option", { name: "Live" }));
    }
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect(apply.mock.calls).toEqual([[{ state: "live", type: "live" }]]);
    expect(document.activeElement).toBe(trigger);
  });

  it("submits only valid exact queries and clears the applied value even if its draft is empty", async () => {
    const user = userEvent.setup();
    const run = vi.fn();
    function Lookup() {
      const [draft, edit] = useState("");
      const [applied, apply] = useState("");
      return <TableToolbar variant="plain" labels={labels}
        search={{ name: "version", label: "Version", value: draft, onChange: edit, invalid: draft.includes(" "),
          submit: { label: "Search", action: "search", applied, onSubmit: value => { apply(value); run(value); } } }}
        tools={<button>Calendar</button>} />;
    }
    render(<Lookup />);
    const field = screen.getByRole("searchbox", { name: "Version" });
    await user.type(field, "a b{Enter}");
    expect(run).not.toHaveBeenCalled();
    await user.keyboard("{Escape}");
    expect(run).not.toHaveBeenCalled();
    await user.type(field, "v2");
    expect(run).not.toHaveBeenCalled();
    await user.keyboard("{Enter}");
    expect(run.mock.calls).toEqual([["v2"]]);
    await user.clear(field);
    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect(run.mock.calls).toEqual([["v2"], [""]]);
    expect(document.activeElement).toBe(field);
    expect(screen.queryByRole("button", { name: "Clear search" })).toBeNull();
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Search" }));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Calendar" }));
  });

  it("discloses structured filters and keeps removable criteria visible when collapsed", async () => {
    const user = userEvent.setup();
    render(<Collection />);
    expect(screen.getAllByRole("searchbox")).toHaveLength(1);
    expect(screen.queryByRole("combobox")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Filters" }));
    expect(screen.getByRole("combobox", { name: "State" }).getAttribute("data-size")).toBe("default");
    expect(screen.getByRole("combobox", { name: "Type" }).getAttribute("data-size")).toBe("default");
    await user.click(screen.getByRole("combobox", { name: "State" }));
    await user.click(screen.getByRole("option", { name: "Active" }));
    expect(screen.getByRole("button", { name: "Remove State: Active" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Filters 1" }));
    expect(screen.queryByRole("combobox")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Remove State: Active" }));
    expect(screen.getByRole("status").textContent).toBe("all/all/");
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Filters" }));
  });

  it("resets structured conditions together without clearing the independent keyword", async () => {
    const user = userEvent.setup();
    render(<Collection />);
    await user.type(screen.getByRole("searchbox"), "lin");
    await user.click(screen.getByRole("button", { name: "Filters" }));
    for (const [name, value] of [["State", "Active"], ["Type", "Subuser"]]) {
      await user.click(screen.getByRole("combobox", { name }));
      await user.click(screen.getByRole("option", { name: value }));
    }
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByRole("status").textContent).toBe("all/all/lin");
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Filters" }));
    expect(screen.getByRole("button", { name: "Filters" }).getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByRole("group", { name: "Filters" })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect(screen.getByRole("status").textContent).toBe("all/all/");
  });

  it("closes filters from the clear action while retaining the selected condition and keyword", async () => {
    const user = userEvent.setup();
    render(<Collection />);
    const filter = screen.getByRole("button", { name: "Filters" });
    expect(filter.hasAttribute("aria-controls")).toBe(false);
    await user.type(screen.getByRole("searchbox"), "lin");
    await user.click(filter);
    expect(filter.getAttribute("aria-controls")).toBe(screen.getByRole("group", { name: "Filters" }).id);
    await user.click(screen.getByRole("combobox", { name: "State" }));
    await user.click(screen.getByRole("option", { name: "Active" }));
    screen.getByRole("button", { name: "Clear filters" }).focus();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("group", { name: "Filters" })).toBeNull();
    expect(document.activeElement).toBe(filter);
    expect(filter.hasAttribute("aria-controls")).toBe(false);
    expect(screen.getByRole("status").textContent).toBe("active/all/lin");
    expect(screen.getByRole("button", { name: "Remove State: Active" })).toBeTruthy();
  });

  it("uses Escape for the nested select first, then closes filters and restores trigger focus", async () => {
    const user = userEvent.setup();
    render(<Collection />);
    await user.click(screen.getByRole("button", { name: "Filters" }));
    await user.click(screen.getByRole("combobox", { name: "State" }));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(screen.getByRole("group", { name: "Filters" })).toBeTruthy();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("group", { name: "Filters" })).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Filters" }));
  });
});

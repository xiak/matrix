import { createContext, Profiler, useContext, useRef, useState } from "react";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CreateButton } from "../button/Button";
import { ContentPage, PageHeader, useContentPageRecheck, type PageCommandsHandle } from "./ContentPage";

afterEach(cleanup);

describe("ContentPage context heading", () => {
  it("keeps a single named back button before form actions and uses the current destination", async () => {
    const user = userEvent.setup();
    const stale = vi.fn(), leave = vi.fn(), submit = vi.fn();
    const form = (busy: boolean) => <form onSubmit={e => { e.preventDefault(); submit(); }}>
      <PageHeader title="Edit template"
        back={{ label: busy ? "Back to workflow" : "Back to templates", disabled: busy, onClick: busy ? stale : leave }}
        actions={<button type="submit">Save</button>} />
    </form>;
    const view = render(form(true));
    const parent = screen.getByRole("button", { name: "Back to workflow" });
    await user.click(parent);
    expect(stale).not.toHaveBeenCalled();
    view.rerender(form(false));
    expect(screen.getByRole("button", { name: "Back to templates" })).toBe(parent);
    expect(parent.title).toBe("Back to templates");
    await user.tab();
    expect(document.activeElement).toBe(parent);
    await user.keyboard("{Enter}");
    expect(leave).toHaveBeenCalledOnce();
    expect(submit).not.toHaveBeenCalled();
  });

  it("keeps the named create action after refresh and never submits its surrounding form", async () => {
    const user = userEvent.setup();
    const create = vi.fn(), submit = vi.fn(), refresh = vi.fn();
    const directory = (locked: boolean) => <form onSubmit={e => { e.preventDefault(); submit(); }}>
      <PageHeader title="Tasks" refresh={{ label: "Refresh", onClick: refresh }}
        actions={<CreateButton label="New task" aria-haspopup="dialog" disabled={locked} onClick={create} />} />
    </form>;
    const view = render(directory(true));
    const trigger = screen.getByRole("button", { name: "New task" });
    expect(trigger.getAttribute("aria-haspopup")).toBe("dialog");
    await user.click(trigger);
    expect(create).not.toHaveBeenCalled();
    view.rerender(directory(false));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Refresh" }));
    await user.tab();
    expect(document.activeElement).toBe(trigger);
    await user.keyboard("{Enter}");
    expect(create).toHaveBeenCalledOnce();
    expect(submit).not.toHaveBeenCalled();
    expect(refresh).not.toHaveBeenCalled();
  });

  it("keeps optional search local until typing and restores active criteria without taking focus", async () => {
    const user = userEvent.setup();
    const changed = vi.fn();
    const refresh = vi.fn();
    function Directory({ restored = "" }: { restored?: string }) {
      const [query, setQuery] = useState(restored);
      return <PageHeader title="Projects" refresh={{ label: "Refresh", onClick: refresh }}
        search={{ name: "project-search", label: "Find projects", value: query,
          labels: { clearSearch: "Clear", collapseSearch: "Collapse" },
          onChange: value => { changed(value); setQuery(value); } }} />;
    }
    const view = render(<Directory />);
    const toggle = screen.getByRole("button", { name: "Find projects" });
    expect(screen.queryByRole("searchbox")).toBeNull();
    await user.click(toggle);
    const field = screen.getByRole("searchbox");
    expect(document.activeElement).toBe(field);
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("searchbox")).toBe(field);
    await user.click(toggle);
    expect(changed).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(toggle);
    view.rerender(<Directory key="restored" restored="Shop" />);
    const restored = screen.getByRole("searchbox");
    expect(restored).toHaveProperty("value", "Shop");
    expect(document.activeElement).not.toBe(restored);
    await user.click(screen.getByRole("button", { name: "Clear" }));
    expect(document.activeElement).toBe(restored);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("searchbox")).toBeNull();
    expect(changed.mock.calls).toEqual([[""]]);
  });

  it("shares a module toolbar with search, keeping a stable focus target and a distinct detail title", () => {
    const page = (detail: boolean, rechecking = false) => <ContentPage rechecking={rechecking}>
      <ContentPage.Header title="Projects" moduleTitle="Projects" navigationFocusKey={detail ? "entry" : "list"} />
      <ContentPage.Body>
        {detail ? <ContentPage.Heading title="Billing" back={{ label: "Back", onClick: vi.fn() }} /> : <>
          <ContentPage.Heading title="Projects" actions={<button>Create</button>} />
          <ContentPage.Directory role="region" aria-label="All projects" search={<input type="search" aria-label="Search projects" />}>All projects</ContentPage.Directory>
        </>}
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false));
    const title = screen.getByRole("heading", { level: 1, name: "Projects" });
    const toolbar = title.closest("header")!;
    expect(toolbar.hasAttribute("data-module-heading")).toBe(true);
    const search = screen.getByRole("searchbox");
    expect(within(toolbar).queryByRole("button")).toBeNull();
    expect(within(screen.getByRole("region")).getByRole("button", { name: "Create" })).toBeTruthy();
    view.rerender(page(false, true));
    expect(search.closest("[inert]")).toBeTruthy();
    view.rerender(page(false));
    expect(screen.getByRole("searchbox")).toBe(search);
    expect(search.closest("[inert]")).toBeNull();
    view.rerender(page(true));
    expect(toolbar.hasAttribute("data-module-heading")).toBe(false);
    expect(screen.getByRole("heading", { level: 1, name: "Billing" })).toBe(title);
    expect(document.activeElement).toBe(title);
    expect(within(toolbar).getByRole("button", { name: "Back" })).toBeTruthy();
    expect(screen.queryByRole("searchbox")).toBeNull();
  });

  it("keeps the page title and local commands together without duplicating the frame heading", async () => {
    const user = userEvent.setup();
    const back = vi.fn(), refresh = vi.fn(), create = vi.fn();
    const page = (readOnly: boolean) => <ContentPage>
      <ContentPage.Header title="DevOps" moduleTitle="Repositories" />
      <ContentPage.Body>
        <PageHeader title="Repositories" scrollKey="repos" focus context="Shop"
          back={{ label: "Back to workspace", onClick: back }}
          refresh={{ label: "Refresh", onClick: refresh }}
          actions={!readOnly && <button onClick={create}>Add repository</button>} />
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false));
    const title = screen.getByRole("heading", { name: "Repositories", level: 1 });
    expect(document.activeElement).toBe(title);
    const row = within(screen.getByText("Shop").closest("header")!);
    const parent = row.getByRole("button", { name: "Back to workspace" });
    parent.focus();
    await user.tab();
    expect(document.activeElement).toBe(row.getByRole("button", { name: "Refresh" }));
    await user.keyboard("{Enter}");
    await user.tab();
    expect(document.activeElement).toBe(row.getByRole("button", { name: "Add repository" }));
    await user.keyboard("{Enter}");
    expect(refresh).toHaveBeenCalledOnce();
    expect(create).toHaveBeenCalledOnce();
    view.rerender(page(true));
    expect(screen.queryByRole("button", { name: "Add repository" })).toBeNull();
    expect(screen.getByRole("heading", { level: 1 })).toBe(title);
    await user.click(parent);
    expect(back).toHaveBeenCalledOnce();
  });

  it("names the real return destination independently of the module and keeps it current after a refresh", async () => {
    const user = userEvent.setup();
    const original = vi.fn(), current = vi.fn(), refresh = vi.fn();
    const page = (onClick: () => void, pending = false) => <ContentPage pending={pending}>
      <ContentPage.Header title="DevOps" moduleTitle="DevOps" />
      <ContentPage.Body>
        <ContentPage.Heading title="Repositories" focus
          back={{ label: "Back to project workspace", onClick }}
          refresh={{ label: "Refresh repositories", onClick: refresh }} />
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(original));
    const title = screen.getByRole("heading", { name: "Repositories", level: 1 });
    expect(document.activeElement).toBe(title);
    const link = screen.getByRole("button", { name: "Back to project workspace" });
    expect(link.textContent).toBe("Back to project workspace");
    expect(screen.queryByText("DevOps")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Refresh repositories" }));
    expect(refresh).toHaveBeenCalledTimes(1);
    view.rerender(page(current));
    link.focus();
    await user.keyboard("{Enter}");
    expect(current).toHaveBeenCalledTimes(1);
    expect(original).not.toHaveBeenCalled();
    view.rerender(page(current, true));
    expect(screen.queryByRole("button", { name: "Back to project workspace" })).toBeNull();
  });

  it("publishes late page commands in the module without adding another header row", () => {
    const banner = document.createElement("div");
    const page = (ready: boolean) => <ContentPage>
      <ContentPage.Header title="Instances" moduleTitle="Instances" moduleTools={banner}
        trailing={ready && <button>Install</button>} />
    </ContentPage>;
    const view = render(page(false));
    const heading = screen.getByRole("heading");
    view.rerender(page(true));
    expect(within(banner).getByRole("button", { name: "Install" })).toBeTruthy();
    expect(screen.getByRole("heading")).toBe(heading);
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("uses the local filters for refresh, falling back to the module only when there is no toolbar", () => {
    const banner = document.createElement("div");
    const reload = vi.fn();
    const page = (directory: boolean, pending = false) => <ContentPage pending={pending}>
      <ContentPage.Header title="Health" moduleTitle="Health" moduleTools={banner} />
      <ContentPage.Body transitionKey="health" inactive={pending}>
        <ContentPage.Heading title="Health" refresh={{ label: "Refresh", onClick: reload }} />
        {directory && <ContentPage.Directory role="region" aria-label="Services" tools={<span>Last observed</span>} search={<input type="search" />}>
          <ContentPage.Directory role="region" aria-label="Embedded" tools={<span>Nested filters</span>} />
        </ContentPage.Directory>}
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false));
    expect(within(banner).getByRole("button", { name: "Refresh" })).toBeTruthy();
    view.rerender(page(true));
    const region = within(screen.getByRole("region", { name: "Services" }));
    expect(within(banner).queryByRole("button")).toBeNull();
    expect(within(region.getByRole("region", { name: "Embedded" })).queryByRole("button")).toBeNull();
    const refresh = region.getByRole("button", { name: "Refresh" });
    fireEvent.click(refresh);
    expect(reload).toHaveBeenCalledOnce();
    view.rerender(page(true, true));
    expect(refresh.closest("[inert]")).toBeTruthy();
    view.rerender(page(false));
    expect(within(banner).getByRole("button", { name: "Refresh" })).toBeTruthy();
    view.unmount();
    expect(banner.childElementCount).toBe(0);
  });

  it("keeps one permission refresh active until the last dependent list settles or unmounts", () => {
    function List({ reading }: { reading: boolean }) {
      useContentPageRecheck(reading);
      return <button>Manage group</button>;
    }
    const page = (checking: boolean, groups: boolean | null) => <ContentPage rechecking={checking}>
      <ContentPage.Header title="Groups" trailing={<ContentPage.Refresh label="Recheck" onClick={vi.fn()} />} />
      <ContentPage.Body transitionKey="groups">{groups !== null && <List reading={groups} />}</ContentPage.Body>
    </ContentPage>;
    const view = render(page(true, false));
    const refresh = screen.getByRole("button", { name: "Recheck" });
    const action = screen.getByText("Manage group");
    expect(refresh).toHaveProperty("disabled", true);
    view.rerender(page(false, true));
    expect(refresh.getAttribute("aria-busy")).toBe("true");
    expect(action.closest("[inert]")).toBeTruthy();
    expect(screen.queryByRole("progressbar")).toBeNull();
    view.rerender(page(false, false));
    expect(refresh).toHaveProperty("disabled", false);
    expect(action.closest("[inert]")).toBeNull();
    view.rerender(page(false, true));
    view.rerender(page(false, null));
    expect(refresh).toHaveProperty("disabled", false);
    expect(screen.queryByRole("progressbar")).toBeNull();
  });

  it("uses only the existing refresh icon for retained content", () => {
    const retry = vi.fn();
    function Directory({ refreshing }: { refreshing: boolean }) {
      return <ContentPage.Heading title="Users" refresh={{ label: "Refresh", refreshing, onClick: retry }} />;
    }
    const page = (refreshing: boolean) => <ContentPage>
      <ContentPage.Header title="Users" />
      <ContentPage.Body><Directory refreshing={refreshing} /></ContentPage.Body>
    </ContentPage>;
    const view = render(page(false));
    const button = screen.getByRole("button", { name: "Refresh" });
    const glyph = button.querySelector("svg");
    fireEvent.click(button);
    view.rerender(page(true));
    expect(screen.getByRole("button", { name: "Refresh" })).toBe(button);
    expect(Array.from(button.querySelectorAll("svg"))).toEqual([glyph]);
    expect(button.getAttribute("aria-busy")).toBe("true");
    expect(button).toHaveProperty("disabled", true);
    expect(screen.queryByRole("progressbar")).toBeNull();
    fireEvent.click(button);
    expect(retry).toHaveBeenCalledOnce();
    view.rerender(page(false));
    expect(button).toHaveProperty("disabled", false);
    expect(button.querySelector("svg")).toBe(glyph);
    expect(screen.queryByRole("progressbar")).toBeNull();
  });

  it("moves focus to the stable page title when an accepted navigation announces its destination", () => {
    const view = render(<ContentPage><ContentPage.Header title="Users" navigationFocusKey="/console/access/users/" /><ContentPage.Body><button>Old page action</button></ContentPage.Body></ContentPage>);
    expect(screen.getByRole("heading", { level: 1, name: "Users" })).toBe(document.activeElement);

    view.rerender(<ContentPage><ContentPage.Header title="Groups" navigationFocusKey="/console/access/groups/" /><ContentPage.Body><button>Old page action</button></ContentPage.Body></ContentPage>);
    expect(screen.getByRole("heading", { level: 1, name: "Groups" })).toBe(document.activeElement);
  });

  it("does not rerender the title frame for draft input, while back uses the current draft guard", async () => {
    const user = userEvent.setup(), headerRendered = vi.fn(), back = vi.fn();
    function Draft() {
      const [value, setValue] = useState("");
      return <><ContentPage.Heading title="Create user" back={{ label: "Back", onClick: () => back(value) }} /><input aria-label="Draft name" value={value} onChange={event => setValue(event.target.value)} /></>;
    }
    render(<ContentPage><Profiler id="header" onRender={headerRendered}><ContentPage.Header title="Create user" /></Profiler><ContentPage.Body><Draft /></ContentPage.Body></ContentPage>);
    const commits = headerRendered.mock.calls.length;
    await user.type(screen.getByRole("textbox"), "latest draft");
    expect(headerRendered).toHaveBeenCalledTimes(commits);
    await user.click(screen.getByRole("button", { name: "Back" }));
    expect(back).toHaveBeenCalledWith("latest draft");
  });

  it("contributes one heading and local-context actions, without rerendering shell tools on input", async () => {
    const user = userEvent.setup();
    const toolsRendered = vi.fn();
    const Feature = createContext("wrong");
    function Tools() { toolsRendered(); return <button>Refresh</button>; }
    function Detail() {
      const label = useContext(Feature);
      const [name, setName] = useState("admin");
      return <><ContentPage.Heading title={name} actions={<button>{label}</button>} /><input aria-label="Name" value={name} onChange={(event) => setName(event.target.value)} /></>;
    }
    render(<ContentPage><ContentPage.Header title="Users" trailing={<Tools />} /><ContentPage.Body><Feature.Provider value="Save changes"><Detail /></Feature.Provider></ContentPage.Body></ContentPage>);
    const count = toolsRendered.mock.calls.length;
    const heading = screen.getByRole("heading", { level: 1 });
    expect(screen.getAllByRole("heading")).toHaveLength(1);
    await user.type(screen.getByRole("textbox"), "-edited");
    expect(screen.getByRole("heading", { name: "admin-edited" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 1 })).toBe(heading);
    expect(within(screen.getByRole("banner")).getByRole("button", { name: "Save changes" })).toBeTruthy();
    expect(toolsRendered).toHaveBeenCalledTimes(count);
  });

  it("keeps direct and overflow callbacks current without subscribing the title frame", async () => {
    const user = userEvent.setup(), invoke = vi.fn(), rendered = vi.fn();
    function Detail() {
      const [draft, setDraft] = useState("");
      return <><ContentPage.Heading title="Policy" actions={<ContentPage.Commands label="Page actions" moreLabel="More actions"
        primary={{ id: "save", label: "Save policy", onSelect: () => invoke(draft) }}
        secondary={[{ id: "copy", label: "Copy policy", onSelect: () => invoke(draft) },
          { id: "delete", label: "Delete policy", danger: true, disabledReason: "In use", onSelect: invoke }]} />} />
        <input aria-label="Description" value={draft} onChange={(event) => setDraft(event.target.value)} /></>;
    }
    render(<ContentPage><Profiler id="title" onRender={rendered}><ContentPage.Header title="Policy" /></Profiler><ContentPage.Body><Detail /></ContentPage.Body></ContentPage>);
    const commits = rendered.mock.calls.length;
    await user.type(screen.getByRole("textbox"), "Latest description");
    expect(rendered).toHaveBeenCalledTimes(commits);
    await user.click(screen.getByRole("button", { name: "Save policy" }));
    expect(screen.queryByRole("button", { name: "Delete policy" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "More actions" }));
    const menu = within(screen.getByRole("menu", { name: "More actions" }));
    const unavailable = menu.getByRole("menuitem", { name: "Delete policy" });
    expect(unavailable.getAttribute("aria-disabled")).toBe("true");
    expect(document.getElementById(unavailable.getAttribute("aria-describedby")!)?.textContent).toBe("In use");
    await user.click(unavailable);
    expect(invoke).toHaveBeenCalledTimes(1);
    expect(menu.queryByRole("menuitem", { name: "Save policy" })).toBeNull();
    await user.click(menu.getByRole("menuitem", { name: "Copy policy" }));
    expect(invoke.mock.calls).toEqual([["Latest description"], ["Latest description"]]);
  });

  it("restores focus to a requested desktop command and keeps the first available command as the default", async () => {
    const user = userEvent.setup();
    function Harness() {
      const commands = useRef<PageCommandsHandle>(null);
      return <><ContentPage.Commands label="Page actions" moreLabel="More actions" focusRef={commands}
        primary={{ id: "create", label: "Create role", onSelect() {} }}
        secondary={[{ id: "service-authorization", label: "Service authorization", onSelect() {} }]} />
        <button onClick={() => commands.current?.focus("service-authorization")}>Restore workflow trigger</button>
        <button onClick={() => commands.current?.focus()}>Restore default trigger</button></>;
    }
    render(<Harness />);
    await user.click(screen.getByRole("button", { name: "Restore workflow trigger" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Service authorization" }));
    await user.click(screen.getByRole("button", { name: "Restore default trigger" }));
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Create role" }));
  });

  it("restores focus to the stable selection trigger after a content-area batch workflow", async () => {
    const user = userEvent.setup();
    function Harness() {
      const commands = useRef<PageCommandsHandle>(null);
      return <><ContentPage.Commands label="Page actions" focusRef={commands}
        primary={{ id: "create", label: "Create user", onSelect() {} }}
        selection={{ label: "More actions", clearLabel: "Clear selection", onClear() {}, actions: [
          { id: "add-groups", label: "Add to groups", onSelect() {} },
          { id: "authorize", label: "Attach policies", onSelect() {} },
        ] }} />
        <button onClick={() => commands.current?.focus("add-groups")}>Return from batch workflow</button></>;
    }
    render(<Harness />);

    await user.click(screen.getByRole("button", { name: "Return from batch workflow" }));

    expect(document.activeElement).toBe(screen.getByRole("button", { name: "More actions" }));
  });

  it("keeps one standalone secondary command direct and groups multiple peers in one desktop menu", async () => {
    const user = userEvent.setup(), refresh = vi.fn(), revoke = vi.fn();
    const view = render(<ContentPage.Commands label="Page actions" moreLabel="More actions"
      secondary={[{ id: "refresh", label: "Refresh sessions", onSelect: refresh }]} />);
    await user.click(screen.getByRole("button", { name: "Refresh sessions" }));
    expect(refresh).toHaveBeenCalledOnce();

    view.rerender(<ContentPage.Commands label="Page actions" moreLabel="More actions" secondary={[
      { id: "refresh", label: "Refresh sessions", onSelect: refresh },
      { id: "revoke", label: "End other sessions", danger: true, onSelect: revoke },
    ]} />);
    expect(screen.queryByRole("button", { name: "Refresh sessions" })).toBeNull();
    expect(screen.queryByRole("button", { name: "End other sessions" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "More actions" }));
    await user.click(screen.getByRole("menuitem", { name: "End other sessions" }));
    expect(revoke).toHaveBeenCalledOnce();
  });

  it("keeps creation available with no selection, then exposes eligible batch commands and clear through the same compact trigger", async () => {
    const user = userEvent.setup(), create = vi.fn(), associate = vi.fn();
    function Directory() {
      const [selected, setSelected] = useState(false);
      return <><ContentPage.Commands label="Page actions" primary={{ id: "create", label: "Create user", onSelect: create }}
        selection={{ label: "More actions", disabled: !selected, hint: "Select a row", selectionLabel: selected ? "1 user selected" : undefined,
          clearLabel: "Clear selection", onClear: () => setSelected(false), actions: [{ id: "associate", label: "Add to group", onSelect: associate }] }} />
        <button onClick={() => setSelected(true)}>Select user</button></>;
    }
    render(<Directory />);
    const compact = screen.getByRole("button", { name: "Page actions" });
    const primary = screen.getByRole("button", { name: "Create user" });
    await user.click(compact);
    expect(screen.getByRole("menuitem", { name: "Add to group" }).getAttribute("aria-disabled")).toBe("true");
    expect(screen.getByText("Select a row")).toBeTruthy();
    expect(screen.queryByRole("menuitem", { name: "Clear selection" })).toBeNull();
    expect(screen.queryByRole("menuitem", { name: "Create user" })).toBeNull();
    await user.keyboard("{Escape}");
    await user.click(primary);
    expect(create).toHaveBeenCalledOnce();
    await user.click(screen.getByRole("button", { name: "Select user" }));
    expect(screen.getByRole("button", { name: "Page actions" })).toBe(compact);
    expect(screen.getByRole("button", { name: "Create user" })).toBe(primary);
    await user.click(compact);
    expect(within(screen.getByRole("menu")).getByText("1 user selected")).toBeTruthy();
    await user.click(screen.getByRole("menuitem", { name: "Add to group" }));
    expect(associate).toHaveBeenCalledOnce();
    await user.click(compact);
    await user.click(screen.getByRole("menuitem", { name: "Clear selection" }));
    expect(screen.getByRole("button", { name: "More actions" }).hasAttribute("disabled")).toBe(true);
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("runs the only command directly and does not create an empty menu", async () => {
    const user = userEvent.setup(), create = vi.fn();
    const view = render(<ContentPage.Commands label="Page actions" primary={{ id: "create", label: "Create group", onSelect: create }} />);
    expect(screen.queryByRole("button", { name: "Page actions" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Create group" }));
    expect(create).toHaveBeenCalledOnce();
    view.rerender(<ContentPage.Commands label="Page actions" />);
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("offers the shell utility inside the compact secondary menu while the primary stays direct", async () => {
    const user = userEvent.setup(), refresh = vi.fn(), create = vi.fn();
    render(<ContentPage utility={{ id: "refresh", label: "Recheck permissions", icon: <span aria-hidden="true">↻</span>, onSelect: refresh }}>
      <ContentPage.Header title="Roles" />
      <ContentPage.Body><ContentPage.Heading title="Roles" actions={<ContentPage.Commands label="Page actions" moreLabel="More actions"
        primary={{ id: "create", label: "Create role", onSelect: create }}
        secondary={[{ id: "services", label: "Service authorization", onSelect() {} }]} />} /></ContentPage.Body>
    </ContentPage>);
    await user.click(screen.getByRole("button", { name: "Page actions" }));
    const menu = within(screen.getByRole("menu"));
    expect(menu.queryByRole("menuitem", { name: "Create role" })).toBeNull();
    expect(menu.getByRole("menuitem", { name: "Service authorization" })).toBeTruthy();
    await user.click(menu.getByRole("menuitem", { name: "Recheck permissions" }));
    expect(refresh).toHaveBeenCalledOnce();
    await user.click(screen.getByRole("button", { name: "Create role" }));
    expect(create).toHaveBeenCalledOnce();
  });

  it("keeps a committed list visible but inert until its title changes and restores the same controls on cancellation", () => {
    const create = vi.fn();
    const page = (pending: boolean, title = "Users") => <ContentPage pending={pending}>
      <ContentPage.Header title={title} />
      <ContentPage.Body transitionKey="users" pending={pending}>
        <ContentPage.Heading title="Users" actions={<ContentPage.Commands label="Page actions"
          primary={{ id: "create", label: "Create user", onSelect: create }} />} />
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false));
    const button = screen.getByRole("button", { name: "Create user" });
    view.rerender(page(true));
    expect(button.isConnected).toBe(true);
    expect(button.closest("[hidden]")).toBeNull();
    expect(button.closest("[inert]")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Create user" })).toBeNull();
    view.rerender(page(true, "Groups"));
    expect(button.closest("[hidden]")).toBeTruthy();
    view.rerender(page(false));
    expect(screen.getByRole("button", { name: "Create user" })).toBe(button);
    expect(button.closest("[inert]")).toBeNull();
    fireEvent.click(button);
    expect(create).toHaveBeenCalledOnce();
  });

  it("keeps refresh mounted across list and permission reads, binds only the current action, and shows the complete label", () => {
    const first = vi.fn(), second = vi.fn(), create = vi.fn();
    const label = "Create another independent tenant";
    const page = (title: string, loading: boolean, permitted: boolean, retry: () => void) => <ContentPage>
      <ContentPage.Header title={title} />
      <ContentPage.Body transitionKey={title}>
        <ContentPage.Heading title={title} refresh={{ label: "Refresh", loading, onClick: retry }}
          actions={permitted && <ContentPage.Commands label="Page actions" preparingPrimary={loading ? { label } : undefined}
            primary={loading ? undefined : { id: "create", label, onSelect: create }} />} />
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page("Companies", false, false, first));
    const refresh = screen.getByRole("button", { name: "Refresh" });
    fireEvent.click(refresh);
    view.rerender(page("Tenants", true, true, second));
    expect(screen.getByRole("button", { name: "Refresh" })).toBe(refresh);
    expect(refresh.getAttribute("aria-busy")).toBe("true");
    expect(screen.queryByRole("button", { name: label })).toBeNull();
    expect(screen.getByText(label).closest("button")).toHaveProperty("disabled", true);
    fireEvent.click(refresh);
    expect(second).not.toHaveBeenCalled();
    view.rerender(page("Tenants", false, true, second));
    expect(screen.getByRole("button", { name: "Refresh" })).toBe(refresh);
    fireEvent.click(refresh);
    fireEvent.click(screen.getByRole("button", { name: label }));
    expect(create).toHaveBeenCalledOnce();
    expect(first).toHaveBeenCalledOnce();
    expect(second).toHaveBeenCalledOnce();
    view.rerender(page("Tenants", true, false, second));
    expect(screen.queryByText(label)).toBeNull();
  });

  it("keeps the primary in place during a refresh without accepting clicks or replacing its label with a spinner", () => {
    const create = vi.fn();
    const list = (busy: boolean) => <ContentPage>
      <ContentPage.Header title="Tenants" />
      <ContentPage.Body><ContentPage.Heading title="Tenants"
        actions={<ContentPage.Commands label="Page actions" primaryBusy={busy}
          primary={{ id: "open", label: "Create tenant", onSelect: create }} />} /></ContentPage.Body>
    </ContentPage>;
    const view = render(list(false));
    const action = screen.getByRole("button", { name: "Create tenant" });
    view.rerender(list(true));
    expect(screen.getByRole("button", { name: "Create tenant", busy: true })).toBe(action);
    expect(action).toHaveProperty("disabled", true);
    expect(action.textContent).toBe("Create tenant");
    fireEvent.click(action);
    expect(create).not.toHaveBeenCalled();
    view.rerender(list(false));
    expect(screen.getByRole("button", { name: "Create tenant" })).toBe(action);
    fireEvent.click(action);
    expect(create).toHaveBeenCalledOnce();
  });

  it("hides outgoing actions while pending and restores them on cancellation; cleans up on exit", () => {
    const action = vi.fn();
    const page = (pending: boolean, detail: boolean) => <ContentPage pending={pending}>
      <ContentPage.Header title="Users" />
      <ContentPage.Body pending={pending} transitionKey="users">
        {detail ? <ContentPage.Heading title="admin" back={{ label: "Back to users", onClick: action }} actions={<button>Edit user</button>} focus /> : <p>User list</p>}
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false, true));
    expect(document.activeElement).toBe(screen.getByRole("heading", { name: "admin" }));
    view.rerender(page(true, true));
    expect(screen.getAllByRole("heading")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Edit user" })).toBeNull();
    view.rerender(page(false, true));
    expect(screen.getByRole("button", { name: "Back to users" }).textContent).toBe("Back to users");
    view.rerender(page(false, false));
    expect(screen.getByRole("heading", { name: "Users" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Edit user" })).toBeNull();
    expect(action).not.toHaveBeenCalled();
  });

  it("keeps a single title element from the destination's loading state through late feature registration", () => {
    const back = vi.fn();
    const page = (pending: boolean, ready: boolean) => <ContentPage pending={pending}>
      <ContentPage.Header title="Create policy" back={{ label: "Back to policies", onClick: back }} />
      <ContentPage.Body pending={pending} transitionKey="create-policy">
        {ready ? <ContentPage.Heading title="Create policy" back={{ label: "Back to policies", onClick: back }} actions={<button>Inspect draft</button>} /> : <p>Loading policy data</p>}
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(true, false));
    const title = screen.getByRole("heading", { name: "Create policy" });
    const parent = screen.getByRole("button", { name: "Back to policies" });
    view.rerender(page(false, false));
    expect(screen.getByRole("heading", { level: 1 })).toBe(title);
    view.rerender(page(false, true));
    expect(screen.getByRole("heading", { level: 1 })).toBe(title);
    expect(screen.getByRole("button", { name: "Back to policies" })).toBe(parent);
    expect(screen.getAllByRole("heading", { level: 1, hidden: true })).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Inspect draft" }).closest("header")).toBe(title.closest("header"));
  });

  it("changes route identity immediately, masks outgoing actions and restores context on cancellation", () => {
    const oldBack = vi.fn(), nextBack = vi.fn();
    const page = (pending: boolean, detail: boolean) => <ContentPage pending={pending}>
      <ContentPage.Header title={pending ? "Create policy" : "Users"} back={pending ? { label: "Back to policies", onClick: nextBack } : undefined} />
      <ContentPage.Body pending={pending} transitionKey="users">
        {detail ? <ContentPage.Heading title="admin" back={{ label: "Back to users", onClick: oldBack }} actions={<button>Edit user</button>} /> : <p>User list</p>}
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false, true));
    const title = screen.getByRole("heading", { name: "admin" });
    view.rerender(page(true, true));
    expect(screen.getByRole("heading", { name: "Create policy" })).toBe(title);
    expect(screen.queryByRole("button", { name: "Edit user" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Back to users" })).toBeNull();
    view.rerender(page(false, true));
    expect(screen.getByRole("heading", { name: "admin" })).toBe(title);
    fireEvent.click(screen.getByRole("button", { name: "Back to users" }));
    expect(oldBack).toHaveBeenCalledTimes(1);
    expect(nextBack).not.toHaveBeenCalled();
    view.rerender(page(false, false));
    expect(screen.getByRole("heading", { name: "Users" })).toBe(title);
    expect(screen.queryByRole("button", { name: "Back to users" })).toBeNull();
    expect(screen.getAllByRole("heading", { level: 1, hidden: true })).toHaveLength(1);
  });

  it("switches heading identity immediately even when regional loading has no placeholders yet", () => {
    const page = (pending: boolean) => <ContentPage pending={pending}>
      <ContentPage.Header title="Policies" back={{ label: "Back to policies", onClick() {} }} />
      <ContentPage.Body pending={pending} transitionKey="users">
        <ContentPage.Heading title="admin" back={{ label: "Back to users", onClick() {} }} actions={<button>Edit user</button>} />
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false));
    const title = screen.getByRole("heading", { name: "admin" });
    view.rerender(page(true));
    expect(screen.getByRole("heading", { name: "Policies" })).toBe(title);
    expect(screen.queryByRole("button", { name: "Edit user" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Back to users" })).toBeNull();
    expect((screen.getByRole("button", { name: "Back to policies" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("restores a collection scroll position without retaining its outgoing DOM", () => {
    const page = (key: string) => <ContentPage><ContentPage.Body aria-label="Viewport" transitionKey={key}>{key}</ContentPage.Body></ContentPage>;
    const view = render(page("users"));
    const original = screen.getByLabelText("Viewport");
    fireEvent.scroll(original, { target: { scrollTop: 300 } });
    view.rerender(page("admin"));
    expect(screen.getByLabelText("Viewport").scrollTop).toBe(0);
    view.rerender(page("users"));
    expect(screen.getByLabelText("Viewport")).toBe(original);
    expect(screen.getByLabelText("Viewport").scrollTop).toBe(300);
  });

  it("separates same-route collection and detail scroll positions by heading scope", () => {
    const page = (detail: boolean) => <ContentPage>
      <ContentPage.Header title="Policies" />
      <ContentPage.Body aria-label="Viewport" transitionKey="policies">
        <ContentPage.Heading title={detail ? "AssumeLogReviewRole" : "Policies"} scrollKey={detail ? "detail:policy-assume-reviewer" : "policy-directory"} />
        <p>{detail ? "Policy detail" : "Policy directory"}</p>
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(false));
    const viewport = screen.getByLabelText("Viewport");
    fireEvent.scroll(viewport, { target: { scrollTop: 240 } });
    view.rerender(page(true));
    expect(viewport.scrollTop).toBe(0);
    fireEvent.scroll(viewport, { target: { scrollTop: 72 } });
    view.rerender(page(false));
    expect(viewport.scrollTop).toBe(240);
  });
});

describe("ContentPage transition", () => {
  it("paints cached destination structure without enabling it before route commit", () => {
    const body = (inactive: boolean) => <ContentPage.Body inactive={inactive} transitionKey="groups"><button>Manage group</button></ContentPage.Body>;
    const view = render(body(true));
    const button = screen.getByRole("button", { name: "Manage group" });
    expect(button.closest("[inert]")).toBeTruthy();
    expect(button.closest("[hidden]")).toBeNull();
    expect(button.closest('[aria-hidden="true"]')).toBeNull();
    view.rerender(body(false));
    expect(screen.getByRole("button", { name: "Manage group" })).toBe(button);
    expect(button.closest("[inert]")).toBeNull();
  });

  it("keeps outgoing content painted but inactive until destination structure exists", () => {
    const body = () => <ContentPage.Body transitionKey="resources" pending><input aria-label="Filter resources" /></ContentPage.Body>;
    render(body());
    const input = screen.getByRole("textbox", { name: "Filter resources", hidden: true });
    expect(input.closest("[inert]")).toBeTruthy();
    expect(input.closest("[hidden]")).toBeNull();
    expect(input.closest('[aria-hidden="true"]')).toBeNull();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("keeps the old draft painted and inactive, then restores it if navigation is cancelled", async () => {
    const user = userEvent.setup();
    const body = (pending: boolean) => <ContentPage.Body transitionKey="resources" pending={pending}><input aria-label="Filter resources" /></ContentPage.Body>;
    const view = render(body(false));
    const input = screen.getByRole("textbox");
    await user.type(input, "postgres");
    view.rerender(body(true));
    expect(input.closest("[inert]")).toBeTruthy();
    expect(input.closest("[hidden]")).toBeNull();
    expect(screen.getByRole("textbox")).toBe(input);
    view.rerender(body(false));
    expect(screen.getByRole("textbox")).toBe(input);
    expect((input as HTMLInputElement).value).toBe("postgres");
    expect(input.closest("[inert]")).toBeNull();
    expect(input.closest("[hidden]")).toBeNull();
  });

  it("keeps the scroll viewport stable while replacing the outgoing page content", () => {
    const body = (page: string) => <ContentPage.Body transitionKey={page}><h2>{page}</h2></ContentPage.Body>;
    const view = render(body("Resources"));
    const previousContent = screen.getByRole("heading").parentElement!;
    const viewport = previousContent.parentElement!;
    view.rerender(body("Logs"));
    expect(screen.queryByRole("heading", { name: "Resources" })).toBeNull();
    const nextContent = screen.getByRole("heading", { name: "Logs" }).parentElement!;
    expect(nextContent).not.toBe(previousContent);
    expect(nextContent.parentElement).toBe(viewport);
  });
});

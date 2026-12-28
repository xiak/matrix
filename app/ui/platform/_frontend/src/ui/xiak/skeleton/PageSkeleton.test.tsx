import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ContentPage } from "../content/ContentPage";
import { ChartSkeleton, TreeSkeleton, VideoRegion, CardGridSkeleton, ContentLoader, FullPageLoader, FullPageLoadingBoundary, LoadingNotice, PageSkeleton, TableSkeleton, type PageSkeletonLayout } from "./PageSkeleton";

afterEach(() => { cleanup(); vi.useRealTimers(); });

describe("FullPageLoader", () => {
  it("keeps one decorative mark across page remounts while announcing the current wait", () => {
    const loading = (label: string) => <FullPageLoadingBoundary>
      <FullPageLoader key={label} label={label} />
    </FullPageLoadingBoundary>;
    const view = render(loading("Restoring session"));
    const mark = view.container.querySelector('[aria-hidden="true"]');
    expect(mark).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Restoring session");
    view.rerender(loading("Checking access"));
    expect(view.container.querySelectorAll('[aria-hidden="true"]')).toHaveLength(1);
    expect(view.container.querySelector('[aria-hidden="true"]')).toBe(mark);
    expect(screen.getByRole("status").textContent).toBe("Checking access");
    expect(screen.queryByRole("progressbar")).toBeNull();
    view.rerender(<FullPageLoadingBoundary><main>Workspace</main></FullPageLoadingBoundary>);
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("has a standalone mark when used outside the application boundary", () => {
    render(<FullPageLoader label="Opening console" />);
    expect(screen.getByRole("main").querySelector('[aria-hidden="true"]')).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Opening console");
  });
});

describe("local loading regions", () => {
  it("keeps a mounted player and reserves its viewport until the poster or spinner can leave", () => {
    const player = (loading: boolean, poster?: string) => <VideoRegion loading={loading} label="Buffering" ratio="4:3" poster={poster}>
      <video aria-label="Recording" />
    </VideoRegion>;
    const view = render(player(true, "Preview"));
    const video = screen.getByLabelText("Recording");
    expect(screen.getByRole("status").textContent).toBe("Preview");
    view.rerender(player(true));
    expect(screen.getByRole("status").getAttribute("aria-label")).toBe("Buffering");
    view.rerender(player(false));
    expect(screen.getByLabelText("Recording")).toBe(video);
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("keeps tree search focused without exposing placeholder nodes as data", () => {
    const workspace = (outline: boolean) => <><input type="search" aria-label="Departments" />
      {outline ? <TreeSkeleton /> : <ChartSkeleton hierarchy />}</>;
    const view = render(workspace(false));
    const search = screen.getByRole("searchbox");
    search.focus();
    view.rerender(workspace(true));
    expect(document.activeElement).toBe(search);
    expect(screen.queryByRole("treeitem")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("PageSkeleton", () => {
  it("confines the initial wait to the content body without a second progress indicator", () => {
    const page = (busy: boolean) => <FullPageLoadingBoundary><ContentPage>
      <ContentPage.Header title="Directory" />
      <ContentPage.Body>{busy ? <ContentLoader label="Checking access" /> : <p>Ready</p>}</ContentPage.Body>
    </ContentPage></FullPageLoadingBoundary>;
    const view = render(page(true));
    const heading = screen.getByRole("heading", { name: "Directory" });
    expect(screen.getByRole("status").textContent).toBe("Checking access");
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.queryByRole("main")).toBeNull();
    view.rerender(page(false));
    expect(screen.getByRole("heading")).toBe(heading);
    expect(screen.queryByRole("status")).toBeNull();
  });

  it.each<PageSkeletonLayout>(["dashboard", "table", "cards", "list", "access"])("announces %s loading without presenting placeholder data as controls or real rows", (layout) => {
    render(<PageSkeleton label="Opening resource center…" layout={layout} />);
    const status = screen.getByRole("status");
    expect(status.textContent).toBe("Opening resource center…");
    expect(status.getAttribute("aria-live")).toBe("polite");
    expect(status.querySelector("[data-visible]")?.getAttribute("data-visible")).toBe("false");
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("announces a local table read without exposing placeholder rows as data", () => {
    render(<TableSkeleton label="Loading member relationships…" rows={3} header={false} />);
    expect(screen.getByRole("status").textContent).toBe("Loading member relationships…");
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.queryByRole("row")).toBeNull();
  });

  it.each([PageSkeleton, TableSkeleton, CardGridSkeleton])("reserves regional geometry immediately without exposing placeholder controls", (Feedback) => {
    render(<Feedback label="Loading resources…" />);
    const status = screen.getByRole("status");
    expect(status.textContent).toBe("Loading resources…");
    expect(status.querySelector("[aria-hidden]")).not.toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("announces a short read without scheduling or painting inline status text", () => {
    vi.useFakeTimers();
    render(<LoadingNotice label="Refreshing account data…" />);
    const status = screen.getByRole("status");
    expect(status.textContent).toBe("Refreshing account data…");
    expect(status.querySelector('[aria-hidden="true"]')).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("keeps loading local to the table and leaves the page heading untouched", () => {
    const page = (loading: boolean) => <ContentPage>
      <ContentPage.Header title="Groups" />
      <ContentPage.Body>{loading ? <TableSkeleton label="Loading groups…" /> : <p>Groups loaded</p>}</ContentPage.Body>
    </ContentPage>;
    const view = render(page(true));
    const title = screen.getByRole("heading");
    const status = screen.getByRole("status");
    expect(status.closest("header")).toBeNull();
    expect(status.textContent).toContain("Loading groups…");
    expect(screen.queryByRole("progressbar")).toBeNull();
    view.rerender(page(false));
    expect(status.isConnected).toBe(false);
    expect(screen.getByRole("heading")).toBe(title);
    expect(screen.getByText("Groups loaded")).toBeTruthy();
  });

  it("settles concurrent data regions independently without rerendering the header", () => {
    const page = (groups: boolean, policies: boolean) => <ContentPage>
      <ContentPage.Header title="Access" />
      <ContentPage.Body>
        {groups ? <LoadingNotice key="groups" label="Loading groups…" /> : null}
        {policies ? <LoadingNotice key="policies" label="Loading policies…" /> : null}
      </ContentPage.Body>
    </ContentPage>;
    const view = render(page(true, true));
    const header = screen.getByRole("heading").closest("header")!;
    const first = screen.getByText("Loading groups…");
    const other = screen.getByText("Loading policies…");
    expect(screen.getAllByRole("status")).toHaveLength(2);
    expect(header.querySelector('[role="status"], [role="progressbar"]')).toBeNull();
    view.rerender(page(true, false));
    expect(first.isConnected).toBe(true);
    expect(other.isConnected).toBe(false);
    view.rerender(page(false, false));
    expect(screen.queryByRole("status")).toBeNull();
  });
  it("replaces regional feedback without an empty intermediate frame", () => {
    const view = render(<PageSkeleton label="Opening users…" />);
    expect(screen.getByRole("status").querySelector("[aria-hidden]")).not.toBeNull();
    view.rerender(<PageSkeleton label="Opening roles…" />);
    expect(screen.getByRole("status").textContent).toBe("Opening roles…");
    expect(screen.getByRole("status").querySelector("[aria-hidden]")).not.toBeNull();
    view.unmount();
  });
});

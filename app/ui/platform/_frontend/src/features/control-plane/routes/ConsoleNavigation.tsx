"use client";

import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useRef, useState, useTransition, type ComponentProps, type ReactNode } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { X } from "lucide-react";
import { useTranslations } from "next-intl";
import { Button, Card, EmptyState, UnsavedChangesProvider, useLeaveConfirmation } from "@ui/xiak";
import type { ControlPlaneRouteSelection } from "../domain/selection";

type NavigationOptions = { replace?: boolean; scroll?: boolean; onAccepted?(): void };
type ConsoleNavigationState = {
  selection: ControlPlaneRouteSelection;
  currentHref: string;
  clientRoutes: boolean;
  pendingHref: string | null;
  pendingSelection: ControlPlaneRouteSelection | null;
  navigationFocusKey?: string;
  navigate(href: string, options?: NavigationOptions): void;
};

const NavigationContext = createContext<ConsoleNavigationState | null>(null);
// Pending feedback belongs to the frame and links. Readers and editors
// subscribe only to the route that actually owns their data.
const RouteContext = createContext<Pick<ConsoleNavigationState, "currentHref" | "selection" | "navigate"> | null>(null);
const DirectoryQueryContext = createContext<Pick<URLSearchParams, "get" | "has"> | null>(null);

export function DirectoryQueryProvider({ pendingHref, regions, selectRegion, children }: {
  pendingHref?: string | null; regions?: readonly { id: string }[]; selectRegion?(id: string): void; children: ReactNode;
}) {
  const committed = useSearchParams();
  const query = pendingHref ? new URL(pendingHref, "https://matrix.invalid").searchParams : committed;
  const region = query?.get("region");
  useLayoutEffect(() => {
    if (region && (region === "all" || regions?.some((entry) => entry.id === region))) selectRegion?.(region);
  }, [region, regions, selectRegion]);
  return <DirectoryQueryContext.Provider value={query}>{children}</DirectoryQueryContext.Provider>;
}

export function useDirectoryQuery() {
  return useContext(DirectoryQueryContext);
}

// Next observes native same-page history changes. Editing a filter replaces
// this directory entry so Back still returns to the originating overview.
export function replaceDirectoryQuery(changes: Record<string, string | null>) {
  const url = new URL(window.location.href);
  for (const [name, value] of Object.entries(changes)) {
    if (value === null) url.searchParams.delete(name);
    else url.searchParams.set(name, value);
  }
  window.history.replaceState(null, "", url.pathname + url.search + url.hash);
}
export function DirectoryScope({ label, parameter = "scope", empty = false, children }: { label?: string; parameter?: string; empty?: boolean; children: ReactNode }) {
  const t = useTranslations("Collection");
  if (!label) return <>{children}</>;
  return <><Card.Header><Button size="small" variant="secondary" aria-label={t("removeFilter", { label })}
    onClick={(event) => {
      const owner = event.currentTarget.closest("article");
      const target = owner?.querySelector<HTMLElement>('input[type="search"], [role="tab"][aria-selected="true"]') ?? document.querySelector<HTMLElement>("h1[tabindex]");
      replaceDirectoryQuery({ [parameter]: null });
      target?.focus({ preventScroll: true });
    }}>{label}<X aria-hidden="true" /></Button></Card.Header>
    {empty ? <EmptyState title={t("noMatchingItems")} /> : children}</>;
}

export function useDirectoryTab(initial: string, allowed: readonly string[]): [string, (tab: string) => void] {
  const requested = useDirectoryQuery()?.get("tab");
  const [local, setLocal] = useState(initial);
  return [requested && allowed.includes(requested) ? requested : local, (tab) => {
    setLocal(tab);
    if (requested) replaceDirectoryQuery({ tab, scope: null });
  }];
}

const canonicalHref = (href: string) => {
  const url = new URL(href, "https://matrix.invalid");
  return `${url.pathname.replace(/\/$/, "")}/${url.search}${url.hash}`;
};

// Track the router's real transition, not a timer or a fabricated percentage.
// The provider stays mounted with the shell, including during interrupted visits.
type NavigationProps = {
  currentHref: string;
  selection: ControlPlaneRouteSelection;
  // The live console renders its routes inside the persistent layout. Its
  // exported leaf pages are empty and only serve direct browser entries.
  clientRoutes?: boolean;
  // Only a renderer that owns the entire destination may project it before
  // commit. A shared router can announce navigation without doing so.
  parsePathname?: (pathname: string) => ControlPlaneRouteSelection;
  children: ReactNode;
};

export function ConsoleNavigationProvider(props: NavigationProps) {
  return <UnsavedChangesProvider><ConsoleNavigationBoundary {...props} /></UnsavedChangesProvider>;
}

function ConsoleNavigationBoundary({ currentHref, selection, clientRoutes = false, parsePathname, children }: NavigationProps) {
  const router = useRouter();
  const requestLeave = useLeaveConfirmation();
  const [isPending, startTransition] = useTransition();
  const [destination, setDestination] = useState<{ href: string; onAccepted?(): void } | null>(null);
  // A link can be busy before the receiving workspace has been authorized.
  const pendingHref = isPending ? destination?.href ?? null : null;
  const pendingSelection = pendingHref && parsePathname ? parsePathname(pendingHref.split(/[?#]/)[0] ?? "") : null;
  const pending = useRef<string | null>(null);
  useLayoutEffect(() => { pending.current = pendingHref; }, [pendingHref]);
  // A changed URL is already a focus key. Avoid committing the entire
  // workspace a second time just to focus its heading.
  const [entry, setEntry] = useState<string | null>(currentHref);
  if (entry !== null && entry !== currentHref) setEntry(null);
  const navigationFocusKey = pendingSelection ? `pending:${pendingHref}` : entry === null ? currentHref : undefined;

  // Overlay and compact-navigation dismissal is an accepted-navigation side
  // effect. Run it after the destination frame has reached the DOM so closing
  // a launcher can never reveal the old page for a frame.
  useLayoutEffect(() => { destination?.onAccepted?.(); }, [destination]);

  const navigate = useCallback((href: string, options?: NavigationOptions) => {
    const target = canonicalHref(href);
    // Read the committed URL at the interaction boundary, including entity queries.
    // The shell itself need not subscribe to every search-param change.
    const committed = typeof window !== "undefined" && /^\/console(?:\/|$)/.test(window.location.pathname)
      ? canonicalHref(window.location.pathname + window.location.search + window.location.hash)
      : currentHref;
    if (target === committed && !pending.current) { options?.onAccepted?.(); return; }
    if (target === pending.current) { options?.onAccepted?.(); return; }
    const proceed = () => {
      setDestination({ href: target, onAccepted: options?.onAccepted });
      startTransition(() => {
        // Next synchronizes pathname and search params through its native
        // history integration. Do not wait for an empty server leaf before
        // mounting the real, permission-checked workspace.
        if ((clientRoutes && target.startsWith("/console/")) || target.split(/[?#]/)[0] === committed.split(/[?#]/)[0]) {
          if (options?.replace) window.history.replaceState(null, "", href);
          else window.history.pushState(null, "", href);
          return;
        }
        const navigate = options?.replace ? router.replace : router.push;
        // ContentPage owns its scroll viewport and route-position memory.
        // Next's document scroll handling otherwise advances that viewport by
        // its top inset, visually erasing the shared header/content gutter.
        navigate(href, { scroll: options?.scroll ?? false });
      });
    };
    if (target.split("#")[0] === committed.split("#")[0]) proceed();
    else requestLeave(proceed);
  }, [clientRoutes, currentHref, requestLeave, router, startTransition]);
  const route = useMemo(() => ({ selection, currentHref, navigate }), [selection, currentHref, navigate]);
  return <NavigationContext.Provider value={{ ...route, clientRoutes, pendingHref, pendingSelection, navigationFocusKey }}>
    <RouteContext.Provider value={route}>{children}</RouteContext.Provider>
  </NavigationContext.Provider>;
}

export function useConsoleRoute() {
  const route = useContext(RouteContext);
  if (!route) throw new Error("Console routes require ConsoleNavigationProvider");
  return route;
}

export function useConsoleNavigation() {
  const navigation = useContext(NavigationContext);
  if (!navigation) throw new Error("Console navigation requires ConsoleNavigationProvider");
  return navigation;
}

// Next Link still owns prefetching, real anchor semantics and modified clicks.
// Outside a console shell the link retains its normal Next.js behavior.
export function ConsoleLink({ href, onNavigate, onAccepted, ...props }: Omit<ComponentProps<typeof Link>, "href"> & { href: string; onAccepted?(): void }) {
  const navigation = useContext(NavigationContext);
  if (!navigation || !/^\/console(?:\/|$)/.test(href)) return <Link {...props} href={href} onNavigate={(event) => {
    let cancelled = false;
    onNavigate?.({ preventDefault() { cancelled = true; event.preventDefault(); } });
    if (!cancelled) onAccepted?.();
  }} />;
  const pending = navigation.pendingHref !== null && navigation.pendingHref === canonicalHref(href);
  return <Link {...props} href={href} prefetch={navigation.clientRoutes ? false : props.prefetch}
    aria-busy={pending || undefined} data-navigation-pending={pending ? "true" : undefined} onNavigate={(event) => {
    let cancelled = false;
    onNavigate?.({ preventDefault() { cancelled = true; } });
    event.preventDefault();
    if (!cancelled) navigation.navigate(href, { replace: props.replace, scroll: props.scroll, onAccepted });
  }} />;
}

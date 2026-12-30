"use client";

import { createContext, useCallback, useContext, useId, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState, type ComponentPropsWithoutRef, type ReactNode, type Ref, type RefObject } from "react";
import { createPortal } from "react-dom";
import { ChevronLeft, RefreshCw } from "lucide-react";
import { Button } from "../button/Button";
import { ExpandableSearch, type ExpandableSearchProps } from "../input/SearchInput";
import { Card } from "../card/Card";
import { ContentLayout } from "./ContentLayout";
import { ActionMenu, type ActionMenuItem } from "../action-menu/ActionMenu";
import { TableActions } from "../table/TableActions";
import { classNames } from "../utils";
import styles from "./ContentPage.module.css";

type BackAction = { action?: string; label: string; disabled?: boolean; onClick(): void };
export type PageCommand = ActionMenuItem & { variant?: "primary" | "secondary" | "ghost"; icon?: ReactNode; overflowOnly?: boolean; refreshing?: boolean };
type HeaderUtility = ActionMenuItem & { icon: ReactNode };
export type PageCommandsHandle = { focus(actionId?: string): void };
type PageSelection = Omit<ComponentPropsWithoutRef<typeof TableActions>, "triggerRef">;
type PageRefresh = { action?: string; label: string; refreshing?: boolean } & ({ loading?: boolean; onClick(): void } | { loading: true; onClick?: never });
type PageHeading = { title: string; back?: BackAction; refresh?: PageRefresh; focus?: boolean; scrollKey?: string };
type HeadingContribution = PageHeading & { inContent?: boolean; owner: string; hasActions: boolean };
type HeadingSlot = { target: HTMLDivElement | null; utility?: HeaderUtility; utilityRef: RefObject<HTMLButtonElement | null>; update(value: HeadingContribution): void; remove(owner: string): void };
const HeadingSlotContext = createContext<HeadingSlot | null>(null);
const ActionSlotContext = createContext<((node: HTMLDivElement | null) => void) | null>(null);
const CommandUtilityContext = createContext<Pick<HeadingSlot, "utility" | "utilityRef"> | null>(null);
const HeaderStateContext = createContext<{ heading: HeadingContribution | null; scrollKey: string | null; pending: boolean; rechecking: boolean; setTarget(target: HTMLDivElement | null): void; actionSlot: HTMLDivElement | null; setUtilityButton(button: HTMLButtonElement | null): void } | null>(null);
const RecheckContext = createContext<(() => () => void) | null>(null);
const ScrollPositionContext = createContext<Map<string, number> | null>(null);

// The permission button and its read-only guard span dependent IAM reads.
// Ordinary data loading stays in the component that requested it.
export function useContentPageRecheck(active: boolean): void {
  const begin = useContext(RecheckContext);
  useLayoutEffect(() => {
    if (active && begin) return begin();
  }, [active, begin]);
}
function ContentPageRoot({ className, children, utility, pending = false, rechecking = false, ...props }: ComponentPropsWithoutRef<"section"> & { utility?: HeaderUtility; pending?: boolean; rechecking?: boolean }) {
  const [target, setTarget] = useState<HTMLDivElement | null>(null);
  const [actionSlot, setActionSlot] = useState<HTMLDivElement | null>(null);
  const [heading, setHeading] = useState<HeadingContribution | null>(null);
  const [checks, setChecks] = useState(0);
  const utilityRef = useRef<HTMLButtonElement>(null);
  const setUtilityButton = useCallback((button: HTMLButtonElement | null) => { utilityRef.current = button; }, []);
  const [positions] = useState(() => new Map<string, number>());
  const remove = useCallback((owner: string) => setHeading((current) => current?.owner === owner ? null : current), []);
  const beginRecheck = useCallback(() => {
    setChecks(count => count + 1);
    return () => setChecks(count => count - 1);
  }, []);
  const slot = useMemo(() => ({ target, utility, utilityRef, update: setHeading, remove }), [target, utility, remove]);
  const checking = !pending && (rechecking || checks > 0);
  const header = useMemo(() => ({ heading, scrollKey: heading?.scrollKey ?? null, pending, rechecking: checking, setTarget, actionSlot, setUtilityButton }), [heading, pending, checking, actionSlot, setUtilityButton]);
  return <RecheckContext.Provider value={beginRecheck}><HeadingSlotContext.Provider value={slot}><HeaderStateContext.Provider value={header}><ScrollPositionContext.Provider value={positions}>
    <ActionSlotContext.Provider value={setActionSlot}>
      <section className={classNames(styles.page, className)} {...props}>{children}</section>
    </ActionSlotContext.Provider>
  </ScrollPositionContext.Provider></HeaderStateContext.Provider></HeadingSlotContext.Provider></RecheckContext.Provider>;
}
function ReturnLink({ label, action, disabled, onClick, ref }: BackAction & { ref?: Ref<HTMLButtonElement> }) {
  return <Button ref={ref} data-action={action} className={styles.returnLink} disabled={disabled}
    onClick={onClick} variant="ghost" size="small">
    <ChevronLeft aria-hidden="true" /><span data-page-parent="">{label}</span>
  </Button>;
}

function HeadingIdentity({ title, back, focus, headingRef }: Omit<PageHeading, "title"> & { title: ReactNode; headingRef?: Ref<HTMLHeadingElement> }) {
  return <div className={styles.identity}>
    {back && <ReturnLink {...back} />}
    <h1 key="page-title" className={styles.title} tabIndex={focus ? -1 : undefined} ref={headingRef} title={typeof title === "string" ? title : undefined}>{title}</h1>
  </div>;
}

function Refresh({ action, label, loading, refreshing, disabled, onClick }: PageRefresh & { disabled?: boolean }) {
  const rechecking = useContext(HeaderStateContext)?.rechecking;
  return <Button data-action={action} className={styles.refresh} iconOnly variant="ghost" size="small" title={label} aria-label={label}
    disabled={disabled} preparing={loading && !refreshing && !rechecking} loading={(refreshing || rechecking) && "rotate"} onClick={onClick}><RefreshCw aria-hidden="true" /></Button>;
}

function Header({ className, moduleTitle, moduleTools, title, back, leading, trailing, navigationFocusKey, ...props }: Omit<ComponentPropsWithoutRef<"header">, "children" | "title"> & { moduleTitle?: string; moduleTools?: HTMLDivElement | null; title: ReactNode; back?: BackAction; leading?: ReactNode; trailing?: ReactNode; navigationFocusKey?: string }) {
  const state = useContext(HeaderStateContext);
  const rechecking = state?.rechecking;
  const slot = useContext(HeadingSlotContext);
  const utility = slot?.utility;
  const pending = state?.pending ?? false;
  const current = state?.heading;
  // A list stays painted until its title changes. Never carry detail actions
  // into the destination, or let the outgoing page accept another command.
  const heading = pending && (back || current?.back || current?.title !== title) ? null : current;
  const setTarget = state?.setTarget;
  const titleRef = useRef<HTMLHeadingElement>(null);
  const owner = heading?.owner;
  const focus = heading?.focus;
  const displayedBack = heading ? heading.back : back;
  const safeBack = displayedBack && pending ? { ...displayedBack, disabled: true } : displayedBack;
  const pageTitle = heading?.title ?? title;
  // Keep one stable, focusable H1 in main even when the banner already
  // displays this title. Back links and more specific headings stay local.
  // The banner owns the route even before a verified display name is known.
  const inBanner = heading?.inContent || (moduleTitle !== undefined && (moduleTitle === pageTitle || (!safeBack && Boolean(state?.actionSlot) && pageTitle === title)));
  useLayoutEffect(() => { if (navigationFocusKey) titleRef.current?.focus({ preventScroll: true }); }, [navigationFocusKey]);
  useLayoutEffect(() => { if (focus) titleRef.current?.focus({ preventScroll: true }); }, [owner, focus]);
  // The collection owns its toolbar. Route-level tools otherwise belong to
  // the module. Specific titles and back links keep their own controls.
  const destination = inBanner && !safeBack
    ? state?.actionSlot ?? (!heading?.hasActions && (trailing || utility || heading?.refresh) ? moduleTools : null)
    : null;
  const controls = <div className={styles.headerControls} data-module-tools={Boolean(destination && destination === moduleTools) || undefined}
    inert={pending || undefined} aria-hidden={pending || undefined}>
      {setTarget ? <div className={styles.headerActions} hidden={!heading} inert={rechecking || undefined} ref={setTarget} /> : null}
      {trailing ? <div className={styles.headerActions}>{trailing}</div> : null}
      {heading?.refresh && <Refresh {...heading.refresh} />}
      {utility ? <Button iconOnly ref={state?.setUtilityButton} className={styles.utilityCommand} variant="ghost" size="small" aria-label={utility.label}
        title={utility.disabledReason ?? utility.label} loading={rechecking && "rotate"} preparing={pending} disabled={!commandEnabled(utility)}
        aria-controls={utility.controls} aria-expanded={utility.expanded} onClick={utility.onSelect}>{utility.icon}</Button> : null}
    </div>;
  return <header className={classNames(styles.header, className)} data-module-heading={inBanner || undefined} {...props}>
    <div className={styles.headerContent}>
      {leading}
      <HeadingIdentity title={pageTitle} back={safeBack} focus={focus || Boolean(navigationFocusKey)} headingRef={titleRef} />
    </div>
    {destination ? createPortal(controls, destination) : controls}
  </header>;
}

function Heading({ title, back, actions, refresh, focus = false, scrollKey, inContent }: PageHeading & { actions?: ReactNode; inContent?: boolean }) {
  const slot = useContext(HeadingSlotContext);
  const owner = useId();
  const update = slot?.update;
  const remove = slot?.remove;
  const target = slot?.target;
  const action = back?.action;
  const backLabel = back?.label;
  const backDisabled = back?.disabled;
  const onBack = back?.onClick;
  const hasBack = Boolean(onBack);
  const hasActions = Boolean(actions);
  const onBackRef = useRef(onBack);
  const invokeBack = useCallback(() => onBackRef.current?.(), []);
  const refreshAction = refresh?.action;
  const refreshLabel = refresh?.label;
  const refreshLoading = refresh?.loading ?? false;
  const refreshing = refresh?.refreshing ?? false;
  const onRefresh = refresh?.onClick;
  const onRefreshRef = useRef(onRefresh);
  const invokeRefresh = useCallback(() => onRefreshRef.current?.(), []);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { onBackRef.current = onBack; }, [onBack]);
  useLayoutEffect(() => { onRefreshRef.current = onRefresh; }, [onRefresh]);
  useLayoutEffect(() => () => remove?.(owner), [remove, owner]);
  useLayoutEffect(() => {
    update?.({ owner, title, focus, scrollKey, inContent, hasActions,
      back: hasBack && backLabel ? { action, label: backLabel, disabled: backDisabled, onClick: invokeBack } : undefined,
      refresh: refreshLabel ? { action: refreshAction, label: refreshLabel, loading: refreshLoading, refreshing, onClick: invokeRefresh } : undefined });
  }, [update, owner, title, focus, scrollKey, inContent, hasActions, action, backLabel, backDisabled, hasBack, invokeBack, refreshAction, refreshLabel, refreshLoading, refreshing, invokeRefresh]);
  useLayoutEffect(() => { if (!update && focus) heading.current?.focus({ preventScroll: true }); }, [update, focus]);
  if (!slot) {
    return <header className={styles.standaloneHeading}>
      <HeadingIdentity title={title} back={back} focus={focus} headingRef={heading} />
      {actions || refresh ? <div className={styles.headerActions}>{actions}{refresh && <Refresh {...refresh} />}</div> : null}
    </header>;
  }
  return target && actions ? createPortal(<CommandUtilityContext.Provider value={slot}>{actions}</CommandUtilityContext.Provider>, target) : null;
}

/** An in-flow page heading. A scroll key also registers the route title with the surrounding content frame. */
export function PageHeader({ title, back, context, search, filters, refresh, actions, ref, className, focus, scrollKey }: Omit<PageHeading, "refresh" | "back"> & {
  back?: BackAction & { ref?: Ref<HTMLButtonElement> };
  context?: ReactNode; actions?: ReactNode; ref?: Ref<HTMLElement>; className?: string;
  refresh?: PageRefresh & { disabled?: boolean };
  search?: ExpandableSearchProps;
  filters?: ReactNode;
}) {
  const registered = Boolean(useContext(HeadingSlotContext) && scrollKey);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { if (focus && !registered) heading.current?.focus({ preventScroll: true }); }, [focus, registered, scrollKey]);
  const Title = registered ? "span" : scrollKey ? "h1" : "h2";
  const hasTools = !!(search || filters);
  const identity = <div className={styles.pageIdentity}>
    {back && <ReturnLink action="back" {...back} />}
    <Title className={styles.pageTitle} title={hasTools ? title : undefined} aria-hidden={registered || undefined}
      ref={heading} tabIndex={focus && !registered ? -1 : undefined}>{title}</Title>
    {typeof context === "string" ? <bdi title={context}>{context}</bdi> : context}
  </div>;
  return <header ref={ref} tabIndex={ref ? -1 : undefined} className={classNames(styles.pageHeader, className)} data-page-header="">
    {registered && <Heading title={title} scrollKey={scrollKey} focus={focus} inContent />}
    {hasTools ? <div className={styles.pageSearch}>
      {search ? <ExpandableSearch {...search}>{identity}</ExpandableSearch> : identity}
      {filters}
      {refresh && <Refresh {...refresh} />}
    </div> : identity}
    {((!hasTools && refresh) || actions) && <div className={styles.pageActions}>
      {!hasTools && refresh && <Refresh {...refresh} />}
      {actions}
    </div>}
  </header>;
}

function commandEnabled(action: ActionMenuItem) {
  return !action.disabled && !action.disabledReason;
}

function CommandButton({ action, primary = false, busy, buttonRef }: { action: PageCommand; primary?: boolean; busy?: boolean; buttonRef: Ref<HTMLButtonElement> }) {
  return <Button ref={buttonRef} className={styles.directCommand} size="small" loading={action.refreshing && "rotate"}
    variant={action.variant ?? (action.danger ? "ghost" : primary ? "primary" : "secondary")} data-danger={action.danger || undefined}
    disabled={!commandEnabled(action)} preparing={busy && commandEnabled(action)} aria-controls={action.controls} aria-expanded={action.expanded}
    aria-description={action.disabledReason} title={action.disabledReason ?? action.label} onClick={action.onSelect}>{action.icon}<span>{action.label}</span></Button>;
}

// Keep the direct command mounted across sizes so a resize preserves focus.
function Commands({ label, moreLabel = label, primary, primaryBusy, preparingPrimary, secondary = [], selection: requestedSelection, primaryRef, focusRef }: {
  label: string; moreLabel?: string; primary?: PageCommand; primaryBusy?: boolean; preparingPrimary?: Pick<PageCommand, "label" | "icon" | "variant">; secondary?: readonly PageCommand[];
  selection?: PageSelection; primaryRef?: RefObject<HTMLButtonElement | null>; focusRef?: Ref<PageCommandsHandle>;
}) {
  const slot = useContext(CommandUtilityContext);
  const utility = slot?.utility;
  const selection = requestedSelection?.actions.length || requestedSelection?.selectionLabel ? requestedSelection : undefined;
  const loneSecondary = secondary.length === 1 ? secondary[0] : undefined;
  const direct = primary ?? (loneSecondary?.overflowOnly ? undefined : loneSecondary);
  const directBusy = direct === primary && primaryBusy;
  const others = direct && !primary ? [] : secondary;
  const peer = primary && !selection && loneSecondary && commandEnabled(loneSecondary) && !loneSecondary.danger && !loneSecondary.overflowOnly ? loneSecondary : undefined;
  const selectionItems = selection?.actions.map((action, index) => ({
    ...action, separatorBefore: index === 0 || action.separatorBefore, disabled: selection.disabled || action.disabled,
    disabledReason: action.disabledReason ?? (selection.disabled ? selection.hint : undefined),
  })) ?? [];
  const compactItems: ActionMenuItem[] = [...others, ...selectionItems];
  if (selection?.selectionLabel) compactItems.push({ id: "clear-selection", label: selection.clearLabel, separatorBefore: true, disabled: selection.disabled, onSelect: selection.onClear });
  const foldUtility = Boolean(utility && compactItems.length);
  if (utility && foldUtility) compactItems.push({ ...utility, separatorBefore: true });

  const sharedMenu = !selection && !peer && !utility;
  const directButton = useRef<HTMLButtonElement>(null);
  const peerButton = useRef<HTMLButtonElement>(null);
  const selectionButton = useRef<HTMLButtonElement>(null);
  const wideMenu = useRef<HTMLButtonElement>(null);
  const compactMenu = useRef<HTMLButtonElement>(null);
  const wideGroup = useRef<HTMLDivElement>(null);
  useImperativeHandle(focusRef, () => ({ focus(id?: string) {
    const compact = wideGroup.current && getComputedStyle(wideGroup.current).display === "none";
    const menu = compact || sharedMenu ? compactMenu.current : wideMenu.current;
    const main = direct && !directBusy && commandEnabled(direct) ? directButton.current : null;
    const adjacent = !compact && peer ? peerButton.current : null;
    const batch = !compact && !selection?.disabled ? selectionButton.current : null;
    const matches = (item: ActionMenuItem) => item.id === id && commandEnabled(item);
    let target = main ?? adjacent ?? menu ?? batch ?? slot?.utilityRef.current;
    if (utility && matches(utility)) target = compact && foldUtility ? menu : slot?.utilityRef.current;
    else if (id && compact && compactItems.some(matches)) target = menu;
    else if (id && !compact && selectionItems.some(matches)) target = batch;
    else if (id && !compact && others.some(matches)) target = adjacent ?? menu;
    target?.focus({ preventScroll: true });
  } }));

  if (!direct && !preparingPrimary && !compactItems.length) return null;
  let fallback = direct && !directBusy && commandEnabled(direct) ? directButton : slot?.utilityRef;
  if (selection && !selection.disabled) fallback = selectionButton;
  if (!peer && others.length) fallback = wideMenu;
  if (peer) fallback = peerButton;
  return <div className={styles.commandBar} data-fold-utility={foldUtility || undefined}>
    {selection ? <div className={styles.expandedCommands}><TableActions {...selection} iconOnly triggerRef={selectionButton} fallbackFocusRef={compactMenu} /></div> : null}
    <div className={styles.expandedCommands} ref={wideGroup}>
      {peer ? <CommandButton action={peer} buttonRef={peerButton} /> : !sharedMenu && others.length ? <ActionMenu label={moreLabel} actions={others} triggerRef={wideMenu} fallbackFocusRef={compactMenu} size="small" iconOnly /> : null}
    </div>
    {compactItems.length ? <ActionMenu className={sharedMenu ? undefined : styles.overflowCommand} label={sharedMenu ? moreLabel : label}
      actions={compactItems} summary={selection?.selectionLabel} triggerRef={compactMenu} fallbackFocusRef={sharedMenu ? undefined : fallback} size="small" iconOnly /> : null}
    {direct ? <CommandButton action={direct} primary={direct === primary} busy={directBusy} buttonRef={(element) => {
      directButton.current = element;
      if (primaryRef && primary) primaryRef.current = element;
    }} /> : preparingPrimary ? <Button className={styles.directCommand} size="small" variant={preparingPrimary.variant} preparing aria-hidden="true">
      {preparingPrimary.icon}<span>{preparingPrimary.label}</span>
    </Button> : null}
  </div>;
}

function Body({ children, className, inactive = false, pending = false, transitionKey, ...props }: ComponentPropsWithoutRef<"div"> & {
  transitionKey?: string;
  inactive?: boolean;
  pending?: boolean;
}) {
  const positions = useContext(ScrollPositionContext);
  const { scrollKey, rechecking } = useContext(HeaderStateContext) ?? {};
  const viewport = useRef<HTMLDivElement>(null);
  const positionKey = transitionKey === undefined ? undefined : scrollKey ? `${transitionKey}#${scrollKey}` : transitionKey;
  const transitioning = pending || inactive;
  useLayoutEffect(() => { if (!transitioning && positionKey !== undefined && viewport.current) viewport.current.scrollTop = positions?.get(positionKey) ?? 0; }, [positionKey, positions, transitioning]);
  if (transitionKey === undefined) return <div {...props} data-page-scroll="" aria-busy={inactive || rechecking || props["aria-busy"]} className={classNames(styles.body, className)} inert={inactive || rechecking || props.inert}>{children}</div>;
  // Route preparation never introduces a page-sized blank layer. A cached
  // destination can paint its stable frame immediately; otherwise the last
  // committed content remains visible until destination structure exists.
  return <div className={styles.stage}>
    <div {...props} ref={viewport} data-page-scroll="" onScroll={(event) => {
      if (!transitioning && positions) {
        positions.delete(positionKey!);
        positions.set(positionKey!, event.currentTarget.scrollTop);
        if (positions.size > 64) positions.delete(positions.keys().next().value!);
      }
      props.onScroll?.(event);
    }} aria-busy={transitioning || rechecking || props["aria-busy"]} className={classNames(styles.body, className)}>
      <div className={styles.content} inert={transitioning || rechecking} key={transitionKey}>{children}</div>
    </div>
  </div>;
}

// Only the primary collection hosts page commands. Embedded tables, dialogs
// and detail panels keep their own independent actions.
function ActionSlot() {
  const mount = useContext(ActionSlotContext);
  return mount ? <div ref={mount} className={styles.actionSlot} /> : null;
}

function Directory({ search, tools, children, ...props }: ComponentPropsWithoutRef<"div"> & { search?: ReactNode; tools?: ReactNode }) {
  return <div {...props} className={classNames(styles.directory, props.className)}>
    {(search || tools) && <div className={styles.directoryToolbar}>
      {search && <div className={styles.directorySearch}>{search}</div>}
      {tools}
      <ActionSlot />
    </div>}
    <ActionSlotContext.Provider value={null}>{children}</ActionSlotContext.Provider>
  </div>;
}

type DetailInformation = {
  title: string;
  content: ReactNode;
  icon?: ReactNode;
  footer?: ReactNode;
  related?: ReactNode;
};

function Detail({ information, children }: { information: DetailInformation; children: ReactNode }) {
  const heading = useId();
  return <ContentLayout variant="detail">
      <ContentLayout.Main>{children}</ContentLayout.Main>
      <ContentLayout.Aside aria-labelledby={heading}>
        <Card variant="plain">
          <Card.Header className={styles.informationHeader}>
            <h2 id={heading}>{information.icon}{information.title}</h2>
          </Card.Header>
          <Card.Body className={styles.informationBody}>{information.content}</Card.Body>
          {information.footer && <Card.Footer>{information.footer}</Card.Footer>}
        </Card>
        {information.related}
      </ContentLayout.Aside>
  </ContentLayout>;
}

export const ContentPage = Object.assign(ContentPageRoot, { Header, Heading, ReturnLink, Commands, Refresh, Body, Directory, ActionSlot, Detail });

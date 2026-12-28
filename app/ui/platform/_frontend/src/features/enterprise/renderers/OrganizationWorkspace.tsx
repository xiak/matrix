"use client";

import { useCallback, useEffect, useEffectEvent, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import {
  Building2, CheckCircle2, ChevronDown, ChevronRight, FolderPlus, PanelRight, Redo2, RefreshCw,
  Trash2, Undo2, UserPlus, Users, X
} from "lucide-react";
import { ActionMenu, Alert, Button, Checkbox, ContentPage, Dialog, Drawer, FormField, Input, NativeSelect, SearchInput, Table, useTableHistory, useLeaveConfirmation, Skeleton, LoadingNotice, Card } from "@ui/xiak";
import type { AccountAccessView } from "@/features/auth/domain/accounts";
import { useAccessDraft } from "@/features/auth/renderers/useAccessDraft";
import { useConsoleRead } from "@/features/control-plane/application/useConsoleAccess";
import { ConsoleLink as Link, useConsoleNavigation } from "@/features/control-plane/routes/ConsoleNavigation";
import { useEnterpriseCommand } from "../application/useEnterpriseCommand";
import { departmentTree, inverseChange, subtree, validId, validName, type DirectoryChange, type Member, type Organization } from "../domain/enterprise";
import { changeOrganization, readOrganization } from "../repositories/httpEnterprise";
import { EnterpriseAccounts } from "./Enterprises";
import { CommandFeedback, ReadState } from "./EnterpriseFeedback";
import { Identifier } from "./EnterpriseIdentity";
import { MemberGroups, useOrganizationGroups } from "./MemberGroups";
import { OrganizationChart } from "./OrganizationChart";
import shared from "./Enterprise.module.css";
import styles from "./Organization.module.css";

type Props = { accountId: string; actorId: string; views: Set<AccountAccessView>; onUnavailableChange(unavailable: boolean): void };
type Tree = ReturnType<typeof departmentTree>;
type Command = ReturnType<typeof useEnterpriseCommand>;
type History = "undo" | "redo";
type Edit = { mode: "add"; parent: string } | { mode: "delete"; id: string } | { mode: History; change: DirectoryChange };
type Draft = { name: string; parent: string };
type Filters = { selected?: string | null; query: string; group: string; department: string; direct: boolean };
const defaults: Filters = { query: "", group: "", department: "", direct: false };
const columns = ["login", "department", "group", "status"] as const;
type Column = typeof columns[number];

function Options({ tree, exclude }: { tree: Tree; exclude?: Set<string> | null }) {
  return tree.filter(item => !exclude?.has(item.department.id)).map(({ department, depth }) =>
    <option key={department.id} value={department.id}>{"　".repeat(Math.min(depth, 10))}{department.displayName} · {department.id}</option>);
}

function DirectoryDialog({ edit, value, tree, close, refresh, apply, command }: {
  edit: Edit; value: Organization; tree: Tree; command: Command; close(): void; refresh(): void;
  apply(change: DirectoryChange, mode?: History): void;
}) {
  const t = useTranslations("Enterprise");
  const iam = useTranslations("AccountAccess");
  const form = useId();
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [parent, setParent] = useState(edit.mode === "add" ? edit.parent : "");
  const duplicate = value.departments.some(item => item.id === id.trim());
  const invalidId = !validId(id.trim()) || duplicate;
  const invalidName = !validName(name.trim());
  const disabled = command.busy || command.blocked || edit.mode === "add" && (invalidId || invalidName);
  const title = t(edit.mode === "add" ? "addDept" : edit.mode === "delete" ? "deleteDept" : edit.mode);
  const change: DirectoryChange = edit.mode === "add" ? { operation: "add", department: { id: id.trim(), displayName: name.trim(), parentId: parent || null } } :
    edit.mode === "delete" ? { operation: "delete", id: edit.id } : edit.change;
  function department(id: string | null) {
    return value.departments.find(item => item.id === id)?.displayName ?? value.enterprise.displayName;
  }
  return <Dialog open title={title} closeLabel={iam("cancel")} onClose={close} busy={command.busy}
    footer={<>
      <Button variant="secondary" disabled={command.busy} onClick={close}>{iam("cancel")}</Button>
      <Button form={form} type="submit" loading={command.busy} disabled={disabled}
        variant={change.operation === "delete" ? "danger" : "primary"}>{edit.mode === "add" ? t("save") : title}</Button>
    </>}>
    <form id={form} className={shared.stack} onSubmit={event => {
      event.preventDefault();
      if (!disabled) apply(change, "change" in edit ? edit.mode : undefined);
    }}>
      <CommandFeedback command={command} refresh={refresh} />
      {edit.mode === "add" ? <>
        <FormField id={form + "-name"} label={t("deptName")} hint={t("nameRule")} replaceHintOnError error={!!name && invalidName && t("nameRule")}>
          <Input id={form + "-name"} required maxLength={128} value={name} disabled={command.busy || command.blocked} onChange={e => setName(e.target.value)} />
        </FormField>
        <FormField id={form + "-id"} label={t("deptId")} hint={t("idHint")} replaceHintOnError error={!!id && invalidId && t(duplicate ? "duplicate" : "idRule")}>
          <Input id={form + "-id"} required maxLength={128} value={id} disabled={command.busy || command.blocked} onChange={e => setId(e.target.value)} />
        </FormField>
        <FormField id={form + "-parent"} label={t("parent")}>
          <NativeSelect id={form + "-parent"} value={parent} disabled={command.busy || command.blocked} onChange={e => setParent(e.target.value)}>
            <option value="">{t("top")}</option><Options tree={tree} />
          </NativeSelect>
        </FormField>
      </> : change.operation === "delete" ? <Alert status="warning">{t("confirmDelete", { name: department(change.id) })}</Alert> :
        <><p>{t("confirmHistory")}</p>
          {change.operation === "assign" ?
            <p>{value.members.find(m => m.userId === change.userId)?.displayName} → {change.departmentId ? department(change.departmentId) : t("unassigned")}</p> :
            <p>{t(change.operation === "add" ? "addDept" : "editDept")} · {change.department.displayName} ({change.department.id}) · {t("parent")} {department(change.department.parentId)}</p>}
        </>}
    </form>
  </Dialog>;
}

function Saved({ message, dismiss }: { message: string; dismiss(): void }) {
  const t = useTranslations("Enterprise");
  useEffect(() => {
    const timer = setTimeout(dismiss, 3000);
    return () => clearTimeout(timer);
  }, [dismiss]);
  return <div role="status" className={styles.toast}><CheckCircle2 aria-hidden="true" />{message}
    <Button variant="ghost" iconOnly size="small" aria-label={t("close")} onClick={dismiss}><X /></Button>
  </div>;
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  const [open, setOpen] = useState(true);
  return <section className={styles.section}>
    <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
      {open ? <ChevronDown /> : <ChevronRight />}{title}
    </button>
    <div hidden={!open}>{children}</div>
  </section>;
}

function Segment({ title, labels, value, change }: { title: string; labels: [string, string]; value: boolean; change(next: boolean): void }) {
  return <div className={styles.field}>{title}
    <div className={styles.segment} role="group" aria-label={title}>
      {labels.map((label, index) => <button key={label} type="button" aria-pressed={value === (index === 1)}
        onClick={() => change(index === 1)}>{label}</button>)}
    </div>
  </div>;
}

function Avatar({ member }: { member: Member }) {
  return <span className={styles.avatar} aria-hidden="true" data-tone={(member.userId.codePointAt(member.userId.length - 1) ?? 0) % 4}>
    {Array.from(member.displayName)[0]?.toUpperCase()}
  </span>;
}

const memberSlot = Symbol("organization members");
function useMemberVisit(accountId: string, actorId: string, canGroups: boolean) {
  return useTableHistory<{ filters: Filters; compact: boolean; onlyTable: boolean; outline: boolean }, {
    members: Member[]; departments: Map<string, string>;
  }>(memberSlot, true, JSON.stringify([accountId, actorId, canGroups]));
}

function Directory({ accountId, initial, reading, refresh, views, filters, update, history }: Pick<Props, "accountId" | "views"> & {
  history: ReturnType<typeof useMemberVisit>;
  initial?: Organization; reading: boolean; refresh(reconcile: boolean): void; filters: Filters; update(next: Filters): void;
}) {
  const t = useTranslations("Enterprise");
  const scope = useTranslations("ConsoleScope");
  const { navigate } = useConsoleNavigation();
  const leave = useLeaveConfirmation();
  const [edited, setEdited] = useState<{ source: Organization; result: Organization }>();
  const value = initial && edited?.source === initial ? edited.result : initial;
  const [edit, setEdit] = useState<Edit>();
  const [groupMember, setGroupMember] = useState<Member>();
  const [notice, setNotice] = useState("");
  const [tenants, setTenants] = useState(false);
  const dismiss = useCallback(() => setNotice(""), []);
  const [person, setPerson] = useState("");
  const [drafts, setDrafts] = useState(new Map<string, Draft>());
  const [past, setPast] = useState<DirectoryChange[]>([]);
  const [future, setFuture] = useState<DirectoryChange[]>([]);
  const [panel, setPanel] = useState(true);
  const [drawer, setDrawer] = useState(false);
  const [mobile, setMobile] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [outline, setOutline] = useState(history.position?.outline ?? false);
  const [onlyTable, setOnlyTable] = useState(history.position?.onlyTable ?? false);
  const [compact, setCompact] = useState(history.position?.compact ?? false);
  const [counts, setCounts] = useState(true);
  const [hidden, setHidden] = useState<Set<Column>>();
  const toggle = useRef<HTMLButtonElement>(null);
  const table = useRef<HTMLDivElement>(null);
  const parentField = useRef<HTMLSelectElement>(null);
  const scroll = useRef<HTMLDivElement>(null);
  const command = useEnterpriseCommand();
  const locked = reading || !value || command.busy || command.blocked;
  const enterprise = value?.enterprise;
  const members = useMemo(() => value?.members ?? [], [value]);
  const departments = useMemo(() => value?.departments ?? [], [value]);
  const canGroups = views.has("groups");
  const tree = useMemo(() => departmentTree(departments), [departments]);
  const names = useMemo(() => new Map(departments.map(item => [item.id, item.displayName])), [departments]);
  const active = departments.find(item => item.id === filters.selected);
  const selected = filters.selected === null ? null : active?.id;
  const ids = selected ? subtree(tree, selected) : null;
  const nonempty = !!ids && (ids.size > 1 || members.some(member => member.departmentId === selected));
  const groups = useOrganizationGroups(accountId, canGroups && !!value, filters.group);
  function matches(member: Member, filter: Filters) {
    if (filter.direct || selected === null) {
      if (member.departmentId !== (selected ?? null)) return false;
    } else if (ids && (!member.departmentId || !ids.has(member.departmentId))) return false;
    if (filter.department && member.departmentId !== filter.department) return false;
    if (filter.group && !groups.byUser?.get(member.userId)?.some(group => group.id === filter.group)) return false;
    const term = filter.query.trim().toLowerCase();
    return !term || [member.loginName, member.displayName].some(name => name.toLowerCase().includes(term));
  }
  const rows = members.filter(member => matches(member, filters));
  const user = rows.find(member => member.userId === person);
  const canEditGroups = (member: Member) => canGroups && !!enterprise && member.userId !== enterprise.administratorId;
  const key = user ? "user:" + user.userId : active ? "dept:" + active.id : "";
  const original = { name: user?.displayName ?? active?.displayName ?? enterprise?.displayName ?? "",
    parent: (user ? user.departmentId : active?.parentId) ?? "" };
  const draft = drafts.get(key) ?? original;
  const dirty = drafts.has(key);
  const invalid = !!active && !user && !validName(draft.name.trim());
  const unchanged = draft.name.trim() === original.name && draft.parent === original.parent;
  const invalidParent = Boolean(draft.parent && (!names.has(draft.parent) || !user && ids?.has(draft.parent)));
  const name = selected === undefined ? t("all") : active?.displayName ?? t("unassigned");
  const columnHidden = (column: Column) => hidden ? hidden.has(column) : mobile && (column === "login" || column === "group");
  const available = columns.filter(column => column !== "group" || canGroups);
  const visible = available.filter(column => !columnHidden(column));
  const state = useRef<HTMLDivElement>(null);
  useAccessDraft({ dirty: !!drafts.size, busy: command.busy, form: state, title: t("confirmLeave"), description: t("discardChanges") });
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const small = matchMedia("(max-width: 960px)");
    const narrow = matchMedia("(max-width: 690px)");
    const adapt = () => { setPanel(!small.matches); setDrawer(small.matches); };
    const adaptTable = () => { setMobile(narrow.matches); setHidden(undefined); };
    adapt(); adaptTable();
    small.addEventListener("change", adapt);
    narrow.addEventListener("change", adaptTable);
    return () => { small.removeEventListener("change", adapt); narrow.removeEventListener("change", adaptTable); };
  }, []);
  useEffect(() => {
    if (table.current) table.current.scrollTop = 0;
  }, [filters]);
  useEffect(() => {
    if (scroll.current) scroll.current.scrollTop = 0;
  }, [key]);
  function reload() {
    if (reading || command.busy) return;
    // Refresh follows leave confirmation. Never reuse drafts or undo commands
    // against another directory revision. Keep only the current view controls.
    command.clear();
    setDrafts(new Map()); setPast([]); setFuture([]);
    // Keep the last confirmed edit visible until the refreshed directory
    // replaces its source. Reconciliation must discard the entire boundary.
    if (!command.blocked && canGroups) groups.reload();
    setGroupMember(undefined); setEdit(undefined); setPerson(""); setTenants(false);
    dismiss();
    refresh(command.blocked);
  }
  function filter(patch: Partial<Filters>) {
    const next = { ...filters, ...patch };
    update(next);
    if ("selected" in patch || !user || !matches(user, next)) {
      if (user && dirty) setNotice(t("kept"));
      setPerson("");
    }
  }
  function changeDraft(patch: Partial<Draft>) {
    const next = { ...draft, ...patch };
    const changed = next.name !== original.name || next.parent !== original.parent;
    const copy = new Map(drafts);
    if (changed) copy.set(key, next); else copy.delete(key);
    setDrafts(copy);
    if (!command.blocked) command.clear();
  }
  function select(id?: string | null) {
    if (dirty && !user && id !== selected) setNotice(t("kept"));
    filter({ selected: id, department: "" });
    if (!drawer) setPanel(true);
  }
  function pick(member: Member, assign = false) {
    if (dirty && user !== member) setNotice(t("kept"));
    setPerson(member.userId); setPanel(true);
    if (assign) requestAnimationFrame(() => parentField.current?.focus());
  }
  function closePanel() { setPanel(false); if (!drawer) toggle.current?.focus(); }
  function toggleTable() {
    if (onlyTable) setOnlyTable(false);
    else setExpanded(!expanded);
  }
  function open(next: Edit) { command.clear(); setNotice(""); setEdit(next); }
  function reviewGroups(member: Member) {
    if (locked || !canEditGroups(member)) return;
    setNotice(""); setGroupMember(member);
  }
  async function apply(change: DirectoryChange, mode?: History) {
    if (locked || !value || !initial) return;
    const inverse = inverseChange(value, change);
    const result = await command.submit((credential, requestId) => changeOrganization(credential, value, change, requestId));
    if (!result) return;
    setEdited({ source: initial, result }); setEdit(undefined);
    setPast(mode === "undo" ? past.slice(0, -1) : [...past.slice(-49), inverse]);
    setFuture(mode === "undo" ? [...future, inverse] : mode === "redo" ? future.slice(0, -1) : []);
    const next = { ...defaults, direct: filters.direct };
    const copy = new Map(drafts);
    if (change.operation === "assign") {
      copy.delete("user:" + change.userId);
      next.selected = change.departmentId;
      setPerson(change.userId);
    } else {
      setPerson("");
      const id = change.operation === "delete" ? change.id : change.department.id;
      copy.delete("dept:" + id);
      next.selected = change.operation === "delete" ? departments.find(item => item.id === id)?.parentId ?? undefined : id;
    }
    setDrafts(copy); update(next);
    setNotice(t("saved"));
    if (drawer) closePanel();
  }
  function save() {
    if (!dirty || unchanged || invalid || invalidParent || locked) return;
    const parent = draft.parent || null;
    if (user) void apply({ operation: "assign", userId: user.userId, departmentId: parent });
    else if (active) void apply({ operation: "edit", department: { ...active, displayName: draft.name.trim(), parentId: parent } });
  }
  function groupText(id: string) {
    if (groups.error) return t("groupError");
    if (groups.loading) return "…";
    return groups.byUser?.get(id)?.map(item => item.name).join("、") || (groups.partial ? "—" : t("noGroup"));
  }
  const actions = <div className={styles.actions}>
    {!drawer && <><Button size="small" variant="ghost" iconOnly disabled={!value} title={t("tenants")} aria-label={t("tenants")} onClick={() => setTenants(true)}><Building2 /></Button>
    {canGroups && <Button size="small" variant="ghost" iconOnly asChild>
      <Link href="/console/access/groups/" aria-label={t("groups")} title={t("groups")}><Users /></Link>
    </Button>}
    {([["undo", past, Undo2], ["redo", future, Redo2]] as const).map(([mode, stack, Icon]) =>
      <Button key={mode} iconOnly variant="ghost" size="small" title={t(mode)} aria-label={t(mode)} disabled={locked || !stack.length || !!drafts.size}
        onClick={() => open({ mode, change: stack[stack.length - 1]! })}><Icon /></Button>)}
    <span className={styles.rule} /></>}
    {drawer && <ActionMenu iconOnly size="small" label={t("actions")} actions={[
      ...(["chart", "outline", "sheet"] as const).map(id => ({ id, label: t(id), onSelect: () => {
        setOnlyTable(id === "sheet"); setOutline(id === "outline"); setExpanded(false); setPanel(false);
      }})),
      { id: "tenants", label: t("tenants"), disabled: !value, separatorBefore: true, onSelect: () => setTenants(true) },
      ...(canGroups ? [{ id: "groups", label: t("groups"), onSelect: () => navigate("/console/access/groups/") }] : []),
      ...([["undo", past], ["redo", future]] as const).map(([mode, stack]) => ({ id: mode, label: t(mode),
        disabled: locked || !stack.length || !!drafts.size, onSelect: () => open({ mode, change: stack[stack.length - 1]! }) }))
    ]} />}
    <Button variant="ghost" iconOnly size="small" title={t("panel")} aria-label={t("panel")} ref={toggle} aria-expanded={panel}
      aria-controls="organization-properties" onClick={() => setPanel(!panel)}><PanelRight /></Button>
    <Button variant="secondary" size="small" disabled={locked} aria-label={t("addDept")} title={t("addDept")}
      onClick={() => open({ mode: "add", parent: active?.id ?? "" })}><FolderPlus /><span>{t("addDept")}</span></Button>
    {views.has("create-user") && <Button size="small" className={styles.primary} asChild>
      <Link href="/console/access/create-user/" aria-label={t("newUser")} title={t("newUser")}><UserPlus /><span>{t("newMember")}</span></Link>
    </Button>}
  </div>;
  const filtered = filters.query || filters.group || filters.department;
  // A member summary is for painting only. No group memberships, grants or
  // versions from a previous visit enter the editor or its undo stack.
  const saved = !value && reading && filters === history.position?.filters && !filters.group ? history.display : undefined;
  const tableRows = saved?.members ?? rows;
  const waitingForRows = !saved && (!value || (!!filters.group && groups.loading));
  const displayMembers = useEffectEvent(() => ({
    members: rows.map(({ userId, displayName, loginName, departmentId, status }) =>
      ({ userId, displayName, loginName, departmentId, status })),
    departments: names
  }));
  useLayoutEffect(() => {
    if (groups.error || command.blocked) history.forget();
    else if (value && !locked && !waitingForRows) {
      history.remember({ filters, compact, onlyTable, outline }, filters.group ? undefined : displayMembers());
    }
  }, [command.blocked, compact, filters, groups.error, history, locked, onlyTable, outline, value, waitingForRows]);
  const tableContent = <>
    <div className={styles.bar}>
      <button type="button" className={styles.barToggle} onClick={toggleTable} aria-expanded={!expanded} aria-label={t("members")}>
        {expanded ? <ChevronRight /> : <ChevronDown />}<strong>{t("member")}</strong><small aria-live="polite">{waitingForRows ? <Skeleton shape="number" /> : tableRows.length}</small>
      </button>
      <span className={styles.rule} />
      <h2 title={name}>{name}</h2>
      <Button variant="ghost" size="small" aria-label={t("reload")} title={t("reload")} loading={reading && !!value && "rotate"}
        disabled={reading || !value || command.busy} onClick={() => leave(reload)}><RefreshCw /><span>{t("refresh")}</span></Button>
    </div>
    <div className={styles.filters} hidden={expanded}>
      <SearchInput aria-label={t("findMember")} title={t("findMember")} placeholder={t(mobile ? "searchMember" : "findMember")} value={filters.query}
        onChange={e => filter({ query: e.target.value })} clearAction={filters.query ? { label: t("clear"), onClear: () => filter({ query: "" }) } : undefined} />
      <span className={styles.rule} />
      <label><span>{t("sectionDept")}</span>
        <NativeSelect aria-label={t("filterDept")} value={filters.department || (selected === null ? "-" : "")}
          onChange={e => {
            const next = e.target.value;
            if (next === "-") select(null);
            else if (next === "*") select();
            else filter({ department: next, direct: false, selected: selected === null ? undefined : selected });
          }}>
          <option value="">{t("filterAll")}</option>
          {selected !== undefined && <option value="*">{t("all")}</option>}
          <option value="-">{t("unassigned")}</option>
          {tree.filter(({ department }) => !ids || ids.has(department.id)).map(({ department }) =>
            <option key={department.id} value={department.id}>{department.displayName}</option>)}
        </NativeSelect><ChevronDown />
      </label>
      {canGroups && <label><span>{t("group")}</span>
        <NativeSelect aria-label={t("filterGroup")} disabled={groups.loading && !groups.groups.length} value={filters.group}
          onChange={e => filter({ group: e.target.value })}>
          <option value="">{t(mobile ? "allGroups" : "filterAll")}</option>
          {groups.groups.map(({ group }) => <option key={group.id} value={group.id}>{group.name}</option>)}
        </NativeSelect><ChevronDown />
      </label>}
    </div>
    <div className={styles.tableArea} hidden={expanded}>
      {groups.error && <p role="status">{t("groupError")} <Button size="small" variant="ghost" onClick={groups.reload}>{t("reload")}</Button></p>}
      {groups.partial && !filters.group && <p>{t("partialGroups")}</p>}
      <Table compact={["main", ...visible.map(key => key === "status" ? "status" as const : key === "department" ? "summary" as const : "detail" as const)]} empty={!waitingForRows && !tableRows.length && <div className={styles.blank}>
        <span>{t(filters.group && groups.loading ? "loading" : filtered ? "noMatch" : "noMembers")}</span>
        {filtered ? <Button variant="ghost" size="small" onClick={() => filter({ query: "", department: "", group: "" })}>{t("filterReset")}</Button> :
          <><span>{active && t("chooseMember")}</span><Button variant="ghost" size="small" onClick={() => select()}>{t("all")}</Button></>}
      </div>}
        aria-busy={waitingForRows || !!saved || undefined} aria-label={t("members")} viewportRef={table} className={styles.table} data-compact={compact}>
        <Table.Head labels={[t("person"), ...visible.map(key => t(key))]} />
        <tbody inert={!!saved || undefined}>{waitingForRows ? <Table.LoadingRows rows={3} columns={["avatar", ...visible.map(column => column === "status" ? "status" as const : "text" as const)]} /> : tableRows.map(member => {
          const department = member.departmentId ? (saved?.departments ?? names).get(member.departmentId) : t("unassigned");
          const group = canGroups ? groupText(member.userId) : "";
          return <Table.Row key={member.userId} aria-selected={user === member} onClick={() => pick(member)}>
            <td><button type="button" className={styles.person} title={member.displayName} onClick={e => { e.stopPropagation(); pick(member); }}>
              <Avatar member={member} /><span>{member.displayName}</span>
            </button></td>
            {!columnHidden("login") && <td data-label={t("login")} title={member.loginName}>{member.loginName}</td>}
            {!columnHidden("department") && <td>
              <button type="button" title={t("assign")} aria-label={t("assign")} onClick={e => { e.stopPropagation(); pick(member, true); }}>{department}</button>
            </td>}
            {canGroups && !columnHidden("group") && <td data-label={t("group")} title={group}>{saved || groups.loading ? <Skeleton /> : canEditGroups(member) ?
              <button disabled={locked} type="button" aria-label={t("groupAction")} title={t("groupAction") + " · " + group}
                onClick={e => { e.stopPropagation(); reviewGroups(member); }}>{group}</button> : group}</td>}
            {!columnHidden("status") && <td><span className={styles.status} data-active={member.status === "ACTIVE"}>{t(member.status)}</span></td>}
          </Table.Row>;
        })}</tbody>
      </Table>
    </div>
  </>;

  const properties = <form id="organization-properties" aria-label={t("panel")} className={styles.properties}
    role={drawer ? undefined : "region"} hidden={!panel}
    onKeyDown={event => {
      if (!drawer && event.key === "Escape" && !event.nativeEvent.isComposing && !edit && !groupMember) { event.stopPropagation(); closePanel(); }
    }} onSubmit={event => { event.preventDefault(); save(); }}>
    {drawer && <div className={styles.drawer}><strong>{original.name}</strong>
      <Button iconOnly size="small" variant="ghost" aria-label={t("close")} onClick={closePanel}><X /></Button></div>}
    <div className={styles.scroll} ref={scroll}>
      <Section title={t(user ? "userInfo" : active ? "deptInfo" : "orgInfo")} key={key}>
        {!enterprise ? <Card.Loading /> : user ? <>
          <div className={styles.summary}><Avatar member={user} />
            <div><strong>{user.displayName}</strong><small title={user.loginName + "@" + accountId}>{user.loginName}@{accountId}</small></div>
            <Button variant="ghost" size="small" onClick={() => setPerson("")}>{t("backDept")}</Button>
          </div>
          {views.has("users") && <Link className={shared.link} href={"/console/access/users/?id=" + encodeURIComponent(user.userId)}>{t("viewUser")}</Link>}
        </> : active ? <>
          <label className={styles.field}>{t("deptName")}<Input required maxLength={128} disabled={locked} value={draft.name} aria-invalid={!!invalid}
            onChange={event => changeDraft({ name: event.target.value })} /></label>
          <div className={styles.field}>{t("deptId")}<Identifier value={active.id} label={t("deptId")} /></div>
        </> : <>
          <div className={styles.field}>{t("displayName")}<Identifier value={enterprise.displayName} label={t("displayName")} /></div>
          <div className={styles.field}>{t("id")}<Identifier value={enterprise.id} label={t("id")} /></div>
          <Button variant="secondary" size="small" onClick={() => setTenants(true)}>
            {t("tenantSummary", { count: enterprise.accountCount, limit: enterprise.accountLimit })}</Button>
          {!tree.length && <p>{t("newDeptHint")}</p>}
        </>}
        {(active || user) && <label className={styles.field}>{t(user ? "department" : "parent")}
          <span className={styles.select}>
            <NativeSelect ref={parentField} aria-label={t(user ? "department" : "parent")} disabled={locked} value={draft.parent}
              onChange={event => changeDraft({ parent: event.target.value })}>
              <option value="">{user ? t("unassigned") : enterprise?.displayName}</option>
              <Options tree={tree} exclude={user ? null : ids} />
            </NativeSelect><ChevronDown />
          </span></label>}
        {user && <>
          {canGroups && <div className={styles.field}>{t("group")}<div className={styles.groupValue}><span>{groupText(user.userId)}</span>
            {canEditGroups(user) && <Button disabled={locked} variant="ghost" size="small" onClick={() => reviewGroups(user)}>{t("groupAction")}</Button>}
          </div></div>}
          <p>{t("groupHint")}</p>
        </>}
      </Section>
      <Section title={t("display")}>
        <Segment title={t("range")} labels={[t("nested"), t("direct")]} value={filters.direct} change={direct => filter({ direct, department: "" })} />
        <Segment title={t("rowHeight")} labels={[t("normal"), t("compact")]} value={compact} change={setCompact} />
        <Checkbox checked={counts} onChange={event => setCounts(event.target.checked)}>{t("showCounts")}</Checkbox>
      </Section>
      <Section title={t("columns")}>
        <div className={styles.checks}>{available.map(column =>
          <Checkbox key={column} checked={!columnHidden(column)} onChange={e => {
            const next = new Set(available.filter(columnHidden));
            if (e.target.checked) next.delete(column); else next.add(column);
            setHidden(next);
          }}>{t(column)}</Checkbox>)}</div>
      </Section>
    </div>
    <div className={styles.footer}>
      {!!active && !user && <Button size="small" variant="ghost" iconOnly disabled={!!nonempty || locked || dirty} aria-label={t("deleteDept")}
        title={nonempty ? t("notEmpty") : t("deleteDept")} onClick={() => open({ mode: "delete", id: active.id })}><Trash2 /></Button>}
      <span role="status" data-invalid={invalid || invalidParent}>{invalid ? t(draft.name.trim() ? "nameRule" : "emptyName") : invalidParent ? t("missing") : dirty ? t("dirty") : ""}</span>
      <Button variant="ghost" size="small" disabled={locked} onClick={() => {
        if (dirty) { changeDraft(original); dismiss(); }
        else { setHidden(undefined); setCompact(false); setCounts(true); update({ ...filters, direct: false }); }
      }}>{t(dirty ? "revert" : "reset")}</Button>
      {key && <Button type="submit" size="small" className={styles.primary} disabled={locked || invalid || invalidParent || unchanged}
        loading={!edit && command.busy}>{t("saveChanges")}</Button>}
    </div>
  </form>;

  return <>
    <ContentPage.Heading title={scope("organization")} actions={actions}
      back={{ label: scope("enterpriseHome"), parentLabel: scope("enterpriseHome"), onClick: () => navigate("/console/") }} />
    {reading && !value && <LoadingNotice label={t("loading")} />}
    <div ref={state} className={styles.studio} tabIndex={-1} data-panel={panel} data-drawer={drawer}>
      <OrganizationChart loading={!value} outline={outline} setOutline={setOutline} company={enterprise?.displayName ?? ""} tree={tree} members={members} selected={selected} onSelect={select} counts={counts}
        expanded={expanded} toggleTable={toggleTable} tableOnly={onlyTable} onTableOnly={setOnlyTable}>
        {tableContent}
      </OrganizationChart>
      <Drawer active={drawer && panel} label={t("panel")} onDismiss={closePanel}>
        {properties}
        {!edit && command.failure && <div className={styles.problem}><CommandFeedback command={command} refresh={reload} /></div>}
      </Drawer>
    </div>
    {value && enterprise && tenants && <Dialog open title={t("tenantSummary", { count: enterprise.accountCount, limit: enterprise.accountLimit })}
      closeLabel={t("close")} onClose={() => setTenants(false)} size="wide">
      <div className={shared.stack}><p className={shared.note}>{t("local", { id: value.accountId })}</p>
        <EnterpriseAccounts value={value} platform={false} /></div>
    </Dialog>}
    {notice && <Saved key={notice} message={notice} dismiss={dismiss} />}
    {value && edit && <DirectoryDialog value={value} tree={tree} edit={edit} close={() => { command.clear(); setEdit(undefined); }}
      apply={apply} command={command} refresh={reload} />}
    {enterprise && groupMember && <MemberGroups member={groupMember} accountId={accountId} actorId={enterprise.administratorId}
      close={() => setGroupMember(undefined)} done={() => { groups.reload(); setNotice(t("groupUpdated")); setGroupMember(undefined); }} />}
  </>;
}

export function OrganizationWorkspace({ accountId, actorId, views, onUnavailableChange }: Props) {
  const read = useCallback((credential: string) => readOrganization(credential, accountId, actorId), [accountId, actorId]);
  const [retain, setRetain] = useState(false);
  const query = useConsoleRead(read, true, retain ? "retain" : "clear");
  const unavailable = Boolean(query.error && !query.loading);
  useLayoutEffect(() => {
    if (!unavailable) return;
    onUnavailableChange(true);
    return () => onUnavailableChange(false);
  }, [unavailable, onUnavailableChange]);
  const history = useMemberVisit(accountId, actorId, views.has("groups"));
  useLayoutEffect(() => { if (query.error) history.forget(); }, [history, query.error]);
  const [filters, setFilters] = useState<Filters>(history.position?.filters ?? defaults);
  const [generation, setGeneration] = useState(0);
  function refresh(reconcile: boolean) {
    // An uncertain write can only be unlocked by a new read boundary.
    setRetain(!reconcile);
    if (reconcile) setGeneration(n => n + 1);
    query.retry();
  }
  return !query.error ? <Directory key={accountId + "/" + actorId + "/" + generation} accountId={accountId} initial={query.value} history={history} reading={query.loading} refresh={refresh} views={views} filters={filters} update={setFilters} /> :
    <ReadState query={query} />;
}

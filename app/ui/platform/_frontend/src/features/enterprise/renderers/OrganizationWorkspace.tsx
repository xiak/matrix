"use client";

import { useCallback, useEffect, useId, useState } from "react";
import { useTranslations } from "next-intl";
import { Building2, CheckCircle2, ChevronDown, ChevronRight, Folder, FolderOpen, Network, Pencil, Plus, RefreshCw, Trash2, UserPlus, Users, UserRoundMinus, X } from "lucide-react";
import { Alert, Badge, Button, ContentPage, Dialog, EmptyState, FormField, Input, NativeSelect, SearchInput, Table, Typography } from "@ui/xiak";
import type { AccountAccessView } from "@/features/auth/domain/accounts";
import { useConsoleRead } from "@/features/control-plane/application/useConsoleAccess";
import type { RenderConsolePage } from "@/features/control-plane/renderers/ConsoleFrame";
import { ConsoleLink as Link, useConsoleNavigation } from "@/features/control-plane/routes/ConsoleNavigation";
import { useEnterpriseCommand } from "../application/useEnterpriseCommand";
import { departmentTree, matchingDepartments, subtree, validId, validName, type Department, type DirectoryChange, type Member, type Organization } from "../domain/enterprise";
import { changeOrganization, readOrganization } from "../repositories/httpEnterprise";
import { EnterpriseAccounts } from "./Enterprises";
import { CommandFeedback, ReadState } from "./EnterpriseFeedback";
import { MemberGroups } from "./MemberGroups";
import styles from "./Enterprise.module.css";

type Edit = { mode: "add"; parentId: string | null } | { mode: "edit" | "delete"; department: Department } |
  { mode: "assign"; member: Member };
type Props = { frame: RenderConsolePage; accountId: string; actorId: string; views: Set<AccountAccessView> };

function DirectoryDialog({ edit, value, close, refresh, done }: {
  edit: Edit; value: Organization; close(): void; refresh(): void; done(value: Organization, change: DirectoryChange): void;
}) {
  const t = useTranslations("Enterprise");
  const iam = useTranslations("AccountAccess");
  const command = useEnterpriseCommand();
  const form = useId();
  const original = "department" in edit ? edit.department : null;
  const [id, setId] = useState(original?.id ?? "");
  const [name, setName] = useState(original?.displayName ?? "");
  const [parent, setParent] = useState((edit.mode === "assign" ? edit.member.departmentId :
    edit.mode === "add" ? edit.parentId : edit.department.parentId) ?? "");
  const tree = departmentTree(value.departments);
  const excluded = original ? subtree(tree, original.id) : new Set<string>();
  const duplicate = !original && value.departments.some(item => item.id === id.trim());
  const invalidId = !validId(id.trim()) || duplicate;
  const invalidName = !validName(name.trim());
  const unchanged = edit.mode === "assign" ? edit.member.departmentId === (parent || null) :
    edit.mode === "edit" && name.trim() === edit.department.displayName && (parent || null) === edit.department.parentId;
  const disabled = unchanged || command.blocked || (edit.mode === "add" || edit.mode === "edit") && (invalidId || invalidName);
  const title = t(edit.mode === "add" ? "addDept" : edit.mode === "edit" ? "editDept" : edit.mode === "delete" ? "deleteDept" : "assign");
  async function submit() {
    if (disabled) return;
    const change: DirectoryChange = edit.mode === "assign" ? { operation: "assign", userId: edit.member.userId, departmentId: parent || null } :
      edit.mode === "delete" ? { operation: "delete", id: edit.department.id } :
        { operation: edit.mode, department: { id: id.trim(), displayName: name.trim(), parentId: parent || null } };
    const result = await command.submit((credential, requestId) => changeOrganization(credential, value, change, requestId));
    if (result) done(result, change);
  }
  return <Dialog open title={title} closeLabel={iam("cancel")} onClose={close} busy={command.busy}
    footer={<>
      <Button variant="secondary" disabled={command.busy} onClick={close}>{iam("cancel")}</Button>
      <Button form={form} type="submit" loading={command.busy} disabled={disabled}
        variant={edit.mode === "delete" ? "danger" : "primary"}>{edit.mode === "delete" ? title : t("save")}</Button>
    </>}>
    <form id={form} className={styles.stack} onSubmit={event => { event.preventDefault(); void submit(); }}>
      <CommandFeedback command={command} refresh={refresh} />
      {edit.mode === "delete" ? <Alert status="warning">{t("confirmDelete", { name: edit.department.displayName })}</Alert> :
        <>
          {edit.mode === "assign" ? <div><strong>{edit.member.displayName}</strong> · {edit.member.loginName}</div> :
            <>
              <FormField id={form + "-name"} label={t("deptName")} hint={t("nameRule")} replaceHintOnError error={!!name && invalidName && t("nameRule")}>
                <Input id={form + "-name"} required maxLength={128} value={name} disabled={command.busy || command.blocked} onChange={e => setName(e.target.value)} />
              </FormField>
              <FormField id={form + "-id"} label={t("deptId")} hint={t("idHint")} replaceHintOnError
                error={!!id && invalidId && t(duplicate ? "duplicate" : "idRule")}>
                <Input id={form + "-id"} required maxLength={128} value={id} disabled={!!original || command.busy || command.blocked} onChange={e => setId(e.target.value)} />
              </FormField>
            </>}
          <FormField id={form + "-parent"} label={t(edit.mode === "assign" ? "department" : "parent")}
            hint={edit.mode === "assign" ? t("groupHint") : undefined}>
            <NativeSelect id={form + "-parent"} value={parent} disabled={command.busy || command.blocked} onChange={e => setParent(e.target.value)}>
              <option value="">{edit.mode === "assign" ? t("unassigned") : t("top")}</option>
              {tree.filter(({ department }) => !excluded.has(department.id)).map(({ department, depth }) =>
                <option key={department.id} value={department.id}>{"　".repeat(Math.min(depth, 10))}{department.displayName} · {department.id}</option>)}
            </NativeSelect>
          </FormField>
        </>}
    </form>
  </Dialog>;
}

function Saved({ message, dismiss }: { message: string; dismiss(): void }) {
  const t = useTranslations("Enterprise");
  useEffect(() => {
    const timer = setTimeout(dismiss, 3200);
    return () => clearTimeout(timer);
  }, [dismiss]);
  return <div role="status" className={styles.toast}><CheckCircle2 aria-hidden="true" />{message}
    <Button variant="ghost" iconOnly size="small" aria-label={t("close")} onClick={dismiss}><X /></Button>
  </div>;
}

function DepartmentTree({ departments, members, selected, onSelect, add }: {
  departments: Department[]; members: Member[]; selected?: string | null;
  onSelect(id?: string | null): void; add(): void;
}) {
  const t = useTranslations("Enterprise");
  const [query, setQuery] = useState("");
  const [folded, setFolded] = useState(new Set<string>());
  const [searchFolded, setSearchFolded] = useState(new Set<string>());
  const tree = departmentTree(departments);
  const visible = matchingDepartments(tree, query);
  const collapsed = visible ? searchFolded : folded;
  function filter(next: string) {
    setQuery(next);
    setSearchFolded(new Set());
  }
  const counts = new Map<string | null, number>();
  const children = new Map<string | null, Department[]>();
  for (const item of departments) {
    if (visible && !visible.has(item.id)) continue;
    const siblings = children.get(item.parentId) ?? [];
    siblings.push(item);
    children.set(item.parentId, siblings);
  }
  for (const { departmentId } of members) counts.set(departmentId, (counts.get(departmentId) ?? 0) + 1);
  for (const { department: item } of tree.reverse()) {
    if (item.parentId) counts.set(item.parentId, (counts.get(item.parentId) ?? 0) + (counts.get(item.id) ?? 0));
  }
  function toggle(item: Department) {
    const next = new Set(collapsed);
    if (next.has(item.id)) next.delete(item.id); else next.add(item.id);
    if (visible) setSearchFolded(next); else setFolded(next);
  }
  function branch(id: string | null): React.ReactNode {
    return children.get(id)?.map(item => {
      const nested = children.has(item.id);
      const expanded = nested && !collapsed.has(item.id);
      const Icon = expanded ? FolderOpen : Folder;
      const caption = t(expanded ? "collapse" : "expand", { name: item.displayName });
      return <li key={item.id}>
        <div className={styles.branch} data-current={selected === item.id}>
          {nested ? <button type="button" className={styles.fold} aria-label={caption} title={caption}
            aria-expanded={expanded} onClick={() => toggle(item)}>{expanded ? <ChevronDown /> : <ChevronRight />}</button> : <span className={styles.fold} />}
          <button className={styles.row} type="button" aria-pressed={selected === item.id}
            title={item.displayName + " · " + item.id} onClick={() => onSelect(item.id)}>
            <Icon aria-hidden="true" /><span>{item.displayName}</span><small>{counts.get(item.id) ?? 0}</small>
          </button>
        </div>
        {expanded && <ul>{branch(item.id)}</ul>}
      </li>;
    });
  }
  return <nav aria-label={t("departments")} className={styles.treePane}>
    <div className={styles.treeSearch}>
      <SearchInput aria-label={t("findDept")} placeholder={t("findDept")} value={query}
        onChange={event => filter(event.target.value)}
        clearAction={query ? { label: t("clearDept"), onClear: () => filter("") } : undefined} />
    </div>
    <div className={styles.scopes}>
      <button type="button" className={styles.row} aria-pressed={selected === undefined} onClick={() => onSelect()}>
        <Network aria-hidden="true" /><span>{t("all")}</span><small>{members.length}</small></button>
      <button type="button" className={styles.row} aria-pressed={selected === null} onClick={() => onSelect(null)}>
        <UserRoundMinus aria-hidden="true" /><span>{t("unassigned")}</span><small>{counts.get(null) ?? 0}</small></button>
    </div>
    <div className={styles.treeTitle}>
      <Typography.Title as="h2" level={3}>{t("departments")}</Typography.Title>
      <Button size="small" iconOnly variant="ghost" aria-label={t("addDept")} title={t("addDept")} onClick={add}><Plus /></Button>
    </div>
    <div className={styles.tree}>
      {visible?.size === 0 ? <p role="status" className={styles.noMatch}>{t("noDeptMatch")}</p> : <ul>{branch(null)}</ul>}
    </div>
  </nav>;
}

function Directory({ initial, refresh, views, frame }: Pick<Props, "views" | "frame"> & { initial: Organization; refresh(): void }) {
  const t = useTranslations("Enterprise");
  const scope = useTranslations("ConsoleScope");
  const { navigate } = useConsoleNavigation();
  const [value, setValue] = useState(initial);
  const [edit, setEdit] = useState<Edit>();
  const [groupMember, setGroupMember] = useState<Member>();
  const [notice, setNotice] = useState("");
  const [tenants, setTenants] = useState(false);
  const dismiss = useCallback(() => setNotice(""), []);
  const [selected, setSelected] = useState<string | null>();
  const [search, setSearch] = useState("");
  const { enterprise, members, departments } = value;
  const tree = departmentTree(departments);
  const names = new Map(departments.map(item => [item.id, item.displayName]));
  const active = departments.find(item => item.id === selected);
  const ids = active ? subtree(tree, active.id) : null;
  const nonempty = !!ids && (ids.size > 1 || members.some(member => member.departmentId === selected));
  const term = search.trim().toLowerCase();
  const rows = members.filter(member => (selected === undefined || (selected === null ? !member.departmentId :
    member.departmentId && ids?.has(member.departmentId))) &&
    [member.loginName, member.displayName].some(name => name.toLowerCase().includes(term)));
  function open(next: Edit) { setNotice(""); setEdit(next); }
  function done(result: Organization, change: DirectoryChange) {
    setValue(result); setEdit(undefined);
    if (change.operation === "delete") setSelected(active?.parentId ?? undefined);
    else if (change.operation === "assign") setSelected(change.departmentId);
    else setSelected(change.department.id);
    setNotice(t("saved"));
  }
  const name = selected === undefined ? t("all") : active?.displayName ?? t("unassigned");
  const actions = <div className={styles.orgActions}>
    <Button variant="ghost" size="small" aria-label={t("tenants")} title={t("tenants")} onClick={() => setTenants(true)}>
      <Building2 /><span>{t("tenants")}</span>
    </Button>
    {views.has("groups") && <Button size="small" variant="secondary" asChild>
      <Link href="/console/access/groups/" aria-label={t("groups")} title={t("groups")}><Users /><span>{t("groups")}</span></Link>
    </Button>}
    {views.has("create-user") && <Button size="small" asChild>
      <Link href="/console/access/create-user/" aria-label={t("newUser")} title={t("newUser")}><UserPlus /><span>{t("newUser")}</span></Link>
    </Button>}
  </div>;
  return frame(<>
    <ContentPage.Heading title={enterprise.displayName} actions={actions}
      back={{ label: scope("enterpriseHome"), parentLabel: scope("enterpriseHome"), onClick: () => navigate("/console/") }} />
    <section className={`${styles.surface} ${styles.people}`} aria-label={t("members")}>
      <div className={styles.peopleHeader}>
        <div className={styles.label}>
          <Typography.Title as="h2" level={3}>{name}</Typography.Title>
          <span className={styles.total}>{rows.length}</span>
          {active && <>
            <Button variant="ghost" iconOnly size="small" title={t("editDept")} aria-label={t("editDept")}
              onClick={() => open({ mode: "edit", department: active })}><Pencil /></Button>
            <Button variant="ghost" iconOnly size="small" disabled={nonempty} aria-label={t("deleteDept")}
              title={nonempty ? t("notEmpty") : t("deleteDept")} onClick={() => open({ mode: "delete", department: active })}><Trash2 /></Button>
          </>}
        </div>
        <div className={styles.memberSearch}>
          <SearchInput aria-label={t("findMember")} placeholder={t("findMember")} value={search}
            onChange={e => setSearch(e.target.value)} clearAction={search ? { label: t("clear"), onClear: () => setSearch("") } : undefined} />
          <Button iconOnly variant="ghost" aria-label={t("reload")} title={t("reload")} onClick={refresh}><RefreshCw /></Button>
        </div>
      </div>
      {!rows.length ? <EmptyState title={t(term ? "noMatch" : "noMembers")} description={!term && active ? t("chooseMember") : undefined}
      action={!term && active ? <Button variant="secondary" onClick={() => setSelected(undefined)}>{t("all")}</Button> : undefined} /> :
      <Table aria-label={t("members")} mobileLayout="grid" className={styles.table}>
        <thead><tr><th>{t("member")}</th><th>{t("department")}</th><th>{t("status")}</th><th>{t("actions")}</th></tr></thead>
        <tbody>{rows.map(member => <tr key={member.userId}>
          <td data-mobile-span="full" data-label={t("member")}><div className={styles.label}>
            <span className={styles.avatar} aria-hidden="true">{Array.from(member.displayName)[0]?.toUpperCase()}</span>
            <div>{views.has("users") ?
            <Link className={styles.link} href={"/console/access/users/?id=" + encodeURIComponent(member.userId)}>{member.displayName}</Link> :
            member.displayName}<small>{member.loginName}</small></div></div></td>
          <td data-label={t("department")}>{member.departmentId ? names.get(member.departmentId) : t("unassigned")}</td>
          <td data-label={t("status")}><Badge status={member.status === "ACTIVE" ? "success" : "neutral"}>{t(member.status)}</Badge></td>
          <td data-mobile-span="full" data-label={t("actions")}><div className={styles.rowCommands}>
            <Button size="small" variant="ghost" onClick={() => open({ mode: "assign", member })}>{t("assign")}</Button>
            {views.has("groups") && member.userId !== enterprise.administratorId &&
              <Button variant="ghost" size="small" onClick={() => { setNotice(""); setGroupMember(member); }}>{t("groupAction")}</Button>}
          </div></td>
        </tr>)}</tbody>
      </Table>}
      <p className={styles.scopeNote}>{active && t("subtreeHint") + " · "}{t("groupHint")}</p>
    </section>
    {tenants && <Dialog open title={t("tenantSummary", { count: enterprise.accountCount, limit: enterprise.accountLimit })}
      closeLabel={t("close")} onClose={() => setTenants(false)} size="wide">
      <div className={styles.stack}><p className={styles.note}>{t("local", { id: value.accountId })}</p>
        <EnterpriseAccounts value={value} platform={false} /></div>
    </Dialog>}
    {notice && <Saved message={notice} dismiss={dismiss} />}
    {edit && <DirectoryDialog value={value} edit={edit} close={() => setEdit(undefined)} done={done} refresh={refresh} />}
    {groupMember && <MemberGroups member={groupMember} accountId={value.accountId} actorId={enterprise.administratorId}
      close={() => setGroupMember(undefined)} done={() => { setNotice(t("groupUpdated")); setGroupMember(undefined); }} />}
  </>, close => <DepartmentTree departments={departments} members={members} selected={selected}
    onSelect={id => { setSelected(id); close(); }}
    add={() => { close(); open({ mode: "add", parentId: active?.id ?? null }); }} />);
}

export function OrganizationWorkspace({ accountId, actorId, views, frame }: Props) {
  const read = useCallback((credential: string) => readOrganization(credential, accountId, actorId), [accountId, actorId]);
  const query = useConsoleRead(read, true);
  return query.value ? <Directory initial={query.value} refresh={query.retry} views={views} frame={frame} /> :
    frame(<ReadState query={query} />, query.loading ? () => null : undefined);
}

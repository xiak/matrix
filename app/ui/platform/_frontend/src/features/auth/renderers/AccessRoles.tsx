"use client";
import { DirectoryScope, useDirectoryQuery, useDirectoryTab } from "@/features/control-plane/routes/ConsoleNavigation";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Card, EmptyState, FormField, HelpDisclosure, Table, Tabs, TextArea, type PageCommandsHandle } from "@ui/xiak";
import { useAccountAccess } from "../application/AccountAccessProvider";
import type { AccountAccessView } from "../domain/accounts";
import type { AccessRole, AccessWorkspace } from "../domain/accessWorkspace";
import { containsDenyStatement } from "../domain/policyDocument";
import { roleTrustPreview, validateRoleTrust, type RoleTrust } from "../domain/roleTrust";
import type { AccountAccessScene } from "../scenes/accountAccessScene";
import { RelationshipTabs, AuthorizationOverview, RelationshipLink, WorkspaceCollection, WorkspaceDelete, WorkspaceDetail, WorkspaceInlineForm, WorkspaceRelationshipDirectory, WorkspaceSelection, WorkspaceTime } from "./AccessWorkspaceUi";
import { RoleSessionSettings, RoleTags, RoleTrustFields } from "./RoleConfiguration";
import { PermissionBoundary } from "./PermissionBoundary";
import { RoleSessions } from "./RoleSessions";
import styles from "./AccountAccessRenderer.module.css";

function RoleMetadataEditor({ role, onClose }: { role: AccessRole; onClose(): void }) {
  const t = useTranslations("RoleWorkspace"), w = useTranslations("IamWorkspace"), access = useAccountAccess(), id = useId();
  const [description, setDescription] = useState(role.description), [tags, setTags] = useState(role.tags);
  return <WorkspaceInlineForm title={t("editMetadata")} backLabel={t("backToRoleDetails")} onClose={onClose} onSubmit={async () => Boolean(await access.executeWorkspace({ kind: "update-role-metadata", id: role.id, description, tags }))}><div><strong>{role.name}</strong><p className={styles.note}>{role.id}</p></div><FormField id={id} label={w("description")}><TextArea id={id} maxLength={256} rows={3} value={description} onChange={(event) => setDescription(event.target.value)} /></FormField><RoleTags value={tags} onChange={setTags} /></WorkspaceInlineForm>;
}
function RoleTrustReview({ role, proposed, scene }: { role: AccessRole; proposed: RoleTrust; scene: AccountAccessScene }) {
  const t = useTranslations("RoleWorkspace");
  const previous = role.trustedUserIds, next = proposed.trustedUserIds;
  const name = (id: string) => scene.users.find((user) => user.id === id)?.loginName ?? id;
  return <div className={styles.stack}>
    <h3 className={styles.stepTitle} data-trust-review-heading tabIndex={-1}>{t("reviewTrust")}</h3>
    <div><strong>{role.name}</strong><p className={styles.note}>{role.id}</p></div>
    <Alert status="warning">{t("trustChangeHint")}</Alert>
    <div className={styles.policyComparison}>{(["before", "after"] as const).map((side) => <Card key={side} aria-label={t(side)}>
      <Card.Header><h4 className={styles.stepTitle}>{t(side)}</h4></Card.Header>
      <Card.Body><p className={styles.note}>{t("sameAccountUsers")}</p>
        <ul className={styles.bindingList}>{(side === "before" ? previous : next).map((id) => <li key={id}>
          <div><strong>{name(id)}</strong>{name(id) !== id ? <p className={styles.note}>{id}</p> : null}</div>
          {side === "before" && !next.includes(id) ? <Badge status="warning">{t("removedTrust")}</Badge> : side === "after" && !previous.includes(id) ? <Badge status="success">{t("addedTrust")}</Badge> : null}
        </li>)}</ul>
      </Card.Body>
    </Card>)}</div>
    <details className={styles.trustDocuments}><summary>{t("compareTrustDocuments")}</summary><div className={styles.policyComparison}>{(["before", "after"] as const).map((side) => <section key={side} className={styles.stack}>
      <h4 className={styles.stepTitle}>{t(side)}</h4><pre className={styles.code} role="region" aria-label={t("trustDocumentSide", { side: t(side) })} tabIndex={0}>{JSON.stringify(roleTrustPreview(side === "before" ? role : proposed), null, 2)}</pre>
    </section>)}</div></details>
    <p className={styles.note}>{t("reviewHint")}</p>
  </div>;
}
function RoleTrustEditor({ role, workspace, scene, onClose }: { role: AccessRole; workspace: AccessWorkspace; scene: AccountAccessScene; onClose(): void }) {
  const t = useTranslations("RoleWorkspace"), w = useTranslations("IamWorkspace"), access = useAccountAccess();
  const [trust, setTrust] = useState<RoleTrust>(role), [review, setReview] = useState(false), [invalid, setInvalid] = useState(false);
  const stage = useRef<HTMLElement>(null), heading = useRef<HTMLHeadingElement>(null), invalidAlert = useRef<HTMLDivElement>(null), errorAlert = useRef<HTMLDivElement>(null), previousReview = useRef(review);
  const changed = role.trustedUserIds.length !== trust.trustedUserIds.length || role.trustedUserIds.some((id) => !trust.trustedUserIds.includes(id));
  useLayoutEffect(() => { heading.current?.focus({ preventScroll: true }); }, []);
  useLayoutEffect(() => {
    if (previousReview.current === review) return;
    previousReview.current = review;
    stage.current?.querySelector<HTMLElement>(review ? '[data-trust-review-heading]' : 'input[type="search"], [role="combobox"]:not([disabled])')?.focus();
  }, [review]);
  useLayoutEffect(() => { if (invalid) invalidAlert.current?.querySelector<HTMLElement>('[role="alert"]')?.focus({ preventScroll: true }); }, [invalid]);
  useLayoutEffect(() => { if (access.workspaceError) errorAlert.current?.querySelector<HTMLElement>('[role="alert"]')?.focus({ preventScroll: true }); }, [access.workspaceError]);
  const submit = async () => {
    try { validateRoleTrust(trust, scene.users.map((user) => user.id)); } catch { setInvalid(true); return false; }
    setInvalid(false);
    if (!review) { setReview(true); return false; }
    if (await access.executeWorkspace({ kind: "update-role-trust", id: role.id, trustedUserIds: trust.trustedUserIds })) onClose();
    return false;
  };
  return <section ref={stage} className={styles.stack} role="group" aria-label={t("editTrust")}>
    <div className={styles.sectionHeading}><Button variant="ghost" disabled={access.busy} onClick={onClose}>{t("backToTrust")}</Button><h3 className={styles.detailTitle} ref={heading} tabIndex={-1}>{t("editTrust")}</h3></div>
    {access.workspaceError ? <div ref={errorAlert}><Alert status="danger" tabIndex={-1}>{w(`errors.${access.workspaceError}`)}</Alert></div> : null}
    <form className={styles.stack} aria-busy={access.busy || undefined} onSubmit={(event) => { event.preventDefault(); if (!access.busy && changed) void submit(); }}>
      <fieldset className={styles.editorFields} disabled={access.busy}>{review ? <><RoleTrustReview role={role} proposed={trust} scene={scene} /><Button variant="ghost" onClick={() => { access.clearWorkspaceError(); setReview(false); }}>{t("backToSelection")}</Button></> : <><RoleTrustFields workspace={workspace} users={scene.users.map((user) => ({ id: user.id, name: user.loginName }))} value={trust} onChange={(value) => { setTrust(value); setInvalid(false); access.clearWorkspaceError(); }} />{invalid ? <div ref={invalidAlert}><Alert status="danger" tabIndex={-1}>{t("invalidTrust")}</Alert></div> : null}{!changed ? <p className={styles.note}>{t("noTrustChanges")}</p> : null}</>}</fieldset>
      <div className={styles.actions}><Button type="submit" disabled={access.busy || !changed}>{review ? w("save") : t("reviewChange")}</Button><Button type="button" variant="secondary" disabled={access.busy} onClick={onClose}>{w("cancel")}</Button></div>
    </form>
  </section>;
}
function RoleSettingsEditor({ role, onClose }: { role: AccessRole; onClose(): void }) {
  const t = useTranslations("RoleWorkspace"), access = useAccountAccess();
  const [settings, setSettings] = useState({ sessionMinutes: role.sessionMinutes, consoleAccess: role.consoleAccess });
  return <WorkspaceInlineForm title={t("editSettings")} backLabel={t("backToRoleDetails")} onClose={onClose} onSubmit={async () => Boolean(await access.executeWorkspace({ kind: "update-role-settings", id: role.id, ...settings }))}><Alert>{t("settingsChangeHint")}</Alert><RoleSessionSettings value={settings} onChange={setSettings} /></WorkspaceInlineForm>;
}
function RolePolicyEditor({ role, workspace, mode, onClose }: { role: AccessRole; workspace: AccessWorkspace; mode: "add" | "remove"; onClose(): void }) {
  const t = useTranslations("RoleWorkspace"), w = useTranslations("IamWorkspace"), access = useAccountAccess();
  const [selected, setSelected] = useState<string[]>([]), [review, setReview] = useState(false);
  const options = mode === "add" ? workspace.policies.filter((policy) => !role.policyIds.includes(policy.id)) : role.policyIds.map((id) => workspace.policies.find((policy) => policy.id === id) ?? { id, name: id });
  return <WorkspaceInlineForm title={t(mode === "add" ? "addPolicies" : "removePolicies")} backLabel={t("backToRoleDetails")} onClose={onClose} submitDisabled={!selected.length} submitLabel={review ? w("save") : t("reviewChange")} onSubmit={async () => { if (!review) { setReview(true); return false; } return Boolean(await access.executeWorkspace({ kind: "change-role-policies", id: role.id, added: mode === "add" ? selected : [], removed: mode === "remove" ? selected : [] })); }}>
    {review ? <><Alert status="warning">{t("policyChangeHint")}</Alert><p>{t(mode === "add" ? "adding" : "removing")}</p><ul>{selected.map((id) => <li key={id}>{options.find((policy) => policy.id === id)?.name ?? id}</li>)}</ul><Button variant="ghost" onClick={() => setReview(false)}>{t("backToSelection")}</Button></> : <WorkspaceSelection label={w("selectPolicies")} options={options} value={selected} onChange={setSelected} />}
  </WorkspaceInlineForm>;
}

function PreviewRoleDeletionReceipt({ role }: { role: AccessRole }) {
  const t = useTranslations("RoleWorkspace");
  return <Alert status="success" role="status" aria-label={t("previewDeleteReceiptTitle")}>
    <strong>{t("previewDeleteReceiptTitle")}</strong>
    <p>{t("previewDeleteReceiptHint")}</p>
    <dl className={styles.facts}>
      <div><dt>{t("liveDeleteReceiptName")}</dt><dd>{role.name}</dd></div>
      <div><dt>{t("liveDeleteReceiptId")}</dt><dd><code>{role.id}</code></dd></div>
    </dl>
  </Alert>;
}

const previewRoles = Symbol("workspace roles");

export function AccessRoles({ workspace, scene, entityId, onCreate, onOpen }: { workspace: AccessWorkspace; scene: AccountAccessScene; entityId?: string; onCreate(): void; onOpen(view: AccountAccessView, id?: string): void }) {
  const t = useTranslations("IamWorkspace"), r = useTranslations("RoleWorkspace"), relationship = useTranslations("RelationshipDirectory"), access = useAccountAccess();
  const [workflow, setWorkflow] = useState<"metadata" | "trust" | "settings" | "add" | "remove" | null>(null);
  const [tab, setTab] = useDirectoryTab("policies", ["policies", "trust", "sessions", "settings"]);
  const denyOnly = useDirectoryQuery()?.get("scope") === "deny";
  const [deleting, setDeleting] = useState<AccessRole | null>(null);
  const [deleted, setDeleted] = useState<AccessRole | null>(null);
  const deletionNavigationStarted = useRef(false);
  const metadataTrigger = useRef<HTMLButtonElement>(null), trustTrigger = useRef<HTMLButtonElement>(null), settingsTrigger = useRef<HTMLButtonElement>(null), addTrigger = useRef<HTMLButtonElement>(null), removeTrigger = useRef<HTMLButtonElement>(null);
  const collectionActionFocus = useRef<PageCommandsHandle>(null);
  const previousWorkflow = useRef<typeof workflow>(null);
  const selected = workspace.roles.find((role) => role.id === entityId) ?? (deleting?.id === entityId ? deleting : undefined);
  useLayoutEffect(() => {
    const closed = previousWorkflow.current;
    previousWorkflow.current = workflow;
    if (workflow || !closed) return;
    const target = ({ metadata: metadataTrigger, trust: trustTrigger, settings: settingsTrigger, add: addTrigger, remove: removeTrigger }[closed]).current;
    const fallback = closed === "remove" && target?.disabled ? addTrigger.current : null;
    (fallback ?? target)?.focus({ preventScroll: true });
  }, [workflow]);
  if (deleted && deleted.id === entityId) {
    const finishDeletion = () => {
      if (deletionNavigationStarted.current) return;
      deletionNavigationStarted.current = true;
      setDeleted(null);
      onOpen("roles");
    };
    return <WorkspaceDetail title={`${r("previewDeleteReceiptTitle")} · ${deleted.name}`} onBack={finishDeletion} backLabel={r("liveDeleteFinish")}>
      <PreviewRoleDeletionReceipt role={deleted} />
    </WorkspaceDetail>;
  }
  if (entityId && !selected) return <EmptyState title={t("entityUnavailable")} description={t("entityUnavailableHint")} action={<Button variant="secondary" onClick={() => onOpen("roles")}>{t("back")}</Button>} />;
  const trustSearchText = (role: AccessRole) => role.trustedUserIds.map((id) => scene.users.find((user) => user.id === id)?.loginName ?? id).join(" ");
  const selectedPolicies = selected?.policyIds.map((id) => workspace.policies.find((policy) => policy.id === id)).filter((policy) => policy !== undefined) ?? [];
  const selectedPolicyRows = selected?.policyIds.map((id) => { const policy = workspace.policies.find((item) => item.id === id); return { id, name: policy?.name ?? id, policy }; }) ?? [];
  const policiesWithDeny = new Set(selectedPolicies.filter((policy) => {
    const document = policy.versions.find((version) => version.id === policy.defaultVersion)?.document;
    return document ? containsDenyStatement(document) : false;
  }).map((policy) => policy.id));
  const displayedPolicies = denyOnly ? selectedPolicyRows.filter((entry) => policiesWithDeny.has(entry.id)) : selectedPolicyRows;
  const openWorkflow = (next: NonNullable<typeof workflow>) => { access.clearWorkspaceError(); setWorkflow(next); };
  return <>
    {selected ? <WorkspaceDetail title={selected.name} onBack={() => onOpen("roles")} primaryActionRef={metadataTrigger} information={workflow ? null : {
        title: r("roleInformation"),
        content: <>
          {selected.description && <p className={styles.note}>{selected.description}</p>}
          <Card.Facts><div><dt>{r("roleId")}</dt><dd><Table.Identifier value={selected.id} /></dd></div><div><dt>{r("roleType")}</dt><dd>{r("customerRole")}</dd></div><div><dt>{t("created")}</dt><dd><WorkspaceTime value={selected.createdAt} /></dd></div></Card.Facts>
          {selected.tags.length > 0 && <div className={styles.actions} aria-label={r("tags")}>{selected.tags.map((tag) => <Badge key={tag.key}>{tag.key} : {tag.value || "—"}</Badge>)}</div>}
        </>,
        footer: <HelpDisclosure label={r("rolePermissionsHelp")}>{r("permissionsHint")}</HelpDisclosure>,
        related: <AuthorizationOverview title={r("authorizationOverview")} hint={r("authorizationOverviewHint")} items={[
        { label: r("trustAdmission"), value: <RelationshipLink view="roles" id={selected.id} tab="trust">{r("trustedUserCount", { count: selected.trustedUserIds.length })}</RelationshipLink> },
        { label: t("permissions"), value: <RelationshipLink view="roles" id={selected.id} tab="policies">{selected.policyIds.length} {t(selected.policyIds.length === 1 ? "item" : "items")}</RelationshipLink> },
        { label: t("policiesWithDeny"), value: <RelationshipLink view="roles" id={selected.id} tab="policies" scope="deny">{policiesWithDeny.size} {t(policiesWithDeny.size === 1 ? "item" : "items")}</RelationshipLink> },
        { label: t("permissionBoundary"), value: selected.boundaryPolicyId ? t("configured") : <Badge status="warning">{r("boundaryClosed")}</Badge> }
      ]} />
      }} actions={workflow ? undefined : { primary: { id: "edit", label: r("editMetadata"), variant: "secondary", onSelect: () => openWorkflow("metadata") }, secondary: [{ id: "delete", label: t("delete"), danger: true, onSelect: () => setDeleting(selected) }] }}>
      {workflow === "metadata" ? <RoleMetadataEditor role={selected} onClose={() => setWorkflow(null)} />
        : workflow === "trust" ? <RoleTrustEditor role={selected} workspace={workspace} scene={scene} onClose={() => setWorkflow(null)} />
        : workflow === "settings" ? <RoleSettingsEditor role={selected} onClose={() => setWorkflow(null)} />
        : workflow === "add" || workflow === "remove" ? <RolePolicyEditor role={selected} workspace={workspace} mode={workflow} onClose={() => setWorkflow(null)} />
        : <Card>
      <Tabs.Root value={tab} onValueChange={setTab}><Tabs.Bar actions={tab === "policies" ? <><Button ref={addTrigger} size="small" onClick={() => openWorkflow("add")}>{r("addPolicies")}</Button><Button ref={removeTrigger} size="small" variant="secondary" disabled={!selected.policyIds.length} onClick={() => openWorkflow("remove")}>{r("removePolicies")}</Button></> : tab === "trust" ? <Button ref={trustTrigger} size="small" onClick={() => openWorkflow("trust")}>{r("editTrust")}</Button> : tab === "settings" ? <Button ref={settingsTrigger} size="small" onClick={() => openWorkflow("settings")}>{r("editSettings")}</Button> : undefined}><RelationshipTabs aria-label={selected.name}><Tabs.Trigger value="policies">{t("permissions")}</Tabs.Trigger><Tabs.Trigger value="trust">{t("trust")}</Tabs.Trigger><Tabs.Trigger value="sessions">{r("sessions")}</Tabs.Trigger><Tabs.Trigger value="settings">{r("sessionSettings")}</Tabs.Trigger></RelationshipTabs></Tabs.Bar>
        <Tabs.Content inset="none" className={styles.stack} value="policies"><DirectoryScope label={denyOnly ? t("policiesWithDeny") : undefined}><WorkspaceRelationshipDirectory title={t("permissions")} searchLabel={r("searchAttachedPolicies")} items={displayedPolicies}
          compact={["main", "summary", "detail", "status"]} columns={[t("name"), t("type"), r("effectiveVersion"), t("documentEffect")]} emptyTitle={r("noPermissions")}
          status={(shown) => relationship("completeResults", { shown, total: displayedPolicies.length })} footerNote={relationship("completeScope")}
          keywords={(item) => [item.policy?.description ?? "", item.policy ? t(item.policy.kind) : ""].join(" ")}
          row={(item, blocked) => <><td><Table.PrimaryAction disabled={blocked} onClick={() => onOpen("policies", item.id)}>{item.name}</Table.PrimaryAction><small>{item.policy?.description}</small></td><td>{item.policy ? t(item.policy.kind) : "—"}</td><td>{item.policy ? "v" + item.policy.defaultVersion : "—"}</td><td>{item.policy ? <Badge status={policiesWithDeny.has(item.policy.id) ? "danger" : "neutral"}>{t(policiesWithDeny.has(item.policy.id) ? "containsDeny" : "allowStatementsOnly")}</Badge> : "—"}</td></>} /></DirectoryScope>
          <Card.Body><PermissionBoundary owner="role" workspace={workspace} value={selected.boundaryPolicyId} onOpen={(id) => onOpen("policies", id)} onSave={(policyId) => access.executeWorkspace({ kind: "set-role-boundary", id: selected.id, policyId })} /></Card.Body>
        </Tabs.Content>
        <Tabs.Content inset="panel" className={styles.stack} value="trust"><Alert>{r("trustHints.user")}</Alert><dl className={styles.facts}><div><dt>{r("roleType")}</dt><dd>{r("customerRole")}</dd></div><div><dt>{r("trustedUsers")}</dt><dd><div className={styles.actions}>{selected.trustedUserIds.map((id) => <Table.PrimaryAction key={id} onClick={() => onOpen("users", id)}>{scene.users.find((user) => user.id === id)?.loginName ?? id}</Table.PrimaryAction>)}</div></dd></div></dl><pre className={styles.code} role="region" aria-label={r("trustDocument")} tabIndex={0}>{JSON.stringify(roleTrustPreview(selected), null, 2)}</pre><p className={styles.note}>{r("requiredAction")} <code>iam.role.assume</code> · <code>{selected.id}</code></p></Tabs.Content>
        <Tabs.Content inset="panel" value="sessions"><RoleSessions role={selected} workspace={workspace} scene={scene} /></Tabs.Content>
        <Tabs.Content inset="panel" className={styles.stack} value="settings"><dl className={styles.facts}><div><dt>{t("sessionMinutes")}</dt><dd>{selected.sessionMinutes}</dd></div><div><dt>{t("consoleAccess")}</dt><dd>{t(selected.consoleAccess ? "enabled" : "disabled")}</dd></div></dl><Alert>{r("settingsChangeHint")}</Alert></Tabs.Content>
      </Tabs.Root>
      </Card>}
    </WorkspaceDetail> : <WorkspaceCollection historySlot={previewRoles} title={t("roles")} description={t("roleHint")} items={workspace.roles} keywords={(role) => [role.description, trustSearchText(role)].join(" ")} create={{ label: t("createRole"), onClick: onCreate }} secondaryActions={[{ id: "service-authorization", label: r("serviceAuthorization"), variant: "secondary", onSelect: () => onOpen("service-authorizations") }]} createFocusRef={collectionActionFocus} compact={["main", "detail", "detail", "value", "detail"]} columns={[t("name"), r("directoryTrust"), r("directoryAuthorization"), r("directorySession"), t("created")]} row={(role) => <>
      <td><Table.PrimaryAction onClick={() => onOpen("roles", role.id)}>{role.name}</Table.PrimaryAction><small data-row-extra>{role.description}</small></td>
      <td><Badge>{r("customerRole")}</Badge><small><RelationshipLink view="roles" id={role.id} tab="trust">{r("trustedUserCount", { count: role.trustedUserIds.length })}</RelationshipLink></small></td>
      <td><RelationshipLink view="roles" id={role.id} tab="policies">{r("attachedPolicyCount", { count: role.policyIds.length })}</RelationshipLink><small>{t("permissionBoundary")} · {role.boundaryPolicyId ? t("configured") : r("boundaryClosed")}</small></td>
      <td><strong>{r("maximumSessionMinutes", { minutes: role.sessionMinutes })}</strong><small>{r("consoleEntry")} · {t(role.consoleAccess ? "enabled" : "disabled")}</small></td>
      <td><WorkspaceTime value={role.createdAt} compact /></td>
    </>} />}
    {deleting ? <WorkspaceDelete name={deleting.name} impact={<Alert status="warning">{r("deleteImpact")}</Alert>} onClose={() => setDeleting(null)} onConfirm={async () => {
      const target = deleting;
      const result = await access.executeWorkspace({ kind: "delete-role", id: target.id });
      if (result && entityId === target.id) setDeleted(target);
      return Boolean(result);
    }} /> : null}
  </>;
}

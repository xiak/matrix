"use client";

import { useCallback, useDeferredValue, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Plus, Shield } from "lucide-react";
import { Alert, HelpDisclosure, Badge, Button, Card, ContentPage, EmptyState, FormField, LoadingNotice, Select, Skeleton, Table, TablePagination, TableToolbar, Tabs, useTableHistory, type PageCommandsHandle } from "@ui/xiak";
import { requestToken } from "@/infrastructure/http/jsonRequest";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { accountError, type RoleAccessClient, type RoleSessionRevokeIntent, type ServiceLinkedRoleClient, type ServiceRoleTemplateClient } from "../application/AccountAccessProvider";
import type { AccountAccessView, AccountPolicy } from "../domain/accounts";
import type { RoleAccess, RoleCapability, RoleCapabilityAction, RoleListing, RolePermissionBoundary, RoleTrustVersion, RoleTrustVersionDirectory } from "../domain/roles";
import { useDirectoryTab } from "@/features/control-plane/routes/ConsoleNavigation";
import { useAccumulatedDirectory } from "./AccountReadBoundary";
import { RelationshipTabs, AuthorizationOverview, RelationshipLink, WorkspaceDetail, WorkspaceRelationshipDirectory, WorkspaceTime } from "./AccessWorkspaceUi";
import { LiveRoleSessions } from "./LiveRoleSessions";
import { LiveRoleDelete, LiveRoleMetadataEditor, LiveRolePolicyEditor, LiveRoleStatusEditor, LiveRoleTrustEditor, type LiveRoleDeletionReceipt } from "./LiveRoleManagement";
import { readPendingPolicyAttachmentChange } from "./PolicyAttachmentChangeFlow";
import { useAccessDraft } from "./useAccessDraft";
import styles from "./AccountAccessRenderer.module.css";

type OpenRoleEntity = (view: AccountAccessView, id?: string) => void;

function durationLabel(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  return `${Math.round(seconds / 60)} min`;
}

function capabilityState(capability: RoleCapability) {
  return capability.available ? "available" : "restricted";
}

function trustPrincipalCount(version: RoleTrustVersion): number {
  return version.document.statements.reduce((count, statement) => count + statement.principals.length, 0);
}

function RoleDeletionReceipt({ receipt }: { receipt: LiveRoleDeletionReceipt }) {
  const t = useTranslations("RoleWorkspace");
  return <Alert status="success" role="status" aria-label={t("liveDeleteReceiptTitle")}>
    <strong>{t("liveDeleteReceiptTitle")}</strong>
    <p>{t("liveDeleteReceiptHint")}</p>
    <dl className={styles.facts}>
      <div><dt>{t("liveDeleteReceiptName")}</dt><dd>{receipt.result.name}</dd></div>
      <div><dt>{t("liveDeleteReceiptId")}</dt><dd><code>{receipt.result.id}</code></dd></div>
      <div><dt>{t("liveDeleteReceiptRequest")}</dt><dd><code>{receipt.requestId}</code></dd></div>
      <div><dt>{t("liveDeleteReceiptRevision")}</dt><dd>{receipt.result.resourceVersion}</dd></div>
      <div><dt>{t("liveDeleteReceiptPolicies")}</dt><dd>{receipt.result.revokedPolicyAttachments}</dd></div>
      <div><dt>{t("liveDeleteReceiptTime")}</dt><dd><WorkspaceTime value={receipt.result.deletedAt} /></dd></div>
    </dl>
  </Alert>;
}

type RoleBoundaryIntent =
  | { kind: "set"; policyId: string; policyResourceVersion: number; resourceVersion: number; requestId: string; versionId: string }
  | { kind: "remove"; resourceVersion: number; requestId: string };
type RoleBoundaryOperation = { state: "idle" | "pending" | "uncertain" | "conflict" | "refreshFailed" | "completed"; error?: ReturnType<typeof accountError> };

function roleCapability(access: RoleAccess, action: RoleCapabilityAction): RoleCapability | null {
  return access.capabilities.find((candidate) => candidate.action === action && candidate.resource.kind === "ROLE" && candidate.resource.id === access.role.id) ?? null;
}

function LiveRoleAuthorizationOverview({ access, client, onAccessChanged, onOpen }: {
  access: RoleAccess;
  client: RoleAccessClient;
  onAccessChanged(access: RoleAccess): void;
  onOpen: OpenRoleEntity;
}) {
  const t = useTranslations("RoleWorkspace"), a = useTranslations("AccountAccess"), w = useTranslations("IamWorkspace");
  const selectId = useId();
  const form = useRef<HTMLFormElement>(null), editTrigger = useRef<HTMLButtonElement>(null), restoreEditFocus = useRef(false);
  const mounted = useRef(true), requests = useRef(0), policyRequests = useRef(0), intent = useRef<RoleBoundaryIntent | null>(null);
  const [boundary, setBoundary] = useState<RolePermissionBoundary | null>(null);
  const [phase, setPhase] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState<string | null>(null), [refresh, setRefresh] = useState(0), [editing, setEditing] = useState(false);
  const [policies, setPolicies] = useState<AccountPolicy[]>([]), [policiesAvailable, setPoliciesAvailable] = useState(true);
  const [policyPhase, setPolicyPhase] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [value, setValue] = useState(""), [review, setReview] = useState(false), [reviewedVersion, setReviewedVersion] = useState<string | null>(null);
  const [operation, setOperation] = useState<RoleBoundaryOperation>({ state: "idle" });

  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  useEffect(() => {
    const request = ++requests.current;
    client.readPermissionBoundary(access.role.id).then((value) => {
      if (request !== requests.current) return;
      setBoundary(value); setValue(value.policy?.policyId ?? ""); setPhase("ready");
    }, (failure: unknown) => {
      if (request !== requests.current) return;
      setError(a(`errors.${accountError(failure)}`)); setPhase("error");
    });
    return () => { requests.current += 1; };
  }, [a, access.role.id, client, refresh]);

  const retry = () => {
    setBoundary(null); setError(null); setPhase("loading");
    setRefresh((value) => value + 1);
  };
  const setCapability = roleCapability(access, "iam.role.permission-boundary.set");
  const removeCapability = roleCapability(access, "iam.role.permission-boundary.remove");
  const canSet = setCapability?.available === true, canRemove = removeCapability?.available === true;
  const canChange = phase === "ready" && (canSet || (boundary?.policy !== null && canRemove));
  const activePolicies = policies.filter((policy) => policy.status === "ACTIVE" && policy.scope === "TENANT" && (policy.accountId === null || policy.accountId === client.accountId));
  const selected = activePolicies.find((policy) => policy.id === value);
  const currentPolicyId = boundary?.policy?.policyId ?? "";
  const currentPolicy = activePolicies.find((policy) => policy.id === currentPolicyId);
  const eligible = phase === "ready" && value !== currentPolicyId && (value ? Boolean(selected && canSet) : Boolean(boundary?.policy && canRemove));
  const locked = operation.state === "pending" || operation.state === "conflict" || operation.state === "refreshFailed";
  const restrictionReason = setCapability?.restrictionReason ?? removeCapability?.restrictionReason ?? "AUTHORITY_REQUIRED";
  const requestLeave = useAccessDraft({ dirty: editing && (value !== currentPolicyId || review || operation.state === "uncertain"), busy: operation.state === "pending", title: t("editBoundary"), description: t("boundaryChangeHint"), form });
  useLayoutEffect(() => {
    if (!editing && restoreEditFocus.current) {
      restoreEditFocus.current = false;
      editTrigger.current?.focus({ preventScroll: true });
    }
  }, [editing, operation.state]);

  const loadPolicies = useCallback(async () => {
    const request = ++policyRequests.current;
    setPolicyPhase("loading"); setPoliciesAvailable(true);
    try {
      const directory = await client.listTenantPolicies();
      if (!mounted.current || request !== policyRequests.current) return;
      setPolicies(directory.items); setPoliciesAvailable(directory.available); setPolicyPhase("ready");
    } catch {
      if (!mounted.current || request !== policyRequests.current) return;
      setPolicies([]); setPoliciesAvailable(false); setPolicyPhase("error");
    }
  }, [client]);

  const openEditor = () => {
    if (!boundary || !canChange) return;
    setValue(boundary.policy?.policyId ?? ""); setReview(false); setReviewedVersion(null); intent.current = null;
    setOperation({ state: "idle" }); setEditing(true);
    if (canSet && (policyPhase === "idle" || policyPhase === "error")) void loadPolicies();
  };

  const refreshAuthoritative = async (purpose: "conflict" | "confirmed") => {
    setOperation({ state: "pending" });
    try {
      const [latestAccess, latestBoundary] = await Promise.all([client.read(access.role.id), client.readPermissionBoundary(access.role.id)]);
      if (!mounted.current) return;
      onAccessChanged(latestAccess); setBoundary(latestBoundary); setValue(latestBoundary.policy?.policyId ?? "");
      intent.current = null; setReview(false); setReviewedVersion(null);
      if (purpose === "confirmed") { restoreEditFocus.current = true; setEditing(false); setOperation({ state: "completed" }); }
      else {
        const latestCanSet = roleCapability(latestAccess, "iam.role.permission-boundary.set")?.available === true;
        if (latestCanSet) await loadPolicies();
        if (mounted.current) setOperation({ state: "idle" });
      }
    } catch (failure) {
      if (!mounted.current) return;
      setOperation({ state: purpose === "confirmed" ? "refreshFailed" : "conflict", error: accountError(failure) });
    }
  };

  const submit = async () => {
    if (!boundary || locked) return;
    if (!review) {
      if (!eligible) return;
      intent.current = selected && value
        ? { kind: "set", policyId: selected.id, policyResourceVersion: selected.resourceVersion, resourceVersion: boundary.resourceVersion, requestId: requestToken("role-boundary-"), versionId: selected.defaultVersionId }
        : { kind: "remove", resourceVersion: boundary.resourceVersion, requestId: requestToken("role-boundary-") };
      setReviewedVersion(selected?.defaultVersionId ?? null); setReview(true); setOperation({ state: "idle" });
      return;
    }
    const original = intent.current;
    if (!original) return;
    setOperation({ state: "pending" });
    try {
      const result = original.kind === "set"
        ? await client.setPermissionBoundary(access.role.id, { policyId: original.policyId, policyResourceVersion: original.policyResourceVersion, resourceVersion: original.resourceVersion, requestId: original.requestId })
        : await client.removePermissionBoundary(access.role.id, { resourceVersion: original.resourceVersion, requestId: original.requestId });
      if (!mounted.current) return;
      if (original.kind === "set" && result.policy?.versionId !== original.versionId) throw new Error("INVALID_IAM_RESPONSE");
      setBoundary(result); setValue(result.policy?.policyId ?? ""); intent.current = null; setReview(false); setReviewedVersion(null);
    } catch (failure) {
      if (!mounted.current) return;
      const next = accountError(failure);
      if (next === "expired") { intent.current = null; setEditing(false); setReview(false); }
      else if (next !== "unavailable" && next !== "conflict") { intent.current = null; setReview(false); }
      setOperation({ state: next === "unavailable" ? "uncertain" : next === "conflict" ? "conflict" : "idle", error: next });
      return;
    }
    await refreshAuthoritative("confirmed");
  };

  const boundaryValue = phase === "loading" ? <span aria-label={t("boundaryLoading")} role="status"><Skeleton /></span>
    : phase === "error" ? <Badge status="neutral">{t("boundaryUnknown")}</Badge>
      : boundary?.policy ? <span><Table.PrimaryAction onClick={() => onOpen("policies", currentPolicyId)} type="button">{currentPolicy?.displayName ?? boundary.policy.policyId}</Table.PrimaryAction>{currentPolicy ? <small><code>{boundary.policy.policyId}</code></small> : null}<small>{t("boundaryPolicyVersion", { version: boundary.policy.versionId, revision: boundary.resourceVersion })}</small></span>
        : <span><Badge status="warning">{t("boundaryClosed")}</Badge><small>{t("boundaryClosedHint")}</small></span>;
  return <>
    <AuthorizationOverview title={t("authorizationOverview")} hint={t("liveAuthorizationOverviewHint")} items={[
      { label: t("trustAdmission"), value: <RelationshipLink view="roles" id={access.role.id} tab="trust">{t("trustedUserCount", { count: trustPrincipalCount(access.trustVersion) })}</RelationshipLink> },
      { label: t("livePermissions"), value: <RelationshipLink view="roles" id={access.role.id} tab="permissions">{t("attachedPolicyCount", { count: access.policyAttachments.length })}</RelationshipLink> },
      { label: t("boundary"), value: boundaryValue },
      { label: t("maximumSession"), value: durationLabel(access.role.maxSessionDurationSeconds) }
    ]} />
    {phase === "error" ? <Alert status="warning"><div className={styles.confirmation}><span>{t("boundaryUnavailable")}{error ? ` ${error}` : ""}</span><Button size="small" variant="secondary" onClick={retry}>{t("retry")}</Button></div></Alert> : null}
    {phase === "ready" && boundary ? <section className={styles.identitySection} aria-label={t("boundaryManagement")}>
      <div className={styles.actionHeader}><div><h3>{t("boundaryManagement")}</h3><p className={styles.note}>{t("boundaryManagementHint")}</p></div>{!editing && canChange ? <Button ref={editTrigger} variant="secondary" disabled={locked} onClick={openEditor}>{t("editBoundary")}</Button> : null}</div>
      {!canChange ? <Alert>{t("boundaryReadOnly")} {a(`restrictions.${restrictionReason}`)}</Alert> : null}
      {operation.state === "completed" ? <Alert status="success">{t("boundaryUpdated")}</Alert> : null}
      {operation.state === "uncertain" || operation.state === "conflict" || operation.state === "refreshFailed" || operation.error ? <Alert status="warning">
        {operation.state === "uncertain" ? t("boundaryOutcomeUnknown") : operation.state === "conflict" ? t("boundaryConflict") : operation.state === "refreshFailed" ? t("boundaryRefreshFailed") : a(`errors.${operation.error!}`)}
        {operation.state === "conflict" || operation.state === "refreshFailed" ? <div className={styles.actions}><Button variant="secondary" onClick={() => void refreshAuthoritative(operation.state === "conflict" ? "conflict" : "confirmed")}>{t(operation.state === "conflict" ? "boundaryRefreshReview" : "boundaryRetryRead")}</Button></div> : null}
      </Alert> : null}
      {editing ? <form ref={form} className={styles.stack} aria-label={t("editBoundary")} onSubmit={(event) => { event.preventDefault(); void submit(); }}>
        {review ? <><Alert status="warning">{value ? t("boundarySetReviewHint") : t("boundaryRemoveReviewHint")}</Alert><dl className={styles.facts}>
          <div><dt>{t("before")}</dt><dd>{boundary.policy?.policyId ?? t("boundaryClosed")}</dd></div>
          <div><dt>{t("after")}</dt><dd>{value || t("boundaryClosed")}</dd></div>
          {reviewedVersion ? <div><dt>{t("effectiveVersion")}</dt><dd>{reviewedVersion}</dd></div> : null}
        </dl></> : <FormField id={selectId} label={t("boundary")} hint={t("boundarySelectorHint")}>
          <Select autoFocus id={selectId} disabled={locked} aria-busy={policyPhase === "loading" || undefined} value={value} aria-describedby={`${selectId}-hint`} options={[
            { value: "", label: t("noBoundaryClosed"), disabled: boundary.policy !== null && !canRemove },
            ...activePolicies.map((policy) => ({ value: policy.id, label: `${policy.displayName} · ${policy.id}`, disabled: !canSet })),
            ...(!selected && value ? [{ value, label: value, disabled: true }] : [])
          ]} onValueChange={(next) => { setValue(next); intent.current = null; setOperation({ state: "idle" }); }} />
        </FormField>}
        {policyPhase === "loading" ? <LoadingNotice label={t("boundaryDirectoryLoading")} /> : null}
        {policyPhase === "error" || !policiesAvailable ? <p className={styles.note}>{t("boundaryDirectoryUnavailable")}</p> : null}
        <div className={styles.actions}>
          <Button type="submit" disabled={locked || (!review && !eligible)}>{operation.state === "pending" ? t("boundarySaving") : operation.state === "uncertain" ? t("boundaryRetryOriginal") : review ? t("boundaryConfirm") : t("reviewChange")}</Button>
          {review ? <Button variant="secondary" disabled={locked} onClick={() => { intent.current = null; setReview(false); setOperation({ state: "idle" }); }}>{t("backToSelection")}</Button> : null}
          <Button variant="ghost" disabled={locked} onClick={() => requestLeave(() => { intent.current = null; restoreEditFocus.current = true; setEditing(false); setReview(false); setOperation({ state: "idle" }); })}>{w("cancel")}</Button>
        </div>
      </form> : null}
    </section> : null}
  </>;
}

function LiveRoleTrustHistory({ client, roleId, currentVersionId }: { client: RoleAccessClient; roleId: string; currentVersionId: string }) {
  const t = useTranslations("RoleWorkspace"), w = useTranslations("IamWorkspace"), a = useTranslations("AccountAccess");
  const [directory, setDirectory] = useState<RoleTrustVersionDirectory | null>(null);
  const [phase, setPhase] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState<string | null>(null), [loadingMore, setLoadingMore] = useState(false);
  const [selected, setSelected] = useState<RoleTrustVersion | null>(null);
  const relationship = useTranslations("RelationshipDirectory");
  const versionTrigger = useRef<HTMLButtonElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const returnToVersion = useRef(false);
  useLayoutEffect(() => {
    if (selected) detailHeading.current?.focus({ preventScroll: true });
    else if (returnToVersion.current) {
      returnToVersion.current = false;
      versionTrigger.current?.focus({ preventScroll: true });
    }
  }, [selected]);
  const requests = useRef(0), pageRequests = useRef(0);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const request = ++requests.current;
    pageRequests.current += 1;
    client.listTrustVersions(roleId).then((result) => {
      if (request !== requests.current) return;
      setDirectory(result); setPhase("ready");
    }, (failure: unknown) => {
      if (request !== requests.current) return;
      setError(a(`errors.${accountError(failure)}`)); setPhase("error");
    });
    return () => { requests.current += 1; pageRequests.current += 1; };
  }, [a, client, refresh, roleId]);

  const retry = () => {
    setPhase("loading"); setDirectory(null); setSelected(null); setError(null);
    setRefresh((value) => value + 1);
  };

  const loadMore = async () => {
    if (!directory?.nextAfter || loadingMore) return;
    const request = ++pageRequests.current, listRequest = requests.current;
    setLoadingMore(true); setError(null);
    try {
      const next = await client.listTrustVersions(roleId, directory.nextAfter);
      if (request !== pageRequests.current || listRequest !== requests.current) return;
      if (next.items.some((item) => directory.items.some((known) => known.id === item.id))) throw new Error("INVALID_IAM_RESPONSE");
      setDirectory({ ...next, items: [...directory.items, ...next.items] });
    } catch (failure) {
      if (request === pageRequests.current && listRequest === requests.current) setError(a(`errors.${accountError(failure)}`));
    } finally {
      if (request === pageRequests.current) setLoadingMore(false);
    }
  };

  if (phase === "error") return <EmptyState title={t("trustHistoryUnavailable")} description={error ?? undefined} action={<Button variant="secondary" onClick={retry}>{t("retry")}</Button>} />;
  const items = directory?.items ?? [];
  return <div className={styles.stack} aria-busy={loadingMore}>
    {selected && <section aria-label={t("trustVersionDetail")} className={styles.stack} role="group">
      <div className={styles.sectionHeading}><Button variant="ghost" onClick={() => { returnToVersion.current = true; setSelected(null); }}>{t("backToTrustHistory")}</Button><h3 ref={detailHeading} tabIndex={-1} className={styles.detailTitle}>{t("trustVersionDetail")}</h3></div>
      <div className={styles.sectionHeading}><Badge status={selected.id === currentVersionId ? "success" : "neutral"}>{t(selected.id === currentVersionId ? "currentTrust" : "historicalTrust")}</Badge><Table.Identifier value={selected.id} /></div>
      <dl className={styles.facts}><div><dt>{w("created")}</dt><dd><WorkspaceTime value={selected.createdAt} /></dd></div><div><dt>{t("statementCount")}</dt><dd>{selected.document.statements.length}</dd></div><div><dt>{t("principalCount")}</dt><dd>{trustPrincipalCount(selected)}</dd></div><div><dt>{t("verifiedDigest")}</dt><dd><Table.Identifier value={selected.contentDigest} /></dd></div></dl>
      <pre className={styles.code}>{JSON.stringify(selected.document, null, 2)}</pre>
  </section>}
    <div className={styles.stack} hidden={Boolean(selected)}>
      <HelpDisclosure label={t("trustHistoryHelp")}>{t("trustHistoryHint")}</HelpDisclosure>
      <WorkspaceRelationshipDirectory title={t("trustHistory")} searchLabel={t("searchTrustVersions")}
        items={items.map((version) => ({ ...version, name: version.id }))}
        controls="always"
        loading={phase === "loading" ? { label: t("loadingTrustHistory"), rows: 4, columns: ["text", "date", "number", "status"] } : undefined}
        compact={["main", "detail", "detail", "status"]} columns={[t("trustVersion"), w("created"), t("trustedUsers"), w("state")]}
        emptyTitle={t("noTrustHistory")} emptyDescription={t("noTrustHistoryHint")}
        keywords={(version) => version.contentDigest}
        status={(shown, loaded) => directory?.nextAfter ? relationship("loadedResults", { shown, loaded }) : relationship("completeResults", { shown, total: loaded })}
        footerNote={t("trustHistoryPageHint")}
        loadMore={directory?.nextAfter ? { label: t("loadMore"), disabled: loadingMore, onClick: () => void loadMore() } : undefined}
        row={(version, blocked) => <><td><Table.PrimaryAction disabled={blocked} onClick={(event) => {
          versionTrigger.current = event.currentTarget; setSelected(version);
        }}>{version.id}</Table.PrimaryAction><Table.Identifier value={version.contentDigest} /></td>
          <td><WorkspaceTime value={version.createdAt} /></td><td>{trustPrincipalCount(version)}</td>
          <td><Badge status={version.id === currentVersionId ? "success" : "neutral"}>{t(version.id === currentVersionId ? "currentTrust" : "historicalTrust")}</Badge></td></>} />
      {error ? <Alert status="warning">{error}</Alert> : null}
    </div>
  </div>;
}

function RoleDetail({ client, roleId, onOpen, onDeleted, revokeIntent, onRevokeIntentChange }: {
  client: RoleAccessClient;
  roleId: string;
  onOpen: OpenRoleEntity;
  onDeleted(receipt: LiveRoleDeletionReceipt): void;
  revokeIntent: RoleSessionRevokeIntent | null;
  onRevokeIntentChange(expectedRequestId: string | null, intent: RoleSessionRevokeIntent | null): void;
}) {
  const t = useTranslations("RoleWorkspace");
  const w = useTranslations("IamWorkspace");
  const a = useTranslations("AccountAccess");
  const [access, setAccess] = useState<RoleAccess | null>(null);
  const [phase, setPhase] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState<string | null>(null);
  const relationship = useTranslations("RelationshipDirectory");
  const [section, setSection] = useDirectoryTab("permissions", ["permissions", "trust", "trustHistory", "sessions", "capabilities"]);
  const [workflow, setWorkflow] = useState<"metadata" | "status" | "trust" | "addPolicy" | "removePolicy" | null>(null);
  const commandFocus = useRef<PageCommandsHandle>(null);
  const addTrigger = useRef<HTMLButtonElement>(null);
  const removeTrigger = useRef<HTMLButtonElement>(null);
  const trustTrigger = useRef<HTMLButtonElement>(null);
  const tabList = useRef<HTMLDivElement>(null);
  const previousWorkflow = useRef(workflow);
  useLayoutEffect(() => {
    const previous = previousWorkflow.current;
    previousWorkflow.current = workflow;
    if (!previous || workflow) return;
    if (previous === "metadata" || previous === "status") {
      commandFocus.current?.focus(previous === "metadata" ? "edit-role" : "set-role-status");
      return;
    }
    const trigger = { addPolicy: addTrigger, removePolicy: removeTrigger, trust: trustTrigger }[previous].current;
    const target = trigger && !trigger.disabled ? trigger : tabList.current?.querySelector<HTMLButtonElement>('[aria-selected="true"]');
    target?.focus({ preventScroll: true });
  }, [workflow]);
  const [deleting, setDeleting] = useState(false);
  const [deleted, setDeleted] = useState<LiveRoleDeletionReceipt | null>(null);
  const deletionNavigationStarted = useRef(false);
  const finishDeletion = useCallback(() => {
    if (!deleted || deleted.client !== client || deletionNavigationStarted.current) return;
    deletionNavigationStarted.current = true;
    onDeleted(deleted);
    onOpen("roles");
  }, [client, deleted, onDeleted, onOpen]);

  const restorePendingPolicyChange = useCallback(() => {
    const pending = readPendingPolicyAttachmentChange({ accountId: client.accountId, actorPrincipalId: client.actorPrincipalId,
      target: { kind: "ROLE", id: roleId } });
    if (pending) setWorkflow((current) => current ?? (pending.operation === "CREATE" ? "addPolicy" : "removePolicy"));
  }, [client.accountId, client.actorPrincipalId, roleId]);

  const retry = useCallback(() => {
    setPhase("loading");
    setError(null);
    client.read(roleId).then((value) => {
      setAccess(value);
      restorePendingPolicyChange();
      setPhase("ready");
    }, (failure: unknown) => {
      setError(a(`errors.${accountError(failure)}`));
      setPhase("error");
    });
  }, [a, client, restorePendingPolicyChange, roleId]);

  useEffect(() => {
    let current = true;
    client.read(roleId).then((value) => {
      if (!current) return;
      setAccess(value);
      restorePendingPolicyChange();
      setPhase("ready");
    }, (failure: unknown) => {
      if (!current) return;
      setError(a(`errors.${accountError(failure)}`));
      setPhase("error");
    });
    return () => { current = false; };
  }, [a, client, restorePendingPolicyChange, roleId]);

  const updateCapability = access ? roleCapability(access, "iam.role.update") : null;
  const statusCapability = access ? roleCapability(access, "iam.role.set-status") : null;
  const deleteCapability = access ? roleCapability(access, "iam.role.delete") : null;
  const trustCapability = access ? roleCapability(access, "iam.role-trust.set") : null;
  const attachmentCapability = access ? roleCapability(access, "iam.role-policy-attachment.create") : null;
  const canRevokeAttachment = access?.capabilities.some((capability) => capability.action === "iam.role-policy-attachment.revoke" && capability.resource.kind === "POLICY_ATTACHMENT" && capability.available) ?? false;
  const actionReason = (capability: RoleCapability | null) => capability?.available ? undefined : capability?.restrictionReason ? a(`restrictions.${capability.restrictionReason}`) : phase !== "ready" ? t("loadingRole") : a("errors.forbidden");
  const actionLocked = phase !== "ready" || workflow !== null;
  const actions = {
    primary: {
      id: "edit-role", label: t("editMetadata"), variant: "secondary" as const,
      disabled: actionLocked || updateCapability?.available !== true,
      disabledReason: workflow ? t("finishCurrentWorkflow") : actionReason(updateCapability),
      onSelect: () => setWorkflow("metadata")
    },
    secondary: [{
      id: "set-role-status", label: access ? t(access.role.status === "ACTIVE" ? "disableRole" : "enableRole") : t("changeStatus"),
      disabled: actionLocked || statusCapability?.available !== true,
      disabledReason: workflow ? t("finishCurrentWorkflow") : actionReason(statusCapability),
      onSelect: () => setWorkflow("status")
    }, {
      id: "delete-role", label: w("delete"), danger: true,
      disabled: actionLocked || deleteCapability?.available !== true,
      disabledReason: workflow ? t("finishCurrentWorkflow") : actionReason(deleteCapability),
      onSelect: () => setDeleting(true)
    }]
  };

  if (deleted?.client === client && !deleting) return <WorkspaceDetail title={`${t("liveDeleteReceiptTitle")} · ${deleted.result.name}`}
    onBack={finishDeletion} backLabel={t("liveDeleteFinish")}>
    <RoleDeletionReceipt receipt={deleted} />
  </WorkspaceDetail>;

  return <><WorkspaceDetail title={access?.role.name ?? roleId} onBack={() => onOpen("roles")} actionFocusRef={commandFocus} actions={actions} information={phase === "ready" && access && !workflow ? {
    title: t("roleInformation"), icon: <Shield aria-hidden="true" />,
    content: <><div className={styles.sectionHeading}>
        <Badge status={access.role.status === "ACTIVE" ? "success" : "neutral"}>{t(access.role.status === "ACTIVE" ? "active" : "disabled")}</Badge>
        <Badge>{t("customerManaged")}</Badge>
      </div>
      {access.role.description && <p className={styles.note}>{access.role.description}</p>}
      <Card.Facts>
        <div><dt>{t("roleId")}</dt><dd><Table.Identifier value={access.role.id} /></dd></div>
        <div><dt>{t("resourceVersion")}</dt><dd>v{access.role.resourceVersion}</dd></div>
        <div><dt>{t("maximumSession")}</dt><dd>{durationLabel(access.role.maxSessionDurationSeconds)}</dd></div>
        <div><dt>{t("trustVersion")}</dt><dd><Table.Identifier value={access.trustVersion.id} /></dd></div>
        <div><dt>{w("created")}</dt><dd><WorkspaceTime value={access.role.createdAt} /></dd></div>
        <div><dt>{t("updated")}</dt><dd><WorkspaceTime value={access.role.updatedAt} /></dd></div>
      </Card.Facts>
      {access.role.tags.length ? <div className={styles.roleTags}>{access.role.tags.map((tag) => <Badge key={tag.key}>{tag.key}: {tag.value}</Badge>)}</div> : null}</>,
    footer: <HelpDisclosure label={t("rolePermissionsHelp")}>{t("liveTrustExplanation")}</HelpDisclosure>
  } : null}>
    {phase === "loading" ? <Card.Loading label={t("loadingRole")} rows={4} /> : null}
    {phase === "error" ? <EmptyState title={t("roleUnavailable")} description={error ?? undefined} action={<Button variant="secondary" onClick={retry}>{t("retry")}</Button>} /> : null}
    {phase === "ready" && access ? workflow === "metadata" ? <LiveRoleMetadataEditor key={`${client.sessionRevision}:${access.role.id}:metadata`} access={access} client={client} onAccessChanged={setAccess} onClose={() => setWorkflow(null)} />
      : workflow === "status" ? <LiveRoleStatusEditor key={`${client.sessionRevision}:${access.role.id}:status`} access={access} client={client} onAccessChanged={setAccess} onClose={() => setWorkflow(null)} />
      : workflow === "trust" ? <LiveRoleTrustEditor key={`${client.sessionRevision}:${access.role.id}:trust`} access={access} client={client} onAccessChanged={setAccess} onClose={() => setWorkflow(null)} />
      : workflow === "addPolicy" || workflow === "removePolicy" ? <LiveRolePolicyEditor key={`${client.sessionRevision}:${access.role.id}:${workflow}`} access={access} client={client} mode={workflow === "addPolicy" ? "add" : "remove"} onAccessChanged={setAccess} onClose={() => setWorkflow(null)} />
      : <>
      <Card><Tabs.Root ref={tabList} value={section} onValueChange={setSection}>
        <Tabs.Bar actions={section === "permissions" ? <>
            <Button ref={addTrigger} size="small" disabled={attachmentCapability?.available !== true} title={attachmentCapability?.available === true ? undefined : actionReason(attachmentCapability)} onClick={() => setWorkflow("addPolicy")}>{t("addPolicies")}</Button>
            <Button ref={removeTrigger} size="small" variant="secondary" disabled={!canRevokeAttachment} title={canRevokeAttachment ? undefined : t("noRevocablePolicies")} onClick={() => setWorkflow("removePolicy")}>{t("removePolicies")}</Button>
          </> : section === "trust" ? <Button ref={trustTrigger} size="small" disabled={trustCapability?.available !== true} title={trustCapability?.available === true ? undefined : actionReason(trustCapability)} onClick={() => setWorkflow("trust")}>{t("editTrust")}</Button> : undefined}><RelationshipTabs aria-label={access.role.name}>
          <Tabs.Trigger value="permissions">{t("livePermissions")} ({access.policyAttachments.length})</Tabs.Trigger>
          <Tabs.Trigger value="trust">{t("liveTrust")} ({access.trustVersion.document.statements.length})</Tabs.Trigger>
          <Tabs.Trigger value="trustHistory">{t("trustHistory")}</Tabs.Trigger>
          <Tabs.Trigger value="sessions">{t("liveSessions")}</Tabs.Trigger>
          <Tabs.Trigger value="capabilities">{t("availableOperations")}</Tabs.Trigger>
        </RelationshipTabs></Tabs.Bar>
        <Tabs.Content inset="none" className={styles.stack} value="permissions">
          <WorkspaceRelationshipDirectory title={t("livePermissions")} searchLabel={t("searchAttachedPolicies")}
            items={access.policyAttachments.map((attachment) => ({ ...attachment, name: attachment.policyId }))}
            compact={["main", "summary", "value", "detail"]} columns={[t("policyId"), t("scope"), t("attachmentVersion"), t("updated")]}
            status={(shown, loaded) => relationship("completeResults", { shown, total: loaded })} footerNote={relationship("completeScope")}
            emptyTitle={t("noLivePermissions")} emptyDescription={t("noLivePermissionsHint")}
            row={(attachment, blocked) => <>
              <td data-label={t("policyId")}><Table.PrimaryAction disabled={blocked} onClick={() => onOpen("policies", attachment.policyId)}>{attachment.policyId}</Table.PrimaryAction><Table.Identifier value={attachment.id} /></td>
              <td data-label={t("scope")}>{t("tenantScope")}</td>
              <td data-label={t("attachmentVersion")}>v{attachment.resourceVersion}</td>
              <td data-label={t("updated")}><WorkspaceTime value={attachment.updatedAt} /></td>
            </>} />
          <Card.Footer><HelpDisclosure label={t("attachedPoliciesHelp")}>{t("permissionsAreRoleGrants")} {t("policyAttachmentAuthorityHint")}</HelpDisclosure></Card.Footer>
        </Tabs.Content>
        <Tabs.Content inset="panel" className={styles.stack} value="trust">
          <HelpDisclosure label={t("trustHelp")}>{t("trustIsAdmissionOnly")}</HelpDisclosure>
          <Table compact={["main", "status", "detail"]} empty={!access.trustVersion.document.statements.length && <EmptyState title={t("trustClosed")} description={t("trustClosedHint")} />}
            aria-label={t("liveTrust")} mobileLayout="stack">
            <thead><Table.Row header><th scope="col">SID</th><th scope="col">{t("effect")}</th><th scope="col">{t("trustedUsers")}</th></Table.Row></thead>
            <tbody>{access.trustVersion.document.statements.map((statement) => <Table.Row key={statement.sid}>
              <td data-label="SID"><code>{statement.sid}</code></td>
              <td data-label={t("effect")}><Badge status={statement.effect === "ALLOW" ? "success" : "warning"}>{statement.effect}</Badge></td>
              <td data-label={t("trustedUsers")}><div className={styles.roleTags}>{statement.principals.map((principal) => <Table.PrimaryAction key={principal.id} onClick={() => onOpen("users", principal.id)} type="button"><Badge>USER · {principal.id}</Badge></Table.PrimaryAction>)}</div></td>
            </Table.Row>)}</tbody>
          </Table>
          <details className={styles.trustDocuments}>
            <summary>{t("completeTrustDocument")}</summary>
            <pre className={styles.code}>{JSON.stringify(access.trustVersion.document, null, 2)}</pre>
          </details>
          <p className={styles.note}>{t("verifiedDigest")}: <code>{access.trustVersion.contentDigest}</code></p>
        </Tabs.Content>
        <Tabs.Content inset="panel" className={styles.stack} value="trustHistory">
          {section === "trustHistory" ? <LiveRoleTrustHistory client={client} roleId={roleId} currentVersionId={access.role.currentTrustVersionId} /> : null}
        </Tabs.Content>
        <Tabs.Content inset="panel" className={styles.stack} value="sessions">
          {section === "sessions" ? <LiveRoleSessions client={client} roleId={roleId} listCapability={access.capabilities.find((capability) => capability.action === "iam.role-session.list")!} revokeIntent={revokeIntent} onRevokeIntentChange={onRevokeIntentChange} /> : null}
        </Tabs.Content>
        <Tabs.Content inset="panel" className={styles.stack} value="capabilities">
          <HelpDisclosure label={t("capabilitiesHelp")}>{t("capabilitySnapshotHint")}</HelpDisclosure>
          <Table compact={["main", "detail", "status"]} aria-label={t("availableOperations")} mobileLayout="stack">
            <thead><Table.Row header><th scope="col">Action</th><th scope="col">{t("resource")}</th><th scope="col">{w("state")}</th></Table.Row></thead>
            <tbody>{access.capabilities.map((capability) => <Table.Row key={`${capability.action}:${capability.resource.kind}:${capability.resource.id}`}>
              <td data-label="Action"><code>{capability.action}</code></td>
              <td data-label={t("resource")}><code>{capability.resource.kind}:{capability.resource.id}</code></td>
              <td data-label={w("state")}><Badge status={capability.available ? "success" : "neutral"}>{t(capabilityState(capability))}</Badge>{capability.restrictionReason ? <small>{capability.restrictionReason}</small> : null}</td>
            </Table.Row>)}</tbody>
          </Table>
        </Tabs.Content>
      </Tabs.Root></Card>
      <Card><Card.Body className={styles.stack}><LiveRoleAuthorizationOverview key={`${client.sessionRevision}:${access.role.id}`} access={access} client={client} onAccessChanged={setAccess} onOpen={onOpen} /></Card.Body></Card>
    </> : null}
  </WorkspaceDetail>{deleting && access ? <LiveRoleDelete key={`${client.sessionRevision}:${access.role.id}:delete`} access={access} client={client} onAccessChanged={setAccess} onClose={() => setDeleting(false)} onDeleted={setDeleted} /> : null}</>;
}

type AccountLiveRolesProps = {
  client: RoleAccessClient;
  serviceRoleTemplates?: ServiceRoleTemplateClient | null;
  serviceLinkedRoles?: ServiceLinkedRoleClient | null;
  entityId?: string;
  onCreate(): void;
  onOpen: OpenRoleEntity;
  revokeIntent: RoleSessionRevokeIntent | null;
  onRevokeIntentChange(expectedRequestId: string | null, intent: RoleSessionRevokeIntent | null): void;
};

type ListedRole = Pick<RoleListing["role"], "id" | "name" | "description" | "status" | "maxSessionDurationSeconds" | "updatedAt">;
const roleDirectory = Symbol("account roles");
const roleKey = (item: RoleListing) => item.role.id;

export function useRoleVisit(active: boolean) {
  return useTableHistory<{ query: string; state: string; page: number; pageSize: number; windows: number }, {
    rows: ListedRole[]; count: number; total: number; more: boolean;
  }>(roleDirectory, active);
}

export function AccountLiveRolesWorkspace({ client, serviceRoleTemplates, serviceLinkedRoles, entityId, onCreate, onOpen, revokeIntent, onRevokeIntentChange }:
  Omit<AccountLiveRolesProps, "client"> & { client?: RoleAccessClient | null }) {
  const t = useTranslations("RoleWorkspace");
  const w = useTranslations("IamWorkspace");
  const collection = useTranslations("Collection");
  const toolbarLabels = useTableToolbarLabels();
  const search = useRef<HTMLInputElement>(null);
  const history = useRoleVisit(!entityId);
  const [query, setQuery] = useState(history.position?.query ?? "");
  const [state, setState] = useState(history.position?.state ?? "all");
  const [page, setPage] = useState(history.position?.page ?? 1);
  const [pageSize, setPageSize] = useState(history.position?.pageSize ?? 10);
  const [receipt, setReceipt] = useState<LiveRoleDeletionReceipt | null>(null);
  const deferredQuery = useDeferredValue(query);
  const { result, checking, error, retry, more, moreError, loadMore: append } = useAccumulatedDirectory(
    entityId ? null : client, roleKey, history.position?.windows);
  const saved = !result && !error ? history.display : undefined;
  const blocked = !result || checking;
  const phase = error ? "error" : result || saved ? "ready" : "loading";
  const matches = useMemo(() => {
    const words = deferredQuery.normalize("NFKC").trim().toLowerCase().split(/\s+/).filter(Boolean);
    return result?.items.filter(({ role }) => {
      const haystack = [role.name, role.id, role.description, ...role.tags.flatMap((tag) => [tag.key, tag.value])].join(" ").normalize("NFKC").toLowerCase();
      return words.every((word) => haystack.includes(word)) && (state === "all" || role.status === state);
    });
  }, [result, state, deferredQuery]);
  const total = result?.items.length ?? saved?.total ?? 0;
  const count = matches?.length ?? saved?.count ?? 0;
  const pages = Math.max(1, Math.ceil(count / pageSize));
  const currentPage = Math.min(page, pages);
  const rows = useMemo(() => matches?.slice((currentPage - 1) * pageSize, currentPage * pageSize)
    .map(({ role: { id, name, description, status, maxSessionDurationSeconds, updatedAt } }) =>
      ({ id, name, description, status, maxSessionDurationSeconds, updatedAt })), [matches, currentPage, pageSize]);
  const nextAfter = result ? !!result.nextAfter : !!saved?.more;
  useLayoutEffect(() => {
    if (error || moreError) history.forget();
    else if (rows && result && !blocked && deferredQuery === query) {
      history.remember({ query, state, page: currentPage, pageSize, windows: result.windows }, { rows, total, count, more: nextAfter });
    }
  }, [blocked, count, currentPage, deferredQuery, error, history, moreError, nextAfter, pageSize, query, result, rows, state, total]);

  if (entityId && client) return <RoleDetail client={client} roleId={entityId} onOpen={onOpen} onDeleted={setReceipt} revokeIntent={revokeIntent} onRevokeIntentChange={onRevokeIntentChange} />;

  const loadMore = nextAfter ? <Button size="small" variant="secondary" disabled={more || blocked} onClick={append}>{t("loadMore")}</Button> : null;
  return <>
    {receipt && receipt.client === client ? <RoleDeletionReceipt receipt={receipt} /> : null}
    <Card variant="plain">
    <ContentPage.Heading title={w("roles")} scrollKey="live-role-directory" actions={<ContentPage.Commands label={collection("pageActions")} moreLabel={collection("moreActions")}
      primary={{ id: "create", label: w("createRole"), icon: <Plus aria-hidden="true" />, disabled: !client?.canCreate, disabledReason: client?.createRestrictionReason ?? undefined, onSelect: onCreate }}
      secondary={serviceLinkedRoles || serviceRoleTemplates ? [{ id: "service-authorization", label: t("serviceAuthorization"), variant: "secondary", onSelect: () => onOpen("service-authorizations") }] : []} />} />
    <TableToolbar pageActions={<ContentPage.ActionSlot />} loading={phase === "loading"}
      labels={toolbarLabels}
      searchRef={search} search={{ label: t("searchRoles"), placeholder: collection("nameOrId"), value: query, onChange: (value) => { setQuery(value); setPage(1); } }}
      filters={[{ id: "state", label: w("state"), options: [
        { value: "all", label: w("all") }, { value: "ACTIVE", label: t("active") }, { value: "DISABLED", label: t("disabled") }
      ], value: state, onChange: (value) => { setState(value); setPage(1); } }]}
      status={phase === "ready" && total > 0 ? t("loadedRoles", { count: total }) : undefined}
      help={{ label: t("directoryHelp"), description: t("liveDirectoryHint") }}
    />
    {phase === "loading" ? <LoadingNotice label={t("loadingRoles")} /> : null}
    <Table compact={["main", "status", "detail", "detail"]} empty={phase === "error" ? <EmptyState title={t("directoryUnavailable")} description={error ?? undefined} action={<Button variant="secondary" onClick={retry}>{t("retry")}</Button>} /> :
        phase === "ready" && !count ? <EmptyState title={total ? w("noResults") : t("noRoles")} description={total ? w("noResultsHint") : t("noRolesHint")} action={total && !blocked ? <Button variant="secondary" onClick={() => { setQuery(""); setState("all"); setPage(1); search.current?.focus(); }}>{toolbarLabels.resetQuery}</Button> : undefined} /> : null}
      aria-label={w("roles")} aria-busy={phase === "loading" || !!saved || checking || query !== deferredQuery} mobileLayout="grid">
        <Table.Head labels={[w("name"), w("state"), t("maximumSession"), t("updated")]} />
        <tbody inert={blocked || undefined}>{phase === "error" ? null : phase === "loading" ? <Table.LoadingRows columns={["identity", "status", "number", "date"]} labels={[w("name"), w("state"), t("maximumSession"), t("updated")]} rows={6} /> : (rows ?? saved?.rows ?? []).map(role => <Table.Row key={role.id}>
          <td data-label={w("name")}><Table.PrimaryAction onClick={() => onOpen("roles", role.id)}>{role.name}</Table.PrimaryAction><small>{role.description || role.id}</small></td>
          <td data-label={w("state")}><Badge status={role.status === "ACTIVE" ? "success" : "neutral"}>{t(role.status === "ACTIVE" ? "active" : "disabled")}</Badge></td>
          <td data-label={t("maximumSession")}>{durationLabel(role.maxSessionDurationSeconds)}</td>
          <td data-label={t("updated")}><WorkspaceTime value={role.updatedAt} /></td>
        </Table.Row>)}</tbody>
      </Table>
    {phase !== "error" ? <>
        <Table.Footer note={nextAfter ? t("loadedSearchScope") : undefined}>
        <TablePagination page={currentPage} pages={pages} pageSize={pageSize} loading={phase === "loading"} disabled={blocked || query !== deferredQuery} onPageChange={setPage} onPageSizeChange={(size) => { setPageSize(size); setPage(1); }}
          trailing={loadMore} labels={{ summary: count ? w("page", { page: currentPage, pages }) : "", pageSize: w("pageSize"), previous: w("previous"), next: w("next") }} />
      </Table.Footer>
      {moreError ? <Alert status="warning">{moreError}</Alert> : null}
    </> : null}
    </Card>
  </>;
}

export function AccountLiveRoles(props: AccountLiveRolesProps) {
  return <AccountLiveRolesWorkspace key={props.client.identity} {...props} />;
}

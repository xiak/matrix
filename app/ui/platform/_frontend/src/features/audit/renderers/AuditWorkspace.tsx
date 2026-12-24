"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { ListFilter, RefreshCcw, ShieldCheck } from "lucide-react";
import {
  useEffectiveCredential,
  useExpireEffectiveCredential
} from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import {
  Alert,
  HelpDisclosure,
  Badge,
  Button,
  Card,
  ContentPage,
  Tabs,
  EmptyState,
  FormField,
  Input,
  Select,
  Table,
  TablePagination,
  TableSkeleton,
  Typography
} from "@ui/xiak";
import {
  AUDIT_MAX_PAGE_SIZE,
  AUDIT_MAX_VERIFY_RECORDS,
  auditActions,
  auditActorTypes,
  type AuditActor,
  type AuditActorType,
  type AuditAuthority,
  type AuditChainVerification,
  type AuditQueryRequest,
  type AuditRecord,
  type AuditRecordPage,
  type AuditResult
} from "../domain/audit";
import type { AuditRepository } from "../repositories/auditRepository";
import { httpAuditRepository, queryPlatformAudit } from "../repositories/httpAuditRepository";
import { previewAuditRepository, previewAuditTenantId } from "../repositories/previewAuditRepository";
import { EventTimeline } from "./EventTimeline";
import styles from "./AuditWorkspace.module.css";

type LoadError = "expired" | "forbidden" | "conflict" | "invalid" | "unavailable";
type DraftFilters = {
  from: string;
  to: string;
  action: string;
  actorType: AuditActorType;
  actorId: string;
  accessKeyId: string;
  roleSessionId: string;
  roleSourceType: "USER" | "SERVICE_ACCOUNT";
  roleSourceId: string;
  pageSize: number;
};

const emptyFilters: DraftFilters = { from: "", to: "", action: "", actorType: "USER", actorId: "", accessKeyId: "", roleSessionId: "", roleSourceType: "USER", roleSourceId: "", pageSize: 10 };
const actorIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function loadError(error: unknown): LoadError {
  if (error instanceof HttpProblem && error.status === 401) return "expired";
  if (error instanceof HttpProblem && error.status === 403) return "forbidden";
  if (error instanceof HttpProblem && error.status === 409) return "conflict";
  if (error instanceof HttpProblem && (error.status === 400 || error.status === 422)) return "invalid";
  if (error instanceof Error && error.message.startsWith("INVALID_")) return "invalid";
  return "unavailable";
}

function actorFrom(filters: DraftFilters): AuditActor | undefined {
  if (!filters.actorId) return undefined;
  if (filters.actorType === "ROLE") {
    const source = filters.roleSourceType === "USER" ? { sourceUserId: filters.roleSourceId } : { sourceServicePrincipalId: filters.roleSourceId };
    return { type: "ROLE", id: filters.actorId, roleSession: { sessionId: filters.roleSessionId, ...source } };
  }
  if (filters.actorType === "USER") return { type: "USER", id: filters.actorId, accessKeyId: filters.accessKeyId || undefined };
  return { type: filters.actorType, id: filters.actorId };
}

function authorityId(authority: AuditAuthority): string {
  return authority.authorityKind === "TENANT" ? authority.tenantId : authority.installationId;
}

function requestFrom(filters: DraftFilters): AuditQueryRequest {
  return {
    pageSize: filters.pageSize,
    from: filters.from ? new Date(filters.from).toISOString() : undefined,
    to: filters.to ? new Date(filters.to).toISOString() : undefined,
    action: filters.action ? filters.action as AuditQueryRequest["action"] : undefined,
    actor: actorFrom(filters)
  };
}

function appliedFilterCount(request: AuditQueryRequest): number {
  return Number(Boolean(request.from)) + Number(Boolean(request.to)) + Number(Boolean(request.action)) +
    Number(Boolean(request.actor)) + Number(request.pageSize !== emptyFilters.pageSize);
}

function AuditFilterPanel({ initialFilters, loading, onApply, onReset }: {
  initialFilters: DraftFilters;
  loading: boolean;
  onApply(filters: DraftFilters): void;
  onReset(): void;
}) {
  const t = useTranslations("AuditService");
  const [draft, setDraft] = useState<DraftFilters>(initialFilters);
  const [validation, setValidation] = useState<string | null>(null);
  const actionOptions = useMemo(() => [{ value: "", label: t("filters.allActions") }, ...auditActions.map((action) => ({ value: action, label: action }))], [t]);
  const actorTypeOptions = useMemo(() => auditActorTypes.map((type) => ({ value: type, label: t(`actorTypes.${type}`) })), [t]);
  const roleSourceOptions = useMemo(() => (["USER", "SERVICE_ACCOUNT"] as const).map((type) => ({ value: type, label: t(`actorTypes.${type}`) })), [t]);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    // Validate the whole paste before applying the ID limit. Truncating at
    // the input could silently query a different actor or credential.
    const filters = {
      ...draft,
      actorId: draft.actorId.trim(),
      accessKeyId: draft.accessKeyId.trim(),
      roleSessionId: draft.roleSessionId.trim(),
      roleSourceId: draft.roleSourceId.trim()
    };
    if ((draft.from && Number.isNaN(Date.parse(draft.from))) || (draft.to && Number.isNaN(Date.parse(draft.to))) ||
      (draft.from && draft.to && Date.parse(draft.from) > Date.parse(draft.to)) ||
      (draft.actorId && !actorIdPattern.test(filters.actorId)) ||
      (draft.actorType === "USER" && draft.accessKeyId && (!draft.actorId || !actorIdPattern.test(filters.accessKeyId))) ||
      (draft.actorType === "ROLE" && ((!draft.actorId && (draft.roleSessionId || draft.roleSourceId)) || (draft.actorId && (!actorIdPattern.test(filters.roleSessionId) || !actorIdPattern.test(filters.roleSourceId)))))) {
      setValidation(t("filters.invalid"));
      return;
    }
    setValidation(null);
    onApply(filters);
  };

  return <>
    <form id="audit-query-filters" className={styles.filters} onSubmit={submit}>
      <FormField id="audit-from" label={t("filters.from")}><Input id="audit-from" type="datetime-local" value={draft.from} onChange={(event) => setDraft((current) => ({ ...current, from: event.target.value }))} /></FormField>
      <FormField id="audit-to" label={t("filters.to")}><Input id="audit-to" type="datetime-local" value={draft.to} onChange={(event) => setDraft((current) => ({ ...current, to: event.target.value }))} /></FormField>
      <FormField label={t("filters.action")}><Select aria-label={t("filters.action")} options={actionOptions} value={draft.action} onValueChange={(action) => setDraft((current) => ({ ...current, action }))} /></FormField>
      <FormField label={t("filters.actorType")}><Select aria-label={t("filters.actorType")} options={actorTypeOptions} value={draft.actorType} onValueChange={(actorType) => setDraft((current) => ({ ...current, actorType: actorType as AuditActorType }))} /></FormField>
      <FormField id="audit-actor-id" label={t("filters.actorId")} hint={t("filters.actorHint")}><Input id="audit-actor-id" value={draft.actorId} onChange={(event) => setDraft((current) => ({ ...current, actorId: event.target.value }))} /></FormField>
      {draft.actorType === "USER" ? <FormField id="audit-access-key-id" label={t("filters.accessKeyId")} hint={t("filters.accessKeyHint")}><Input id="audit-access-key-id" value={draft.accessKeyId} onChange={(event) => setDraft((current) => ({ ...current, accessKeyId: event.target.value }))} /></FormField> : null}
      {draft.actorType === "ROLE" ? <>
        <FormField id="audit-role-session-id" label={t("filters.roleSessionId")} hint={t("filters.roleSessionHint")}><Input id="audit-role-session-id" value={draft.roleSessionId} onChange={(event) => setDraft((current) => ({ ...current, roleSessionId: event.target.value }))} /></FormField>
        <FormField label={t("filters.roleSourceType")}><Select aria-label={t("filters.roleSourceType")} options={roleSourceOptions} value={draft.roleSourceType} onValueChange={(roleSourceType) => setDraft((current) => ({ ...current, roleSourceType: roleSourceType as DraftFilters["roleSourceType"] }))} /></FormField>
        <FormField id="audit-role-source-id" label={t("filters.roleSourceId")} hint={t("filters.roleSourceHint")}><Input id="audit-role-source-id" value={draft.roleSourceId} onChange={(event) => setDraft((current) => ({ ...current, roleSourceId: event.target.value }))} /></FormField>
      </> : null}
      <FormField label={t("filters.pageSize")}><Select aria-label={t("filters.pageSize")} options={[10, 25, 50, 100, AUDIT_MAX_PAGE_SIZE].map((size) => ({ value: String(size), label: String(size) }))} value={String(draft.pageSize)} onValueChange={(size) => setDraft((current) => ({ ...current, pageSize: Number(size) }))} /></FormField>
      <div className={styles.filterActions}><Button disabled={loading} type="submit">{t("actions.query")}</Button><Button disabled={loading} type="button" variant="secondary" onClick={() => { setDraft(emptyFilters); setValidation(null); onReset(); }}>{t("actions.reset")}</Button></div>
    </form>
    {validation ? <Alert status="danger" role="alert">{validation}</Alert> : null}
  </>;
}

function RecordDetail({ record, onBack }: { record: AuditRecord; onBack(): void }) {
  const t = useTranslations("AuditService");
  const format = useFormatter();
  const event = record.event;
  return <section className={styles.stack}>
    <ContentPage.Heading title={t("detail.title", { sequence: record.sequence })} scrollKey={`audit-record:${record.sequence}`} back={{ label: t("actions.back"), onClick: onBack }} focus />
    <ContentPage.Detail information={{ title: t("detail.context"), content: <Card.Facts>
            <div><dt>{t("columns.actor")}</dt><dd><strong>{event.actor.id}</strong><small>{event.actor.type === "ROLE" ? t("detail.roleLineage", { session: event.actor.roleSession.sessionId, source: event.actor.roleSession.sourceUserId ?? event.actor.roleSession.sourceServicePrincipalId }) : event.actor.type === "USER" && event.actor.accessKeyId ? t("detail.accessKeyLineage", { accessKey: event.actor.accessKeyId }) : t(`actorTypes.${event.actor.type}`)}</small></dd></div>
            <div><dt>{t("columns.target")}</dt><dd><strong>{event.target.id}</strong><small>{event.target.kind}</small></dd></div>
            <div><dt>{t("detail.source")}</dt><dd><strong>{record.source}</strong><small><code>{event.action}</code></small></dd></div>
            <div><dt>{t("detail.authority")}</dt><dd><strong>{t(`authority.${event.authorityKind}`)}</strong><small>{authorityId(event)}</small></dd></div>
            <div><dt>{t("detail.retention")}</dt><dd><strong>{t("detail.indefinite")}</strong><small>{t("detail.ingested", { time: format.dateTime(new Date(record.ingestedAt), { dateStyle: "medium", timeStyle: "long" }) })}</small></dd></div>
          </Card.Facts> }}>
    <Card>
      <Card.Header className={styles.detailHeader}>
        <div className={styles.detailIdentity}>
          <Typography.Title as="h2" level={3}>{event.action}</Typography.Title>
          <div className={styles.detailMeta}>
            <Badge status={resultStatuses[event.result]}>{t(`results.${event.result}`)}</Badge>
            <time dateTime={event.occurredAt}>{format.dateTime(new Date(event.occurredAt), { dateStyle: "medium", timeStyle: "long" })}</time>
          </div>
        </div>
      </Card.Header>
      <Card.Body className={styles.stack}>
        <div className={styles.resultMeaning} data-result={event.result}>
          <strong>{t("detail.resultMeaningTitle")}</strong>
          <span>{t(`detail.resultMeaning.${event.result}`)}</span>
          {event.outcome && event.reason ? <span>{t("detail.pipelineOutcome", { outcome: t(`detail.outcomes.${event.outcome}`), reason: event.reason })}</span> : null}
        </div>
      </Card.Body>
    </Card>
    <Card><Tabs.Root defaultValue="request">
      <Tabs.Bar><Tabs.List variant="underline" aria-label={t("detail.title", { sequence: record.sequence })}>
        <Tabs.Trigger value="request">{t("detail.requestEvidence")}</Tabs.Trigger>
        <Tabs.Trigger value="chain">{t("detail.chainEvidence")}</Tabs.Trigger>
      </Tabs.List></Tabs.Bar>
      <Tabs.Content inset="panel" value="request"><dl className={styles.evidence}>
            <div><dt>{t("detail.eventId")}</dt><dd><Table.Identifier value={event.eventId} /></dd></div>
            <div><dt>{t("detail.requestId")}</dt><dd><Table.Identifier value={event.requestId} /></dd></div>
            <div><dt>{t("detail.correlationId")}</dt><dd><Table.Identifier value={event.correlationId} /></dd></div>
            {event.operationId ? <div><dt>{t("detail.operationId")}</dt><dd><Table.Identifier value={event.operationId} /></dd></div> : null}
            {event.iamDecisionId ? <div><dt>{t("detail.decisionId")}</dt><dd><Table.Identifier value={event.iamDecisionId} /></dd></div> : null}
            <div><dt>{t("detail.requestDigest")}</dt><dd><Table.Identifier value={event.requestDigest} /></dd></div>
            {event.authorityEvidenceDigest ? <div><dt>{t("detail.authorityEvidenceDigest")}</dt><dd><Table.Identifier value={event.authorityEvidenceDigest} /><small>{t("detail.authorityEvidenceHint")}</small></dd></div> : null}
          </dl></Tabs.Content>
      <Tabs.Content inset="panel" value="chain"><dl className={styles.evidence}>
            <div><dt>{t("detail.sequence")}</dt><dd><code>{record.sequence}</code></dd></div>
            <div><dt>{t("detail.previousHash")}</dt><dd><Table.Identifier value={record.previousHash} /></dd></div>
            <div><dt>{t("detail.contentDigest")}</dt><dd><Table.Identifier value={record.contentDigest} /></dd></div>
            <div><dt>{t("detail.recordHash")}</dt><dd><Table.Identifier value={record.recordHash} /></dd></div>
          </dl></Tabs.Content>
    </Tabs.Root></Card>
    </ContentPage.Detail>
  </section>;
}

function IntegrityWorkspace({ repository, credential, tenantId, expireCredential, onBack }: {
  repository: AuditRepository;
  credential: string | null;
  tenantId?: string;
  expireCredential(expectedCredential: string): boolean;
  onBack(): void;
}) {
  const t = useTranslations("AuditService");
  const format = useFormatter();
  const [fromSequence, setFromSequence] = useState("1");
  const [maximumRecords, setMaximumRecords] = useState("1000");
  const [result, setResult] = useState<AuditChainVerification | null>(null);
  const [error, setError] = useState<LoadError | null>(null);
  const [busy, setBusy] = useState(false);

  async function verify() {
    setResult(null);
    const from = Number(fromSequence);
    const maximum = Number(maximumRecords);
    if (!credential || !tenantId || !Number.isSafeInteger(from) || from < 1 || !Number.isSafeInteger(maximum) || maximum < 1 || maximum > AUDIT_MAX_VERIFY_RECORDS) {
      setError("invalid");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setResult(await repository.verify(credential, { fromSequence: from, maximumRecords: maximum }, tenantId));
    } catch (reason) {
      if (credential && reason instanceof HttpProblem && reason.status === 401) expireCredential(credential);
      setError(loadError(reason));
    } finally {
      setBusy(false);
    }
  }

  return <section className={styles.stack}>
    <ContentPage.Heading title={t("verification.title")} scrollKey="audit-integrity" back={{ label: t("actions.back"), onClick: onBack }} focus />
    <Card>
      <Card.Header><div><Typography.Title as="h2" level={3}>{t("verification.heading")}</Typography.Title><Typography.Text tone="muted">{t("verification.description")}</Typography.Text></div></Card.Header>
      <Card.Body className={styles.stack}>
        <Alert status="info">{t("verification.auditNotice")}</Alert>
        {error ? <Alert status="danger" role="alert">{t(`errors.${error}`)}</Alert> : null}
        <form className={styles.verifyForm} onChange={() => setResult(null)} onSubmit={(event) => { event.preventDefault(); void verify(); }}>
          <FormField id="audit-from-sequence" label={t("verification.fromSequence")} hint={t("verification.fromSequenceHint")}>
            <Input id="audit-from-sequence" disabled={busy} inputMode="numeric" min={1} step={1} type="number" value={fromSequence} onChange={(event) => setFromSequence(event.target.value)} />
          </FormField>
          <FormField id="audit-maximum-records" label={t("verification.maximumRecords")} hint={t("verification.maximumRecordsHint", { maximum: AUDIT_MAX_VERIFY_RECORDS })}>
            <Input id="audit-maximum-records" disabled={busy} inputMode="numeric" min={1} max={AUDIT_MAX_VERIFY_RECORDS} step={1} type="number" value={maximumRecords} onChange={(event) => setMaximumRecords(event.target.value)} />
          </FormField>
          <Button loading={busy} type="submit"><ShieldCheck aria-hidden="true" />{t(busy ? "verification.verifying" : "verification.verify")}</Button>
        </form>
        {result ? <section className={styles.verificationResult} aria-live="polite">
          <div className={styles.verificationHeading}><Badge status="success">{t("verification.verified")}</Badge><div><strong>{t(result.complete ? "verification.complete" : "verification.partial")}</strong><span>{t("verification.verifiedAt", { time: format.dateTime(new Date(result.verifiedAt), { dateStyle: "medium", timeStyle: "long" }) })}</span></div></div>
          <dl className={styles.facts}>
            <div><dt>{t("verification.range")}</dt><dd><strong>{result.fromSequence}–{result.toSequence}</strong><small>{t("verification.recordCount", { count: result.recordCount })}</small></dd></div>
            <div><dt>{t("verification.authority")}</dt><dd><strong>{t(`authority.${result.authorityKind}`)}</strong><small><code>{authorityId(result)}</code></small></dd></div>
            <div><dt>{t("verification.firstHash")}</dt><dd><code>{result.firstPreviousHash}</code></dd></div>
            <div><dt>{t("verification.lastHash")}</dt><dd><code>{result.lastRecordHash}</code></dd></div>
          </dl>
          {!result.complete && result.nextSequence ? <Button variant="secondary" onClick={() => { setFromSequence(String(result.nextSequence)); setResult(null); }}>{t("verification.continue", { sequence: result.nextSequence })}</Button> : null}
        </section> : null}
      </Card.Body>
    </Card>
  </section>;
}

const resultStatuses = {
  ACCEPTED: "info", SUCCEEDED: "success", ALLOWED: "success", DENIED: "danger", COMPLETED: "success",
  UNSUPPORTED: "warning", EXPIRED: "neutral", DISCONNECTED: "warning", REVOKED: "neutral", REPLACED: "neutral", FAILED: "danger"
} as const satisfies Record<AuditResult, string>;

export function AuditWorkspace({ preview = false, tenantId: accountId, platform = false }: { preview?: boolean; tenantId?: string; platform?: boolean }) {
  const t = useTranslations("AuditService");
  const scopeText = useTranslations("ConsoleScope");
  const collection = useTranslations("Collection");
  const format = useFormatter();
  const effectiveCredential = useEffectiveCredential();
  const expireEffectiveCredential = useExpireEffectiveCredential();
  const credential = effectiveCredential ?? (preview ? "preview-audit-session" : null);
  const repository = preview ? previewAuditRepository : httpAuditRepository;
  const tenantId = preview ? previewAuditTenantId : accountId;
  const [appliedFilters, setAppliedFilters] = useState<DraftFilters>(emptyFilters);
  const [request, setRequest] = useState<AuditQueryRequest>(() => requestFrom(emptyFilters));
  const [cursors, setCursors] = useState<Array<string | undefined>>([undefined]);
  const [pageIndex, setPageIndex] = useState(0);
  const [page, setPage] = useState<AuditRecordPage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<LoadError | null>(null);
  const [refreshRevision, setRefreshRevision] = useState(0);
  const [selected, setSelected] = useState<AuditRecord | null>(null);
  const [timelineSession, setTimelineSession] = useState<string>();
  const [verifying, setVerifying] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const opener = useRef<number | null>(null);
  const filterTrigger = useRef<HTMLButtonElement>(null);
  const restoreFilterFocus = useRef(false);
  const restoreSequence = useRef<number | null>(null);
  const rowButtons = useRef(new Map<number, HTMLButtonElement>());
  const loadRevision = useRef(0);
  const cursor = cursors[pageIndex];

  useEffect(() => {
    const revision = ++loadRevision.current;
    void (async () => {
      await Promise.resolve();
      if (revision !== loadRevision.current) return;
      if (!credential || !tenantId) {
          setError("expired");
          setPage(null);
          return;
      }
      setLoading(true);
      setError(null);
      try {
        const next = platform ? await queryPlatformAudit(credential, { ...request, cursor }) : await repository.query(credential, { ...request, cursor }, tenantId);
        if (revision === loadRevision.current) setPage(next);
      } catch (reason) {
        if (revision === loadRevision.current) {
          if (reason instanceof HttpProblem && reason.status === 401) expireEffectiveCredential(credential);
          setPage(null);
          setError(loadError(reason));
        }
      } finally {
        if (revision === loadRevision.current) setLoading(false);
      }
    })();
  }, [credential, cursor, expireEffectiveCredential, platform, refreshRevision, repository, request, tenantId]);

  useEffect(() => () => { loadRevision.current += 1; }, []);
  useLayoutEffect(() => {
    if (selected || restoreSequence.current === null) return;
    rowButtons.current.get(restoreSequence.current)?.focus({ preventScroll: true });
    restoreSequence.current = null;
  }, [selected]);
  useLayoutEffect(() => {
    if (filtersOpen || !restoreFilterFocus.current) return;
    restoreFilterFocus.current = false;
    filterTrigger.current?.focus({ preventScroll: true });
  }, [filtersOpen]);

  const apply = useCallback((filters: DraftFilters) => {
    setAppliedFilters(filters);
    setCursors([undefined]);
    setPageIndex(0);
    setRequest(requestFrom(filters));
    restoreFilterFocus.current = true;
    setFiltersOpen(false);
  }, []);

  const reset = useCallback(() => {
    setAppliedFilters(emptyFilters);
    setCursors([undefined]);
    setPageIndex(0);
    setRequest(requestFrom(emptyFilters));
    restoreFilterFocus.current = true;
    setFiltersOpen(false);
  }, []);

  const filterCount = appliedFilterCount(request);

  if (selected) return <RecordDetail record={selected} onBack={() => {
    restoreSequence.current = opener.current;
    setSelected(null);
  }} />;
  if (!preview && credential && tenantId && timelineSession === credential) return <EventTimeline key={tenantId} credential={credential} tenantId={tenantId} onBack={() => { setTimelineSession(undefined); setRefreshRevision((n) => n + 1); }} />;
  if (verifying) return <IntegrityWorkspace credential={credential} tenantId={tenantId} expireCredential={expireEffectiveCredential} repository={repository} onBack={() => setVerifying(false)} />;

  const description = platform ? scopeText("platformLogHint") : t("description");
  const status = page ? t("directory.pageStatus", { page: pageIndex + 1, count: page.records.length }) : t("directory.loading");
  return <section className={styles.stack}>
    <ContentPage.Heading title={platform ? scopeText("platformLog") : t("title")} scrollKey="audit-records" actions={platform ? undefined : <ContentPage.Commands label={collection("pageActions")} primary={{ id: "verify", label: t("actions.verify"), icon: <ShieldCheck aria-hidden="true" />, onSelect: () => setVerifying(true) }} />} />
    <Card aria-description={description}>
      <Card.Header className={styles.directoryHeader}><div><Typography.Title as="h2" level={3}>{platform ? scopeText("platformLog") : t("directory.heading")}</Typography.Title><Typography.Text tone="muted">{description}</Typography.Text></div><Badge>{preview ? t("preview") : t("live")}</Badge></Card.Header>
      <Card.Body className={styles.stack}>
        {!platform && <HelpDisclosure label={t("boundary.title")}>{t("boundary.description")}</HelpDisclosure>}
        <div className={styles.queryBar}>
          {!platform && !preview && page && credential && <Button variant="secondary" onClick={() => setTimelineSession(credential)}>{t("events.title")}</Button>}
          <Button aria-expanded={filtersOpen} aria-controls="audit-query-filters" ref={filterTrigger} type="button" variant="secondary" onClick={() => setFiltersOpen((value) => !value)}><ListFilter aria-hidden="true" />{t("filters.toggle")}{filterCount ? <Badge status="info">{t("filters.activeCount", { count: filterCount })}</Badge> : null}</Button>
          <Button aria-label={t("actions.refresh")} loading={loading} iconOnly size="small" type="button" variant="ghost" onClick={() => setRefreshRevision((value) => value + 1)}><RefreshCcw aria-hidden="true" /></Button>
        </div>
        {filtersOpen ? <AuditFilterPanel initialFilters={appliedFilters} loading={loading} onApply={apply} onReset={reset} /> : null}
        {error ? <EmptyState title={t("errors.title")} description={t(`errors.${error}`)} action={error !== "expired" ? <Button variant="secondary" onClick={() => setRefreshRevision((value) => value + 1)}>{t("actions.retry")}</Button> : undefined} /> : null}
        {!error && !page ? <TableSkeleton label={t("directory.loading")} rows={6} header={false} /> : null}
        {!error && page ? <div className={styles.collection} aria-busy={loading || undefined}>
          <div className={styles.collectionStatus}><span role="status">{status}</span>{loading ? <span>{t("directory.refreshing")}</span> : null}</div>
          {page.omittedRecordCount > 0 ? <Alert status="warning" role="status">{t("directory.omitted", { count: page.omittedRecordCount })}</Alert> : null}
          {page.paginationUnavailable ? <Alert status="warning">{t("directory.invalidCursor")}</Alert> : null}
          <p className={styles.resultGuide}>{t("directory.resultGuide")}</p>
          {page.records.length ? <Table aria-label={t("directory.table")} className={styles.auditTable} mobileLayout="stack">
            <thead><tr><th scope="col">{t("columns.action")}</th><th scope="col">{t("columns.actor")}</th><th scope="col">{t("columns.target")}</th><th scope="col">{t("columns.result")}</th></tr></thead>
            <tbody>{page.records.map((record) => <tr key={record.sequence}>
              <td data-label={t("columns.action")}><Table.PrimaryAction className={styles.recordLink} ref={(node) => { if (node) rowButtons.current.set(record.sequence, node); else rowButtons.current.delete(record.sequence); }} onClick={() => { opener.current = record.sequence; setSelected(record); }}><code>{record.event.action}</code></Table.PrimaryAction><small>{record.source} · {format.dateTime(new Date(record.event.occurredAt), { dateStyle: "medium", timeStyle: "short" })} · #{record.sequence}</small></td>
              <td data-label={t("columns.actor")}><strong>{record.event.actor.id}</strong><small>{record.event.actor.type === "ROLE" ? t("detail.roleLineage", { session: record.event.actor.roleSession.sessionId, source: record.event.actor.roleSession.sourceUserId ?? record.event.actor.roleSession.sourceServicePrincipalId }) : record.event.actor.type === "USER" && record.event.actor.accessKeyId ? t("detail.accessKeyLineage", { accessKey: record.event.actor.accessKeyId }) : t(`actorTypes.${record.event.actor.type}`)}</small></td>
              <td data-label={t("columns.target")}><strong>{record.event.target.id}</strong><small>{record.event.target.kind}</small></td>
              <td data-label={t("columns.result")}><Badge status={resultStatuses[record.event.result]}>{t(`results.${record.event.result}`)}</Badge></td>
            </tr>)}</tbody>
          </Table> : page.omittedRecordCount === 0 ? <EmptyState title={t("directory.empty")} description={t("directory.emptyHint")} action={<Button variant="secondary" onClick={reset}>{t("actions.reset")}</Button>} /> : null}
          <Table.Footer note={t("directory.footer", { authority: t(`authority.${page.authorityKind}`), id: authorityId(page) })}><TablePagination mode="cursor" disabled={loading} summary={t("directory.page", { page: pageIndex + 1 })}
            previous={{ label: t("actions.previous"), disabled: pageIndex === 0, onClick: () => setPageIndex((value) => Math.max(0, value - 1)) }}
            next={{ label: t("actions.next"), disabled: !page.nextCursor, onClick: () => { if (!page.nextCursor) return; setCursors((current) => [...current.slice(0, pageIndex + 1), page.nextCursor]); setPageIndex((value) => value + 1); } }} /></Table.Footer>
        </div> : null}
      </Card.Body>
    </Card>
  </section>;
}

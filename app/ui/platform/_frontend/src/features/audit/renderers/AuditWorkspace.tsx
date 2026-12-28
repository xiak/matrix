"use client";

import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { useFormatter, useTranslations } from "next-intl";
import { CalendarDays, RotateCcw, ShieldCheck, SlidersHorizontal, UserRound, X } from "lucide-react";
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
  Drawer,
  Tabs,
  EmptyState,
  FormField,
  Input,
  SearchInput,
  SelectionMenu,
  usePopover,
  popoverSurface,
  Select,
  Table,
  TablePagination,
  defaultTablePageSize,
  useTableHistory,
  LoadingNotice,
  Skeleton,
  Typography
} from "@ui/xiak";
import {
  AUDIT_MAX_PAGE_SIZE,
  AUDIT_MAX_VERIFY_RECORDS,
  auditActions,
  auditActorTypes,
  type AuditAction,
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
const ranges = ["all", "hour", "day", "week", "custom"] as const;
type TimeRange = typeof ranges[number];
const hours = { hour: 1, day: 24, week: 168 };
type DraftFilters = {
  from: string;
  to: string;
  range: TimeRange;
  action: AuditAction | "";
  actorType: AuditActorType;
  actorId: string;
  accessKeyId: string;
  roleSessionId: string;
  roleSourceType: "USER" | "SERVICE_ACCOUNT";
  roleSourceId: string;
};

const auditDirectoryPageSize = defaultTablePageSize;
const emptyFilters: DraftFilters = { range: "all", from: "", to: "", action: "", actorType: "USER", actorId: "", accessKeyId: "", roleSessionId: "", roleSourceType: "USER", roleSourceId: "" };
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

function AuditScope({ authority }: { authority: AuditAuthority }) {
  const t = useTranslations("AuditService.authority");
  return <>
    <strong>{t(authority.authorityKind)}</strong>
    {authority.authorityKind === "TENANT" && <small>{authority.tenantId}</small>}
  </>;
}

function requestFrom(filters: DraftFilters, pageSize = auditDirectoryPageSize): AuditQueryRequest {
  return {
    pageSize,
    from: filters.from ? new Date(filters.from).toISOString() : undefined,
    to: filters.to ? new Date(filters.to).toISOString() : undefined,
    action: filters.action || undefined,
    actor: actorFrom(filters)
  };
}

function appliedFilterCount(request: AuditQueryRequest): number {
  return Number(Boolean(request.from || request.to)) + Number(Boolean(request.action)) +
    Number(Boolean(request.actor));
}

// Keep one lower bound for the entire cursor walk. Only a new query resets it.
function withTimeRange(filters: DraftFilters, range: Exclude<TimeRange, "custom">): DraftFilters {
  const from = range === "all" ? "" : new Date(Date.now() - hours[range] * 3_600_000).toISOString();
  return { ...filters, range, from, to: "" };
}

function localTime(value: string) {
  if (!value.endsWith("Z")) return value;
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

// Suggestions are local. The audit API matches only a registered, exact action.
function ActionSearch({ value, onSelect }: { value: DraftFilters["action"]; onSelect(action: DraftFilters["action"]): void }) {
  const t = useTranslations("AuditService.filters");
  const root = useRef<HTMLDivElement>(null);
  const list = useId();
  const [query, setQuery] = useState<string>();
  const [index, setIndex] = useState(0);
  const open = query !== undefined;
  const matches = useMemo(() => open ? auditActions.filter(action => action.includes(query.trim().toLowerCase())) : [], [open, query]);
  usePopover(open, root, () => setQuery(undefined));
  function search(next: string) {
    setQuery(next);
    setIndex(0);
  }
  function choose(action: DraftFilters["action"]) {
    setQuery(undefined);
    if (value !== action) onSelect(action);
  }
  function move(next: number) {
    setIndex(next);
    document.getElementById(list + "-" + next)?.scrollIntoView?.({ block: "nearest" });
  }
  return <div ref={root} className={styles.actionSearch}>
    <SearchInput aria-label={t("action")} placeholder={t("search")} value={query ?? value} autoComplete="off"
      role="combobox" aria-autocomplete="list" aria-expanded={open} aria-controls={open ? list : undefined}
      aria-activedescendant={matches[index] ? list + "-" + index : undefined}
      onClick={() => { if (!open) search(value); }}
      onChange={event => search(event.target.value)}
      clearAction={query || value ? { label: t("clear"), onClear: () => choose("") } : undefined}
      onKeyDown={event => {
        if (event.nativeEvent.isComposing) return;
        if (event.key === "Escape" && open) {
          event.preventDefault();
          setQuery(undefined);
        } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
          event.preventDefault();
          if (!open) search(value);
          else if (matches.length) move((index + (event.key === "ArrowDown" ? 1 : -1) + matches.length) % matches.length);
        } else if (event.key === "Enter" && open) {
          event.preventDefault();
          if (!query.trim()) choose("");
          else if (matches[index]) choose(matches[index]);
        }
      }} />
    {open && <div id={list} role="listbox" aria-label={t("action")} className={popoverSurface + " " + styles.suggestions}>
      {matches.map((action, position) => <button key={action} id={list + "-" + position} type="button"
        role="option" aria-selected={position === index} tabIndex={-1} onMouseDown={event => event.preventDefault()}
        onMouseMove={() => setIndex(position)} onClick={() => choose(action)}>{action}</button>)}
      {!matches.length && <span role="option" aria-disabled="true" aria-selected="false">{t("noMatch")}</span>}
    </div>}
  </div>;
}

function AuditFilterPanel({ initialFilters, loading, onApply, onReset, onClose }: {
  initialFilters: DraftFilters;
  loading: boolean;
  onApply(filters: DraftFilters): void;
  onReset(): void;
  onClose(): void;
}) {
  const t = useTranslations("AuditService");
  const [draft, setDraft] = useState<DraftFilters>(initialFilters);
  const [validation, setValidation] = useState<string | null>(null);
  function changeTime(key: "from" | "to", value: string) {
    const next = { ...draft, [key]: value };
    setDraft({ ...next, range: next.from || next.to ? "custom" : "all" });
  }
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
        (draft.from && draft.to && Date.parse(draft.from) > Date.parse(draft.to))) {
      setValidation(t("filters.invalidTime"));
      return;
    }
    if (draft.actorId && !actorIdPattern.test(filters.actorId)) {
      setValidation(t("filters.invalidActor"));
      return;
    }
    if (draft.actorType === "USER" && draft.accessKeyId && (!draft.actorId || !actorIdPattern.test(filters.accessKeyId))) {
      setValidation(t("filters.invalidKey"));
      return;
    }
    if (draft.actorType === "ROLE" && (draft.actorId || draft.roleSessionId || draft.roleSourceId) &&
        (!filters.actorId || !actorIdPattern.test(filters.roleSessionId) || !actorIdPattern.test(filters.roleSourceId))) {
      setValidation(t("filters.invalidRole"));
      return;
    }
    setValidation(null);
    onApply(filters);
  };

  return createPortal(<Drawer active label={t("filters.toggle")} onDismiss={onClose}>
    <form id="audit-query-filters" className={styles.filters} onChange={() => setValidation(null)} onSubmit={submit}>
      <header className={styles.filterHeading}>
        <Typography.Title as="h2" level={3}>{t("filters.toggle")}</Typography.Title>
        <Button type="button" iconOnly variant="ghost" size="small" aria-label={t("filters.close")} onClick={onClose}><X aria-hidden="true" /></Button>
      </header>
      <div className={styles.filterBody}>
        <fieldset>
          <legend>{t("filters.time")}</legend>
          <FormField id="audit-from" label={t("filters.from")}><Input id="audit-from" type="datetime-local" value={localTime(draft.from)} onChange={event => changeTime("from", event.target.value)} /></FormField>
          <FormField id="audit-to" label={t("filters.to")}><Input id="audit-to" type="datetime-local" value={draft.to} onChange={event => changeTime("to", event.target.value)} /></FormField>
        </fieldset>
        <fieldset>
          <legend>{t("columns.actor")}</legend>
          <FormField label={t("filters.actorType")}><Select aria-label={t("filters.actorType")} options={actorTypeOptions} value={draft.actorType} onValueChange={actorType => { setValidation(null); setDraft(current => ({ ...current, actorType: actorType as AuditActorType })); }} /></FormField>
          <FormField id="audit-actor-id" label={t("filters.actorId")} hint={t("filters.actorHint")}><Input id="audit-actor-id" value={draft.actorId} onChange={(event) => setDraft((current) => ({ ...current, actorId: event.target.value }))} /></FormField>
          {draft.actorType === "USER" ? <FormField id="audit-access-key-id" label={t("filters.accessKeyId")} hint={t("filters.accessKeyHint")}><Input id="audit-access-key-id" value={draft.accessKeyId} onChange={(event) => setDraft((current) => ({ ...current, accessKeyId: event.target.value }))} /></FormField> : null}
          {draft.actorType === "ROLE" ? <>
            <FormField id="audit-role-session-id" label={t("filters.roleSessionId")} hint={t("filters.roleSessionHint")}><Input id="audit-role-session-id" value={draft.roleSessionId} onChange={(event) => setDraft((current) => ({ ...current, roleSessionId: event.target.value }))} /></FormField>
            <FormField label={t("filters.roleSourceType")}><Select aria-label={t("filters.roleSourceType")} options={roleSourceOptions} value={draft.roleSourceType} onValueChange={(roleSourceType) => setDraft((current) => ({ ...current, roleSourceType: roleSourceType as DraftFilters["roleSourceType"] }))} /></FormField>
            <FormField id="audit-role-source-id" label={t("filters.roleSourceId")} hint={t("filters.roleSourceHint")}><Input id="audit-role-source-id" value={draft.roleSourceId} onChange={(event) => setDraft((current) => ({ ...current, roleSourceId: event.target.value }))} /></FormField>
          </> : null}
        </fieldset>
      </div>
      {validation && <Alert status="danger" role="alert">{validation}</Alert>}
      <footer className={styles.filterActions}>
        <Button disabled={loading} type="button" variant="secondary" onClick={onReset}>{t("actions.reset")}</Button>
        <Button disabled={loading} type="submit">{t("actions.query")}</Button>
      </footer>
    </form>
  </Drawer>, document.body);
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
            <div><dt>{t("detail.authority")}</dt><dd><AuditScope authority={event} /></dd></div>
            <div><dt>{t("detail.retention")}</dt><dd><strong>{t("detail.indefinite")}</strong><small>{t("detail.ingested", { time: format.dateTime(new Date(record.ingestedAt), { dateStyle: "medium", timeStyle: "long" }) })}</small></dd></div>
          </Card.Facts> }}>
    <Card variant="plain">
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
    <Card variant="plain"><Tabs.Root defaultValue="request">
      <Tabs.Bar><Tabs.List variant="underline" aria-label={t("detail.title", { sequence: record.sequence })}>
        <Tabs.Trigger value="request">{t("detail.requestEvidence")}</Tabs.Trigger>
        <Tabs.Trigger value="chain">{t("detail.chainEvidence")}</Tabs.Trigger>
      </Tabs.List></Tabs.Bar>
      <Tabs.Content inset="none" value="request"><dl className={styles.evidence}>
            <div><dt>{t("detail.eventId")}</dt><dd><Table.Identifier value={event.eventId} /></dd></div>
            <div><dt>{t("detail.requestId")}</dt><dd><Table.Identifier value={event.requestId} /></dd></div>
            <div><dt>{t("detail.correlationId")}</dt><dd><Table.Identifier value={event.correlationId} /></dd></div>
            {event.operationId ? <div><dt>{t("detail.operationId")}</dt><dd><Table.Identifier value={event.operationId} /></dd></div> : null}
            {event.iamDecisionId ? <div><dt>{t("detail.decisionId")}</dt><dd><Table.Identifier value={event.iamDecisionId} /></dd></div> : null}
            <div><dt>{t("detail.requestDigest")}</dt><dd><Table.Identifier value={event.requestDigest} /></dd></div>
            {event.authorityEvidenceDigest ? <div><dt>{t("detail.authorityEvidenceDigest")}</dt><dd><Table.Identifier value={event.authorityEvidenceDigest} /><small>{t("detail.authorityEvidenceHint")}</small></dd></div> : null}
          </dl></Tabs.Content>
      <Tabs.Content inset="none" value="chain"><dl className={styles.evidence}>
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
    <Card variant="plain">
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
          <Card.Facts layout="summary" className={styles.facts}>
            <div><dt>{t("verification.range")}</dt><dd><strong>{result.fromSequence}–{result.toSequence}</strong><small>{t("verification.recordCount", { count: result.recordCount })}</small></dd></div>
            <div><dt>{t("verification.authority")}</dt><dd><AuditScope authority={result} /></dd></div>
            <div><dt>{t("verification.firstHash")}</dt><dd><code>{result.firstPreviousHash}</code></dd></div>
            <div><dt>{t("verification.lastHash")}</dt><dd><code>{result.lastRecordHash}</code></dd></div>
          </Card.Facts>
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

const auditDirectory = Symbol("audit-records");
type AuditPosition = {
  filters: DraftFilters;
  request: AuditQueryRequest;
  cursors: Array<string | undefined>;
  index: number;
};

// Omit details, digests, request identifiers and next-page authority. Only
// the fresh response can supply a record to open or a new cursor to follow.
function auditDisplay(page: AuditRecordPage) {
  return {
    authorityKind: page.authorityKind, tenantId: page.tenantId, omittedRecordCount: page.omittedRecordCount,
    paginationUnavailable: page.paginationUnavailable,
    records: page.records.map(({ sequence, source, event: { action, occurredAt, actor, target, result } }) =>
      ({ sequence, source, event: { action, occurredAt, actor, target: { id: target.id, kind: target.kind }, result } }))
  };
}

export function useAuditVisit(active: boolean) {
  const history = useTableHistory<AuditPosition, ReturnType<typeof auditDisplay>>(auditDirectory, active);
  return useMemo(() => {
    let position: AuditPosition = history.position ?? {
      filters: emptyFilters, request: { pageSize: auditDirectoryPageSize }, cursors: [undefined], index: 0
    };
    const { filters, index, cursors } = position;
    // A later cursor belongs to one fixed time interval. At the first page
    // relative ranges can follow the clock again.
    if (!index && filters.range !== "all" && filters.range !== "custom") {
      const current = withTimeRange(filters, filters.range);
      position = { ...position, filters: current, request: requestFrom(current, position.request.pageSize) };
    }
    return { ...history, position, request: index ? { ...position.request, cursor: cursors[index] } : position.request };
  }, [history]);
}

export function AuditWorkspace({ preview = false, tenantId: accountId, platform = false, initialPage, waitingForPage = false, retryInitial, onDenied, visit, resuming }: {
  preview?: boolean; tenantId?: string; platform?: boolean; initialPage?: AuditRecordPage; waitingForPage?: boolean;
  visit?: ReturnType<typeof useAuditVisit>;
  resuming?: boolean;
  retryInitial?(): void;
  onDenied?(): void;
}) {
  const t = useTranslations("AuditService");
  const scopeText = useTranslations("ConsoleScope");
  const platformText = useTranslations("Platform");
  const collection = useTranslations("Collection");
  const format = useFormatter();
  const effectiveCredential = useEffectiveCredential();
  const expireEffectiveCredential = useExpireEffectiveCredential();
  const credential = effectiveCredential ?? (preview ? "preview-audit-session" : null);
  const repository = preview ? previewAuditRepository : httpAuditRepository;
  const tenantId = preview ? previewAuditTenantId : accountId;
  const scopeDescription = useId();
  const [appliedFilters, setAppliedFilters] = useState<DraftFilters>(visit?.position.filters ?? emptyFilters);
  const [request, setRequest] = useState<AuditQueryRequest>(() => visit?.position.request ?? requestFrom(emptyFilters));
  const [cursors, setCursors] = useState<Array<string | undefined>>(visit?.position.cursors ?? [undefined]);
  const [pageIndex, setPageIndex] = useState(visit?.position.index ?? 0);
  const [local, setLocal] = useState<{ page: AuditRecordPage; position: AuditPosition } | null>();
  const displayedIndex = local?.position.index ?? visit?.position.index ?? 0;
  const verified = local === undefined ? initialPage : local?.page;
  const page = verified ?? (resuming && request === visit?.position.request ? visit.display : undefined);
  const initialRead = useRef(waitingForPage || !!retryInitial || initialPage !== undefined);
  const [reading, setLoading] = useState(false);
  const [trigger, setTrigger] = useState<"refresh" | "previous" | "next" | "size">();
  const loading = waitingForPage || reading;
  const [error, setError] = useState<LoadError | null>(null);
  const [refreshRevision, setRefreshRevision] = useState(0);
  const [selected, setSelected] = useState<AuditRecord | null>(null);
  const [timelineSession, setTimelineSession] = useState<string>();
  const [verifying, setVerifying] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const opener = useRef<number | null>(null);
  const restoreSequence = useRef<number | null>(null);
  const rowButtons = useRef(new Map<number, HTMLButtonElement>());
  const loadRevision = useRef(0);
  const cursor = cursors[pageIndex];

  useLayoutEffect(() => {
    if (!visit) return;
    if (error || retryInitial) visit.forget();
    else if (verified) visit.remember(local?.position ?? visit.position, auditDisplay(verified));
  }, [visit, verified, local, error, retryInitial]);

  useEffect(() => {
    const revision = ++loadRevision.current;
    if (waitingForPage || retryInitial) return;
    void (async () => {
      await Promise.resolve();
      if (revision !== loadRevision.current) return;
      if (!credential || !tenantId) {
          setError("expired");
          setLocal(null);
          return;
      }
      if (initialRead.current) {
        initialRead.current = false;
        // The shell authorized exactly the restored query. A filter edited
        // during that request must still issue its own read.
        if (!refreshRevision && (visit ? request === visit.position.request && pageIndex === visit.position.index :
          !cursor && request.pageSize === auditDirectoryPageSize && appliedFilterCount(request) === 0)) return;
      }
      setLoading(true);
      setError(null);
      try {
        const next = platform ? await queryPlatformAudit(credential, { ...request, cursor }) : await repository.query(credential, { ...request, cursor }, tenantId);
        if (revision === loadRevision.current) {
          setLocal({ page: next, position: { filters: appliedFilters, request, cursors, index: pageIndex } });
        }
      } catch (reason) {
        if (revision === loadRevision.current) {
          if (reason instanceof HttpProblem && reason.status === 401) expireEffectiveCredential(credential);
          const failure = loadError(reason);
          if (failure === "forbidden") onDenied?.();
          setLocal(null);
          setError(failure);
        }
      } finally {
        if (revision === loadRevision.current) {
          setLoading(false);
          setTrigger(undefined);
        }
      }
    })();
  }, [appliedFilters, credential, cursor, cursors, expireEffectiveCredential, onDenied, pageIndex, platform, refreshRevision, repository, request, tenantId, waitingForPage, retryInitial, visit]);

  useEffect(() => () => { loadRevision.current += 1; }, []);
  useLayoutEffect(() => {
    if (selected || restoreSequence.current === null) return;
    rowButtons.current.get(restoreSequence.current)?.focus({ preventScroll: true });
    restoreSequence.current = null;
  }, [selected]);

  function apply(filters: DraftFilters, manual = false) {
    setTrigger(manual ? "refresh" : undefined);
    setAppliedFilters(filters);
    setCursors([undefined]);
    setPageIndex(0);
    setRequest(current => requestFrom(filters, current.pageSize));
    setFiltersOpen(false);
  }

  function reset() { apply(emptyFilters); }

  function refresh() {
    setTrigger(page ? "refresh" : undefined);
    const { range } = appliedFilters;
    if (range === "all" || range === "custom") setRefreshRevision(value => value + 1);
    else apply(withTimeRange(appliedFilters, range), !!page);
  }

  const filterCount = appliedFilterCount(request);

  if (selected) return <RecordDetail record={selected} onBack={() => {
    restoreSequence.current = opener.current;
    setSelected(null);
  }} />;
  if (!preview && credential && tenantId && timelineSession === credential) return <EventTimeline key={tenantId} credential={credential} tenantId={tenantId} onBack={() => { setTimelineSession(undefined); setRefreshRevision((n) => n + 1); }} />;
  if (verifying) return <IntegrityWorkspace credential={credential} tenantId={tenantId} expireCredential={expireEffectiveCredential} repository={repository} onBack={() => setVerifying(false)} />;

  const description = platform ? scopeText("platformLogHint") : t("description");
  const columns = Table.columns({
    event: { label: t("columns.action"), shape: "identity", extraLineAt: "narrow" },
    actor: { label: t("columns.actor"), shape: "identity", foldAt: "narrow" },
    target: { label: t("columns.target"), shape: "identity", foldAt: "compact" },
    result: { label: t("columns.result"), shape: "status" }
  });
  const title = platform ? scopeText("platformLog") : t("title");
  const failed = !!retryInitial || !!error;
  const awaitingRows = !page && !failed;
  const feedback = retryInitial ? <EmptyState title={scopeText("auditUnavailable")}
    action={<Button variant="secondary" onClick={retryInitial}>{platformText("retry")}</Button>} /> :
    error ? <EmptyState title={t("errors.title")} description={t(`errors.${error}`)}
      action={error !== "expired" && <Button variant="secondary" onClick={() => setRefreshRevision(value => value + 1)}>{t("actions.retry")}</Button>} /> :
    page && !page.records.length && !page.omittedRecordCount ? <EmptyState title={t("directory.empty")} description={t("directory.emptyHint")}
      action={<Button variant="secondary" onClick={reset}>{t("actions.reset")}</Button>} /> : null;
  const activeRange = t(`filters.ranges.${appliedFilters.range}`);
  return <>
    <ContentPage.Heading title={title} scrollKey="audit-records"
      refresh={{ label: t("actions.refresh"), loading, refreshing: trigger === "refresh", onClick: retryInitial ?? refresh }}
      actions={platform ? undefined : <ContentPage.Commands label={collection("pageActions")} primary={{
        id: "verify", label: t("actions.verify"), icon: <ShieldCheck aria-hidden="true" />, disabled: waitingForPage || !!retryInitial, onSelect: () => setVerifying(true)
      }} />} />
    {!failed && (!page || loading) && <LoadingNotice label={t(page ? "directory.refreshing" : "directory.loading")} />}
    <ContentPage.Directory className={styles.directory} role="region" aria-label={platform ? title : t("directory.heading")} aria-describedby={!error ? scopeDescription : undefined}
      search={<ActionSearch value={appliedFilters.action} onSelect={action => apply({ ...appliedFilters, action })} />}
      tools={<>
        <div className={styles.filterTools}>
          <SelectionMenu label={t("filters.time")} value={appliedFilters.range}
            options={ranges.map(value => ({ value, label: t(`filters.ranges.${value}`) }))}
            onValueChange={range => {
              if (range === "custom") setFiltersOpen(true);
              else apply(withTimeRange(appliedFilters, range));
            }}>
            <CalendarDays className={styles.calendar} aria-hidden="true" /><span>{activeRange}</span>
          </SelectionMenu>
          <Button type="button" variant="secondary" aria-expanded={filtersOpen} aria-haspopup="dialog"
            aria-controls={filtersOpen ? "audit-query-filters" : undefined}
            aria-label={filterCount ? t("filters.toggle") + " " + t("filters.activeCount", { count: filterCount }) : t("filters.toggle")}
            onClick={() => setFiltersOpen(true)}>
            <SlidersHorizontal aria-hidden="true" />
            <span className={styles.filterLabel}>{t("filters.toggle")}</span>
            <span className={styles.shortFilterLabel}>{collection("filters")}</span>
            {filterCount > 0 && <span className={styles.count}>{filterCount}</span>}
          </Button>
          {filterCount > 0 && <Button className={styles.resetFilters} iconOnly variant="ghost" type="button" aria-label={t("filters.clearAll")} title={t("filters.clearAll")} onClick={reset}>
            <RotateCcw aria-hidden="true" />
          </Button>}
        </div>
        {preview && <Badge>{t("preview")}</Badge>}
        {!platform && !preview && credential && <Button variant="secondary" disabled={!verified} onClick={() => setTimelineSession(credential)}>{t("events.title")}</Button>}
      </>}>
      {filtersOpen && <AuditFilterPanel initialFilters={appliedFilters} loading={loading} onApply={apply} onReset={reset} onClose={() => setFiltersOpen(false)} />}
      <div className={styles.collection} aria-busy={awaitingRows || loading || undefined}>
        {page && page.omittedRecordCount > 0 ? <Alert status="warning" role="status">{t("directory.omitted", { count: page.omittedRecordCount })}</Alert> : null}
        {page?.paginationUnavailable ? <Alert status="warning">{t("directory.invalidCursor")}</Alert> : null}
        <Table empty={feedback} aria-label={t("directory.table")} aria-busy={awaitingRows || loading || undefined} className={styles.auditTable} mobileLayout="grid">
          {columns.head}
          <tbody>{failed ? null : !page ? columns.loadingRows(Math.min(request.pageSize, auditDirectoryPageSize)) : page.records.map((record) => <tr key={record.sequence}>
            <td {...columns.cell("event")}>
              <Table.PrimaryAction stacked disabled={loading} className={styles.recordLink}
                aria-label={record.event.action} aria-describedby={`audit-summary-${record.sequence}`}
                ref={(node) => { if (node) rowButtons.current.set(record.sequence, node); else rowButtons.current.delete(record.sequence); }}
                onClick={() => {
                  const value = verified?.records.find(item => item.sequence === record.sequence);
                  if (value) { opener.current = value.sequence; setSelected(value); }
                }}>
                <span className={styles.eventName}>{record.event.action.split(".").map((part, index) =>
                  <span key={index}>{index > 0 && <>.<wbr /></>}{part}</span>)}</span>
                <span id={`audit-summary-${record.sequence}`}>
                  <Table.Compact at="narrow"><small className={styles.actor}>
                    <UserRound role="img" aria-label={t("columns.actor")} /><span>{record.event.actor.id}</span>
                  </small></Table.Compact>
                  <small><time dateTime={record.event.occurredAt}>{format.dateTime(new Date(record.event.occurredAt), {
                    dateStyle: "short", timeStyle: "medium", hourCycle: "h23"
                  })}</time><span className={styles.provenance}> · {record.source} · #{record.sequence}</span></small>
                </span>
              </Table.PrimaryAction>
            </td>
            <td {...columns.cell("actor")}><span>{record.event.actor.id}</span><small>{record.event.actor.type === "ROLE" ? t("detail.roleLineage", { session: record.event.actor.roleSession.sessionId, source: record.event.actor.roleSession.sourceUserId ?? record.event.actor.roleSession.sourceServicePrincipalId }) : record.event.actor.type === "USER" && record.event.actor.accessKeyId ? t("detail.accessKeyLineage", { accessKey: record.event.actor.accessKeyId }) : t(`actorTypes.${record.event.actor.type}`)}</small></td>
            <td {...columns.cell("target")}><span>{record.event.target.id}</span><small>{record.event.target.kind}</small></td>
            <td {...columns.cell("result")}><Badge status={resultStatuses[record.event.result]}>{t(`results.${record.event.result}`)}</Badge></td>
          </tr>)}</tbody>
        </Table>
        <Table.Footer note={!platform && !failed && (awaitingRows ? <Skeleton shape="caption" /> :
          page?.authorityKind === "TENANT" && page.tenantId && t("directory.tenantScope", { id: page.tenantId }))}>
          <TablePagination mode="cursor" loading={awaitingRows} disabled={failed || loading}
            pendingStep={trigger === "refresh" ? undefined : trigger}
            labels={{ summary: failed ? "" : page ? t("directory.pageStatus", { page: displayedIndex + 1, count: page.records.length }) : t("directory.page", { page: displayedIndex + 1 }), pageSize: t("filters.pageSize"), previous: t("actions.previous"), next: t("actions.next") }}
            pageSize={request.pageSize} pageSizes={[10, 20, 25, 50, 100, AUDIT_MAX_PAGE_SIZE]}
            onPageSizeChange={(pageSize) => {
              setTrigger("size");
              setCursors([undefined]);
              setPageIndex(0);
              setRequest((current) => ({ ...current, pageSize }));
            }}
            previous={pageIndex > 0 ? () => { setTrigger("previous"); setPageIndex(value => value - 1); } : undefined}
            next={verified?.nextCursor ? () => {
              setTrigger("next");
              setCursors((current) => [...current.slice(0, pageIndex + 1), verified.nextCursor]);
              setPageIndex((value) => value + 1);
            } : undefined} />
        </Table.Footer>
        <HelpDisclosure label={t("directory.help")}>
          <p id={scopeDescription}>{description}</p>
          <p>{t("directory.resultGuide")}</p>
        </HelpDisclosure>
      </div>
      {!platform && <HelpDisclosure label={t("boundary.title")}>{t("boundary.description")}</HelpDisclosure>}
    </ContentPage.Directory>
  </>;
}

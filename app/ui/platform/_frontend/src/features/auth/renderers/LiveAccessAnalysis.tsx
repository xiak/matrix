"use client";

import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, HelpDisclosure, Badge, Button, Card, ContentPage, EmptyState, FormField, Input, LoadingNotice, RadioGroup, Select, Table, TablePagination, useCursorPagination, type CursorPosition, useTableHistory, TableSkeleton, Tabs, Typography } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { AccessAnalysisClient } from "../application/AccountAccessProvider";
import type { AccountAccessView, IamAction } from "../domain/accounts";
import type { AccessAnalyzer, AccessAnalyzerAccess, AccessDispositionRule, AccessFinding, AccessFindingAccess, AccessFindingDirectory, AccessFindingStatusFilter, AccessObservationCoverage } from "../domain/accessAnalysis";
import { findActionCapability } from "../scenes/accountAccessScene";
import { WorkspaceDetail, WorkspaceTime } from "./AccessWorkspaceUi";
import { AccessFindingRecoveryBoundary, AccessRecoveryGapBoundary } from "./AccessRecoveryBoundary";
import { AccountReadBoundary, type AccountReadStatus } from "./AccountReadBoundary";
import styles from "./AccountAccessRenderer.module.css";

type Failure = "expired" | "forbidden" | "notFound" | "routeUnavailable" | "conflict" | "invalid" | "unavailable";
type FindingSelection = { analyzerId: string; findingId: string; targetId: string };
type AccessAnalysisMutation =
  | { operation: "create"; command: { type: "UNUSED_ACCESS" } }
  | { operation: "update"; analyzerId: string; command: { status: AccessAnalyzer["status"]; unusedAccessAgeDays: number; resourceVersion: number } }
  | { operation: "setDisposition"; analyzerId: string; command: { disposition: AccessDispositionRule; resourceVersion: number } }
  | { operation: "archive" | "unarchive"; analyzerId: string; findingId: string; command: { resourceVersion: number } };
type AccessAnalysisMutationIntent = AccessAnalysisMutation & {
  client: AccessAnalysisClient;
  phase: "submitting" | "unknown";
  requestId: string;
};

const findingBadge: Record<AccessFinding["status"], "warning" | "neutral" | "success"> = {
  ACTIVE: "warning",
  ARCHIVED: "neutral",
  RESOLVED: "success"
};

const coverageBadge: Record<AccessObservationCoverage["state"], "success" | "warning" | "neutral"> = {
  COMPLETE: "success",
  INSUFFICIENT_COVERAGE: "warning",
  NOT_INCLUDED: "neutral"
};

function failureCode(error: unknown): Failure {
  if (error instanceof HttpProblem) {
    if (error.status === 401) return "expired";
    if (error.status === 403) return "forbidden";
    if (error.status === 404) return error.code === "iam.route.notfound" ? "routeUnavailable" : "notFound";
    if (error.status === 409) return "conflict";
    if (error.status === 400 || error.status === 422) return "invalid";
  }
  return "unavailable";
}

function readStatus(error: Failure | null): Exclude<AccountReadStatus, "loading" | "ready" | "empty"> {
  if (error === "forbidden" || error === "notFound" || error === "routeUnavailable" || error === "expired" || error === "unavailable") return error;
  return "unavailable";
}

function findingTypeKey(type: AccessFinding["type"]): "unusedPassword" | "unusedAccessKey" | "unusedRole" {
  if (type === "UNUSED_PASSWORD") return "unusedPassword";
  if (type === "UNUSED_ACCESS_KEY") return "unusedAccessKey";
  return "unusedRole";
}

function targetView(finding: AccessFinding): { view: AccountAccessView; id?: string } {
  if (finding.type === "UNUSED_PASSWORD") return { view: "users", id: finding.target.id };
  if (finding.type === "UNUSED_ROLE") return { view: "roles", id: finding.target.id };
  return { view: "keys" };
}

type LiveAccessAnalysisProps = {
  client: AccessAnalysisClient;
  authorizationPending?: boolean;
  onNavigate(view: AccountAccessView, id?: string): void;
};

function AccessFindingDirectoryTable({ findings, loading = false, onOpen }: {
  findings?: AccessFinding[];
  loading?: boolean;
  onOpen?(finding: AccessFinding): void;
}) {
  const t = useTranslations("IamWorkspace.accessAnalysis");
  return <>
    {loading ? <LoadingNotice label={t("live.loadingFindings")} /> : null}
    <Table compact={["main", "summary", "status", "detail"]} empty={!loading && !findings?.length && <EmptyState title={t("live.noFindingsTitle")} description={t("live.noFindingsHint")} />}
      aria-busy={loading} aria-label={t("live.findingsTitle")} mobileLayout="stack">
      <Table.Head labels={[t("unused.principal"), t("unused.findingType"), t("unused.status"), t("live.observedAt")]} />
      <tbody>{loading ? <Table.LoadingRows columns={["identity", "text", "status", "date"]} labels={[t("unused.principal"), t("unused.findingType"), t("unused.status"), t("live.observedAt")]} rows={6} /> : findings?.map((finding) => <Table.Row key={finding.id}>
        <td data-label={t("unused.principal")}><Table.PrimaryAction onClick={() => onOpen?.(finding)}>{finding.target.id}</Table.PrimaryAction><small>{finding.id}</small></td>
        <td data-label={t("unused.findingType")}>{t(`unused.types.${findingTypeKey(finding.type)}`)}</td>
        <td data-label={t("unused.status")}><Badge status={findingBadge[finding.status]}>{t(`unused.lifecycle.${finding.status}`)}</Badge></td>
        <td data-label={t("live.observedAt")}><WorkspaceTime value={finding.observedAt} /></td>
      </Table.Row>)}</tbody>
    </Table>
  </>;
}

function AccessFindingDirectoryLoadingCard() {
  const collection = useTranslations("Collection");
  const pagination = useCursorPagination({ index: 0, first() {} }).paginate([]);
  const t = useTranslations("IamWorkspace.accessAnalysis");
  return <Card variant="plain" className={styles.reportSection} aria-busy="true">
    <Card.Header description={t("live.findingsHint")} actions={<FormField id="live-access-finding-status" label={t("unused.status")}><Select id="live-access-finding-status" disabled value="ACTIVE" onValueChange={() => undefined} options={(['ALL', 'ACTIVE', 'ARCHIVED', 'RESOLVED'] as const).map((value) => ({ value, label: t(`live.filters.${value}`) }))} /></FormField>}><Typography.Title as="h2" level={3}>{t("live.findingsTitle")}</Typography.Title></Card.Header>
    <AccessFindingDirectoryTable loading />
    <Table.Footer note={t("live.cursorBoundary")}><TablePagination {...pagination.controls} disabled
      labels={{ summary: t("live.page", { page: 1 }), pageSize: collection("pageSize"), previous: t("live.previous"), next: t("live.next") }} /></Table.Footer>
  </Card>;
}

function validLookupId(id: string) {
  return /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id.trim());
}

function KnownAccessLookups({ canList, analyzer, finding }: {
  canList: boolean;
  analyzer?: { id: string; setId(value: string): void; pending: boolean; open(): void };
  finding?: { analyzerId: string; setAnalyzerId(value: string): void; id: string; setId(value: string): void; pending: boolean; open(): void };
}) {
  const t = useTranslations("IamWorkspace.accessAnalysis");
  const canOpenAnalyzer = analyzer && !analyzer.pending && validLookupId(analyzer.id);
  const canOpenFinding = finding && !finding.pending && validLookupId(finding.analyzerId) && validLookupId(finding.id);
  return <>
    {!canList && <Card variant="plain" className={styles.reportSection}>
      <Card.Header description={t("live.knownAnalyzerHint")}><Typography.Title as="h2" level={3}>{t("live.knownAnalyzerTitle")}</Typography.Title></Card.Header>
      <form className={styles.reportLookup} onSubmit={(event) => { event.preventDefault(); if (canOpenAnalyzer) analyzer.open(); }}>
        <FormField id="known-access-analyzer-id" label={t("live.knownAnalyzerLabel")}>
          <Input id="known-access-analyzer-id" autoComplete="off" maxLength={128} disabled={!analyzer} value={analyzer?.id ?? ""} onChange={(event) => analyzer?.setId(event.target.value)} />
        </FormField>
        <Button disabled={!canOpenAnalyzer} type="submit" variant="secondary">{t("live.openKnownAnalyzer")}</Button>
      </form>
    </Card>}
    <Card variant="plain" className={styles.reportSection}>
      <Card.Header description={t("live.knownFindingHint")}><Typography.Title as="h2" level={3}>{t("live.knownFindingTitle")}</Typography.Title></Card.Header>
      <form className={styles.reportLookup} data-paired onSubmit={(event) => { event.preventDefault(); if (canOpenFinding) finding.open(); }}>
        <FormField id="known-access-finding-analyzer-id" label={t("unused.analyzerId")} hint={t("live.knownFindingAnalyzerHint")}>
          <Input id="known-access-finding-analyzer-id" autoComplete="off" maxLength={128} disabled={!finding} value={finding?.analyzerId ?? ""} onChange={(event) => finding?.setAnalyzerId(event.target.value)} />
        </FormField>
        <FormField id="known-access-finding-id" label={t("unused.findingId")} hint={t("live.knownFindingIdHint")}>
          <Input id="known-access-finding-id" autoComplete="off" maxLength={128} disabled={!finding} value={finding?.id ?? ""} onChange={(event) => finding?.setId(event.target.value)} />
        </FormField>
        <Button disabled={!canOpenFinding} type="submit" variant="secondary">{t("live.openKnownFinding")}</Button>
      </form>
    </Card>
  </>;
}

export function AccessAnalysisClientLoading({ canList }: { canList: boolean }) {
  const t = useTranslations("IamWorkspace.accessAnalysis");
  return <div aria-busy="true" className={styles.reportSections}>
    <ContentPage.Heading title={t("title")} scrollKey="access-analysis-live:loading" />
    <HelpDisclosure label={t("findingsHelp")}>{t("live.connectedBoundary")}</HelpDisclosure>
    <KnownAccessLookups canList={canList} />
    <Tabs.Root value="unused">
      <Tabs.List variant="underline" aria-label={t("sections")} className={styles.accessAnalysisTabs}>
        <Tabs.Trigger disabled value="coverage">{t("live.tabs.coverage")}</Tabs.Trigger>
        <Tabs.Trigger disabled value="unused">{t("tabs.unused")}</Tabs.Trigger>
        <Tabs.Trigger disabled value="rule">{t("tabs.rule")}</Tabs.Trigger>
      </Tabs.List>
      <Tabs.Content className={styles.reportSections} value="unused"><AccessFindingDirectoryLoadingCard /></Tabs.Content>
    </Tabs.Root>
  </div>;
}

type LiveAccessAnalysisGenerationProps = LiveAccessAnalysisProps & {
  blockedIntent: AccessAnalysisMutationIntent | null;
  currentIntent: AccessAnalysisMutationIntent | null;
  onBegin(intent: AccessAnalysisMutationIntent): AccessAnalysisMutationIntent | null;
  onResolved(client: AccessAnalysisClient, requestId: string): void;
  onUnknown(client: AccessAnalysisClient, requestId: string): void;
};

export function LiveAccessAnalysis(props: LiveAccessAnalysisProps) {
  const [binding, setBinding] = useState(() => ({ client: props.client, generation: 0 }));
  const [intent, setIntent] = useState<AccessAnalysisMutationIntent | null>(null);
  let current = binding;
  if (binding.client !== props.client) {
    current = { client: props.client, generation: binding.client.continuityIdentity === props.client.continuityIdentity
      ? binding.generation : binding.generation + 1 };
    setBinding(current);
  }
  let retainedIntent = intent;
  if (intent && intent.client !== props.client && intent.client.continuityIdentity === props.client.continuityIdentity) {
    retainedIntent = { ...intent, client: props.client };
    setIntent(retainedIntent);
  }
  const currentIntent = retainedIntent?.client === props.client ? retainedIntent : null;
  const blockedIntent = retainedIntent && retainedIntent.client !== props.client ? retainedIntent : null;
  const begin = (candidate: AccessAnalysisMutationIntent) => {
    if (intent) {
      if (intent.client !== props.client) return null;
      const resumed = { ...intent, phase: "submitting" as const };
      setIntent(resumed);
      return resumed;
    }
    setIntent(candidate);
    return candidate;
  };
  const resolve = (source: AccessAnalysisClient, requestId: string) => setIntent((pending) =>
    pending?.client.continuityIdentity === source.continuityIdentity && pending.requestId === requestId ? null : pending);
  const markUnknown = (source: AccessAnalysisClient, requestId: string) => setIntent((pending) =>
    pending?.client.continuityIdentity === source.continuityIdentity && pending.requestId === requestId ? { ...pending, phase: "unknown" } : pending);
  return <LiveAccessAnalysisGeneration key={current.generation} {...props} blockedIntent={blockedIntent} currentIntent={currentIntent}
    onBegin={begin} onResolved={resolve} onUnknown={markUnknown} />;
}

const findingSlot = Symbol("access analysis findings");

function LiveAccessAnalysisGeneration({ authorizationPending = false, blockedIntent, client, currentIntent, onBegin, onNavigate, onResolved, onUnknown }: LiveAccessAnalysisGenerationProps) {
  const t = useTranslations("IamWorkspace.accessAnalysis");
  const mounted = useRef(true);
  const [section, setSection] = useState<"coverage" | "unused" | "rule">("unused");
  const [analyzers, setAnalyzers] = useState<AccessAnalyzer[] | null>(() => client.canList ? null : []);
  const [analyzerAccess, setAnalyzerAccess] = useState<AccessAnalyzerAccess | null>(null);
  const [analyzersLoading, setAnalyzersLoading] = useState(client.canList);
  const [knownAnalyzerId, setKnownAnalyzerId] = useState("");
  const [knownFindingAnalyzerId, setKnownFindingAnalyzerId] = useState("");
  const [knownFindingId, setKnownFindingId] = useState("");
  const history = useTableHistory<CursorPosition & { filter: AccessFindingStatusFilter; analyzer: string;
    cursors: Array<string | undefined>; index: number }>(findingSlot, client.canList, client.accountId);
  const [filter, setFilter] = useState<AccessFindingStatusFilter>(history.position?.filter ?? "ACTIVE");
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>(history.position?.cursors ?? [undefined]);
  const [pageIndex, setPageIndex] = useState(history.position?.index ?? 0);
  const [findings, setFindings] = useState<AccessFindingDirectory | null>(null);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [selectedReference, setSelectedReference] = useState<FindingSelection | null>(null);
  const [selected, setSelected] = useState<AccessFindingAccess | null>(null);
  const [selectedLoading, setSelectedLoading] = useState(false);
  const [selectedRevision, setSelectedRevision] = useState(0);
  const [detailError, setDetailError] = useState<Failure | null>(null);
  const [detailProblem, setDetailProblem] = useState<HttpProblem | null>(null);
  const [error, setError] = useState<Failure | null>(null);
  const [readProblem, setReadProblem] = useState<HttpProblem | null>(null);
  const [notice, setNotice] = useState<"created" | "updated" | "dispositionUpdated" | "archived" | "unarchived" | null>(null);
  const [busyClient, setBusyClient] = useState<AccessAnalysisClient | null>(null);
  const busy = busyClient === client;
  const setBusy = (value: boolean) => setBusyClient((current) => value ? client : current === client ? null : current);
  const [reloadRevision, setReloadRevision] = useState(0);
  const currentClient = useRef<AccessAnalysisClient | null>(client);
  const pageReads = useRef<AbortController | null>(null);
  const currentAnalyzerId = useRef<string | null>(null);
  const [analyzerAuthorityClient, setAnalyzerAuthorityClient] = useState<AccessAnalysisClient | null>(null);
  const [findingAuthorityClient, setFindingAuthorityClient] = useState<AccessAnalysisClient | null>(null);
  const analyzer = analyzerAccess?.analyzer ?? null;
  const selectedFinding = selected?.finding ?? null;
  const exactAuthorityPending = Boolean(
    (analyzerAccess && analyzerAuthorityClient !== client) ||
    (selected && findingAuthorityClient !== client)
  );
  const currentCursor = cursorStack[pageIndex];
  const analyzerCan = (action: IamAction) => Boolean(analyzerAccess &&
    findActionCapability(analyzerAccess.capabilities, action, "ACCESS_ANALYZER", analyzerAccess.analyzer.id)?.available);
  const canListFindings = analyzerCan("iam.access-finding.list");
  const canUpdateAnalyzer = analyzerCan("iam.access-analyzer.update");
  const canSetDisposition = analyzerCan("iam.access-analyzer.set-disposition");
  const presentedFindings = canListFindings ? findings : null;
  const presentedFindingsLoading = canListFindings && findingsLoading;
  const pageSizeLabel = useTranslations("Collection")("pageSize");
  function visit(index: number) {
    setFindingsLoading(true);
    setError(null);
    setPageIndex(index);
  }
  const pager = useCursorPagination({
    initial: history.position, index: pageIndex, first: () => visit(0), previous: () => visit(pageIndex - 1),
    next: presentedFindings?.nextAfter ? () => {
      setCursorStack((current) => [...current.slice(0, pageIndex + 1), presentedFindings.nextAfter ?? undefined]);
      visit(pageIndex + 1);
    } : undefined
  });
  const pagination = pager.paginate(presentedFindings?.items ?? []);
  useLayoutEffect(() => {
    if (error || !client.canList || (analyzer && !canListFindings)) history.forget();
    else if (analyzer && presentedFindings && !presentedFindingsLoading && !exactAuthorityPending) {
      history.remember({ analyzer: analyzer.id, filter, cursors: cursorStack, index: pageIndex, offsets: pager.offsets, pageSize: pager.pageSize });
    }
  }, [analyzer, canListFindings, client.canList, cursorStack, error, exactAuthorityPending, filter, history, pageIndex, pager.offsets,
    pager.pageSize, presentedFindings, presentedFindingsLoading]);

  const findingsReadFailure: Failure = canListFindings ? error ?? "unavailable" : "forbidden";

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  useLayoutEffect(() => {
    const reads = new AbortController();
    pageReads.current = reads;
    currentClient.current = client;
    return () => {
      reads.abort();
      currentClient.current = null;
      pageReads.current = null;
    };
  }, [client]);
  useLayoutEffect(() => {
    const known = knownAnalyzerId.trim();
    currentAnalyzerId.current = analyzerAccess?.analyzer.id ?? (/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(known) ? known : null);
  }, [analyzerAccess, knownAnalyzerId]);
  const ownsClient = () => mounted.current && currentClient.current === client;

  useEffect(() => {
    const request = new AbortController();
    const { signal } = request;
    const retainedAnalyzerId = currentAnalyzerId.current;
    void (async () => {
      let analyzerId = retainedAnalyzerId;
      if (client.canList) {
        const directory = await client.listAnalyzers(undefined, signal);
        if (signal.aborted) return;
        setReadProblem(null);
        setAnalyzers(directory.items);
        analyzerId ??= directory.items.find(item => item.id === history.position?.analyzer)?.id ?? directory.items[0]?.id ?? null;
        if (history.position && history.position.analyzer !== analyzerId) {
          setCursorStack([undefined]);
          setPageIndex(0);
          history.forget();
        }
      } else {
        setAnalyzers([]);
      }
      if (!analyzerId) { setAnalyzerAccess(null); setAnalyzerAuthorityClient(null); return; }
      const access = await client.readAnalyzer(analyzerId, signal);
      if (signal.aborted) return;
      setKnownAnalyzerId(access.analyzer.id);
      setAnalyzerAccess(access);
      setAnalyzerAuthorityClient(client);
      setFindingsLoading(findActionCapability(access.capabilities, "iam.access-finding.list", "ACCESS_ANALYZER", access.analyzer.id)?.available === true);
    })().catch((failure) => {
      if (signal.aborted) return;
      setAnalyzers(null);
      setReadProblem(failure instanceof HttpProblem ? failure : null);
      setError(failureCode(failure));
    }).finally(() => { if (!signal.aborted) setAnalyzersLoading(false); });
    return () => request.abort();
  }, [client, history, reloadRevision]);

  useEffect(() => {
    if (!analyzer || !canListFindings) return;
    const request = new AbortController();
    const { signal } = request;
    void client.listFindings(analyzer.id, filter, currentCursor, signal).then((directory) => {
      if (signal.aborted) return;
      setReadProblem(null);
      setFindings(directory);
    }).catch((failure) => {
      if (signal.aborted) return;
      setFindings(null);
      setReadProblem(failure instanceof HttpProblem ? failure : null);
      setError(failureCode(failure));
    }).finally(() => { if (!signal.aborted) setFindingsLoading(false); });
    return () => request.abort();
  }, [analyzer, canListFindings, client, currentCursor, filter, reloadRevision]);

  useEffect(() => {
    if (!selectedReference) return;
    const request = new AbortController();
    const { signal } = request;
    void client.readFinding(selectedReference.analyzerId, selectedReference.findingId, signal).then((finding) => {
      if (signal.aborted) return;
      setDetailProblem(null);
      setSelected(finding);
      setFindingAuthorityClient(client);
    }).catch((failure) => {
      if (signal.aborted) return;
      setSelected(null);
      setFindingAuthorityClient(null);
      setDetailProblem(failure instanceof HttpProblem ? failure : null);
      setDetailError(failureCode(failure));
    }).finally(() => { if (!signal.aborted) setSelectedLoading(false); });
    return () => request.abort();
  }, [client, selectedReference, selectedRevision]);

  const changeFilter = (value: string) => {
    setFindingsLoading(true);
    setError(null);
    setReadProblem(null);
    setFilter(value as AccessFindingStatusFilter);
    pager.reset(); setCursorStack([undefined]);
    setPageIndex(0);
    setSelectedReference(null);
    setSelected(null);
    setDetailError(null);
    setNotice(null);
  };

  const reload = () => {
    setAnalyzersLoading(true);
    setFindingsLoading(Boolean(analyzer));
    setError(null);
    setReadProblem(null);
    setReloadRevision((current) => current + 1);
  };

  const replaceFinding = (updated: AccessFinding, access?: AccessFindingAccess) => {
    setSelected((current) => current?.finding.id === updated.id ? access ?? { ...current, finding: updated } : current);
    if (access) setFindingAuthorityClient(client);
    setFindings((current) => current ? {
      ...current,
      items: filter === "ALL" || filter === updated.status
        ? current.items.map((item) => item.id === updated.id ? updated : item)
        : current.items.filter((item) => item.id !== updated.id)
    } : current);
  };

  const refreshAfterConflict = async (intent: AccessAnalysisMutationIntent) => {
    if (intent.operation === "create") {
      const directory = await client.listAnalyzers(undefined, pageReads.current?.signal);
      if (!ownsClient()) return;
      setAnalyzers(directory.items);
      setFindingsLoading(directory.items.length > 0);
      return;
    }
    if (intent.operation === "update" || intent.operation === "setDisposition") {
      const latest = await client.readAnalyzer(intent.analyzerId, pageReads.current?.signal);
      if (!ownsClient()) return;
      setAnalyzerAccess(latest);
      setAnalyzerAuthorityClient(client);
      setAnalyzers([latest.analyzer]);
      pager.reset(); setCursorStack([undefined]); setPageIndex(0); setFindings(null);
      setFindingsLoading(findActionCapability(latest.capabilities, "iam.access-finding.list", "ACCESS_ANALYZER", latest.analyzer.id)?.available === true);
      return;
    }
    setSelectedLoading(true);
    try {
      const latest = await client.readFinding(intent.analyzerId, intent.findingId, pageReads.current?.signal);
      if (ownsClient()) replaceFinding(latest.finding, latest);
    } finally {
      if (ownsClient()) setSelectedLoading(false);
    }
  };

  const executeMutation = async (intent: AccessAnalysisMutationIntent, retrying = false) => {
    const findingMutation = intent.operation === "archive" || intent.operation === "unarchive";
    setBusy(true); setNotice(null);
    if (findingMutation) { setDetailError(null); setDetailProblem(null); }
    else { setError(null); setReadProblem(null); }
    let result: AccessAnalyzer | AccessFinding;
    try {
      if (intent.operation === "create") {
        result = await client.createAnalyzer({ ...intent.command, requestId: intent.requestId });
      } else if (intent.operation === "update") {
        result = await client.updateAnalyzer(intent.analyzerId, { ...intent.command, requestId: intent.requestId });
      } else if (intent.operation === "setDisposition") {
        result = await client.setDisposition(intent.analyzerId, { ...intent.command, requestId: intent.requestId });
      } else {
        const command = { ...intent.command, requestId: intent.requestId };
        result = intent.operation === "archive"
          ? await client.archiveFinding(intent.analyzerId, intent.findingId, command)
          : await client.unarchiveFinding(intent.analyzerId, intent.findingId, command);
      }
    } catch (failure) {
      if (!ownsClient()) { onUnknown(client, intent.requestId); return; }
      const code = failureCode(failure);
      if (retrying || code === "unavailable") onUnknown(client, intent.requestId);
      else onResolved(client, intent.requestId);
      if (findingMutation) setDetailError(code); else setError(code);
      if (code === "expired") {
        setAnalyzers(null); setFindings(null); setSelectedReference(null); setSelected(null);
      } else if (code === "conflict") {
        try {
          await refreshAfterConflict(intent);
        } catch (readFailure) {
          if (ownsClient()) {
            const readCode = failureCode(readFailure);
            if (findingMutation) setDetailError(readCode); else setError(readCode);
          }
        }
      }
      if (ownsClient()) setBusy(false);
      return;
    }

    // A successful command and its authoritative follow-up read are separate
    // outcomes. Never turn an applied mutation into an outcome-unknown write
    // merely because the detail refresh failed.
    if (!ownsClient()) { onUnknown(client, intent.requestId); return; }
    onResolved(client, intent.requestId);
    if (intent.operation === "create") { setNotice("created"); setSection("rule"); }
    else if (intent.operation === "update") setNotice("updated");
    else if (intent.operation === "setDisposition") setNotice("dispositionUpdated");
    else setNotice((result as AccessFinding).status === "ARCHIVED" ? "archived" : "unarchived");

    try {
      if (intent.operation === "create" || intent.operation === "update" || intent.operation === "setDisposition") {
        const analyzerId = (result as AccessAnalyzer).id;
        setKnownAnalyzerId(analyzerId);
        const latest = await client.readAnalyzer(analyzerId, pageReads.current?.signal);
        if (!ownsClient()) return;
        setAnalyzerAccess(latest); setAnalyzerAuthorityClient(client); setAnalyzers([latest.analyzer]);
        setReadProblem(null); setError(null);
        if (intent.operation === "update") {
          pager.reset(); setCursorStack([undefined]); setPageIndex(0); setFindings(null);
        }
        setFindingsLoading(findActionCapability(latest.capabilities, "iam.access-finding.list", "ACCESS_ANALYZER", latest.analyzer.id)?.available === true);
      } else {
        const updated = result as AccessFinding;
        const latest = await client.readFinding(updated.analyzerId, updated.id, pageReads.current?.signal);
        if (!ownsClient()) return;
        setDetailProblem(null); setDetailError(null);
        replaceFinding(latest.finding, latest);
      }
    } catch (failure) {
      if (!ownsClient()) return;
      const code = failureCode(failure);
      const problem = failure instanceof HttpProblem ? failure : null;
      if (findingMutation) {
        setSelected(null); setDetailProblem(problem); setDetailError(code);
      } else {
        setAnalyzerAccess(null); setAnalyzers(null); setFindings(null); setFindingsLoading(false);
        setReadProblem(problem); setError(code);
      }
    } finally { if (ownsClient()) setBusy(false); }
  };

  const startMutation = async (mutation: AccessAnalysisMutation) => {
    if (authorizationPending || exactAuthorityPending || currentIntent || blockedIntent || busy) return;
    const prefix = mutation.operation === "create" ? "ui-access-analyzer-create-"
      : mutation.operation === "update" ? "ui-access-analyzer-update-"
        : mutation.operation === "setDisposition" ? "ui-access-analyzer-set-disposition-"
          : `ui-access-finding-${mutation.operation}-`;
    const candidate = { ...mutation, client, phase: "submitting" as const, requestId: requestToken(prefix) } as AccessAnalysisMutationIntent;
    const started = onBegin(candidate);
    if (started) await executeMutation(started);
  };

  const retryMutation = async () => {
    if (authorizationPending || exactAuthorityPending || !currentIntent || busy) return;
    const started = onBegin(currentIntent);
    if (started) await executeMutation(started, true);
  };

  const createAnalyzer = async () => startMutation({ operation: "create", command: { type: "UNUSED_ACCESS" } });

  const openKnownAnalyzer = async () => {
    const analyzerId = knownAnalyzerId.trim();
    if (!validLookupId(analyzerId)) return;
    setAnalyzersLoading(true); setError(null); setReadProblem(null); setFindings(null);
    try {
      const access = await client.readAnalyzer(analyzerId, pageReads.current?.signal);
      if (!ownsClient()) return;
      setAnalyzerAccess(access); setAnalyzerAuthorityClient(client); setAnalyzers([access.analyzer]);
      setFindingsLoading(findActionCapability(access.capabilities, "iam.access-finding.list", "ACCESS_ANALYZER", access.analyzer.id)?.available === true);
    } catch (failure) {
      if (!ownsClient()) return;
      setAnalyzerAccess(null); setAnalyzers(null); setFindingsLoading(false);
      setReadProblem(failure instanceof HttpProblem ? failure : null); setError(failureCode(failure));
    } finally { if (ownsClient()) setAnalyzersLoading(false); }
  };

  const openKnownFinding = () => {
    const analyzerId = knownFindingAnalyzerId.trim();
    const findingId = knownFindingId.trim();
    if (!validLookupId(analyzerId) || !validLookupId(findingId)) return;
    setSelectedReference({ analyzerId, findingId, targetId: findingId });
    setSelected(null); setFindingAuthorityClient(null); setSelectedLoading(true); setDetailError(null); setDetailProblem(null); setNotice(null);
  };

  const updateAnalyzer = async (next: { status: AccessAnalyzer["status"]; unusedAccessAgeDays: number }) => {
    if (!analyzer || !canUpdateAnalyzer) return;
    await startMutation({ operation: "update", analyzerId: analyzer.id, command: { ...next, resourceVersion: analyzer.resourceVersion } });
  };

  const setDisposition = async (disposition: AccessDispositionRule) => {
    if (!analyzer || !canSetDisposition) return;
    await startMutation({ operation: "setDisposition", analyzerId: analyzer.id, command: { disposition, resourceVersion: analyzer.resourceVersion } });
  };

  const transitionFinding = async (finding: AccessFinding) => {
    if (finding.status === "RESOLVED") return;
    const action = finding.status === "ACTIVE" ? "iam.access-finding.archive" : "iam.access-finding.unarchive";
    if (!selected || findActionCapability(selected.capabilities, action, "ACCESS_FINDING", finding.id)?.available !== true) return;
    await startMutation({
      operation: finding.status === "ACTIVE" ? "archive" : "unarchive",
      analyzerId: finding.analyzerId,
      findingId: finding.id,
      command: { resourceVersion: finding.resourceVersion }
    });
  };

  const retryingOriginal = Boolean(currentIntent && !busy);
  const writeBlocked = Boolean(authorizationPending || exactAuthorityPending || busy || currentIntent || blockedIntent);
  const findingTransitionAction = selectedFinding?.status === "ACTIVE" ? "iam.access-finding.archive" : "iam.access-finding.unarchive";
  const canTransitionFinding = Boolean(selected && selectedFinding && selectedFinding.status !== "RESOLVED" &&
    findActionCapability(selected.capabilities, findingTransitionAction, "ACCESS_FINDING", selectedFinding.id)?.available);
  const mutationBoundary = retryingOriginal && currentIntent
    ? <Alert status="warning"><div className={styles.confirmation}><strong>{t("live.uncertainMutation", { id: currentIntent.requestId })}</strong><Button variant="secondary" onClick={() => void retryMutation()}>{t("live.retryOriginalMutation")}</Button></div></Alert>
    : blockedIntent
      ? <Alert status="warning">{t("live.foreignMutation", { id: blockedIntent.requestId })}</Alert>
      : null;

  if (selectedReference) return <WorkspaceDetail variant="plain" title={t("live.findingTitle", { id: selectedFinding?.target.id ?? selectedReference.targetId })} information={{ title: t("findingInformation"), content: <Card.Facts>
          <div><dt>{t("unused.findingId")}</dt><dd><Table.Identifier value={selectedReference.findingId} /></dd></div>
          <div><dt>{t("unused.analyzerId")}</dt><dd><Table.Identifier value={selectedReference.analyzerId} /></dd></div>
          {selectedFinding && <>
            <div><dt>{t("live.targetVersion")}</dt><dd>{selectedFinding.targetResourceVersion}</dd></div>
            <div><dt>{t("rule.resourceVersion")}</dt><dd>{selectedFinding.resourceVersion}</dd></div>
          </>}
      </Card.Facts>, footer: <HelpDisclosure label={t("reviewStateHelp")}>{t("live.findingBoundary")}</HelpDisclosure> }} onBack={() => {
    setSelectedReference(null); setSelected(null); setFindingAuthorityClient(null); setDetailError(null); setNotice(null);
  }}>
    {mutationBoundary}
    {!selectedLoading && !selected && detailError ? <AccountReadBoundary status={readStatus(detailError)} loading={null}
      failure={{ title: t("live.loadFailedTitle"), description: t(`live.errors.${detailError}`) }} problem={detailProblem}
      onRetry={() => { setSelectedLoading(true); setDetailError(null); setDetailProblem(null); setSelectedRevision((current) => current + 1); }} /> : null}
    {selectedFinding && detailError ? <Alert status="danger"><div className={styles.confirmation}><strong>{t(`live.errors.${detailError}`)}</strong>{!currentIntent && detailError === "unavailable" ? <Button variant="secondary" onClick={() => {
      setSelected(null); setSelectedLoading(true); setDetailError(null); setSelectedRevision((current) => current + 1);
    }}>{t("live.retry")}</Button> : null}</div></Alert> : null}
    {notice ? <Alert status="success">{t(`live.notices.${notice}`)}</Alert> : null}

    {selectedLoading ? <Card variant="plain" className={styles.reportSection}><Card.Loading label={t("live.loadingFindingDetail")} rows={5} /></Card> : null}
    {!selectedLoading && selectedFinding ? <Card variant="plain" className={styles.reportSection}>
      <Card.Header description={selectedFinding.id} actions={<Badge status={findingBadge[selectedFinding.status]}>{t(`unused.lifecycle.${selectedFinding.status}`)}</Badge>}><Typography.Title as="h2" level={3}>{selectedFinding.target.id}</Typography.Title></Card.Header>
      <Card.Body className={styles.detail}>
        <Card.Facts layout="columns">
          <div><dt>{t("unused.findingType")}</dt><dd>{t(`unused.types.${findingTypeKey(selectedFinding.type)}`)}</dd></div>
          <div><dt>{t("unused.status")}</dt><dd>{t(`unused.lifecycle.${selectedFinding.status}`)}</dd></div>
          <div><dt>{t("live.windowStartedAt")}</dt><dd><WorkspaceTime value={selectedFinding.windowStartedAt} /></dd></div>
          <div><dt>{t("live.observedAt")}</dt><dd><WorkspaceTime value={selectedFinding.observedAt} /></dd></div>
          <div><dt>{t("live.lastActivityAt")}</dt><dd>{selectedFinding.lastActivityAt ? <WorkspaceTime value={selectedFinding.lastActivityAt} /> : t("live.noActivity")}</dd></div>
          {selectedFinding.resolvedAt ? <div><dt>{t("live.resolvedAt")}</dt><dd><WorkspaceTime value={selectedFinding.resolvedAt} /></dd></div> : null}
          {selectedFinding.resolutionReason ? <div><dt>{t("live.resolutionReason")}</dt><dd>{t(`live.resolutionReasons.${selectedFinding.resolutionReason}`)}</dd></div> : null}
        </Card.Facts>
        <AccessFindingRecoveryBoundary evidence={selectedFinding} source="live" />
        <Alert status="warning">{selectedFinding.resolutionReason === "AUTOMATIC_DISPOSITION" ? t("live.automaticDispositionEvidence") : t("unused.noAutomaticAction")}</Alert>
      </Card.Body>
      <Card.Footer><div className={styles.actions}>
        {canTransitionFinding ? <Button disabled={writeBlocked} onClick={() => void transitionFinding(selectedFinding)}>{t(selectedFinding.status === "ACTIVE" ? "live.archive" : "live.unarchive")}</Button> : null}
        <Button variant="secondary" onClick={() => { const target = targetView(selectedFinding); onNavigate(target.view, target.id); }}>{t("unused.reviewTarget")}</Button>
      </div></Card.Footer>
    </Card> : null}
  </WorkspaceDetail>;

  return <div className={styles.reportSections}>
    <ContentPage.Heading title={t("title")} scrollKey={`access-analysis-live:${client.accountId}`} />
    <HelpDisclosure label={t("findingsHelp")}>{t("live.connectedBoundary")}</HelpDisclosure>
    <KnownAccessLookups canList={client.canList} analyzer={{
      id: knownAnalyzerId, setId: setKnownAnalyzerId, pending: analyzersLoading, open: openKnownAnalyzer
    }} finding={{
      analyzerId: knownFindingAnalyzerId, setAnalyzerId: setKnownFindingAnalyzerId, id: knownFindingId,
      setId: setKnownFindingId, pending: authorizationPending || selectedLoading, open: openKnownFinding
    }} />
    {mutationBoundary}
    {error && analyzers !== null && presentedFindings !== null ? <Alert status="danger"><strong>{t(`live.errors.${error}`)}</strong></Alert> : null}
    {notice ? <Alert status="success">{t(`live.notices.${notice}`)}</Alert> : null}
    <Tabs.Root value={section} onValueChange={(value) => setSection(value as typeof section)}>
      <Tabs.List variant="underline" aria-label={t("sections")} className={styles.accessAnalysisTabs}>
        <Tabs.Trigger value="coverage">{t("live.tabs.coverage")}</Tabs.Trigger>
        <Tabs.Trigger value="unused">{t("tabs.unused")}</Tabs.Trigger>
        <Tabs.Trigger value="rule">{t("tabs.rule")}</Tabs.Trigger>
      </Tabs.List>
      <AccountReadBoundary
        status={analyzersLoading ? "loading" : analyzers === null ? readStatus(error) : !analyzer ? "empty" : "ready"}
        loading={<Tabs.Content value={section}>{section === "unused" ? <AccessFindingDirectoryLoadingCard /> : <Card variant="plain" className={styles.reportSection}><TableSkeleton header label={t("live.loading")} rows={4} /></Card>}</Tabs.Content>}
        empty={{ title: t(client.canList ? "live.noAnalyzerTitle" : "live.listDeniedTitle"), description: t(client.canList ? "live.noAnalyzerHint" : "live.listDeniedHint"), action: client.canCreate ? <Button disabled={writeBlocked} onClick={() => void createAnalyzer()}>{t("live.createAnalyzer")}</Button> : undefined }}
        failure={{ title: t("live.loadFailedTitle"), description: t(`live.errors.${error ?? "unavailable"}`) }}
        onRetry={knownAnalyzerId.trim() ? () => void openKnownAnalyzer() : client.canList ? reload : undefined} problem={readProblem}>
      {analyzer ? <>
        <Tabs.Content className={styles.reportSections} value="coverage">
          <AccountReadBoundary status={presentedFindingsLoading ? "loading" : presentedFindings ? "ready" : readStatus(findingsReadFailure)}
            loading={<Card variant="plain" className={styles.reportSection}><TableSkeleton header label={t("live.loadingCoverage")} rows={6} /></Card>}
            failure={{ title: t("live.loadFailedTitle"), description: t(`live.errors.${findingsReadFailure}`) }} onRetry={reload} problem={readProblem}>
          {presentedFindings ? <Card variant="plain" className={styles.reportSection}>
            <Card.Header description={t("live.coverageHint")} actions={<Badge status="info"><WorkspaceTime value={presentedFindings.observedAt} /></Badge>}><Typography.Title as="h2" level={3}>{t("external.coverageTitle")}</Typography.Title></Card.Header>
            <Card.Body className={styles.securityReportBody}><dl className={styles.coverageRows} aria-label={t("external.coverageTitle")}>{presentedFindings.coverage.map((entry) => <div key={entry.source}><dt>{t(`external.coverage.${entry.source}.title`)}</dt><dd><Badge status={coverageBadge[entry.state]}>{t(`external.coverageStates.${entry.state}`)}</Badge><div><span>{entry.reason ? t(`external.coverageReasons.${entry.reason}`) : t("live.coverageComplete")}</span>{entry.reason && <code>{entry.reason}</code>}</div>{entry.observedFrom && entry.observedThrough ? <small><WorkspaceTime value={entry.observedFrom} /> – <WorkspaceTime value={entry.observedThrough} /></small> : null}</dd></div>)}</dl></Card.Body>
          </Card> : null}
          </AccountReadBoundary>
          {presentedFindings ? <AccessRecoveryGapBoundary coverage={presentedFindings.coverage} /> : null}
        </Tabs.Content>
        <Tabs.Content className={styles.reportSections} value="unused">
          <Card variant="plain" className={styles.reportSection}>
            <Card.Header description={t("live.findingsHint")} actions={<FormField id="live-access-finding-status" label={t("unused.status")}><Select id="live-access-finding-status" disabled={presentedFindingsLoading} value={filter} onValueChange={changeFilter} options={(['ALL', 'ACTIVE', 'ARCHIVED', 'RESOLVED'] as const).map((value) => ({ value, label: t(`live.filters.${value}`) }))} /></FormField>}><Typography.Title as="h2" level={3}>{t("live.findingsTitle")}</Typography.Title></Card.Header>
            <AccountReadBoundary status={presentedFindingsLoading ? "loading" : presentedFindings ? "ready" : readStatus(findingsReadFailure)}
              loading={<AccessFindingDirectoryTable loading />}
              failure={{ title: t("live.loadFailedTitle"), description: t(`live.errors.${findingsReadFailure}`) }} onRetry={reload} problem={readProblem}>
            {presentedFindings ? <AccessFindingDirectoryTable findings={pagination.rows} onOpen={(finding) => {
              setSelectedReference({ analyzerId: finding.analyzerId, findingId: finding.id, targetId: finding.target.id });
              setSelected(null); setSelectedLoading(true); setDetailError(null); setNotice(null);
            }} /> : null}
            </AccountReadBoundary>
            <Table.Footer note={t("live.cursorBoundary")}><TablePagination {...pagination.controls} disabled={presentedFindingsLoading || !presentedFindings}
              labels={{ summary: t("live.page", { page: pagination.page }), pageSize: pageSizeLabel, previous: t("live.previous"), next: t("live.next") }} /></Table.Footer>
          </Card>
        </Tabs.Content>
        <Tabs.Content className={styles.reportSections} value="rule">
          <LiveAnalyzerRule analyzer={analyzer} busy={writeBlocked || !canUpdateAnalyzer} onSave={updateAnalyzer} />
          <LiveDispositionRule analyzer={analyzer} busy={writeBlocked || !canSetDisposition} onSave={setDisposition} />
        </Tabs.Content>
      </> : null}
      </AccountReadBoundary>
    </Tabs.Root>
  </div>;
}

function LiveAnalyzerRule({ analyzer, busy, onSave }: {
  analyzer: AccessAnalyzer;
  busy: boolean;
  onSave(value: { status: AccessAnalyzer["status"]; unusedAccessAgeDays: number }): Promise<void>;
}) {
  const t = useTranslations("IamWorkspace.accessAnalysis");
  const id = useId();
  const [days, setDays] = useState(String(analyzer.unusedAccessAgeDays));
  const [status, setStatus] = useState(analyzer.status);
  const value = Number(days);
  const invalid = !/^\d+$/.test(days) || !Number.isInteger(value) || value < 1 || value > 365;
  const unchanged = value === analyzer.unusedAccessAgeDays && status === analyzer.status;
  return <Card variant="plain" className={styles.reportSection}>
    <Card.Header description={t("live.ruleHint")} actions={<Badge status={analyzer.status === "ACTIVE" ? "success" : "neutral"}>{t(`rule.statuses.${analyzer.status}`)}</Badge>}><Typography.Title as="h2" level={3}>{t("rule.title")}</Typography.Title></Card.Header>
    <Card.Body className={styles.detail}>
      <Card.Facts layout="columns">
        <div><dt>{t("rule.account")}</dt><dd><code>{analyzer.accountId}</code></dd></div>
        <div><dt>{t("rule.analyzerId")}</dt><dd><code>{analyzer.id}</code></dd></div>
        <div><dt>{t("rule.resourceVersion")}</dt><dd>{analyzer.resourceVersion}</dd></div>
      </Card.Facts>
      <FormField id={`${id}-days`} label={t("rule.window")} hint={t("rule.windowHint")} error={invalid ? t("rule.windowInvalid") : undefined}><Input id={`${id}-days`} disabled={busy} type="number" min={1} max={365} step={1} value={days} onChange={(event) => setDays(event.target.value)} /></FormField>
      <RadioGroup disabled={busy} label={t("rule.status")} value={status} onValueChange={(next) => setStatus(next as AccessAnalyzer["status"])} options={(['ACTIVE', 'DISABLED'] as const).map((next) => ({ value: next, label: t(`rule.statuses.${next}`) }))} />
      <Alert status="warning">{t("live.noAutomaticRemediation")}</Alert>
    </Card.Body>
    <Card.Footer><Button disabled={busy || invalid || unchanged} onClick={() => void onSave({ status, unusedAccessAgeDays: value })}>{t("live.saveRule")}</Button></Card.Footer>
  </Card>;
}

function LiveDispositionRule({ analyzer, busy, onSave }: {
  analyzer: AccessAnalyzer;
  busy: boolean;
  onSave(value: AccessDispositionRule): Promise<void>;
}) {
  const t = useTranslations("IamWorkspace.accessAnalysis.disposition");
  const id = useId();
  const [step, setStep] = useState<"summary" | "edit" | "review">("summary");
  const [mode, setMode] = useState<AccessDispositionRule["mode"]>(analyzer.disposition.mode);
  const [delayValue, setDelayValue] = useState(String(analyzer.disposition.findingDelayDays || 7));
  const delayDays = Number(delayValue);
  const automatic = mode === "DISABLE_UNUSED_ACCESS_KEYS";
  const invalidDelay = automatic && (!/^\d+$/.test(delayValue) || !Number.isInteger(delayDays) || delayDays < 1 || delayDays > 30);
  const nextDisposition: AccessDispositionRule = automatic
    ? { mode: "DISABLE_UNUSED_ACCESS_KEYS", findingDelayDays: delayDays }
    : { mode: "REVIEW_ONLY", findingDelayDays: 0 };
  const unchanged = nextDisposition.mode === analyzer.disposition.mode &&
    nextDisposition.findingDelayDays === analyzer.disposition.findingDelayDays;
  const save = async () => {
    if (invalidDelay || unchanged) return;
    await onSave(nextDisposition);
  };

  if (step === "edit") return <Card variant="plain" className={styles.reportSection}>
    <Card.Header description={t("configurationHint")} actions={<Badge status="info">{t("live")}</Badge>}><Typography.Title as="h2" level={3}>{t("editTitle")}</Typography.Title></Card.Header>
    <Card.Body className={styles.detail}>
      <Alert status="info">{t("liveWorkflowBoundary")}</Alert>
      <RadioGroup disabled={busy} label={t("mode")} value={mode} onValueChange={(value) => setMode(value as AccessDispositionRule["mode"])} options={(["REVIEW_ONLY", "DISABLE_UNUSED_ACCESS_KEYS"] as const).map((value) => ({ value, label: t(`modes.${value}`) }))} />
      {automatic ? <FormField id={`${id}-live-delay`} label={t("delay")} hint={t("delayHint")} error={invalidDelay ? t("delayInvalid") : undefined}><Input id={`${id}-live-delay`} disabled={busy} required type="number" min={1} max={30} step={1} invalid={invalidDelay} aria-describedby={`${id}-live-delay-hint${invalidDelay ? ` ${id}-live-delay-error` : ""}`} value={delayValue} onChange={(event) => setDelayValue(event.target.value)} /></FormField> : <Alert status="info">{t("reviewOnlyMeaning")}</Alert>}
      <Alert status="warning">{t("scopeBoundary")}</Alert>
      <Alert status="info">{t("permissionBoundary")}</Alert>
    </Card.Body>
    <Card.Footer><div className={styles.actions}><Button disabled={busy || invalidDelay || unchanged} onClick={() => setStep("review")}>{t("review")}</Button><Button variant="secondary" disabled={busy} onClick={() => setStep("summary")}>{t("cancel")}</Button></div></Card.Footer>
  </Card>;

  if (step === "review") return <Card variant="plain" className={styles.reportSection}>
    <Card.Header description={t("reviewHint")} actions={<Badge status="warning">{t("liveWriteReview")}</Badge>}><Typography.Title as="h2" level={3}>{t("reviewTitle")}</Typography.Title></Card.Header>
    <Card.Body className={styles.detail}>
      <Card.Facts layout="columns">
        <div><dt>{t("account")}</dt><dd><code>{analyzer.accountId}</code></dd></div>
        <div><dt>{t("analyzerId")}</dt><dd><code>{analyzer.id}</code></dd></div>
        <div><dt>{t("nextResourceVersion")}</dt><dd>{analyzer.resourceVersion + 1}</dd></div>
        <div><dt>{t("mode")}</dt><dd className={styles.dispositionFact}><code>{nextDisposition.mode}</code><small>{t(`modes.${nextDisposition.mode}`)}</small></dd></div>
        <div><dt>{t("eligibleFinding")}</dt><dd><code>UNUSED_ACCESS_KEY</code></dd></div>
        <div><dt>{t("effect")}</dt><dd className={styles.dispositionFact}>{automatic ? <><code>DISABLE_ACCESS_KEY</code><small>{t("disableMeaning")}</small></> : t("noWriteEffect")}</dd></div>
        <div><dt>{t("delay")}</dt><dd>{automatic ? t("days", { count: delayDays }) : t("notApplicable")}</dd></div>
        <div><dt>{t("permission")}</dt><dd><code>iam.access-analyzer.set-disposition</code></dd></div>
      </Card.Facts>
      <Alert status="warning">{t("reviewBoundary")}</Alert>
      <Alert status="info">{t("safeguardsBoundary")}</Alert>
    </Card.Body>
    <Card.Footer><div className={styles.actions}><Button disabled={busy} onClick={() => void save()}>{t("applyLive")}</Button><Button variant="secondary" disabled={busy} onClick={() => setStep("edit")}>{t("backToEdit")}</Button></div></Card.Footer>
  </Card>;

  return <Card variant="plain" className={styles.reportSection}>
    <Card.Header description={t("liveHint")} actions={<Badge status={analyzer.disposition.mode === "REVIEW_ONLY" ? "neutral" : "warning"}>{t(`modes.${analyzer.disposition.mode}`)}</Badge>}><Typography.Title as="h2" level={3}>{t("title")}</Typography.Title></Card.Header>
    <Card.Body className={styles.detail}>
      <Card.Facts layout="columns">
        <div><dt>{t("mode")}</dt><dd><code>{analyzer.disposition.mode}</code></dd></div>
        <div><dt>{t("eligibleFinding")}</dt><dd><code>UNUSED_ACCESS_KEY</code></dd></div>
        <div><dt>{t("effect")}</dt><dd>{analyzer.disposition.mode === "DISABLE_UNUSED_ACCESS_KEYS" ? <code>DISABLE_ACCESS_KEY</code> : t("noWriteEffect")}</dd></div>
        <div><dt>{t("delay")}</dt><dd>{analyzer.disposition.mode === "DISABLE_UNUSED_ACCESS_KEYS" ? t("days", { count: analyzer.disposition.findingDelayDays }) : t("notApplicable")}</dd></div>
        <div><dt>{t("permission")}</dt><dd><code>iam.access-analyzer.set-disposition</code></dd></div>
      </Card.Facts>
      <Alert status="warning">{t("summaryBoundary")}</Alert>
    </Card.Body>
    <Card.Footer><Button variant="secondary" disabled={busy} onClick={() => setStep("edit")}>{t("editLive")}</Button></Card.Footer>
  </Card>;
}

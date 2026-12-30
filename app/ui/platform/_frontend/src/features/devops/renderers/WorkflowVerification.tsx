import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ChevronLeft, Network, RefreshCw } from "lucide-react";
import { Alert, Badge, Button, Dialog, Spinner, Table } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { canVerify, verificationClient, type Verification, type VerificationLookup, type VerificationOrigin } from "../repositories/workflowVerification";
import { useProjectRead } from "./useProjectRead";
import styles from "./WorkflowVerification.module.css";

const Timing = lazy(() => import("./ChangeTiming").then(m => ({ default: m.TimingSummary })));
type Props = VerificationOrigin & { readOnly: boolean; onExpired(): void };
type Client = ReturnType<typeof verificationClient>;
type Failure = "denied" | "missing" | "changed" | "unavailable" | "unknown";

export function WorkflowVerification(props: Props) {
  const [open, show] = useState(false);
  const t = useTranslations("Requirements.verification");
  return <>
    <Button size="small" variant="secondary" data-action="workflow-verification" aria-haspopup="dialog"
      onClick={() => show(true)}>{t("title")}</Button>
    {open && <VerificationDialog {...props} close={() => show(false)} />}
  </>;
}

function VerificationDialog({ routes, credential, tenant, project, item, ordinal, row, original,
  readOnly, onExpired, close }: Props & { close(): void }) {
  const t = useTranslations("Requirements.verification");
  const labels = useTranslations("Requirements");
  const pipeline = useTranslations("PipelineConsole");
  const client = useMemo(() => verificationClient({ routes, credential, tenant, project, item, row, ordinal, original }),
    [routes, credential, tenant, project, item, row, ordinal, original]);
  const [lookup, query] = useState<VerificationLookup>({});
  const [confirming, confirm] = useState(false);
  const [busy, pending] = useState(false);
  const [problem, fail] = useState<Failure>();
  const [timing, inspect] = useState(false);
  const request = useRef<AbortController>(undefined);
  const key = useRef<{ intent: string; token: string }>(undefined);
  const summary = useRef<HTMLDivElement>(null);
  const start = useRef<HTMLButtonElement>(null);
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    if (confirming) summary.current?.focus();
    else start.current?.focus();
  }, [confirming]);

  const read = useCallback((signal: AbortSignal) => client.read(lookup, signal), [client, lookup]);
  const result = useProjectRead(read, onExpired);
  const error = problem ?? result?.error;
  const view = !error ? result?.data : undefined;
  const child = view?.child;
  const exact = lookup.entry !== undefined;
  const mayStart = !!view && !readOnly && !exact && canVerify(view);
  function load(next: VerificationLookup) {
    if (request.current) return;
    fail(undefined);
    inspect(false);
    confirm(false);
    query(next);
  }

  async function submit() {
    if (!view || !mayStart || !confirming || request.current) return;
    const intent = JSON.stringify([view.instanceId, view.nodeId, view.entry, view.basisDigest]);
    if (key.current?.intent !== intent) key.current = { intent, token: requestToken("console-") };
    const controller = new AbortController();
    request.current = controller;
    pending(true);
    const deadline = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      pending(false);
      confirm(false);
      fail("unknown");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(deadline), { once: true });
    try {
      const next = await client.start(view, key.current.token, controller.signal);
      if (controller.signal.aborted) return;
      key.current = undefined;
      query(next);
    } catch (err) {
      if (controller.signal.aborted) return;
      const code = err instanceof HttpProblem ? err.status : 0;
      if (code === 401) onExpired();
      fail(code === 401 || code === 403 || code === 404 ? "denied" : code === 409 ? "changed" : "unknown");
    } finally {
      clearTimeout(deadline);
      if (!controller.signal.aborted) {
        request.current = undefined;
        pending(false);
        confirm(false);
        inspect(false);
      }
    }
  }

  const entry = view?.entry ?? 0;
  const refresh = () => load(view && exact ? { ...lookup, operationId: view.operationId, child } : { ...lookup });
  return <Dialog open title={t(confirming ? "confirmTitle" : "title")} closeLabel={t("close")}
    size={timing && child && !confirming ? "wide" : "default"}
    busy={busy} onClose={close} loading={!result ? t("loading") : undefined}
    headerActions={!confirming && <Button variant="ghost" iconOnly title={labels("refresh")} aria-label={labels("refresh")}
      data-action="refresh-verification" aria-disabled={!result} onClick={() => result && refresh()}>
      {result ? <RefreshCw aria-hidden /> : <Spinner />}
    </Button>}
    footer={confirming ? <>
      <Button variant="secondary" data-action="cancel-verification" disabled={busy} onClick={() => confirm(false)}>{labels("cancel")}</Button>
      <Button data-action="confirm-verification" disabled={busy || !mayStart} onClick={() => void submit()}>{t("confirm")}</Button>
    </> : exact ? <Button data-action="latest-verification" variant="secondary" onClick={() => load({})}>{t("latest")}</Button> :
      mayStart && <Button ref={start} data-action="start-verification" onClick={() => { inspect(false); confirm(true); }}>
        {t(child ? "again" : "start")}
      </Button>}>
    <div className={styles.panel} data-workflow-verification={error ?? (view ? "ready" : "loading")} data-entry={view?.entry}>
      {error ? <Alert status="warning">{t(error === "missing" ? "denied" : error)}</Alert> : view && <>
        <div className={styles.heading} ref={summary} tabIndex={-1}>
          <strong>{view.pipelineId} · MR #{view.changeNumber}</strong>
          {child && !confirming && <Badge status={child.checkState === "SUCCEEDED" ? "success" :
            child.checkState === "FAILED" ? "danger" : child.completedAt ? "warning" : "info"}>
            {child.checkState === "REPORTING" ? t("returning") : pipeline(child.checkState)}
          </Badge>}
        </div>
        <div>{item.title} · v{item.version} · {t("item", { index: ordinal })}</div>
        {!confirming && child && <div className={styles.row} data-child-run={child.runId}>
          {entry > 1 && <Button variant="ghost" iconOnly size="small" data-action="previous-verification"
            title={t("previous")} aria-label={t("previous")} onClick={() => load({ entry: entry - 1,
              instanceId: view.instanceId, revisionId: view.revisionId, priorRunId: child.runId })}><ChevronLeft aria-hidden /></Button>}
          <strong>{t(exact ? "entry" : "current", { number: entry })}</strong>
          <Table.Identifier value={child.runId} />
          <time dateTime={child.startedAt} title={child.startedAt}>{child.startedAt.slice(0, 19).replace("T", " ")} UTC</time>
          <Button variant="ghost" size="small" data-action="verification-timing" aria-expanded={timing}
            onClick={() => inspect(!timing)}><Network aria-hidden />{t(timing ? "hide" : "timing")}</Button>
        </div>}
        {!confirming && !child && <strong>{t("empty")}</strong>}
        <p>{t("boundary")}</p>
        {confirming ? <><Alert status="info">{t("consent", { number: entry + 1 })}</Alert>
          <Identity view={view} confirming /></> :
          <details className={styles.identity}><summary>{t("details")}</summary><Identity view={view} /></details>}
        {!confirming && !exact && !readOnly && !mayStart &&
          <p>{t(child && !child.completedAt ? "pending" : "ineligible")}</p>}
        {timing && child && <ChildTiming client={client} view={view} routes={routes} credential={credential}
          onExpired={onExpired} invalidate={fail} />}
      </>}
    </div>
  </Dialog>;
}

function Identity({ view, confirming }: { view: Verification; confirming?: boolean }) {
  const t = useTranslations("Requirements.verification");
  return <dl className={styles.facts}>
    <dt>{t("project")}</dt><dd>{view.projectId} / {view.requirementId} · v{view.requirementVersion}</dd>
    <dt>{t("source")}</dt><dd><Table.Identifier value={view.runId} /></dd>
    <dt>{t("binding")}</dt><dd>{view.repositoryBindingId}</dd>
    <dt>{t("head")}</dt><dd><Table.Identifier value={view.headCommit} /></dd>
    <dt>{t("base")}</dt><dd><Table.Identifier value={view.baseCommit} /></dd>
    <dt>{t("revision")}</dt><dd><Table.Identifier value={view.revisionId} /></dd>
    <dt>{t("revisionDigest")}</dt><dd><Table.Identifier value={view.revisionDigest} /></dd>
    <dt>{t("input")}</dt><dd><Table.Identifier value={view.inputDigest} /></dd>
    <dt>{t("node")}</dt><dd>{view.definitionId} · v{view.definitionVersion} / {view.nodeId}</dd>
    <dt>{t("instance")}</dt><dd><Table.Identifier value={view.instanceId} /></dd>
    <dt>{t("basis")}</dt><dd><Table.Identifier value={view.basisDigest} /></dd>
    {!confirming && view.operationId && <><dt>{t("operation")}</dt><dd><Table.Identifier value={view.operationId} /></dd></>}
  </dl>;
}

function ChildTiming({ client, view, routes, credential, onExpired, invalidate }: {
  client: Client; view: Verification; invalidate(reason: Failure): void;
} & Pick<Props, "routes" | "credential" | "onExpired">) {
  const t = useTranslations("ChangeTiming");
  const read = useCallback((signal: AbortSignal) => client.timing(view, signal), [client, view]);
  const result = useProjectRead(read, onExpired, ({ error }) => { if (error) invalidate(error); });
  const fallback = <p role="status">{t("loading")}</p>;
  return <div data-change-timing={result?.data ? "ready" : "loading"}>
    {result?.data ? <Suspense fallback={fallback}>
      <Timing timing={result.data} embedded reportTo={view.reportTo} routes={routes} credential={credential} onExpired={onExpired} />
    </Suspense> : fallback}
  </div>;
}

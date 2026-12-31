import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshButton, Alert, Button, Dialog, FormField, Input, UserReference } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { validText } from "../domain/requirement";
import {
  maySeal, sameBaseline, type DutyChannel, type ReleaseIntegration, type SourceBaseline, type requirementsClient
} from "../repositories/requirements";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Props = {
  client: ReturnType<typeof requirementsClient>; release: string; report?: ReleaseIntegration; subjectId?: string;
  onClose(changed: boolean): void; onExpired(): void; onDenied(): void;
};

export function ReleaseBaseline({ client, release, report, subjectId, onClose, onExpired, onDenied }: Props) {
  const t = useTranslations("Requirements.baseline");
  const r = useTranslations("Requirements");
  const d = useTranslations("Requirements.duty");
  const [channel, switchChannel] = useState<DutyChannel>("NORMAL");
  const [previous, history] = useState<{ version: number; digest: string }>();
  const [revision, refresh] = useState(0);
  const [confirm, ask] = useState(false);
  const [busy, pending] = useState(false);
  const [saved, acknowledge] = useState<SourceBaseline>();
  const [problem, fail] = useState<"unknown" | "changed">();
  const attempted = useRef(false);
  const request = useRef<AbortController>(undefined);
  useEffect(() => () => request.current?.abort(), []);
  const read = useMemo(() => async (signal: AbortSignal) => {
    const view = await client.baseline(release, channel, previous?.version ?? saved?.version, signal);
    if ((previous && previous.digest !== view.digest) || (saved && !sameBaseline(saved, view))) throw new Error();
    const duty = !previous && !saved && subjectId && report && view.report?.digest !== report.digest ?
      await client.duty(release, channel, undefined, signal) : undefined;
    return { view, duty };
  }, [client, release, channel, previous, saved, subjectId, report]);
  const result = useProjectRead(problem ? undefined : read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const { view, duty } = result?.data ?? {};
  const available = !!(view && duty && report && subjectId && maySeal(report, view, duty, subjectId));
  function load(lane: DutyChannel, prior?: typeof previous) {
    if (busy || confirm || problem) return;
    switchChannel(lane);
    history(prior);
    acknowledge(undefined);
    refresh(revision + 1);
  }
  async function submit(reason: string) {
    if (!available || !view || !duty || !report || !subjectId || !confirm || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    attempted.current = true;
    pending(true);
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      pending(false);
      ask(false);
      fail("unknown");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      const receipt = await client.seal(report, view, duty, subjectId, reason, requestToken("console-"), controller.signal);
      if (!controller.signal.aborted) acknowledge(receipt);
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403 || status === 404) {
        onDenied();
        if (status === 401) onExpired();
      } else fail(status === 409 ? "changed" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) {
        request.current = undefined;
        pending(false);
        ask(false);
      }
    }
  }
  const close = () => onClose(attempted.current);
  return <Dialog open busy={busy} title={t("title")} closeLabel={t("close")} onClose={close}
    headerActions={!problem && !previous && !saved && <RefreshButton label={r("refresh")} data-action="refresh-baseline"
      disabled={busy} refreshing={!result} onClick={() => load(channel)} />}
    footer={<>
      {problem ? <Button variant="secondary" data-action="back-integration" onClick={close}>{t("again")}</Button> :
        (previous || saved) && <Button variant="secondary" data-action="refresh-baseline" disabled={busy || !result}
          onClick={() => load(channel)}>{r("latest")}</Button>}
      {available && <Button data-action="seal-baseline" onClick={() => ask(true)}>{t("seal")}</Button>}
    </>}>
    <section className={styles.integration} data-baseline-channel={channel} data-baseline-version={view?.version}
      data-baseline-state={problem ?? result?.error ?? (!view ? "loading" : saved ? "saved" : previous ? "history" : "current")}>
      <div className={styles.header}>
        <strong>{release}</strong>
        <div className={styles.switcher} role="group" aria-label={d("channel")}>
          {(["NORMAL", "HOTFIX"] as const).map(lane =>
            <Button key={lane} data-baseline-select={lane} variant="ghost" size="small" aria-pressed={channel === lane}
              disabled={!!problem || busy} onClick={() => { if (lane !== channel) load(lane); }}>{d(lane)}</Button>)}
        </div>
      </div>
      {problem ? <Alert status="warning">{t(problem)}</Alert> :
        !result ? <div role="status" className={styles.summary}>{t("loading")}</div> :
          !view ? <Alert status="warning">{saved ? t("readBack") : r(result.error!)}</Alert> : <>
            {saved && <Alert status="success">{t("recorded")}</Alert>}
            {view.report ? <Snapshot record={view} previous={previous !== undefined} openPrevious={() =>
              load(channel, { version: view.version - 1, digest: view.previousDigest! })} /> :
              <div className={styles.summary}>{t("empty")}</div>}
            {!previous && !saved && <div className={styles.summary}>
              {report && view.report?.digest === report.digest ? t("same") :
                available ? t("boundary") : report ? t("keeper") : t("guide")}
            </div>}
          </>}
    </section>
    {confirm && available && report && view && <SealPrompt report={report} channel={channel} next={view.version + 1}
      busy={busy} close={() => ask(false)} submit={submit} />}
  </Dialog>;
}

function Snapshot({ record, previous, openPrevious }: { record: SourceBaseline; previous: boolean; openPrevious(): void }) {
  const t = useTranslations("Requirements.baseline");
  const r = useTranslations("Requirements");
  const at = record.report.observedAt;
  return <section className={styles.admission}>
    <div className={styles.header}>
      <strong>{previous ? t("history") : t("revision")} {record.version}</strong>
      {record.previousDigest && <Button size="small" variant="ghost" data-action="previous-baseline"
        onClick={openPrevious}>{r("previous")}</Button>}
    </div>
    <div className={styles.summary}>
      <UserReference label={t("actor")} userId={record.actor} />
      <time dateTime={at} title={at}>{at.slice(0, 19).replace("T", " ")} UTC</time>
      <span>{t("duty")} {record.dutyVersion}</span>
    </div>
    <div>{record.reason}</div>
    <Sources report={record.report} connections={record.sourceConnectionIds} />
    <details className={styles.receipt}>
      <summary>{t("proof")}</summary>
      {t("digest")}<code>{record.digest}</code>
      {record.previousDigest && <>{t("previous")}<code>{record.previousDigest}</code></>}
      {record.report.members.map(m => <div key={m.id}>{m.title} · {m.id} · {r("revision")} {m.version}</div>)}
    </details>
  </section>;
}

function Sources({ report, connections }: { report: ReleaseIntegration; connections?: string[] }) {
  const t = useTranslations("Requirements.baseline");
  return <>
    {report.items.map((item, i) => <details className={styles.receipt} key={item.runId} data-baseline-run={item.runId}>
      <summary>{item.pipelineId} · {item.repositoryBindingId} · #{item.changeNumber} · {item.mergeCommit?.slice(0, 10)}</summary>
      {connections && <>{t("connection")}<code>{connections[i]}</code></>}
      {t("commit")}<code>{item.mergeCommit}</code>
      {t("archive")}<code>{report.reconciliation?.items[i]?.archiveDigest}</code>
      {t("run")}<code>{item.runId}</code>
    </details>)}
    <details className={styles.receipt}>
      <summary>{t("evidence")}</summary>
      {t("review")}<code>{report.digest}</code>
      {report.reconciliation?.prior && <>{t("joint")}<code>{report.reconciliation.prior.receiptDigest}</code></>}
    </details>
  </>;
}

function SealPrompt({ report, channel, next, busy, close, submit }: {
  report: ReleaseIntegration; channel: DutyChannel; next: number; busy: boolean; close(): void; submit(reason: string): void;
}) {
  const t = useTranslations("Requirements.baseline");
  const r = useTranslations("Requirements");
  const [reason, edit] = useState("");
  const valid = validText("reason", reason);
  return <Dialog open title={t("confirm")} closeLabel={r("cancel")} busy={busy} onClose={close}
    footer={<><Button variant="secondary" disabled={busy} onClick={close}>{r("cancel")}</Button>
      <Button data-confirm="seal-baseline" disabled={busy || !valid} onClick={() => submit(reason)}>{t("seal")}</Button></>}>
    <div className={styles.picker}>
      <strong>{report.release} · {channel === "NORMAL" ? r("duty.NORMAL") : r("duty.HOTFIX")} · {t("revision")} {next}</strong>
      <p>{t("boundary")}</p>
      <Sources report={report} />
      <FormField label={r("reason")} id="baseline-reason" hint={r("reasonHint")}
        error={!!reason && !valid && r("reasonHint")}>
        <Input name="baseline-reason" id="baseline-reason" autoComplete="off" required value={reason} disabled={busy}
          onChange={e => edit(e.currentTarget.value)} />
      </FormField>
    </div>
  </Dialog>;
}

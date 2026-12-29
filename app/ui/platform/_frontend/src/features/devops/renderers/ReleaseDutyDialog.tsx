import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { RefreshCw } from "lucide-react";
import { Alert, Badge, Button, DelayedSpinner, Dialog, FormField, Input, UserReference } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { planTime, validText } from "../domain/requirement";
import {
  dutyOptions, sameDuty, type DutyAction, type DutyChannel, type DutyDecision, type DutyView, type requirementsClient
} from "../repositories/requirements";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRequirements.module.css";

type Props = {
  release: string; client: ReturnType<typeof requirementsClient>; subjectId?: string; salesClosed: boolean;
  onExpired(): void; onDenied(): void; onClose(): void;
};

function Stamp({ value }: { value: string }) {
  return <time dateTime={value}>{value.slice(0, 19).replace("T", " ")} UTC</time>;
}

export function ReleaseDutyDialog({ release, client, subjectId, salesClosed, onExpired, onDenied, onClose }: Props) {
  const t = useTranslations("Requirements.duty");
  const r = useTranslations("Requirements");
  const [channel, switchChannel] = useState<DutyChannel>("NORMAL");
  const [version, history] = useState<number>();
  const [revision, refresh] = useState(0);
  const [action, choose] = useState<DutyAction>();
  const [problem, fail] = useState<"changed" | "unknown">();
  const [saved, acknowledge] = useState<DutyDecision>();
  const [busy, pending] = useState(false);
  const request = useRef<AbortController>(undefined);
  const key = useRef<{ intent: string; token: string }>(undefined);
  useEffect(() => () => request.current?.abort(), []);
  const read = useMemo(() => (signal: AbortSignal) => client.duty(release, channel, version, signal),
    [client, release, channel, version]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const mismatch = !!saved && !!result?.data && !sameDuty(saved, result.data.decision);
  const view = !problem && !mismatch ? result?.data : undefined;
  const actions = view && subjectId && !version ? dutyOptions(view, subjectId, salesClosed) : [];
  function load(lane: DutyChannel, rev?: number) {
    if (busy || action) return;
    switchChannel(lane);
    history(rev);
    acknowledge(undefined);
    fail(undefined);
    refresh(revision + 1);
  }
  async function submit(reason: string, until?: string) {
    if (!view || !subjectId || !action || request.current || !actions.includes(action)) return;
    const intent = JSON.stringify([release, channel, view.version, view.basisDigest, action, reason, until]);
    if (key.current?.intent !== intent) key.current = { intent, token: requestToken("console-") };
    const controller = new AbortController();
    request.current = controller;
    pending(true);
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      pending(false);
      choose(undefined);
      fail("unknown");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      const receipt = await client.decideDuty(view, subjectId, action, reason, until, key.current.token, controller.signal);
      if (controller.signal.aborted) return;
      key.current = undefined;
      acknowledge(receipt);
      refresh(revision + 1);
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 401 || code === 403 || code === 404) {
        onDenied();
        if (code === 401) onExpired();
      } else fail(code === 409 ? "changed" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!controller.signal.aborted) {
        request.current = undefined;
        pending(false);
        choose(undefined);
      }
    }
  }
  return <Dialog open busy={busy} title={t("title")} closeLabel={t("close")} onClose={onClose}
    footer={<div className={styles.integrationTools}>
      <span>{t("boundary")}</span>
      <Button data-action="refresh-duty" variant="secondary" disabled={busy || !!action || !result}
        title={version ? t("current") : r("refresh")} aria-label={version ? t("current") : r("refresh")}
        onClick={() => load(channel)}>
        {result ? <RefreshCw aria-hidden /> : <DelayedSpinner fallback={<RefreshCw aria-hidden />} />}
        <span className={version ? undefined : styles.refreshLabel}>{version ? t("current") : r("refresh")}</span>
      </Button>
    </div>}>
    <div className={styles.integration} aria-busy={!result} data-release-duty={view?.coverage ?? problem ??
      (mismatch ? "changed" : result?.error ?? "loading")} data-duty-version={view?.version} data-duty-channel={channel}>
      <div className={styles.header}>
        <strong>{release}</strong>
        <div className={styles.switcher} role="group" aria-label={t("channel")}>
          {(["NORMAL", "HOTFIX"] as const).map(lane =>
            <Button variant="ghost" size="small" key={lane} data-duty-channel-action={lane}
              disabled={busy || !!action} aria-pressed={lane === channel}
              onClick={() => { if (lane !== channel) load(lane); }}>{t(lane)}</Button>)}
        </div>
      </div>
      {!result ? <div role="status" className={styles.summary}>{t("loading")}</div> :
        view ? <>
          <div className={styles.summary}>
            <span>{version ? r("history") : r("integration.asOf")}</span><Stamp value={view.observedAt} />
          </div>
          {saved && <Alert status="success">{t("recorded")}</Alert>}
          <Roster view={view} />
          {view.decision && <section className={styles.admission} data-duty-history={!!version}>
            <div className={styles.row}>
              <strong>{t("revision")} {view.version}</strong>
              {view.version > 1 && <Button data-action="previous-duty" size="small" variant="ghost" disabled={busy}
                onClick={() => load(channel, view.version - 1)}>{r("previous")}</Button>}
            </div>
            <div className={styles.summary}>
              <Person id={view.decision.actor} label={r("actor")} view={view} />
              <strong>{t(`event.${view.decision.action}`)}</strong>
              <Stamp value={view.decision.recordedAt} />
              <span className={styles.memo}>{view.decision.reason}</span>
            </div>
          </section>}
          {actions.length > 0 && <section className={styles.admission}>
            <div className={styles.row}>
              {actions.map((value, i) => <Button data-duty-action={value} key={value} disabled={busy}
                variant={i === 0 && !["WITHDRAW", "CANCEL", "END"].includes(value) ? "primary" : "secondary"}
                onClick={() => choose(value)}>{t(`action.${value}`)}</Button>)}
            </div>
            {action && <DutyPrompt view={view} action={action} busy={busy} close={() => choose(undefined)}
              confirm={(reason, until) => void submit(reason, until)} />}
          </section>}
          {view.coverage === "CURRENT" ? <section>
            <strong>{t("scope", { count: view.members.length })}</strong>
            {view.members.map(m => <div key={m.id} className={styles.member} data-duty-requirement={m.id}>
              <span>{m.title}</span><div className={styles.summary}>{m.id} · v{m.version} · {r(m.state)}</div>
            </div>)}
          </section> : <Alert status="warning">{t(view.coverage)}</Alert>}
        </> : <Alert status="warning">{problem === "unknown" ? r("unknown") :
          mismatch || problem === "changed" || result.error === "changed" ? t("changed") :
            saved ? t("readBack") : r(result.error!)}</Alert>}
    </div>
  </Dialog>;
}

function Person({ id, label, view }: { id: string; label: string; view: DutyView }) {
  return <UserReference label={label} userId={id} username={view.actors?.find(p => p.id === id)?.username} />;
}

function Roster({ view }: { view: DutyView }) {
  const t = useTranslations("Requirements.duty");
  return <section data-duty-active={view.activeStatus} data-duty-pending={view.pendingStatus}>
    {(["active", "pending"] as const).map(position => {
      const term = view.decision?.[position];
      const state = position === "active" ? view.activeStatus : view.pendingStatus;
      return <div key={position} className={styles.member}>
        <div className={styles.row}>
          <strong>{t(position)}</strong>
          {term && <Person id={term.user} label={t(position)} view={view} />}
          <Badge status={state === "ACTIVE" ? "success" : state === "CHANGED" ? "warning" : "neutral"}>{t(state)}</Badge>
        </div>
        {term && <div className={styles.summary}>
          {term.assignedBy && <div className={styles.summary}><span>{t("dispatcher")}</span><Person id={term.assignedBy} label={t("dispatcher")} view={view} /></div>}
          <span>{t("until")} <Stamp value={term.expiresAt} /></span>
        </div>}
      </div>;
    })}
    {(view.activeStatus === "CHANGED" || view.pendingStatus === "CHANGED") &&
      <Alert status="warning">{t(view.pendingStatus === "CHANGED" ? "reviewAgain" : "verifyScope")}</Alert>}
  </section>;
}

function DutyPrompt({ view, action, busy, close, confirm }: {
  view: DutyView; action: DutyAction; busy: boolean; close(): void; confirm(reason: string, until?: string): void;
}) {
  const t = useTranslations("Requirements.duty");
  const r = useTranslations("Requirements");
  const [reason, edit] = useState("");
  const [time, setTime] = useState("");
  const until = planTime(time);
  const valid = action !== "REQUEST" || (!!until && until.length === 20 && Date.parse(until) > Date.parse(view.observedAt));
  const term = action === "END" ? view.decision?.active : action === "REQUEST" ? undefined : view.decision?.pending;
  return <Dialog open title={t(`action.${action}`)} closeLabel={r("cancel")} busy={busy} onClose={close}
    footer={<><Button variant="secondary" disabled={busy} onClick={close}>{r("cancel")}</Button>
      <Button data-duty-confirm={action} disabled={busy || !valid || !validText("reason", reason)}
        variant={["END", "CANCEL", "WITHDRAW"].includes(action) ? "danger" : "primary"}
        onClick={() => confirm(reason, until)}>{t(`action.${action}`)}</Button></>}>
    <div className={styles.picker}>
      <strong>{view.release} · {t(view.channel)} · {t("revision")} {view.version}</strong>
      {term && <div className={styles.row}><Person id={term.user} label={t(action === "END" ? "active" : "pending")} view={view} />
        <Stamp value={term.expiresAt} /></div>}
      <p>{t(`confirm.${action}`)}</p>
      {action === "REQUEST" && <FormField label={t("deadline")} id="duty-until" hint={t("future")}>
        <Input id="duty-until" name="duty-until" type="datetime-local" step={1} value={time} required
          disabled={busy} invalid={!!time && !valid} onChange={e => setTime(e.currentTarget.value)} />
      </FormField>}
      <FormField label={r("reason")} id="duty-reason" hint={r("reasonHint")}>
        <Input id="duty-reason" name="duty-reason" autoComplete="off" required disabled={busy} value={reason}
          invalid={!!reason && !validText("reason", reason)} onChange={e => edit(e.currentTarget.value)} />
      </FormField>
    </div>
  </Dialog>;
}

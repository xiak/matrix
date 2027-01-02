"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowUpRight, ArrowRightLeft, Eye, Link2, UserRound } from "lucide-react";
import { Alert, Badge, Brand, Button, Dialog, FormField, Input, Spinner } from "@ui/xiak";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { validText } from "../domain/requirement";
import { jiraKey, type JiraAccount, type JiraCommand, type JiraIssue, type JiraView } from "../repositories/jira";
import type { requirementsClient } from "../repositories/requirements";
import consent from "./ProjectRepositories.module.css";
import styles from "./ProjectRequirements.module.css";

type Props = {
  client: ReturnType<typeof requirementsClient>; subject?: string; salesClosed?: boolean; close(): void; expired(): void;
  apply?(issue: JiraIssue): void;
};

export function JiraAccess(props: Props & { embedded?: boolean; manageTeam?: boolean }) {
  const t = useTranslations("Requirements.jira");
  const [selectedTeam, setTeam] = useState(false);
  const team = !!props.manageTeam && !props.apply && selectedTeam;
  const content = <div className={styles.picker}>
      {props.manageTeam && !props.apply && <div className={styles.row} role="group" aria-label={t("identity")}>
        {[false, true].map(value => <Button key={String(value)} aria-pressed={team === value}
          data-action={value ? "jira-team" : "jira-personal"} variant={team === value ? "primary" : "secondary"}
          onClick={() => setTeam(value)}>{t(value ? "team" : "personal")}</Button>)}
      </div>}
      <Connection key={String(team)} {...props} team={team} />
    </div>;
  return props.embedded ? content : <Dialog open title={t(props.apply ? "import" : "title")} closeLabel={t("close")} onClose={props.close}>
    {content}
  </Dialog>;
}

type Action = "DISCONNECT" | "RESUME" | "PAUSE" | "ENABLE";
function Connection({ team, client, expired, subject, apply, salesClosed }: Props & { team: boolean }) {
  const t = useTranslations("Requirements.jira");
  const [account, setAccount] = useState<JiraAccount>();
  const [issue, setIssue] = useState<JiraView>();
  const [key, edit] = useState("");
  const [confirm, ask] = useState<Action>();
  const [error, setError] = useState<"denied" | "changed" | "unknown" | "cancelled">();
  const [busy, setBusy] = useState(true);
  const active = useRef<AbortController | null>(null);
  const run = useCallback(async (command: JiraCommand, prior?: JiraAccount) => {
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    const timer = setTimeout(() => {
      if (active.current !== request) return;
      request.abort(); setAccount(undefined); setBusy(false); setError("unknown");
    }, 45000);
    request.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    ask(undefined); setBusy(true); setError(undefined); setIssue(undefined);
    if (command.action !== "ISSUE") setAccount(undefined);
    try {
      const result = await client.jira(command, request.signal);
      if (request.signal.aborted) return;
      if (prior && ((result.account && result.account.connection !== prior.connection) ||
          (result.issue && (result.issue.revision.connection !== prior.connection || result.issue.revision.projectId !== prior.projectId)))) {
        setAccount(undefined); setError("changed");
      } else if (result.issue) setIssue(result);
      else setAccount(result.account);
    } catch (e) {
      if (request.signal.aborted) return;
      setAccount(undefined);
      const status = e instanceof HttpProblem ? e.status : 0;
      if (status === 401) expired();
      setError([401, 403, 404].includes(status) ? "denied" : status === 409 ? "changed" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!request.signal.aborted) setBusy(false);
    }
  }, [client, expired]);
  useEffect(() => {
    // Start once for the mounted identity, even when StrictMode remounts effects.
    let mounted = true;
    queueMicrotask(() => { if (mounted) void run({ team, action: "STATUS" }); });
    return () => { mounted = false; active.current?.abort(); };
  }, [run, team]);
  useEffect(() => {
    if (account?.status !== "PENDING" || !account.state) return;
    const state = account.state;
    const channel = new BroadcastChannel("matrix.jira." + state);
    const stop = () => { channel.close(); clearTimeout(timer); };
    const cancel = () => { stop(); setAccount(undefined); setError("cancelled"); };
    const timer = setTimeout(cancel, 300000);
    channel.onmessage = ({ data }) => {
      if (data?.state !== state) return;
      if (typeof data.code !== "string" || !/^[A-Za-z0-9._~+/=-]{6,2048}$/.test(data.code)) return cancel();
      stop();
      void run({ action: "EXCHANGE", team, state, code: data.code, expectedVersion: account.version }, account);
    };
    return stop;
  }, [account, run, team]);

  const reload = () => void run({ action: "STATUS", team });
  if (error) return <div className={styles.picker}>
    <Alert status="warning">{t(error)}</Alert>
    <Button variant="secondary" onClick={reload}>{t("refresh")}</Button>
  </div>;
  if (!account) return <Spinner />;
  const linked = account.status === "CONNECTED";
  const action = (value: Action) => <Button data-action={"jira-" + value} variant="secondary" disabled={busy}
    onClick={() => { setIssue(undefined); ask(value); }}>{t(value)}</Button>;
  const chosen = account.onlyIssue || key;
  const readable = jiraKey(chosen) && chosen.startsWith(account.projectKey + "-");
  const ticket = issue?.issue;
  const importing = apply && linked;
  const fits = ticket && validText("title", ticket.summary) && (!ticket.description || validText("design", ticket.description));
  return <section className={styles.picker} data-jira-account={account.status}>
    <div className={styles.row}>
      <div className={consent.services}><Brand variant="symbol" decorative /> Matrix <Link2 aria-hidden size={16} /> Jira</div>
      <Badge status={linked ? "success" : "neutral"}>{t(account.status)}</Badge>
    </div>
    <div className={consent.consentAccounts}>
      <div className={consent.account}>
        <span className={consent.accountAvatar} aria-hidden>{Array.from(subject || "")[0]?.toUpperCase() || <UserRound size={18} />}</span>
        <div><small>{t("actor")}</small><strong><bdi>{subject ?? t("personal")}</bdi></strong></div>
      </div>
      <div className={consent.account}>
        <span className={consent.accountAvatar} aria-hidden>{Array.from(account.display || "")[0]?.toUpperCase() || <UserRound size={18} />}</span>
        <div><small>{account.baseUrl}</small><strong><bdi>{account.display ?? t("pending")}</bdi></strong></div>
      </div>
    </div>
    <div className={styles.row}><strong>{t("scope")}</strong><Badge status="info">{account.projectKey}</Badge>
      <span>{account.projectId}</span>{account.onlyIssue && <strong>{account.onlyIssue}</strong>}</div>
    {!importing && <>
      <ul className={consent.permissions}>
        <li><Eye size={16} aria-hidden />{t("read")}</li>
        {account.allowsTransition && <li><ArrowRightLeft size={16} aria-hidden />{t("write")}</li>}
      </ul>
      <p>{t(team ? "teamNote" : "personalNote")}</p>
      {account.status === "PENDING" ? <>
        <p>{t("waiting")}</p>
        <div className={styles.row}>
          <Button asChild><a href={account.authorizeUrl} data-action="visit-jira" target="_blank" rel="noreferrer noopener">
            {t("visit")}<ArrowUpRight aria-hidden /></a></Button>
          <Button variant="secondary" onClick={reload}>{t("cancel")}</Button>
        </div>
      </> : confirm ? <>
        <Alert status="warning">{t(confirm === "DISCONNECT" ? team ? "removeTeam" : "removePersonal" : "confirmTeam")}</Alert>
        <div className={styles.row}>
          <Button variant="secondary" onClick={() => ask(undefined)}>{t("cancel")}</Button>
          <Button data-confirm={"jira-" + confirm} onClick={() => void run({ action: confirm, team, expectedVersion: account.version }, account)}>{t(confirm)}</Button>
        </div>
      </> : <div className={styles.row}>
        {!salesClosed && account.status === "UNLINKED" && (account.managed ? action("ENABLE") : <Button data-action="jira-authorize"
          disabled={busy || typeof BroadcastChannel === "undefined"} onClick={() => void run({ action: "AUTHORIZE", team, expectedVersion: account.version }, account)}>
          {t("link")}</Button>)}
        {team && linked && action("PAUSE")}
        {!salesClosed && account.status === "PAUSED" && action("RESUME")}
        {account.status !== "UNLINKED" && action("DISCONNECT")}
        <Button variant="secondary" disabled={busy} onClick={reload}>{t("refresh")}</Button>
      </div>}
    </>}
    {!salesClosed && linked && !confirm && <>
      <FormField id="jira-key" label={t("issueKey")}>
        <Input id="jira-key" name="jira-key" value={account.onlyIssue || key} readOnly={!!account.onlyIssue} autoComplete="off" placeholder={account.projectKey + "-123"}
          disabled={busy} onChange={e => { setIssue(undefined); edit(e.target.value.toUpperCase()); }} />
      </FormField>
      <div className={styles.row}><Button data-action="jira-preview" variant="secondary" loading={busy}
        disabled={!readable} onClick={() => void run({ action: "ISSUE", team, issueKey: chosen }, account)}>{t("preview")}</Button></div>
      {ticket && <div className={styles.picker} data-jira-preview={ticket.revision.key}>
        <div className={styles.row}><Badge status="info">{ticket.revision.status}</Badge>
          <strong>{ticket.revision.key} · {ticket.summary}</strong></div>
        <p>{ticket.description || t("empty")}</p>
        <small>{ticket.revision.updatedAt}</small>
        {issue.transitions?.map(move => <div key={move.id}>{move.name} → {move.target}{move.requiresInput && " · " + t("manual")}</div>)}
        {apply && (fits ? <><p>{t("replace")}</p><Button data-action="use-jira" onClick={() => apply(ticket)}>{t("use")}</Button></> :
          <Alert status="warning">{t("long")}</Alert>)}
      </div>}
    </>}
  </section>;
}

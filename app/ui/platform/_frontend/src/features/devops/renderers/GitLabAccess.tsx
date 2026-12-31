import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ComponentProps } from "react";
import { useTranslations } from "next-intl";
import { ArrowUpRight, Clock3, Eye, GitBranch, Link2, LockKeyhole, UserRound } from "lucide-react";
import { Alert, Badge, Brand, Button, FormField, Input, NativeSelect, Wizard } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { validGitLabRef, type ConnectionReceipt, type GitLabAccount, type GitLabAction,
  type GitLabAccess, type repositoryBindingsClient } from "../repositories/repositoryBindings";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRepositories.module.css";

type Props = {
  client: ReturnType<typeof repositoryBindingsClient>;
  source: string;
  project: string;
  progress: ComponentProps<typeof Wizard.Page>["progress"];
  matrixLogin?: string;
  onExpired(): void;
  onDenied(): void;
  onBack(): void;
};

export function GitLabPolicy({ policy, oauth, team, locked, onPolicy, onApp }: {
  policy: GitLabAccess; oauth: string; team: string; locked?: boolean;
  onPolicy(value: GitLabAccess): void; onApp(value: string): void;
}) {
  const t = useTranslations("ProjectRepositories");
  return <>
    <FormField label={t("accessPolicy")} hint={t(policy === "PERSONAL" ? "personalHint" : policy === "PAUSED" ? "pausedHint" : "teamHint")}>
      <NativeSelect name="gitlab-policy" value={policy} onChange={e => onPolicy(e.currentTarget.value as GitLabAccess)}>
        <option value="TEAM">{t("TEAM")}</option>
        <option value="PERSONAL">{t("PERSONAL")}</option>
        <option value="PAUSED">{t("PAUSED")}</option>
      </NativeSelect>
    </FormField>
    {policy === "PERSONAL" && <FormField label={t("appRef")} replaceHintOnError hint={t(locked ? "appLocked" : "appRefHint")}
      error={oauth && (!validGitLabRef(oauth) || team === oauth) ? t("invalidApp") : undefined}>
      <Input name="gitlab-app" autoComplete="off" value={oauth} required maxLength={128} readOnly={locked}
        onChange={e => onApp(e.currentTarget.value)} />
    </FormField>}
  </>;
}

export function GitLabAccessPage(props: Props) {
  const { client, source, onExpired, onDenied, onBack } = props;
  const t = useTranslations("ProjectRepositories");
  const [revision, refresh] = useState(0);
  const read = useCallback((signal: AbortSignal) => client.gitLabConnection(source, signal), [client, source]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied" || error === "missing") onDenied();
  }, 0, revision);
  if (result?.data) return <AccessSettings {...props} initial={result.data} reload={() => refresh(v => v + 1)} />;
  return <Wizard.Page fullWidthSteps scrollKey="manage-gitlab" progress={props.progress} title={t("accessTitle")} back={{ label: t("returnSource"), onClick: onBack }}
    actions={<Button variant="secondary" onClick={onBack}>{t("previous")}</Button>}>
    {!result ? <span role="status">{t("loadingSources")}</span> : <div className={styles.picker}>
      <Alert status="warning"><span role="alert">{t("accessUnavailable")}</span></Alert>
      <Button className={styles.mode} variant="secondary" onClick={() => refresh(v => v + 1)}>{t("retry")}</Button>
    </div>}
  </Wizard.Page>;
}

type Command = GitLabAction | { action: "SAVE" } | { action: "RECHECK" };
type Notice = "accessChanged" | "accessUnknown" | "recheckSent" | "linkStopped" | "disconnected" | "unconfirmed";
type Pending = Extract<GitLabAccount, { status: "AUTHORIZE" }>;

function AccountAvatar({ login }: { login?: string }) {
  const initial = Array.from(login?.trim() ?? "")[0]?.toUpperCase();
  return <span aria-hidden="true" className={styles.accountAvatar}>{initial || <UserRound size={20} />}</span>;
}

export function AuthorizationLink({ pending, origin, project, source, matrixLogin, repositoryPath, finish }: {
  repositoryPath?: string;
  pending: Pending; origin: string; finish(code?: string): void;
} & Pick<Props, "project" | "source" | "matrixLogin">) {
  const t = useTranslations("ProjectRepositories");
  const handler = useRef(finish);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  useLayoutEffect(() => { handler.current = finish; });
  useEffect(() => {
    const channel = new BroadcastChannel("matrix.gitlab." + pending.state);
    const timeout = setTimeout(() => handler.current(), 300000);
    channel.onmessage = ({ data }) => {
      if (data?.state !== pending.state) return;
      clearTimeout(timeout);
      channel.close();
      handler.current(typeof data.code === "string" && /^[\w-]{20,256}$/.test(data.code) ? data.code : undefined);
    };
    return () => { channel.close(); clearTimeout(timeout); };
  }, [pending]);
  const target = new URL("/oauth/authorize", origin);
  target.search = new URLSearchParams({ client_id: pending.clientId, redirect_uri: pending.redirectUri,
    response_type: "code", scope: "read_api", state: pending.state, code_challenge: pending.challenge,
    code_challenge_method: "S256" }).toString();
  return <section className={styles.consent} aria-label={t("consentTitle")} data-gitlab-access={source}
    data-gitlab-account="AUTHORIZE" onKeyDown={event => { if (event.key === "Escape") finish(); }}>
    <header>
      <div className={styles.services} aria-hidden="true">
        <Brand variant="symbol" decorative /> Matrix <Link2 size={16} /> <GitBranch size={18} /> GitLab
      </div>
      <h2 tabIndex={-1} ref={heading}>{t("consentTitle")}</h2>
      <p>{t("consentProject")} <bdi>{project}</bdi> · {repositoryPath ? <bdi>{repositoryPath}</bdi> : <>{t("teamConnection")} <bdi>{source}</bdi></>}</p>
    </header>
    <div className={styles.consentAccounts}>
      <div className={styles.account} data-matrix-account="">
        <AccountAvatar login={matrixLogin} />
        <div><small>{t("matrixAccount")}</small><strong><bdi>{matrixLogin || t("currentAccount")}</bdi></strong></div>
      </div>
      <div className={styles.account} data-gitlab-pending="">
        <AccountAvatar />
        <div><small>{t("pendingGitLab")}</small><strong><bdi>{target.host}</bdi></strong></div>
      </div>
    </div>
    <div>
      <div className={styles.permissionTitle}><h3>{t("consentScope")}</h3><Badge status="info">read_api</Badge></div>
      <ul className={styles.permissions}>
        <li><Eye size={18} aria-hidden="true" /><div><strong>{t("readScope")}</strong><p>{t("readScopeHint")}</p></div></li>
        <li><GitBranch size={18} aria-hidden="true" /><div><strong>{t("scopeUse")}</strong><p>{t("scopeUseHint")}</p></div></li>
        <li><LockKeyhole size={18} aria-hidden="true" /><div><strong>{t("noWrite")}</strong><p>{t("noWriteHint")}</p></div></li>
      </ul>
    </div>
    <div className={styles.consentFooter}>
      <p><Clock3 size={16} aria-hidden="true" />{t("authorizationHint")}</p>
      <div>
        <Button variant="secondary" data-action="cancel-grant" onClick={() => finish()}>{t("cancel")}</Button>
        <Button asChild><a data-action="visit-gitlab" href={target.href} target="_blank" rel="noreferrer noopener">
          {t("visitGitLab")}<ArrowUpRight aria-hidden="true" size={16} />
        </a></Button>
      </div>
    </div>
  </section>;
}

function AccessSettings({ initial, project, source, progress, matrixLogin, client, reload, onBack, onDenied, onExpired }: Props & {
  initial: ConnectionReceipt; reload(): void;
}) {
  const t = useTranslations("ProjectRepositories");
  const { spec, metadata, status } = initial;
  const [policy, setPolicy] = useState<GitLabAccess>(spec.gitLabAccess ?? "TEAM");
  const [team, setTeam] = useState(spec.fetchCredentialRef);
  const [app, setApp] = useState(spec.gitLabOAuthRef ?? "");
  const [editing, edit] = useState(false);
  const [account, setAccount] = useState<GitLabAccount>();
  const [notice, setNotice] = useState<Notice>();
  const [confirm, setConfirm] = useState<"SAVE" | "DISCONNECT">();
  const [busy, setBusy] = useState(false);
  const intent = useRef<{ operation: string; key: string }>(undefined);
  const active = useRef<AbortController>(undefined);
  const panel = useRef<HTMLDivElement>(null);
  const personal = spec.gitLabAccess === "PERSONAL";
  const paused = spec.gitLabAccess === "PAUSED";
  const waiting = account?.status === "AUTHORIZE";
  const application = spec.gitLabOAuthRef || (policy === "PERSONAL" ? app : undefined);
  const valid = validGitLabRef(team) && (!application || validGitLabRef(application) && application !== team) &&
    (policy !== "PERSONAL" || !!application) && (team !== spec.fetchCredentialRef || policy !== (spec.gitLabAccess ?? "TEAM"));
  useLayoutEffect(() => {
    panel.current?.focus();
    return () => { active.current?.abort(); active.current = undefined; };
  }, []);
  useEffect(() => { if (!busy) panel.current?.focus({ preventScroll: true }); }, [busy, editing, confirm, waiting]);
  async function run(command: Command) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setNotice(undefined);
    setConfirm(undefined);
    setAccount(undefined);
    const deadline = setTimeout(() => controller.abort(), 20000);
    try {
      if (command.action === "SAVE" || command.action === "RECHECK") {
        const replacement = command.action === "SAVE" ? {
          fetchCredentialRef: team, ...(policy !== "TEAM" ? { gitLabAccess: policy } : {}),
          ...(application ? { gitLabOAuthRef: application } : {})
        } : undefined;
        const operation = JSON.stringify([command.action, replacement]);
        if (intent.current?.operation !== operation) intent.current = { operation, key: requestToken("console-") };
        await client.configureGitLab(initial, replacement, intent.current.key, controller.signal);
        if (active.current !== controller) return;
        if (controller.signal.aborted) throw new Error();
        if (replacement) { reload(); return; }
        intent.current = undefined;
        setNotice("recheckSent");
      } else {
        const result = await client.gitLabAccount(initial, command, controller.signal);
        if (active.current !== controller) return;
        if (controller.signal.aborted) throw new Error();
        setAccount(result);
        if (command.action === "DISCONNECT") setNotice(result.status === "REVOKE_UNCONFIRMED" ? "unconfirmed" : "disconnected");
      }
    } catch (e) {
      if (active.current !== controller) return;
      const status = e instanceof HttpProblem ? e.status : 0;
      if (status === 401) { onExpired(); return; }
      if (status === 403 || status === 404) { onDenied(); return; }
      setNotice(status === 409 || status === 412 ? "accessChanged" : "accessUnknown");
    } finally {
      clearTimeout(deadline);
      if (active.current === controller) { active.current = undefined; setBusy(false); }
    }
  }
  const cancel = () => {
    setPolicy(spec.gitLabAccess ?? "TEAM");
    setTeam(spec.fetchCredentialRef);
    setApp(spec.gitLabOAuthRef ?? "");
    setConfirm(undefined); setNotice(undefined); edit(false);
  };
  if (waiting) return <AuthorizationLink pending={account} origin={spec.endpointOrigin} project={project}
    source={source} matrixLogin={matrixLogin} finish={code => {
      if (code) void run({ action: "EXCHANGE", code, state: account.state });
      else { setAccount(undefined); setNotice("linkStopped"); }
    }} />;
  return <Wizard.Page fullWidthSteps scrollKey="manage-gitlab" progress={progress} title={t("accessTitle")} back={{ label: t("returnSource"), onClick: onBack }} busy={busy}
    actions={<Button variant="secondary" disabled={busy} onClick={onBack}>{t("previous")}</Button>}>
    <div className={styles.picker} tabIndex={-1} ref={panel} data-gitlab-access={source}>
      <div className={styles.source}>
        <strong><bdi>{metadata.name}</bdi> · v{metadata.resourceVersion}</strong>
        <Badge status={paused ? "neutral" : status.health === "READY" ? "success" : status.health === "UNAVAILABLE" ? "warning" : "info"}>
          {t(paused ? "PAUSED" : status.health === "READY" ? "accessReady" : status.health === "UNAVAILABLE" ? "accessDown" : "accessPending")}
        </Badge>
      </div>
      <bdi>{spec.endpointOrigin}</bdi>
      {notice && <Alert status={notice === "recheckSent" || notice === "disconnected" ? "info" : "warning"}>
        <span role="status">{t(notice)}</span></Alert>}
      {confirm ? <div className={styles.candidate}>
        <strong>{t(confirm === "SAVE" ? "confirmTeam" : "confirmUnlink")}</strong>
        {confirm === "SAVE" && <span>{t(policy)} · <bdi>{team}</bdi>{application && <> · <bdi>{application}</bdi></>}</span>}
        <div className={styles.source}>
          <Button variant="secondary" onClick={() => setConfirm(undefined)}>{t("cancel")}</Button>
          <Button data-confirm={confirm} onClick={() => run({ action: confirm })}>{t(confirm === "SAVE" ? "saveTeam" : "unlink")}</Button>
        </div>
      </div> : editing ? <>
        <span>{t("teamImpact")}</span>
        <FormField.Group columns={2}>
          <FormField label={t("gitLabRef")} hint={t("gitLabRefHint")}
            replaceHintOnError error={team && !validGitLabRef(team) && t("gitLabRefError")}>
            <Input name="team-ref" required autoComplete="off" maxLength={128} disabled={busy} value={team}
              onChange={e => setTeam(e.currentTarget.value)} />
          </FormField>
          <GitLabPolicy policy={policy} team={team} oauth={app} locked={!!spec.gitLabOAuthRef} onPolicy={setPolicy} onApp={setApp} />
        </FormField.Group>
        <div className={styles.source}>
          <Button variant="secondary" disabled={busy} onClick={cancel}>{t("cancel")}</Button>
          <Button data-action="save-team" disabled={busy || !valid || notice === "accessChanged"}
            onClick={() => setConfirm("SAVE")}>{t("saveTeam")}</Button>
        </div>
      </> : <>
        <FormField.Section divided title={t("teamConnection") + " · " + t(spec.gitLabAccess ?? "TEAM")}>
          <span>{t("gitLabRef")} · <bdi>{spec.fetchCredentialRef}</bdi></span>
          <span>{t(personal ? "personalHint" : paused ? "pausedHint" : "teamHint")}</span>
          <div className={styles.source}>
            <Button variant="secondary" data-action="manage-team" disabled={busy}
              onClick={() => { setAccount(undefined); setNotice(undefined); edit(true); }}>{t("editTeam")}</Button>
            {!paused && <Button variant="secondary" data-action="recheck-team" disabled={busy}
              onClick={() => run({ action: "RECHECK" })}>{t("recheckTeam")}</Button>}
          </div>
        </FormField.Section>
        {spec.gitLabOAuthRef && <FormField.Section data-gitlab-account={account?.status ?? "UNKNOWN"}
          title={<>{t("myGrant")} · <bdi>{project}</bdi></>}>
          {personal && <span>{t("grantHint")}</span>}
          {account?.status === "LINKED" && <div className={styles.account} data-gitlab-linked="">
            <AccountAvatar login={account.username} />
            <div>
              <strong><bdi>@{account.username}</bdi> · ID {account.userId}</strong>
              <small>{t("tokenUntil")}{" "}
                <time dateTime={new Date(account.expiresAt * 1000).toISOString()}>{new Date(account.expiresAt * 1000).toISOString().slice(0, 19).replace("T", " ")} UTC</time>
              </small>
            </div>
          </div>}
          {personal && account?.status === "UNLINKED" && <span>{t("notLinked")}</span>}
          <div className={styles.source}>
            {personal && <Button disabled={busy} variant="secondary" data-action="grant-status"
              onClick={() => run({ action: "STATUS" })}>{t("checkGrant")}</Button>}
            {personal && account?.status === "UNLINKED" && <Button data-action="begin-grant" disabled={busy || typeof BroadcastChannel === "undefined"}
              onClick={() => run({ action: "AUTHORIZE" })}>{t("beginGrant")}</Button>}
            {account?.status !== "UNLINKED" && account?.status !== "REVOKE_UNCONFIRMED" &&
              <Button variant="secondary" disabled={busy} data-action="disconnect-gitlab"
                onClick={() => setConfirm("DISCONNECT")}>{t("unlink")}</Button>}
          </div>
        </FormField.Section>}
      </>}
      {!confirm && <Button className={styles.mode} variant="secondary" disabled={busy}
        data-action="reload-gitlab" onClick={reload}>{t("reloadAccess")}</Button>}
    </div>
  </Wizard.Page>;
}

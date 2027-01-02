import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ComponentProps } from "react";
import { useTranslations } from "next-intl";
import { GitBranch } from "lucide-react";
import { Alert, Badge, Button, Checkbox, ChoiceGroup, FormField, Input, Radio, Wizard } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { pipelineID } from "../repositories/delivery";
import { namePattern, type RepositoryBindingSpec, type ResourceChoice } from "../repositories/provisioning";
import { type GitLabAccount, repositoryAddress, validGitLabOrigin, validGitLabRef, type GitLabSource, type RepositoryCandidates, type RepositorySource, type repositoryBindingsClient } from "../repositories/repositoryBindings";
import { useProjectRead } from "./useProjectRead";
import { AuthorizationLink, GitLabAccessPage, GitLabPolicy } from "./GitLabAccess";
import market from "./TaskMarket.module.css";
import styles from "./ProjectRepositories.module.css";

type Props = {
  client: ReturnType<typeof repositoryBindingsClient>;
  project: ResourceChoice;
  matrixLogin?: string;
  onExpired(): void;
  onDenied(): void;
  onClose(submitted: boolean, connected?: string): void;
};
type Selection = { source: string; page: number };
type Choice = {
  spec: RepositoryBindingSpec; binding: string; key: string;
  state?: "sending" | "added" | "uncertain" | "conflict" | "rejected";
};
const validName = new RegExp("^" + namePattern + "$");

function suggestedId(spec: RepositoryBindingSpec) {
  const part = (id: string) => id.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const suffix = part(spec.externalRepositoryId).slice(0, 30).replace(/-$/, "");
  return part(spec.sourceConnectionId).slice(0, 62 - suffix.length).replace(/-$/, "") + "-" + suffix;
}

type Provider = RepositorySource["provider"];
type Grant = { connection: { id: string; endpointOrigin: string }; pending: Extract<GitLabAccount, { status: "AUTHORIZE" }> };
type Intent = { page: RepositoryCandidates; spec: RepositoryBindingSpec; binding: string; key: string };
type Issue = "noMatch" | "resolveFailed" | "pathChanged" | "conflict" | "rejected" | "linkStopped" | "unknown" | "secureConsole";

function ProviderIcon({ provider }: { provider: Provider }) {
  return <span className={market.icon} data-source-icon={provider} aria-hidden="true">
    {provider === "GITLAB" ? <svg viewBox="0 0 24 24" fill="currentColor">
      <path d="M1 13 4.5 2 7 9h10l2.5-7L23 13 12 22Z" opacity=".55" />
      <path d="M1 13 4.5 2 7 9Zm22 0L19.5 2 17 9ZM7 9h10l-5 13Z" />
    </svg> : <GitBranch />}
  </span>;
}

export function RepositoryPicker(props: Props) {
  const { client, project, onExpired, onDenied, onClose } = props;
  const t = useTranslations("ProjectRepositories");
  const [provider, setProvider] = useState<Provider>("GITLAB");
  const [url, setUrl] = useState("");
  const [attempted, setAttempted] = useState(false);
  const [issue, setIssue] = useState<Issue>();
  const [matches, choose] = useState<RepositorySource[]>([]);
  const [source, select] = useState<RepositorySource>();
  const [grant, authorize] = useState<Grant>();
  const [uncertain, retry] = useState<Intent>();
  const [phase, setPhase] = useState<"check" | "add">();
  const active = useRef<AbortController>(undefined);
  const input = useRef<HTMLInputElement>(null);
  const address = repositoryAddress(url, provider);
  const busy = !!phase;
  useLayoutEffect(() => () => { active.current?.abort(); active.current = undefined; }, []);
  useEffect(() => { if (!grant) input.current?.focus(); }, [grant]);
  const progress = {
    items: [{ id: "address", label: t("enterAddress") }, { id: "check", label: t("verifyAccess") },
      { id: "add", label: t("connectProject") }],
    current: phase === "add" || uncertain ? 2 : phase || grant || issue || matches.length ? 1 : 0
  };
  function reset() {
    setIssue(undefined);
    setAttempted(false);
    choose([]);
    select(undefined);
  }
  async function connect(code?: string) {
    if (active.current) return;
    if (!address) { setAttempted(true); input.current?.focus(); return; }
    const request = new AbortController();
    active.current = request;
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(60000)]);
    setPhase(uncertain ? "add" : "check");
    setIssue(undefined);
    authorize(undefined);
    let intent = uncertain;
    try {
      if (!intent) {
        let choice = source;
        if (!choice) {
          const options: RepositorySource[] = [];
          let after: string | undefined;
          do {
            const page = await client.sources(after, signal, address.endpointOrigin);
            signal.throwIfAborted();
            options.push(...page.items.filter(item => item.provider === provider && (provider !== "GITLAB" || item.personal)));
            after = page.nextAfter;
          } while (after);
          if (!options[0]) { setIssue("noMatch"); return; }
          if (options.length > 1) { choose(options); return; }
          choice = options[0];
        }
        if (choice.personal) {
          const connection = { id: choice.id, endpointOrigin: address.endpointOrigin };
          const account = await client.gitLabAccount(connection, code && grant
            ? { action: "EXCHANGE", state: grant.pending.state, code } : { action: "STATUS" }, signal);
          signal.throwIfAborted();
          if (account.status === "UNLINKED") {
            if (typeof BroadcastChannel === "undefined" || location.protocol !== "https:") { setIssue("secureConsole"); return; }
            const pending = await client.gitLabAccount(connection, { action: "AUTHORIZE" }, signal);
            signal.throwIfAborted();
            if (pending.status !== "AUTHORIZE") { setIssue("linkStopped"); return; }
            select(choice);
            authorize({ connection, pending });
            return;
          }
          if (account.status !== "LINKED") { setIssue("linkStopped"); return; }
        }
        const { page, spec } = await client.resolve(choice.id, address, signal);
        signal.throwIfAborted();
        const binding = suggestedId(spec);
        intent = { page, spec, binding: validName.test(binding) ? binding : requestToken("repo-").slice(0, 21), key: requestToken("console-") };
        setPhase("add");
      }
      await client.add(intent.page, intent.spec, intent.binding, intent.key, signal);
      signal.throwIfAborted();
      onClose(true, intent.spec.repositoryPath);
    } catch (e) {
      if (request.signal.aborted) return;
      const status = e instanceof HttpProblem ? e.status : 0;
      if (status === 401) { onExpired(); return; }
      if (status === 403 || status === 404) { onDenied(); return; }
      retry(undefined);
      if (status === 409 || status === 412) { reset(); setIssue(intent ? "conflict" : "pathChanged"); }
      else if (status === 400 || status === 422) setIssue("rejected");
      else if (intent) { retry(intent); setIssue("unknown"); }
      else if (code) setIssue("linkStopped");
      else setIssue("resolveFailed");
    } finally {
      if (active.current === request) { active.current = undefined; setPhase(undefined); }
    }
  }

  if (grant) return <AuthorizationLink pending={grant.pending} origin={grant.connection.endpointOrigin}
    project={project.name} repositoryPath={address?.repositoryPath} source={grant.connection.id} matrixLogin={props.matrixLogin} finish={code => {
      if (code) void connect(code);
      else { authorize(undefined); setIssue("linkStopped"); }
    }} />;
  return <Wizard.Page fullWidthSteps title={t("add")} scrollKey="add-repository" back={{ label: t("returnList"), onClick: () => onClose(!!uncertain) }}
    busy={busy} progress={progress} onSubmit={() => void connect()}
    actions={<Button type="submit" loading={busy} disabled={busy || !url.trim() || !!matches.length && !source}
      data-action="connect-repository">{t(phase === "check" ? "checking" : phase ? "saving" : uncertain ? "retry" : "connect")}</Button>}>
    <div className={styles.address} data-repository-address={project.id}>
      <FormField.Section title={<bdi>{project.name}</bdi>}>
        <ChoiceGroup legend={t("repositoryType")} required className={styles.connections} layout="inline">
          {(["GITLAB", "GIT"] as const).map(kind =>
            <Radio key={kind} name="repository-type" variant="text" value={kind} className={styles.connection} required
              data-provider={kind} checked={provider === kind} disabled={!!uncertain} onChange={() => { reset(); setProvider(kind); }}>
              <ProviderIcon provider={kind} /><bdi>{kind === "GITLAB" ? "GitLab" : "Gitea"}</bdi>
            </Radio>)}
        </ChoiceGroup>
        <FormField label={t("address")} error={attempted && !address ? t("addressError") : undefined}>
          <Input ref={input} name="repository-address" required type="url" autoComplete="off" spellCheck={false}
            readOnly={!!uncertain} placeholder={provider === "GITLAB" ? "https://gitlab.example.com/team/project.git" : "https://git.example.com/team/project.git"}
            value={url} onChange={e => { reset(); setUrl(e.currentTarget.value); }} />
        </FormField>
        {matches.length > 1 && !uncertain && <div className={styles.picker}>
          <span role="status">{t("multipleSources")}</span>
          <SourceChoices items={matches} selected={source} created={false}
            onSelect={id => { setIssue(undefined); select(matches.find(item => item.id === id)); }} />
        </div>}
        {issue && <Alert status="warning"><span role="alert">{t(issue === "noMatch" && provider === "GITLAB" ? "personalUnavailable" : issue)}</span></Alert>}
      </FormField.Section>
    </div>
  </Wizard.Page>;
}

export function RepositoryBrowser({ client, project, matrixLogin, onExpired, onDenied, onClose }: Props) {
  const t = useTranslations("ProjectRepositories");
  const [source, setSource] = useState("");
  const [mode, setMode] = useState<"directory" | "manual" | "created">("directory");
  const [gitLab, setGitLab] = useState<"connect" | "access">();
  const [cursors, browse] = useState<string[]>([]);
  const [query, setQuery] = useState<Selection>();
  const [selected, setSelected] = useState<string[]>([]);
  const [choices, review] = useState<Choice[]>();
  const [busy, setBusy] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const active = useRef<AbortController>(undefined);
  const region = useRef<HTMLDivElement>(null);
  const manualId = useRef<HTMLInputElement>(null);
  const request = useMemo(() => query && ((signal: AbortSignal) => client.discover(query.source, query.page, signal)), [client, query]);
  const checkAccess = ({ error }: { error?: string }) => {
    if (error === "denied" || error === "missing") onDenied();
  };
  const loadSources = useMemo(() => mode !== "directory" || query || gitLab ? undefined :
    (signal: AbortSignal) => client.sources(cursors.at(-1), signal), [client, cursors, mode, query, gitLab]);
  const directory = useProjectRead(loadSources, onExpired, checkAccess);
  const connections: RepositorySource[] | undefined = mode === "created"
    ? [{ id: source, name: source, provider: "GITLAB" }] : directory?.data?.items;
  const next = directory?.data?.nextAfter;
  const connection = connections?.find(item => item.id === source);
  const ready = mode === "manual" ? pipelineID.test(source) : !!connection;
  const canManage = mode === "manual" ? ready : connection?.provider === "GITLAB";
  const result = useProjectRead(request, onExpired, checkAccess);
  const page = result?.data;
  const close = () => onClose(submitted);
  const focus = useCallback(() => {
    (manualId.current ?? region.current)?.focus({ preventScroll: true });
    region.current?.closest("[data-page-editor]")?.scrollIntoView?.({ block: "start" });
  }, []);
  const confirming = !!choices;
  function changeSources(anchors: string[], byId = false) {
    setSource("");
    setMode(byId ? "manual" : "directory");
    browse(anchors);
  }
  useEffect(() => { if (!gitLab) focus(); }, [focus, query, confirming, gitLab, cursors]);
  useLayoutEffect(() => () => active.current?.abort(), []);
  const changePage = (next?: Selection) => {
    setSelected([]);
    setQuery(next);
  };
  function confirm(list: RepositoryCandidates) {
    const bindings = new Set<string>();
    review(list.items.filter(spec => selected.includes(spec.externalRepositoryId)).map(spec => {
      const suggested = suggestedId(spec);
      const binding = validName.test(suggested) && !bindings.has(suggested)
        ? suggested : requestToken("repo-").slice(0, 21);
      bindings.add(binding);
      return { spec, binding, key: requestToken("console-") };
    }));
  }

  const invalid = (row: Choice) => !validName.test(row.binding) ||
    choices?.some(other => other !== row && other.binding === row.binding);
  const valid = !!choices?.length && !choices.some(invalid);
  const retry = choices?.some(row => row.state === "uncertain");
  async function save() {
    if (!page || !choices || !valid || active.current || (submitted && !retry)) return;
    setBusy(true);
    setSubmitted(true);
    const batch = new AbortController();
    active.current = batch;
    const report = (row: Choice, state: Choice["state"]) =>
      review(items => items?.map(item => item.key === row.key ? { ...item, state } : item));
    for (const row of choices) {
      if (batch.signal.aborted) return;
      if (row.state && row.state !== "uncertain") continue;
      report(row, "sending");
      const timeout = new AbortController();
      const timer = setTimeout(() => timeout.abort(), 20000);
      try {
        await client.add(page, row.spec, row.binding, row.key, AbortSignal.any([batch.signal, timeout.signal]));
        if (batch.signal.aborted) return;
        report(row, "added");
      } catch (error) {
        if (batch.signal.aborted) return;
        const status = error instanceof HttpProblem ? error.status : 0;
        if (status === 401) { onExpired(); return; }
        if (status === 403 || status === 404) { onDenied(); return; }
        report(row, status === 409 || status === 412 ? "conflict" :
          status === 400 || status === 422 ? "rejected" : "uncertain");
      } finally { clearTimeout(timer); }
    }
    active.current = undefined;
    setBusy(false);
    focus();
  }
  const progress = {
    items: [
      { id: "source", label: t("choose") },
      { id: "repositories", label: t("chooseRepositories") },
      { id: "review", label: t("review") }
    ],
    current: choices ? 2 : query ? 1 : 0,
    onChange: submitted ? undefined : (index: number) => {
      review(undefined);
      if (index === 0) changePage();
    }
  };
  if (gitLab === "access") return <GitLabAccessPage client={client} source={source} project={project.id} matrixLogin={matrixLogin}
    progress={progress} onExpired={onExpired} onDenied={onDenied} onBack={() => setGitLab(undefined)} />;
  if (gitLab === "connect") return <GitLabConnection client={client} progress={progress} onExpired={onExpired} onDenied={onDenied} onBack={id => {
    setGitLab(undefined);
    if (id) { setSource(id); setMode("created"); }
  }} />;
  function advance() {
    if (choices) void save();
    else if (query && result?.error) changePage({ ...query });
    else if (query && page && selected.length) confirm(page);
    else if (!query && ready) changePage({ source, page: 1 });
  }
  const footer = choices ? <>
    <Button variant={submitted && !retry && !busy ? "primary" : "secondary"} disabled={busy} data-action={submitted ? "finish-repositories" : "edit-selection"}
      onClick={() => submitted ? close() : review(undefined)}>{t(submitted ? "done" : "previous")}</Button>
    {(!submitted || busy || retry) && <Button type="submit" disabled={busy || !valid} loading={busy} data-action="confirm-repositories">
      {t(busy ? "saving" : submitted ? "retryRows" : "confirm")}</Button>}
  </> : query ? <>
    <Button variant="secondary" data-action="change-source" onClick={() => changePage()}>{t("switchSource")}</Button>
    {result?.error ? <Button type="submit" data-action="retry-discovery">{t("retry")}</Button> :
      <Button type="submit" data-action="review-repositories" disabled={!page || !selected.length}>{t("next")}</Button>}
  </> : <>
    <Button variant="secondary" data-action="cancel-repositories" onClick={close}>{t("cancel")}</Button>
    <Button type="submit" disabled={!ready} data-action="discover-repositories">{t("discover")}</Button>
  </>;
  const hint = !query ? t(canManage ? "gitLabHint" : "notice") : choices ? t(submitted ? "recorded" : "confirmHint") :
    page && <span role="status">{t("selectionCount", { count: selected.length })}{(query.page > 1 || page.hasMore) && " · " + t("clearPage")}</span>;
  const projectTitle = <>{t("project")} <bdi>{project.name}</bdi>{project.name !== project.id && <> · <bdi>{project.id}</bdi></>}</>;
  return <Wizard.Page fullWidthSteps scrollKey="add-repository" title={t("browse")} back={{ label: t("returnList"), onClick: close }}
    busy={busy} actions={footer} onSubmit={advance} progress={progress} hint={hint}>
    <div ref={region} className={styles.picker} tabIndex={-1} data-repository-picker={project.id}>
      {!query ? <FormField.Section title={projectTitle} actions={<Button variant="secondary" size="small"
        data-action="connect-gitlab" onClick={() => setGitLab("connect")}>{t("setupAccess")}</Button>}>
        {mode === "manual" ? <FormField width="medium" label={t("connectionId")} error={source && !ready && t("connectionIdError")}>
          <Input ref={manualId} name="source-connection-id" required autoComplete="off" value={source} maxLength={128}
            onChange={e => setSource(e.currentTarget.value)} />
        </FormField> : !directory && mode === "directory" ? <span role="status">{t("loadingSources")}</span> :
          directory?.error ? <>
            <Alert status="warning"><span role="alert">{t(directory.error === "changed" ? "sourcesChanged" : "sourceUnavailable")}</span></Alert>
            <Button variant="secondary" className={styles.mode} data-action="load-sources"
              onClick={() => changeSources([])}>{t("retry")}</Button>
          </> : <>
            {connections?.length ? <SourceChoices items={connections} created={mode === "created"}
              selected={connection} onSelect={setSource} /> : <span role="status">{t("noDirectory")}</span>}
            {mode === "directory" && (cursors.length > 0 || next) && <div className={styles.source}>
              <Button variant="secondary" disabled={!cursors.length} data-action="previous-sources"
                onClick={() => changeSources(cursors.slice(0, -1))}>{t("previousPage")}</Button>
              <span>{cursors.length + 1}</span>
              <Button variant="secondary" disabled={!next} data-action="next-sources"
                onClick={() => next && changeSources([...cursors, next])}>{t("nextPage")}</Button>
            </div>}
          </>}
        <div className={styles.sourceActions}>
          <Button variant="secondary" size="small" data-action="toggle-source"
            onClick={() => changeSources([], mode === "directory")}>{t(mode === "directory" ? "useId" : "useDirectory")}</Button>
          {canManage && <Button variant="secondary" size="small" data-action="manage-gitlab" onClick={() => setGitLab("access")}>{t("accessTitle")}</Button>}
        </div>
      </FormField.Section> : <FormField.Section title={projectTitle}>
        <div className={styles.source}>
          <span>{t("connection")} · <bdi>{query.source}</bdi>{page && " · v" + page.sourceConnectionVersion}</span>
          {page && <time dateTime={page.observedAt}>{page.observedAt.slice(0, 19).replace("T", " ")} UTC</time>}
        </div>
        {!result ? <span role="status">{t("loading")}</span> : !page ?
          <Alert status="warning"><span role="alert">{t(result.error === "changed" ? "changedSource" : "discoveryFailed")}</span></Alert> :
          choices ? <>
            <div role="status">{submitted ? t("addedCount", { count: choices.filter(row => row.state === "added").length, total: choices.length })
              : t("selectionCount", { count: choices.length })}</div>
            {choices.map(row => <div className={styles.candidate} key={row.key} data-binding-result={row.state}>
              <Identity spec={row.spec} />
              {submitted && <div className={styles.source}>
                <span>{t("binding")} · <bdi>{row.binding}</bdi></span>
                {row.state && <Badge status={row.state === "added" ? "success" : row.state === "sending" ? "info" : "warning"}>
                  {t(row.state === "uncertain" ? "unknown" : row.state)}</Badge>}
              </div>}
            </div>)}
            {!submitted && <Wizard.Options label={t("bindingOptions")} invalid={!valid}>
              <FormField.Group columns={2}>
                {choices.map(row => <FormField key={row.key} label={row.spec.repositoryPath} error={invalid(row) && t("invalidBinding")}>
                  <Input name="binding-id" required autoComplete="off" maxLength={63} value={row.binding}
                    onChange={e => {
                      const binding = e.currentTarget.value;
                      review(choices.map(item => item === row ? { ...item, binding } : item));
                    }} />
                </FormField>)}
              </FormField.Group>
            </Wizard.Options>}
          </> : <>
            <ChoiceGroup legend={t("choosePage")} required={page.items.length > 0}>
              {!page.items.length && <span role="status">{t("emptyPage")}</span>}
              {page.items.map(spec => <Checkbox key={spec.externalRepositoryId} className={styles.candidate}
                name="select-repository" value={spec.externalRepositoryId} checked={selected.includes(spec.externalRepositoryId)}
                onChange={e => setSelected(e.currentTarget.checked ? [...selected, spec.externalRepositoryId] :
                  selected.filter(id => id !== spec.externalRepositoryId))}>
                <Identity spec={spec} />
              </Checkbox>)}
            </ChoiceGroup>
            {(query.page > 1 || page.hasMore) && <div className={styles.source}>
              <Button variant="secondary" disabled={query.page === 1} data-action="previous-repositories"
                onClick={() => changePage({ source, page: query.page - 1 })}>{t("previousPage")}</Button>
              <span>{query.page}</span>
              <Button variant="secondary" disabled={!page.hasMore} data-action="next-repositories"
                onClick={() => changePage({ source, page: query.page + 1 })}>{t("nextPage")}</Button>
            </div>}
          </>}
      </FormField.Section>}
    </div>
  </Wizard.Page>;
}

function SourceChoices({ items, created, selected, onSelect }: {
  items: RepositorySource[]; created: boolean; selected?: RepositorySource; onSelect(id: string): void;
}) {
  const t = useTranslations("ProjectRepositories");
  const names = new Map<string, number>();
  for (const { name } of items) names.set(name, (names.get(name) ?? 0) + 1);
  return <>
    <ChoiceGroup legend={t(created ? "newConnection" : "existingConnections")} className={styles.connections} layout="inline" required>
      {items.map(item => {
        const gitLab = item.provider === "GITLAB";
        const identity = item.name === item.id ? item.name : item.name + " · " + item.id;
        const label = identity + (gitLab ? " · GitLab" : " · Git");
        return <Radio key={item.id} name="repository-source" value={item.id} variant="text" className={styles.connection}
          data-provider={item.provider} aria-label={label} title={label} required checked={item === selected} onChange={() => onSelect(item.id)}>
          <ProviderIcon provider={item.provider} />
          <bdi>{names.get(item.name) === 1 ? item.name : identity}</bdi>
        </Radio>;
      })}
    </ChoiceGroup>
    {selected && <div role="status" className={market.line}>
      <Badge>{selected.provider === "GITLAB" ? "GitLab" : "Git"}</Badge>
      <span className={market.hint}>ID · <bdi>{selected.id}</bdi></span>
      <span className={market.hint}>{t(created ? "gitLabCreated" : selected.provider === "GITLAB" ? "gitLabUsage" : "gitUsage")}</span>
    </div>}
  </>;
}

function Identity({ spec }: { spec: RepositoryBindingSpec }) {
  const t = useTranslations("ProjectRepositories");
  return <span className={styles.identity}>
    <strong><bdi>{spec.repositoryPath}</bdi></strong>
    <span>{t("branch")} · <bdi>{spec.trustedDefaultBranch}</bdi>　{t("external")} · <bdi>{spec.externalRepositoryId}</bdi></span>
  </span>;
}

export function GitLabConnection({ client, progress, onExpired, onDenied, onBack }: Pick<Props, "client" | "onExpired" | "onDenied"> & {
  progress: ComponentProps<typeof Wizard.Page>["progress"];
  onBack(connection?: string): void;
}) {
  const t = useTranslations("ProjectRepositories");
  const [draft, setDraft] = useState<GitLabSource>({ connectionId: "", endpointOrigin: "", fetchCredentialRef: "" });
  const [error, setError] = useState<"gitLabFailed" | "gitLabConflict" | "gitLabInvalid">();
  const [busy, setBusy] = useState(false);
  const active = useRef<AbortController>(undefined);
  const intent = useRef<string>(undefined);
  const initial = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => {
    initial.current?.focus();
    return () => { active.current?.abort(); active.current = undefined; };
  }, []);
  const { connectionId, endpointOrigin, fetchCredentialRef } = draft;
  const [proposal, check] = useState<{ id: string }>();
  const inspect = useMemo(() => proposal && proposal.id === connectionId
    ? (signal: AbortSignal) => client.creationAccess(proposal.id, signal) : undefined, [client, proposal, connectionId]);
  const access = useProjectRead(inspect, onExpired);
  const verifying = !!inspect && !access;
  const permitted = access?.data === connectionId;
  const origin = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => { if (permitted) origin.current?.focus(); }, [permitted]);
  const valid = permitted && validName.test(connectionId) && validGitLabOrigin(endpointOrigin) && validGitLabRef(fetchCredentialRef) &&
    (draft.gitLabAccess !== "PERSONAL" || !!draft.gitLabOAuthRef && draft.gitLabOAuthRef !== fetchCredentialRef && validGitLabRef(draft.gitLabOAuthRef));
  function update(field: keyof GitLabSource, value: string) {
    intent.current = undefined;
    setError(undefined);
    if (field === "connectionId") {
      check(undefined);
      setDraft({ connectionId: value, endpointOrigin: "", fetchCredentialRef: "" });
    } else setDraft({ ...draft, [field]: value });
  }
  async function connect() {
    if (!permitted) {
      if (!verifying && validName.test(connectionId)) check({ id: connectionId });
      return;
    }
    if (!valid || active.current) return;
    const request = new AbortController();
    active.current = request;
    setError(undefined);
    setBusy(true);
    intent.current ??= requestToken("console-");
    const timer = setTimeout(() => request.abort(), 20000);
    try {
      await client.connectGitLab(draft, intent.current, request.signal);
      if (!request.signal.aborted) onBack(connectionId);
    } catch (e) {
      if (active.current !== request) return;
      const status = e instanceof HttpProblem ? e.status : 0;
      if (status === 401) { onExpired(); return; }
      if (status === 403 || status === 404) { onDenied(); return; }
      setError(status === 409 ? "gitLabConflict" : status === 400 || status === 422 ? "gitLabInvalid" : "gitLabFailed");
    } finally {
      clearTimeout(timer);
      if (active.current === request) { setBusy(false); active.current = undefined; }
    }
  }
  const back = () => onBack();
  return <Wizard.Page fullWidthSteps scrollKey="connect-gitlab" title={t(permitted ? "gitLabTitle" : "setupAccess")} back={{ label: t("returnSource"), onClick: back }}
    progress={progress} busy={busy} onSubmit={connect} hint={t(permitted ? "gitLabNotice" : "setupHint")}
    actions={<>
      <Button type="button" variant="secondary" onClick={back} disabled={busy}>{t("cancel")}</Button>
      {permitted ? <Button type="submit" data-action="create-gitlab" disabled={busy || !valid} loading={busy}>{t("gitLabCreate")}</Button> :
        <Button type="submit" data-action="check-connection-access" disabled={verifying || !validName.test(connectionId)}
          loading={verifying}>{t("checkAccess")}</Button>}
    </>}>
    <div className={styles.picker} data-gitlab-connection="">
      <FormField.Group columns={2}>
        <FormField label={t("connectionId")} error={connectionId && !validName.test(connectionId) ? t("gitLabIdHint") : undefined}>
          <Input ref={initial} name="gitlab-id" required placeholder="gitlab-team" autoComplete="off" value={connectionId} maxLength={63}
            onChange={e => update("connectionId", e.currentTarget.value)} />
        </FormField>
        {permitted && <FormField label={t("gitLabOrigin")} error={endpointOrigin && !validGitLabOrigin(endpointOrigin) ? t("gitLabOriginHint") : undefined}>
          <Input ref={origin} name="gitlab-origin" required type="url" autoComplete="off" placeholder="https://gitlab.example.com" value={endpointOrigin} maxLength={512}
            onChange={e => update("endpointOrigin", e.currentTarget.value.replace(/^(https:\/\/[^/]+)\/$/, "$1"))} />
        </FormField>}
      </FormField.Group>
      {access?.error && <Alert status="warning"><span role="alert">{t(access.error === "denied" || access.error === "missing"
        ? "setupDenied" : "setupUnavailable")}</span></Alert>}
      {permitted && <FormField.Section title={t("credentialsAndAccess")} divided>
        <FormField.Group columns={2}>
          <FormField label={t("gitLabRef")} hint={t("gitLabRefHint")} replaceHintOnError error={fetchCredentialRef && !validGitLabRef(fetchCredentialRef) ? t("gitLabRefError") : undefined}>
            <Input name="gitlab-ref" required autoComplete="off" placeholder="gitlab-project-api" value={fetchCredentialRef} maxLength={128}
              onChange={e => update("fetchCredentialRef", e.currentTarget.value)} />
          </FormField>
          <GitLabPolicy policy={draft.gitLabAccess ?? "TEAM"} team={fetchCredentialRef} oauth={draft.gitLabOAuthRef ?? ""}
            onPolicy={value => {
              intent.current = undefined; setError(undefined);
              setDraft({ connectionId, endpointOrigin, fetchCredentialRef, ...(value !== "TEAM" ? { gitLabAccess: value } : {}) });
            }} onApp={value => update("gitLabOAuthRef", value)} />
        </FormField.Group>
      </FormField.Section>}
      {error && <Alert status="warning"><span role="alert">{t(error)}</span></Alert>}
    </div>
  </Wizard.Page>;
}

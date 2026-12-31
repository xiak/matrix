import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Checkbox, ChoiceGroup, FormField, Input, NativeSelect, Wizard } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { pipelineID } from "../repositories/delivery";
import { namePattern, type RepositoryBindingSpec, type ResourceChoice } from "../repositories/provisioning";
import { validGitLabOrigin, validGitLabRef, type GitLabSource, type RepositoryCandidates, type repositoryBindingsClient } from "../repositories/repositoryBindings";
import { useProjectRead } from "./useProjectRead";
import { GitLabAccessPage, GitLabPolicy } from "./GitLabAccess";
import styles from "./ProjectRepositories.module.css";

type Props = {
  client: ReturnType<typeof repositoryBindingsClient>;
  project: ResourceChoice;
  matrixLogin?: string;
  onExpired(): void;
  onDenied(): void;
  onClose(submitted: boolean): void;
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

export function RepositoryPicker({ client, project, matrixLogin, onExpired, onDenied, onClose }: Props) {
  const t = useTranslations("ProjectRepositories");
  const [source, setSource] = useState("");
  const [manual, setManual] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [managing, manage] = useState(false);
  const [created, setCreated] = useState("");
  const [cursors, browse] = useState<string[]>([]);
  const [query, setQuery] = useState<Selection>();
  const [selected, setSelected] = useState<string[]>([]);
  const [choices, review] = useState<Choice[]>();
  const [busy, setBusy] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const active = useRef<AbortController>(undefined);
  const region = useRef<HTMLDivElement>(null);
  const request = useMemo(() => query && ((signal: AbortSignal) => client.discover(query.source, query.page, signal)), [client, query]);
  const checkAccess = ({ error }: { error?: string }) => {
    if (error === "denied" || error === "missing") onDenied();
  };
  const loadSources = useMemo(() => manual || query || managing ? undefined :
    (signal: AbortSignal) => client.sources(cursors.at(-1), signal), [client, cursors, manual, query, managing]);
  const directory = useProjectRead(loadSources, onExpired, checkAccess);
  const connections = directory?.data?.items;
  const next = directory?.data?.nextAfter;
  const ready = manual ? pipelineID.test(source) : connections?.some(item => item.id === source);
  const result = useProjectRead(request, onExpired, checkAccess);
  const page = result?.data;
  const close = () => onClose(submitted);
  const focus = useCallback(() => {
    region.current?.focus({ preventScroll: true });
    region.current?.closest("form")?.scrollIntoView?.({ block: "nearest" });
  }, []);
  const confirming = !!choices;
  function changeSources(anchors: string[], byId = false) {
    setSource("");
    setManual(byId);
    browse(anchors);
    focus();
  }
  useEffect(() => { if (!connecting && !managing) focus(); }, [focus, query, confirming, result, connecting, managing]);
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
  if (managing) return <GitLabAccessPage key={source} client={client} source={source} project={project.id} matrixLogin={matrixLogin}
    onExpired={onExpired} onDenied={onDenied} onBack={() => manage(false)} />;
  if (connecting) return <GitLabConnection client={client} onExpired={onExpired} onDenied={onDenied} onBack={id => {
    setConnecting(false);
    if (id) { setSource(id); setCreated(id); setManual(true); }
  }} />;
  const footer = choices ? <>
    <Button variant="secondary" disabled={busy} data-action={submitted ? "finish-repositories" : "edit-selection"}
      onClick={() => submitted ? close() : review(undefined)}>{t(submitted ? "done" : "previous")}</Button>
    {(!submitted || busy || retry) && <Button disabled={busy || !valid} loading={busy} data-action="confirm-repositories"
      onClick={save}>{t(busy ? "saving" : submitted ? "retryRows" : "confirm")}</Button>}
  </> : query ? <>
    <Button variant="secondary" data-action="change-source" onClick={() => { setSource(""); changePage(); focus(); }}>{t("switchSource")}</Button>
    {result?.error ? <Button data-action="retry-discovery" onClick={() => changePage({ ...query })}>{t("retry")}</Button> :
      <Button data-action="review-repositories" disabled={!page || !selected.length}
        onClick={() => page && confirm(page)}>{t("next")}</Button>}
  </> : <>
    <Button variant="secondary" onClick={close}>{t("cancel")}</Button>
    <Button disabled={!ready} data-action="discover-repositories"
      onClick={() => ready && changePage({ source, page: 1 })}>{t("discover")}</Button>
  </>;
  return <Wizard.Page title={t("add")} back={{ label: t("returnList"), onClick: close }}
    busy={busy} actions={footer} progress={{
      items: [
        { id: "source", label: t("choose") },
        { id: "repositories", label: t("discover") },
        { id: "review", label: t("review") }
      ],
      current: choices ? 2 : query ? 1 : 0,
      onChange: submitted ? undefined : index => {
        review(undefined);
        if (index === 0) changePage();
      }
    }}>
    <div ref={region} className={styles.picker} tabIndex={-1} data-repository-picker={project.id}>
      <strong>{t("project")} <bdi>{project.name}</bdi>{project.name !== project.id && <> · <bdi>{project.id}</bdi></>}</strong>
      {!query ? <>
        {manual ? <FormField width="medium" label={t("connectionId")} error={source && !ready && t("connectionIdError")}>
          <Input name="source-connection-id" required autoComplete="off" value={source} maxLength={128}
            onChange={e => setSource(e.currentTarget.value)} />
        </FormField> : !directory ? <span role="status">{t("loadingSources")}</span> :
          directory.error ? <>
            <Alert status="warning"><span role="alert">{t(directory.error === "changed" ? "sourcesChanged" : "sourceUnavailable")}</span></Alert>
            <Button variant="secondary" className={styles.mode} data-action="load-sources"
              onClick={() => changeSources([])}>{t("retry")}</Button>
          </> : <>
            {connections?.length ? <FormField width="medium" label={t("connection")}>
              <NativeSelect name="repository-source" required value={source} onChange={e => setSource(e.currentTarget.value)}>
                <option value="">{t("choose")}</option>
                {connections.map(item => <option key={item.id} value={item.id}>{item.name}{item.name !== item.id && " · " + item.id}</option>)}
              </NativeSelect>
            </FormField> : <span role="status">{t("noDirectory")}</span>}
            {(cursors.length > 0 || next) && <div className={styles.source}>
              <Button variant="secondary" disabled={!cursors.length} data-action="previous-sources"
                onClick={() => changeSources(cursors.slice(0, -1))}>{t("previousPage")}</Button>
              <span>{cursors.length + 1}</span>
              <Button variant="secondary" disabled={!next} data-action="next-sources"
                onClick={() => next && changeSources([...cursors, next])}>{t("nextPage")}</Button>
            </div>}
          </>}
        {created && source === created && <span role="status">{t("gitLabCreated")}</span>}
        <div className={styles.source}>
          <Button variant="secondary" data-action="toggle-source"
            onClick={() => changeSources([], !manual)}>{t(manual ? "useDirectory" : "useId")}</Button>
          {ready && <Button variant="secondary" data-action="manage-gitlab" onClick={() => manage(true)}>{t("accessTitle")}</Button>}
          <Button variant="secondary" data-action="connect-gitlab" onClick={() => setConnecting(true)}>{t("gitLabTitle")}</Button>
        </div>
        <span>{t("notice")}</span>
      </> : <>
        <div className={styles.source}>
          <span>{t("connection")} · <bdi>{query.source}</bdi>{page && " · v" + page.sourceConnectionVersion}</span>
          {page && <time dateTime={page.observedAt}>{page.observedAt.slice(0, 19).replace("T", " ")} UTC</time>}
        </div>
        {!result ? <span role="status">{t("loading")}</span> : !page ?
          <Alert status="warning"><span role="alert">{t(result.error === "changed" ? "changedSource" : "discoveryFailed")}</span></Alert> :
          choices ? <>
            <div role="status">{submitted ? t(busy ? "saving" : "recorded") : t("confirmHint")}</div>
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
            <ChoiceGroup legend={t("choosePage")}>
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
      </>}
    </div>
  </Wizard.Page>;
}

function Identity({ spec }: { spec: RepositoryBindingSpec }) {
  const t = useTranslations("ProjectRepositories");
  return <span className={styles.identity}>
    <strong><bdi>{spec.repositoryPath}</bdi></strong>
    <span>{t("branch")} · <bdi>{spec.trustedDefaultBranch}</bdi>　{t("external")} · <bdi>{spec.externalRepositoryId}</bdi></span>
  </span>;
}

function GitLabConnection({ client, onExpired, onDenied, onBack }: Pick<Props, "client" | "onExpired" | "onDenied"> & {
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
  const valid = validName.test(connectionId) && validGitLabOrigin(endpointOrigin) && validGitLabRef(fetchCredentialRef) &&
    (draft.gitLabAccess !== "PERSONAL" || !!draft.gitLabOAuthRef && draft.gitLabOAuthRef !== fetchCredentialRef && validGitLabRef(draft.gitLabOAuthRef));
  function update(field: keyof GitLabSource, value: string) {
    intent.current = undefined;
    setError(undefined);
    setDraft({ ...draft, [field]: value });
  }
  async function connect() {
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
  return <Wizard.Page title={t("gitLabTitle")} back={{ label: t("choose"), onClick: back }} busy={busy} onSubmit={connect}
    actions={<>
      <Button type="button" variant="secondary" onClick={back} disabled={busy}>{t("cancel")}</Button>
      <Button type="submit" data-action="create-gitlab" disabled={busy || !valid} loading={busy}>{t("gitLabCreate")}</Button>
    </>}>
    <div className={styles.picker} data-gitlab-connection="">
      <span>{t("gitLabNotice")}</span>
      <FormField width="medium" label={t("connectionId")} error={connectionId && !validName.test(connectionId) ? t("gitLabIdHint") : undefined}>
        <Input ref={initial} name="gitlab-id" required placeholder="gitlab-team" autoComplete="off" value={connectionId} maxLength={63}
          onChange={e => update("connectionId", e.currentTarget.value)} />
      </FormField>
      <FormField width="medium" label={t("gitLabOrigin")} error={endpointOrigin && !validGitLabOrigin(endpointOrigin) ? t("gitLabOriginHint") : undefined}>
        <Input name="gitlab-origin" required type="url" autoComplete="off" placeholder="https://gitlab.example.com" value={endpointOrigin} maxLength={512}
          onChange={e => update("endpointOrigin", e.currentTarget.value.replace(/^(https:\/\/[^/]+)\/$/, "$1"))} />
      </FormField>
      <FormField.Section title={t("credentialsAndAccess")} divided>
        <FormField width="medium" label={t("gitLabRef")} hint={t("gitLabRefHint")} replaceHintOnError error={fetchCredentialRef && !validGitLabRef(fetchCredentialRef) ? t("gitLabRefError") : undefined}>
          <Input name="gitlab-ref" required autoComplete="off" placeholder="gitlab-project-api" value={fetchCredentialRef} maxLength={128}
            onChange={e => update("fetchCredentialRef", e.currentTarget.value)} />
        </FormField>
        <GitLabPolicy policy={draft.gitLabAccess ?? "TEAM"} team={fetchCredentialRef} oauth={draft.gitLabOAuthRef ?? ""}
          onPolicy={value => {
            intent.current = undefined; setError(undefined);
            setDraft({ connectionId, endpointOrigin, fetchCredentialRef, ...(value !== "TEAM" ? { gitLabAccess: value } : {}) });
          }} onApp={value => update("gitLabOAuthRef", value)} />
      </FormField.Section>
      {error && <Alert status="warning"><span role="alert">{t(error)}</span></Alert>}
    </div>
  </Wizard.Page>;
}

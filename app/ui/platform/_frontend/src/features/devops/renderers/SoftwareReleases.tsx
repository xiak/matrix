"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { GitCommitHorizontal, Package, Pencil, Plus, RefreshCw, Tag } from "lucide-react";
import {
  Alert, Badge, Button, Checkbox, Dialog, EmptyState, FormField, Input, NativeSelect, RegionSpinner,
  ContentPage, Table, TablePagination, TextArea, UserReference, useCursorPagination, useTableHistory, type CursorPosition
} from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { limits, validText } from "../domain/requirement";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import {
  softwareReleasesClient, validTag, type ReleaseFields, type ReleaseIntent, type ReleaseSource,
  type ReleaseSummary, type SoftwareRelease
} from "../repositories/softwareReleases";
import { SupplyChainDialog } from "./SupplyChain";
import { useProjectRead } from "./useProjectRead";
import styles from "./SoftwareReleases.module.css";

const releaseDirectory = Symbol("release-directory");
type Position = { pipeline: string; pages: string[]; cursor: CursorPosition };

type Props = {
  tenant: string; project: ResourceChoice; pipelines: ResourceChoice[]; credential: string; routes: DeliveryRoutes;
  initialPipeline?: string; source?: ReleaseSource; salesClosed: boolean;
  onPipeline(id: string): void; onBack(): void; onExpired(): void;
};
type Client = ReturnType<typeof softwareReleasesClient>;
type Context = Pick<Props, "onExpired"> & { client: Client; onDenied(): void };
type Selection = { tag: string; asset?: never; summary?: ReleaseSummary } | { asset: ReleaseSource; tag?: never; summary?: never };

function Timestamp({ value }: { value: string }) {
  return <time title={value} dateTime={value}>{value.slice(0, 19).replace("T", " ")} UTC</time>;
}

function Labels({ item }: { item: ReleaseSummary }) {
  const t = useTranslations("SoftwareReleases");
  return <span className={styles.labels}>
    <Badge status={item.state === "DRAFT" ? "neutral" : "success"}>{t(item.state)}</Badge>
    {item.prerelease && <Badge status="warning">{t("prerelease")}</Badge>}
  </span>;
}

export default function SoftwareReleases(props: Props) {
  const t = useTranslations("SoftwareReleases");
  const { tenant, project, credential, routes, onExpired, onBack, salesClosed } = props;
  const choices = props.pipelines.filter(p => p.projectId === project.id);
  const history = useTableHistory<Position>(releaseDirectory, true, JSON.stringify([routes.devops, tenant, project.id]));
  const initial = props.source?.pipelineId ?? props.initialPipeline ?? history.position?.pipeline;
  const [chosen, choose] = useState(() => choices.find(p => p.id === initial)?.id ?? choices[0]?.id);
  const pipeline = choices.find(p => p.id === chosen);
  const [selection, select] = useState<Selection | undefined>(() => props.source && props.source.pipelineId === pipeline?.id &&
    !salesClosed ? { asset: props.source } : undefined);
  const position = history.position?.pipeline === chosen ? history.position : undefined;
  const [pages, browse] = useState<string[]>(() => position?.pages ?? []);
  const [cursor, resume] = useState(position?.cursor);
  const [revision, refresh] = useState(0);
  const [denied, deny] = useState(false);
  const [picking, pick] = useState(false);
  const [busy, pending] = useState(false);
  const top = useRef<HTMLElement>(null);
  const reveal = useCallback(() => {
    top.current?.focus({ preventScroll: true });
    top.current?.scrollIntoView?.({ block: "start", inline: "nearest" });
  }, []);
  useLayoutEffect(reveal, [reveal, selection, denied]);
  const client = useMemo(() => softwareReleasesClient(tenant, project.id, chosen ?? "", credential, routes),
    [tenant, project.id, chosen, credential, routes]);
  function reset() { history.forget(); resume(undefined); pick(false); browse([]); select(undefined); }
  const context = { client, onExpired, onDenied: () => { reset(); deny(true); } };
  const list = !selection || denied;
  return <section ref={top} className={styles.workspace} data-software-releases={project.id} aria-label={t("heading")} tabIndex={-1}>
    <ContentPage.Heading title={t(list ? "heading" : "details")} scrollKey={list ? "release-directory" : "release-record"}
      back={{ action: "back", label: t(!list ? "heading" : props.source ? "changes" : "back"),
        parentLabel: !list ? t("heading") : props.source ? t("changes") : "DevOps", disabled: busy,
        onClick: () => list ? onBack() : select(undefined) }}
      actions={pipeline && list && <>
        {!denied && !salesClosed && <Button data-action="new-release" size="small" variant="secondary" aria-haspopup="dialog" onClick={() => pick(true)}>
          <Plus aria-hidden />{t("create")}</Button>}
        <Button data-action="refresh-releases" iconOnly size="small" variant="ghost" aria-label={t("refresh")} title={t("refresh")}
          onClick={() => { deny(false); refresh(revision + 1); }}><RefreshCw aria-hidden /></Button>
      </>} />
    {pipeline && !list && <div className={styles.line}><strong>{project.name}</strong>
      <span className={styles.muted}>{t("pipeline")} · {pipeline.id}</span></div>}
    {list && <div className={styles.toolbar}>
      {pipeline && <NativeSelect name="release-pipeline" value={pipeline.id} aria-label={t("pipeline")} title={pipeline.id}
        onChange={(event) => {
          const id = event.currentTarget.value;
          reset(); deny(false); choose(id); props.onPipeline(id);
        }}>
        {choices.map(p => <option key={p.id} value={p.id}>{p.name}{p.id === p.name ? "" : " · " + p.id}</option>)}
      </NativeSelect>}
      <span className={styles.muted}>{project.name}</span>
    </div>}
    {!pipeline ? <EmptyState compact icon={<Tag />} title={t("noPipeline")} /> :
      denied ? <Alert status="warning">{t("denied")}</Alert> : !selection ? <>
        <Directory key={pipeline.id} {...context} pages={pages} browse={browse} revision={revision}
          initial={cursor} remember={value => history.remember({ pipeline: pipeline.id, pages, cursor: value })}
          open={(summary, value) => { resume(value); select({ tag: summary.tag, summary }); }} />
        {picking && !salesClosed && <AssetPicker {...context} close={() => pick(false)}
          choose={asset => { pick(false); select({ asset }); }} />}
      </> :
        <RecordPage key={selection.tag ?? selection.asset.artifactId} {...context} selection={selection} busy={busy}
          pending={pending} salesClosed={salesClosed} routes={routes} credential={credential} reveal={reveal}
          cancel={() => props.source && selection.asset ? onBack() : select(undefined)}
          reload={tag => select({ tag })} />}
  </section>;
}

function Directory({ client, onExpired, onDenied, pages, browse, revision, initial, remember, open }: Context & {
  pages: string[]; browse(pages: string[]): void; revision: number; initial?: CursorPosition;
  remember(cursor: CursorPosition): void; open(item: ReleaseSummary, cursor: CursorPosition): void;
}) {
  const t = useTranslations("SoftwareReleases");
  const pager = useTranslations("Collection");
  const after = pages.at(-1);
  const read = useMemo(() => (signal: AbortSignal) => client.list(after, signal), [client, after]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  }, 0, revision);
  const page = result?.data;
  const { paginate, pageSize, offsets } = useCursorPagination({
    index: pages.length, initial, first: () => browse([]),
    previous: after ? () => browse(pages.slice(0, -1)) : undefined,
    next: page?.nextAfter ? () => browse([...pages, page.nextAfter!]) : undefined
  });
  const visible = paginate(page?.items ?? []);
  useLayoutEffect(() => { if (page) remember({ pageSize, offsets }); }, [page, remember, pageSize, offsets]);
  const labels = [t("heading"), t("releaseState"), t("lastUpdated")];
  return <ContentPage.Directory>
    <Table compact={["main", "status", "detail"]} mobileLayout="grid" data-directory aria-label={t("heading")}
      className={styles.releases} aria-busy={!result || undefined}
      empty={result?.error ? <Alert status="warning">{t(result.error)}</Alert> :
        page && !page.items.length && <EmptyState compact icon={<Package />} title={t("empty")} description={t("emptyHint")} />}>
      <Table.Head labels={labels} />
      <tbody>{!result ? <Table.LoadingRows rows={6} labels={labels} columns={["identity", "status", "date"]} /> :
        visible.rows.map(item => <Table.Row key={item.tag} data-release-tag={item.tag} data-release-state={item.state}>
          <td data-label={labels[0]}>
            <Table.PrimaryAction data-action="open-release" onClick={() => open(item, { pageSize, offsets })}>{item.title}</Table.PrimaryAction>
            <div className={styles.muted}><bdi>{item.tag}</bdi></div>
          </td>
          <td data-label={labels[1]}><Labels item={item} /></td>
          <td data-label={labels[2]}><Timestamp value={item.updatedAt} /></td>
        </Table.Row>)}</tbody>
    </Table>
    {(!result?.error || after) && <Table.Footer note={t("scope")}>
      <TablePagination {...visible.controls} loading={!result} pageSizes={[10, 20]}
        labels={{ summary: pager("page", { page: visible.page }), pageSize: pager("pageSize"),
          previous: pager("previous"), next: pager("next") }} />
    </Table.Footer>}
  </ContentPage.Directory>;
}

function AssetPicker({ client, onExpired, onDenied, close, choose }: Context & {
  close(): void; choose(asset: ReleaseSource): void;
}) {
  const t = useTranslations("SoftwareReleases");
  const result = useProjectRead(client.assets, onExpired, ({ error }) => {
    if (error === "denied") onDenied();
  });
  return <Dialog open title={t("choose")} onClose={close} closeLabel={t("cancel")}>
    {!result ? <RegionSpinner label={t("loading")} /> : result.error ? <Alert status="warning">{t(result.error)}</Alert> :
      !result.data.length ? <EmptyState compact icon={<Package />} title={t("noAsset")} description={t("older")} /> :
        <div className={styles.picker}>
          <p>{t("older")}</p>
          {result.data.map(asset => <Button key={asset.artifactId} data-action="select-release-asset"
            data-artifact-id={asset.artifactId} variant="ghost" onClick={() => choose(asset)}>
            <span className={styles.tag}><Package aria-hidden />{asset.repository}</span>
            <span><GitCommitHorizontal aria-hidden /> {asset.mergeCommit.slice(0, 12)}</span>
            <code>{asset.manifestDigest}</code>
          </Button>)}
        </div>}
  </Dialog>;
}

function RecordPage({ selection, client, onExpired, onDenied, busy, pending, salesClosed, routes, credential, cancel, reload, reveal }:
  Context & Pick<Props, "salesClosed" | "routes" | "credential"> & {
    selection: Selection; busy: boolean; pending(value: boolean): void; cancel(): void; reload(tag: string): void; reveal(): void;
  }) {
  const t = useTranslations("SoftwareReleases");
  const [revision, refresh] = useState(0);
  const [saved, setSaved] = useState<SoftwareRelease>();
  const [editing, edit] = useState(!!selection.asset);
  const [confirming, confirm] = useState(false);
  const [checking, inspect] = useState(false);
  const [problem, fail] = useState<"unknown" | "invalid">();
  const [blocked, block] = useState<{ tag: string; reason: "changed" | "unavailable" | "missing" }>();
  const active = useRef<AbortController>(null);
  const intentKey = useRef<{ value: string; key: string }>(undefined);
  useEffect(() => () => active.current?.abort(), []);
  const read = useMemo(() => async (signal: AbortSignal) => selection.tag ?
    client.get(selection.tag, signal, selection.summary) : null, [client, selection]);
  const result = useProjectRead(read, onExpired, ({ error }) => { if (error === "denied") onDenied(); }, 0, revision);
  const item = saved ?? result?.data ?? undefined;
  const source = item ?? selection.asset;
  useLayoutEffect(reveal, [reveal, editing, item, problem, blocked, result?.error]);

  function reloadTag(tag: string) {
    if (active.current) return;
    fail(undefined); block(undefined); setSaved(undefined); edit(false); confirm(false); inspect(false);
    intentKey.current = undefined;
    if (selection.tag === tag) refresh(revision + 1);
    else reload(tag);
  }

  async function submit(intent: ReleaseIntent) {
    if (active.current || blocked || salesClosed || (intent.action === "PUBLISH" && !confirming)) return;
    const operation = new AbortController();
    active.current = operation;
    const value = JSON.stringify(intent);
    if (intentKey.current?.value !== value) intentKey.current = { value, key: requestToken("console-") };
    const timer = setTimeout(() => {
      operation.abort();
      active.current = null;
      pending(false);
      fail("unknown");
    }, 30000);
    operation.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    pending(true); fail(undefined); confirm(false);
    try {
      const receipt = await client.submit(intent, intentKey.current.key, operation.signal);
      if (operation.signal.aborted) return;
      intentKey.current = undefined;
      setSaved(receipt); edit(false);
    } catch (error) {
      if (operation.signal.aborted) return;
      const status = error instanceof HttpProblem ? error.status : 0;
      if (status === 401 || status === 403) {
        onDenied();
        if (status === 401) onExpired();
      } else if (status === 409 || status === 404 || status === 503) {
        block({ tag: intent.action === "SAVE" ? intent.fields.tag : intent.draft.tag,
          reason: status === 409 ? "changed" : status === 404 ? "missing" : "unavailable" });
      } else fail(status === 400 || status === 422 ? "invalid" : "unknown");
    } finally {
      clearTimeout(timer);
      if (!operation.signal.aborted) { active.current = null; pending(false); }
    }
  }

  const issue = blocked ?? (result?.error && selection.tag ? { tag: selection.tag, reason: result.error } : undefined);
  if (issue) return <section className={styles.stack}>
    <Alert status="warning">{t(issue.reason)}</Alert>
    <div className={styles.line}><Button data-action="reload-release" onClick={() => reloadTag(issue.tag)}>
      <RefreshCw aria-hidden />{t("reload")}</Button><bdi>{issue.tag}</bdi></div>
  </section>;
  if (!source) return <RegionSpinner label={t("loading")} />;
  const mutable = !salesClosed && item?.state === "DRAFT";
  const refreshButton = item && <Button variant="ghost" iconOnly data-action="reload-release"
    aria-label={t("refresh")} title={t("refresh")} disabled={busy} onClick={() => reloadTag(item.tag)}>
    <RefreshCw aria-hidden /></Button>;
  return <article className={styles.record} data-release-state={item?.state}
    data-release-version={item?.version} data-release-tag={item?.tag}>
    {problem && <Alert status="warning">{t(problem)}</Alert>}
    {editing && !salesClosed ?
      <Editor key={item?.version} item={item} source={source} busy={busy} cancel={() => {
        if (!item) return cancel();
        edit(false); fail(undefined);
      }} save={fields => void submit({ action: "SAVE", fields, source, draft: item })} /> :
      item ? <>
        <header className={styles.bar}>
          <div className={styles.stack}>
            <div className={styles.line}>
              <span className={styles.tag}><Tag aria-hidden />{item.tag}</span><Labels item={item} />
              {!mutable && refreshButton}
            </div>
            <h3>{item.title}</h3>
            <div className={styles.byline}>
              {t(item.state === "PUBLISHED" ? "publisher" : "editor")}
              <UserReference userId={item.actor} username={item.actors?.find(user => user.id === item.actor)?.username}
                label={t(item.state === "PUBLISHED" ? "publisher" : "editor")} />
              <Timestamp value={item.updatedAt} />
            </div>
          </div>
          {mutable && <div className={styles.line}>
            {refreshButton}
            <Button data-action="edit-release" variant="secondary" disabled={busy}
              onClick={() => edit(true)}><Pencil aria-hidden />{t("edit")}</Button>
            <Button data-action="publish-release" aria-haspopup="dialog" loading={busy}
              onClick={() => confirm(true)}>{t("publish")}</Button>
          </div>}
        </header>
        <div className={styles.split}>
          <section className={styles.stack}>
            <h4>{t("notes")}</h4>
            <p className={styles.notes}>{item.notes}</p>
            <p className={styles.muted}>{t("scope")}</p>
          </section>
          <aside className={styles.asset}>
            <Asset source={item} />
            <div className={styles.line} data-release-sbom={item.inventoryStatus}>
              <strong>SBOM</strong><span>{t(item.inventoryStatus)}</span>
            </div>
            <div><Button variant="secondary" data-action="release-supply-chain" aria-haspopup="dialog"
              disabled={busy} onClick={() => inspect(true)}>{t("evidence")}</Button></div>
            {checking && <Evidence client={client} item={item} routes={routes} credential={credential}
              onExpired={onExpired} onDenied={onDenied} close={() => inspect(false)} />}
          </aside>
        </div>
        {mutable && confirming && <Dialog open title={t("confirm")} closeLabel={t("cancel")} onClose={() => confirm(false)}
          footer={<><Button variant="secondary" onClick={() => confirm(false)}>{t("cancel")}</Button>
            <Button data-confirm="publish-release" onClick={() => void submit({ action: "PUBLISH", draft: item })}>
              {t("publish")}</Button></>}>
          <div className={styles.stack}>
            <strong>{item.title}</strong>
            <div className={styles.line}><Tag aria-hidden />{item.tag}<Badge status={item.prerelease ? "warning" : "info"}>
              {t(item.prerelease ? "prerelease" : "stable")}</Badge></div>
            <p>{item.projectId} / {item.pipelineId}</p>
            <Asset source={item} />
            <p>{t("confirmHint")}</p>
          </div>
        </Dialog>}
      </> : <Alert status="warning">{t("closed")}</Alert>}
  </article>;
}

function Asset({ source }: { source: ReleaseSource }) {
  const t = useTranslations("SoftwareReleases");
  return <div className={styles.stack} data-release-asset={source.artifactId}>
    <h4 className={styles.line}><Package aria-hidden />{t("asset")}</h4>
    <dl>
      <dt>{t("repository")}</dt><dd>{source.repository}</dd>
      <dt>{t("commit")}</dt><dd><code>{source.mergeCommit}</code></dd>
      <dt>{t("digest")}</dt><dd><code>{source.manifestDigest}</code></dd>
    </dl>
    <details><summary>{t("trace")}</summary>
      <dl>
        <dt>{t("artifactId")}</dt><dd><code>{source.artifactId}</code></dd>
        <dt>{t("run")}</dt><dd><code>{source.runId}</code></dd>
        <dt>{t("input")}</dt><dd><code>{source.inputDigest}</code></dd>
      </dl>
    </details>
  </div>;
}

function Editor({ source, item, busy, save, cancel }: {
  source: ReleaseSource; item?: SoftwareRelease; busy: boolean; save(value: ReleaseFields): void; cancel(): void;
}) {
  const t = useTranslations("SoftwareReleases");
  const [fields, set] = useState<ReleaseFields>({ tag: item?.tag ?? "", title: item?.title ?? "",
    notes: item?.notes ?? "", prerelease: item?.prerelease ?? false });
  const [checked, check] = useState(false);
  const fieldsValid = { tag: validTag(fields.tag), title: validText("title", fields.title), notes: validText("design", fields.notes) };
  return <form noValidate className={styles.split} onSubmit={event => {
    event.preventDefault();
    check(true);
    const invalid = Object.entries(fieldsValid).find(([, valid]) => !valid)?.[0];
    if (invalid) event.currentTarget.querySelector<HTMLElement>("#release-" + invalid)?.focus();
    else if (!busy) save(fields);
  }}>
    <fieldset disabled={busy} className={styles.stack}>
      <h3>{t(item ? "edit" : "create")}</h3>
      {(["tag", "title", "notes"] as const).map(name => {
        const Control = name === "notes" ? TextArea : Input;
        const invalid = checked && !fieldsValid[name];
        const id = "release-" + name;
        return <FormField key={name} label={t(name)} id={id} hint={name === "tag" ? t(item ? "locked" : "tagHint") : undefined}
          error={invalid ? name === "tag" ? t("tagError") : t("textError", { count: name === "notes" ? limits.design : limits.title }) : undefined}>
          <Control required id={id} name={id} autoComplete="off" value={fields[name]} invalid={invalid}
            readOnly={name === "tag" && !!item} onChange={e => set({ ...fields, [name]: e.currentTarget.value })} />
        </FormField>;
      })}
      <Checkbox name="release-prerelease" checked={fields.prerelease}
        onChange={event => set({ ...fields, prerelease: event.currentTarget.checked })}>{t("markPrerelease")}</Checkbox>
    </fieldset>
    <aside className={styles.asset}><Asset source={source} /><p className={styles.muted}>{t("scope")}</p></aside>
    <div className={styles.line}>
      <Button type="submit" loading={busy} data-action="save-release">{t("save")}</Button>
      <Button variant="secondary" disabled={busy} data-action="cancel-release" onClick={cancel}>{t("cancel")}</Button>
    </div>
  </form>;
}

function Evidence({ client, item, routes, credential, onExpired, onDenied, close }:
  Context & Pick<Props, "routes" | "credential"> & { item: SoftwareRelease; close(): void }) {
  const t = useTranslations("SoftwareReleases");
  const read = useMemo(() => (signal: AbortSignal) => client.evidence(item, signal), [client, item]);
  const result = useProjectRead(read, onExpired, ({ error }) => { if (error === "denied") onDenied(); });
  if (!result?.data) return <Dialog open title={t("evidence")} closeLabel={t("cancel")} onClose={close}>
    {result ? <Alert status="warning">{t(result.error === "changed" ? "sourceChanged" : result.error)}</Alert> :
      <RegionSpinner label={t("loading")} />}
  </Dialog>;
  return <SupplyChainDialog routes={routes} credential={credential} evidence={result.data} close={close}
    onExpired={onExpired} invalidate={reason => { if (reason === "denied") onDenied(); }} />;
}

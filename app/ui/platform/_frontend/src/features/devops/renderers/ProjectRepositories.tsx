"use client";

import { GitLabLink } from "./GitLabLink";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { BookMarked } from "lucide-react";
import { Alert, Badge, Button, CreateButton, PageHeader, Table } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { repositoryBindingsClient, type RepositoryBinding } from "../repositories/repositoryBindings";
import { DirectoryTable, UtcTimestamp, useDirectoryPagination } from "./DirectoryTable";
import { RepositoryBrowser, RepositoryPicker } from "./RepositoryPicker";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRepositories.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice; matrixLogin?: string;
  sourceId?: string; onChanges?(binding: string): void; onConnections(): void; salesClosed: boolean; backLabel: string; onBack(): void; onExpired(): void;
};
type Block = "denied" | "changed";
const colors = { READY: "success", PENDING: "info", UNAVAILABLE: "warning" } as const;

export default function ProjectRepositories({ routes, tenant, credential, project, matrixLogin, backLabel, onBack, onExpired, salesClosed, onChanges, onConnections, sourceId }: Props) {
  const t = useTranslations("ProjectRepositories");
  const client = useMemo(() => repositoryBindingsClient(routes, tenant, project.id, credential), [routes, tenant, project.id, credential]);
  const [cursors, browse] = useState<string[]>([]);
  const [revision, reload] = useState(0);
  const [connected, setConnected] = useState<string>();
  const [adding, setAdding] = useState<"address" | "browse">();
  const [blocked, block] = useState<Block>();
  const [accepted, markAccepted] = useState<Set<string>>(() => new Set());
  const attempts = useRef(new Map<string, string>());
  const top = useRef<HTMLElement>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const browseButton = useRef<HTMLButtonElement>(null);
  const restoreAdd = useRef<"address" | "browse">(undefined);
  const after = cursors.at(-1);
  const read = useCallback((signal: AbortSignal) => client.list(after, signal, sourceId), [client, after, sourceId]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    markAccepted(new Set());
    if (error && error !== "unavailable") attempts.current.clear();
  }, 0, revision);
  const problem = blocked ?? result?.error;
  const reset = problem === "denied" || problem === "missing" || problem === "changed";
  const page = blocked ? undefined : result?.data;
  useEffect(() => {
    if (adding || !restoreAdd.current || !result) return;
    // The console frame registers and focuses its heading when the list remounts.
    const frame = requestAnimationFrame(() => {
      const trigger = restoreAdd.current === "browse" ? browseButton : addButton;
      restoreAdd.current = undefined;
      trigger.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [adding, result]);
  const pagination = useDirectoryPagination({
    cursors, browse, next: page?.nextAfter, onChange() {
      top.current?.focus();
      top.current?.scrollIntoView?.({ block: "start" });
    }
  });
  const visible = pagination.paginate(page?.items ?? []);
  const columns = Table.columns({
    path: { label: t("repository"), shape: "identity", compact: "main" },
    binding: { label: t("identity"), shape: "identity" },
    branch: { label: t("branch"), shape: "text" },
    health: { label: t("health"), shape: "status", compact: "summary" },
    observed: { label: t("observedAt"), shape: "date" },
    actions: { label: t("actions"), shape: "action", compact: "action" }
  });

  function restart() {
    browse([]);
    pagination.reset();
  }
  function refresh() {
    setConnected(undefined);
    if (reset) restart();
    block(undefined);
    reload(value => value + 1);
  }
  function stop(reason: Block) {
    attempts.current.clear();
    block(reason);
    top.current?.focus();
  }
  // Keep the key only for this intent if a response is lost or the page is refreshed mid-request.
  async function recheck(item: RepositoryBinding, signal: AbortSignal) {
    const identity = JSON.stringify([item.metadata.id, item.metadata.resourceVersion, item.contentDigest]);
    const key = attempts.current.get(identity) ?? requestToken("console-");
    attempts.current.set(identity, key);
    await client.recheck(item, key, signal);
    if (!signal.aborted) {
      attempts.current.delete(identity);
      markAccepted(current => new Set(current).add(item.metadata.id));
    }
  }

  const error = problem && <Alert status="warning"><span role="alert">{t(problem === "missing" ? "denied" : problem)}</span></Alert>;
  const access = !salesClosed ? page?.access : undefined;
  const Editor = adding === "browse" ? RepositoryBrowser : RepositoryPicker;
  if (adding && (adding === "browse" ? access?.discover : access?.address)) return <section className={styles.workspace} data-project-repositories={project.id}>
    <Editor client={client} project={project} matrixLogin={matrixLogin}
      onExpired={onExpired} onDenied={() => { setAdding(undefined); stop("denied"); }}
      onClose={(submitted, addedPath) => {
        restoreAdd.current = adding;
        setAdding(undefined);
        if (submitted) { restart(); refresh(); setConnected(addedPath); }
      }} />
  </section>;
  return <section className={styles.workspace} ref={top} tabIndex={-1} aria-label={t("title")} data-project-repositories={project.id}>
    <PageHeader title={t("title")} scrollKey="project-repositories" focus
      back={{ label: backLabel, onClick: onBack }} context={sourceId ? project.name + " · " + t("connection") + " " + sourceId : project.name}
      refresh={{ action: "refresh-repositories", label: t(reset ? "restart" : "refresh"), refreshing: !result, onClick: refresh }}
      actions={!sourceId && access && (access.discover ? <>
        <Button variant={access.address ? "ghost" : "primary"} ref={browseButton} data-action="browse-repositories"
          onClick={() => { setConnected(undefined); setAdding("browse"); }}>{t("browse")}</Button>
        {access.address && <CreateButton ref={addButton} data-action="add-repository" label={t("add")}
          onClick={() => { setConnected(undefined); setAdding("address"); }} />}
      </> : <Button variant="ghost" data-action="view-connections" onClick={onConnections}>{t("viewConnections")}</Button>)} />
    {!salesClosed && page && !access && <Alert status="warning">{t("accessUnknown")}</Alert>}
    {connected && page && <Alert status="success"><span role="status">{t("connected", { path: connected })}</span></Alert>}
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {reset ? error :
      <DirectoryTable aria-label={t("title")} columns={columns} className={styles.table} page={visible} loading={!result}
        error={error}
        empty={{ icon: <BookMarked />, title: t("empty"), description: t(sourceId ? "emptySource" : access && !access.discover ? "emptyConnections" : "emptyHint") }}>
        {item => {
          const { metadata, spec, status } = item;
          const label = spec.sourceConnectionId + " · " + spec.repositoryPath;
          const nameStart = spec.repositoryPath.lastIndexOf("/") + 1;
          return <Table.Row key={metadata.id} data-repository-binding={metadata.id} data-health={status.health}
            detailLabel={t("details") + " · " + label}>
            <td {...columns.cell("path")}>
              <GitLabLink site={page?.gitLab?.find(s => s.repositoryBindingId === metadata.id)} binding={metadata.id} target={{ kind: "repository" }}>
                <strong>{spec.repositoryPath.slice(0, nameStart)}<wbr />{spec.repositoryPath.slice(nameStart)}</strong>
              </GitLabLink>
              <small>{t("connection")} · {spec.sourceConnectionId}</small>
              {onChanges && <Table.PrimaryAction data-action="repository-changes"
                aria-label={t("viewChanges") + " · " + label} onClick={() => onChanges(metadata.id)}>{t("viewChanges")}</Table.PrimaryAction>}
            </td>
            <td {...columns.cell("binding")}>
              {metadata.name !== metadata.id && <div>{metadata.name}</div>}
              <div>{t("binding")} · <bdi>{metadata.id}</bdi></div>
              <small>{t("external")} · <bdi>{spec.externalRepositoryId}</bdi></small>
            </td>
            <td {...columns.cell("branch")}><bdi>{spec.trustedDefaultBranch}</bdi></td>
            <td {...columns.cell("health")}>
              <Badge status={colors[status.health]}>{t(status.health)}</Badge>
              {status.reason !== "OBSERVED" && <small>{t(status.reason)}</small>}
            </td>
            <td {...columns.cell("observed")}><UtcTimestamp value={status.observedAt} /></td>
            <td {...columns.cell("actions")}>{!access?.recheck.includes(metadata.id) ? t("readOnly") :
              <Recheck label={label} accepted={accepted.has(metadata.id)} submit={signal => recheck(item, signal)} stop={stop} onExpired={onExpired} />}
            </td>
          </Table.Row>;
        }}
      </DirectoryTable>}
  </section>;
}

function Recheck({ label, accepted, submit, stop, onExpired }: {
  label: string; accepted: boolean; submit(signal: AbortSignal): Promise<void>; stop(reason: Block): void; onExpired(): void;
}) {
  const t = useTranslations("ProjectRepositories");
  const [pending, update] = useState<"sending" | "uncertain">();
  const state = accepted ? "accepted" : pending;
  const request = useRef<AbortController>(undefined);
  useLayoutEffect(() => () => request.current?.abort(), []);
  async function send() {
    if (request.current || state === "accepted") return;
    const controller = new AbortController();
    request.current = controller;
    update("sending");
    const timer = setTimeout(() => {
      controller.abort();
      request.current = undefined;
      update("uncertain");
    }, 15000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      await submit(controller.signal);
      if (!controller.signal.aborted) update(undefined);
    } catch (error) {
      if (controller.signal.aborted) return;
      const code = error instanceof HttpProblem ? error.status : 0;
      if (code === 401) onExpired();
      else if (code === 403 || code === 404) stop("denied");
      else if (code === 409 || code === 412) stop("changed");
      else update("uncertain");
    } finally {
      clearTimeout(timer);
      if (request.current === controller) request.current = undefined;
    }
  }
  const caption = t(state === "uncertain" ? "retry" : "recheck");
  return <>
    <Button data-action="recheck-repository" size="small" variant="secondary" aria-label={caption + " · " + label}
      title={t("scope")} aria-description={t("scope")}
      loading={state === "sending"} disabled={state === "accepted"} onClick={send}>{caption}</Button>
    <div role="status" data-recheck-state={state}>
      {(state === "accepted" || state === "uncertain") && <small>{t(state)}</small>}
    </div>
  </>;
}

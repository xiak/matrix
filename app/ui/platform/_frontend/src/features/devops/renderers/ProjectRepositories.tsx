"use client";

import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { BookMarked, Plus } from "lucide-react";
import { Alert, Badge, Button, ContentPage, EmptyState, Table, TablePagination } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes } from "../repositories/delivery";
import type { ResourceChoice } from "../repositories/provisioning";
import { repositoryBindingsClient, type RepositoryBinding } from "../repositories/repositoryBindings";
import { RepositoryPicker } from "./RepositoryPicker";
import { useProjectRead } from "./useProjectRead";
import styles from "./ProjectRepositories.module.css";

type Props = {
  routes: DeliveryRoutes; tenant: string; credential: string; project: ResourceChoice;
  salesClosed: boolean; onBack(): void; onExpired(): void;
};
type Block = "denied" | "changed";
const colors = { READY: "success", PENDING: "info", UNAVAILABLE: "warning" } as const;

export default function ProjectRepositories({ routes, tenant, credential, project, onBack, onExpired, salesClosed }: Props) {
  const t = useTranslations("ProjectRepositories");
  const pager = useTranslations("ProjectChanges");
  const client = useMemo(() => repositoryBindingsClient(routes, tenant, project.id, credential), [routes, tenant, project.id, credential]);
  const [cursors, browse] = useState<string[]>([]);
  const [revision, reload] = useState(0);
  const [adding, setAdding] = useState(false);
  const [blocked, block] = useState<Block>();
  const attempts = useRef(new Map<string, string>());
  const top = useRef<HTMLElement>(null);
  const after = cursors.at(-1);
  const read = useCallback((signal: AbortSignal) => client.list(after, signal), [client, after]);
  const result = useProjectRead(read, onExpired, ({ error }) => {
    if (error && error !== "unavailable") attempts.current.clear();
  }, 0, revision);
  const problem = blocked ?? result?.error;
  const reset = problem === "denied" || problem === "missing" || problem === "changed";
  const page = blocked ? undefined : result?.data;
  const next = page?.nextAfter;
  const labels = [t("repository"), t("identity"), t("branch"), t("health"), t("observedAt"), t("actions")];

  function refresh() {
    if (reset) browse([]);
    block(undefined);
    reload(value => value + 1);
  }
  function turn(pages: string[]) {
    browse(pages);
    top.current?.focus();
    top.current?.scrollIntoView?.({ block: "start" });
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
    if (!signal.aborted) attempts.current.delete(identity);
  }

  if (adding && page && !salesClosed) return <section className={styles.workspace} data-project-repositories={project.id}>
    <ContentPage.Heading title={t("title")} scrollKey="add-repository" />
    <RepositoryPicker client={client} project={project}
      onExpired={onExpired} onDenied={() => { setAdding(false); stop("denied"); }}
      onClose={submitted => {
        setAdding(false);
        if (submitted) { browse([]); refresh(); }
      }} />
  </section>;
  return <section className={styles.workspace} ref={top} tabIndex={-1} aria-label={t("title")} data-project-repositories={project.id}>
    <ContentPage.Heading title={t("title")} scrollKey="project-repositories" focus
      back={{ action: "back", label: t("back"), placement: "above", onClick: onBack }}
      refresh={{ action: "refresh-repositories", label: t(reset ? "restart" : "refresh"), refreshing: !result, onClick: refresh }} />
    <div className={styles.summary}>
      <span>{t("project")} <strong><bdi>{project.name}</bdi>{project.id !== project.name && <> · <bdi>{project.id}</bdi></>}</strong></span>
      <span>{t(salesClosed ? "closed" : "scope")}</span>
      {!salesClosed && page && <Button className={styles.add} data-action="add-repository"
        onClick={() => setAdding(true)}><Plus aria-hidden="true" />{t("add")}</Button>}
    </div>
    <ContentPage.Directory>
      {problem ? <Alert status="warning"><span role="alert">{t(problem === "missing" ? "denied" : problem)}</span></Alert> :
        <Table compact={["main", "detail", "detail", "summary", "detail", "action"]} mobileLayout="grid"
          aria-label={t("title")} aria-busy={!result} className={styles.table} data-directory
          empty={page && !page.items.length && <EmptyState compact icon={<BookMarked />} title={t("empty")} description={t("emptyHint")} />}>
          <Table.Head labels={labels} />
          <tbody>{!result ? <Table.LoadingRows rows={5} labels={labels} columns={["identity", "identity", "text", "status", "date", "action"]} /> :
            page?.items.map(item => {
              const { metadata, spec, status } = item;
              const label = spec.sourceConnectionId + " · " + spec.repositoryPath;
              const nameStart = spec.repositoryPath.lastIndexOf("/") + 1;
              return <Table.Row key={metadata.id} data-repository-binding={metadata.id} data-health={status.health}
                detailLabel={t("details") + " · " + label}>
                <td data-label={labels[0]}>
                  <strong>{spec.repositoryPath.slice(0, nameStart)}<wbr />{spec.repositoryPath.slice(nameStart)}</strong>
                  <small>{t("connection")} · {spec.sourceConnectionId}</small>
                </td>
                <td data-label={labels[1]}>
                  <div>{metadata.name}</div>
                  <small>{t("binding")} · {metadata.id}</small>
                  <small>{t("external")} · {spec.externalRepositoryId}</small>
                </td>
                <td data-label={labels[2]}><bdi>{spec.trustedDefaultBranch}</bdi></td>
                <td data-label={labels[3]}>
                  <Badge status={colors[status.health]}>{t(status.health)}</Badge>
                  {status.reason !== "OBSERVED" && <small>{t(status.reason)}</small>}
                </td>
                <td data-label={labels[4]}>
                  <time dateTime={status.observedAt} title={status.observedAt}>
                    {status.observedAt.slice(0, 10)} <span>{status.observedAt.slice(11, 19)} UTC</span>
                  </time>
                </td>
                <td data-label={labels[5]}>{salesClosed ? t("readOnly") :
                  <Recheck label={label} submit={signal => recheck(item, signal)} stop={stop} onExpired={onExpired} />}
                </td>
              </Table.Row>;
            })}</tbody>
        </Table>}
      {!reset && (after || next) && <Table.Footer>
        <TablePagination mode="cursor" labels={{ summary: pager("page", { page: cursors.length + 1 }),
          previous: pager("previous"), next: pager("next") }} loading={!result}
          previous={after ? () => turn(cursors.slice(0, -1)) : undefined}
          next={next ? () => turn([...cursors, next]) : undefined} />
      </Table.Footer>}
    </ContentPage.Directory>
  </section>;
}

function Recheck({ label, submit, stop, onExpired }: {
  label: string; submit(signal: AbortSignal): Promise<void>; stop(reason: Block): void; onExpired(): void;
}) {
  const t = useTranslations("ProjectRepositories");
  const [state, update] = useState<"sending" | "accepted" | "uncertain">();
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
      if (!controller.signal.aborted) update("accepted");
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
      loading={state === "sending"} disabled={state === "accepted"} onClick={send}>{caption}</Button>
    <div role="status" data-recheck-state={state}>
      {(state === "accepted" || state === "uncertain") && <small>{t(state)}</small>}
    </div>
  </>;
}

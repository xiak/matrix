"use client";

import { useEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Boxes, GitBranch, Layers3, Plus, RefreshCw, Server } from "lucide-react";
import { Alert, Badge, Button, FormField, Input, Typography } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import { namePattern, setupClient, type Directory } from "../repositories/provisioning";
import PipelineConsole from "./PipelineConsole";
import styles from "./PipelineConsole.module.css";

type WorkspaceProps = {
  tenant: string; credential: string; version: string; salesClosed: boolean;
  git: boolean; zot: boolean; hosting: boolean; canProvision: boolean;
};

type Failure = "denied" | "unavailable" | "changed";
const failure = (error: unknown): Failure => error instanceof HttpProblem
  ? error.status === 401 || error.status === 403 ? "denied" : error.status === 409 ? "changed" : "unavailable"
  : "unavailable";

export default function DevOpsWorkspace(props: WorkspaceProps) {
  return <Workspace key={JSON.stringify([props.tenant, props.credential])} {...props} />;
}

function Workspace({ tenant, credential, version, salesClosed, git, zot, hosting, canProvision }: WorkspaceProps) {
  const t = useTranslations("PipelineConsole");
  const expire = useExpireEffectiveCredential();
  const [directory, setDirectory] = useState<Directory>();
  const [problem, setProblem] = useState<Failure>();
  const [partial, setPartial] = useState<{ connections?: Failure; pipelines?: Failure }>({});
  const [project, setProject] = useState("");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [opening, setOpening] = useState(false);
  const action = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    const client = setupClient(tenant, credential, signal);
    const deadline = setTimeout(() => { controller.abort(); setProblem("unavailable"); }, 30000);
    async function read() {
      try {
        const projects = await client.resources("projects");
        const [pools, pipelines] = await Promise.allSettled([
          client.resources("source-connections"), client.resources("pipelines")
        ]);
        if (signal.aborted) return;
        for (const response of [pools, pipelines]) {
          if (response.status === "rejected" && response.reason instanceof HttpProblem && response.reason.status === 401) {
            expire(credential);
            setProblem("denied");
            return;
          }
        }
        setPartial({ connections: pools.status === "rejected" ? failure(pools.reason) : undefined,
          pipelines: pipelines.status === "rejected" ? failure(pipelines.reason) : undefined });
        setProject((id) => projects.some((item) => item.id === id) ? id : projects[0]?.id ?? "");
        setDirectory({ projects, connections: pools.status === "fulfilled" ? pools.value : [],
          pipelines: pipelines.status === "fulfilled" ? pipelines.value : [] });
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof HttpProblem && err.status === 401) expire(credential);
        setProblem(failure(err));
      } finally { clearTimeout(deadline); }
    }
    void read();
    return () => { clearTimeout(deadline); controller.abort(); action.current?.abort(); };
  }, [tenant, credential, expire, attempt]);

  const refresh = () => {
    setDirectory(undefined);
    setProblem(undefined);
    setAttempt((n) => n + 1);
  };
  const open = async () => {
    if (salesClosed || action.current || !name) return;
    const controller = new AbortController();
    action.current = controller;
    setOpening(true);
    setProblem(undefined);
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      await setupClient(tenant, credential, controller.signal).openProject(name);
      if (controller.signal.aborted) return;
      setProject(name);
      setAdding(false);
      setName("");
      refresh();
    } catch (err) {
      if (err instanceof HttpProblem && err.status === 401) expire(credential);
      setProblem(failure(err));
    } finally { clearTimeout(timer); action.current = null; setOpening(false); }
  };
  const active = Boolean(directory?.projects.length);
  const products = [[GitBranch, "Gitea", git], [Boxes, "Zot", zot], [Server, t("hosting"), hosting]] as const;
  return <div className={styles.workspace}>
    <div className={styles.header}>
      <div className={styles.line}><Layers3 aria-hidden /><Typography.Title as="h2" level={2}>DevOps</Typography.Title>
        <Badge status="neutral">{version}</Badge></div>
      <Button variant="ghost" disabled={opening || (!directory && !problem)} onClick={refresh}>
        <RefreshCw aria-hidden />{t("reloadResources")}
      </Button>
    </div>
    <div className={styles.resources}>
      {products.map(([Icon, name, present]) => <div key={name} className={styles.line}>
        <Icon aria-hidden /><strong>{name}</strong><Badge status={present ? "success" : "neutral"}>
          {t(present ? "installed" : "notInstalled")}</Badge>
      </div>)}
    </div>
    {salesClosed && <Alert status="warning">{t("closed")}</Alert>}
    {problem && <Alert status="warning">{t(problem)}</Alert>}
    {!problem && !directory && <p role="status">{t("loadingWorkspace")}</p>}
    {directory && <>
      {active && <div className={styles.header}>
        <FormField label={t("project")}><select className={styles.select} name="project" value={project}
          disabled={opening} onChange={(event) => setProject(event.currentTarget.value)}>
          {directory.projects.map((item) => <option key={item.id} value={item.id}>{item.name}{item.name !== item.id ? " · " + item.id : ""}</option>)}
        </select></FormField>
        <div className={styles.line}>
          <Typography.Text tone="muted">{t("pipelineCount", { count: directory.pipelines.filter((item) => item.projectId === project).length })}</Typography.Text>
          {!salesClosed && <Button variant="ghost" disabled={opening} onClick={() => setAdding(!adding)}>
            <Plus aria-hidden />{t("addProject")}</Button>}
        </div>
      </div>}
      {(!active || adding) && !salesClosed && <form className={styles.activation} onSubmit={(e) => { e.preventDefault(); void open(); }}>
        <Typography.Title as="h3" level={3}>{t(active ? "addProject" : "activateProduct")}</Typography.Title>
        <Typography.Text tone="muted">{t(active ? "nameHint" : "activateHint")}</Typography.Text>
        <div className={styles.lookup}>
          <FormField label={t("projectName")}><Input name="project-name" pattern={namePattern} maxLength={63} autoComplete="off"
            value={name} placeholder="commerce" required disabled={opening} onChange={(e) => setName(e.currentTarget.value)} /></FormField>
          <Button type="submit" disabled={!name || opening}>{t(active ? "createProject" : "openProduct")}</Button>
        </div>
      </form>}
      {partial.connections && <Alert status="warning">{t("connection")} · {t(partial.connections)}</Alert>}
      {partial.pipelines && <Alert status="warning">{t("pipeline")} · {t(partial.pipelines)}</Alert>}
      {active && !partial.connections && !directory.connections.length && <Alert status="warning">{t("noSlots")}</Alert>}
      {active && <PipelineConsole key={project} tenant={tenant} credential={credential} project={project}
        directory={directory} canCreate={git && zot && !salesClosed && !partial.pipelines} hosting={hosting} canProvision={canProvision}
        onCreated={(item) => {
          if (!directory.pipelines.some((p) => p.id === item.pipelineId)) setDirectory({ ...directory,
            pipelines: [...directory.pipelines, { name: item.pipelineId, id: item.pipelineId, projectId: item.projectId }] });
        }} />}
    </>}
  </div>;
}

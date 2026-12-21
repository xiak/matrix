"use client";

import { useEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, Boxes, CheckCheck, GitBranch, Server } from "lucide-react";
import { Alert, Badge, Button, FormField, Input, Typography } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { Timeline } from "../repositories/delivery";
import { entryPattern, namePattern, setupClient, type Slot, type Stage } from "../repositories/provisioning";
import styles from "./PipelineConsole.module.css";

type Props = { tenant: string; credential: string; onClose: () => void; onReady: (result: Timeline) => void };
type Failure = "invalidSetup" | "changed" | "denied" | "unavailable" | "noSlots" | "observeFailed" | "hookPending";
export function PipelineSetup({ tenant, credential, onClose, onReady }: Props) {
  const t = useTranslations("PipelineConsole");
  const expire = useExpireEffectiveCredential();
  const current = useRef<AbortController | null>(null);
  const [alias, setAlias] = useState("");
  const [pool, setPool] = useState<Slot[]>([]);
  const [slot, setSlot] = useState<Slot>();
  const [draft, setDraft] = useState({ project: "", binding: "", pipeline: "", entry: ".", deploy: false });
  const [stage, setStage] = useState<Stage | "discover">();
  const [failure, setFailure] = useState<Failure>();
  useEffect(() => () => current.current?.abort(), []);
  const busy = Boolean(stage);
  const profile = slot?.profile;
  const host = profile?.target;
  const submit = async () => {
    if (busy || current.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    current.current = controller;
    const deadline = setTimeout(() => {
      controller.abort();
      if (current.current === controller) { setFailure("unavailable"); setStage(undefined); current.current = null; }
    }, 180000);
    setFailure(undefined);
    try {
      const client = setupClient(tenant, credential, signal);
      if (!slot) {
        setStage("discover");
        const slots = await client.pool(alias);
        if (!signal.aborted) {
          setPool(slots);
          if (!slots.length) setFailure("noSlots");
        }
      } else {
        const timeline = await client.create(draft, slot, (s) => { if (!signal.aborted) setStage(s); });
        if (!signal.aborted) onReady(timeline);
      }
    } catch (error) {
      if (signal.aborted) return;
      const problem = error instanceof HttpProblem ? error : undefined;
      if (problem?.status === 401) expire(credential);
      setFailure(problem?.status === 401 || problem?.status === 403 ? "denied" :
        problem?.status === 409 ? "changed" : problem?.status === 400 ? "invalidSetup" :
        problem?.code === "SOURCE_NOT_READY" ? "observeFailed" : problem?.code === "EXECUTOR_NOT_READY" ? "hookPending" : "unavailable");
    } finally {
      clearTimeout(deadline);
      if (!signal.aborted && current.current === controller) { current.current = null; setStage(undefined); }
    }
  };
  return <form className={styles.setup} onSubmit={(event) => { event.preventDefault(); void submit(); }}
    aria-label={t("create")} aria-busy={busy}>
    <div className={styles.header}>
      <Typography.Title as="h3" level={3}><GitBranch aria-hidden />{t("create")}</Typography.Title>
      <Button type="button" variant="ghost" onClick={onClose}>{t("closeSetup")}</Button>
    </div>
    <ol className={styles.steps}>
      <li aria-current={slot ? undefined : "step"}>{t("pickSource")}</li>
      <li aria-current={slot && !busy ? "step" : undefined}>{t("buildTarget")}</li>
      <li aria-current={slot && busy ? "step" : undefined}>{t("activate")}</li>
    </ol>
    {!profile ? <>
      <div className={styles.lookup}>
        <FormField label={t("connection")}><Input name="connection" value={alias} pattern={namePattern} required
          maxLength={63} autoComplete="off" disabled={busy} placeholder="team-gitea"
          onChange={(e) => { setAlias(e.currentTarget.value); setPool([]); setFailure(undefined); }} /></FormField>
        <Button type="submit" disabled={busy || !alias}>{t("discover")}</Button>
      </div>
      <Typography.Text tone="muted">{t("sourceHint")}</Typography.Text>
      {pool.map((item) => <div className={styles.route} key={item.profile.id}>
        <div><strong><GitBranch aria-hidden /> {item.profile.binding.repositoryPath}</strong>
          <code>{item.profile.binding.trustedDefaultBranch}</code></div>
        <div><strong><Server aria-hidden /> {item.profile.id}</strong>
          <Badge status={item.online ? "success" : "neutral"}>{item.online ? t("online") : t("offline")}</Badge></div>
        <div><strong><Boxes aria-hidden /> {item.profile.repository}</strong>
          <span>{item.profile.target?.deploymentId ?? t("publishOnly")}</span></div>
        <Button type="button" disabled={!item.online || busy} onClick={() => {
          setFailure(undefined); setSlot(item);
          setDraft((current) => ({ ...current, pipeline: item.assignment?.pipelineId ?? current.pipeline,
            deploy: item.assignment?.command.deploy ?? false, entry: item.assignment?.command.package || "." }));
        }}>{item.assignment ? t("continueSetup") : t("choose")}<ArrowRight aria-hidden /></Button>
      </div>)}
    </> : <>
      <div className={styles.line}>
        <GitBranch aria-hidden /><strong>{profile.binding.repositoryPath}</strong><code>{profile.binding.trustedDefaultBranch}</code>
        <Server aria-hidden />{profile.id}<Badge status="success">{t("online")}</Badge>
        <Button type="button" variant="ghost" disabled={busy} onClick={() => { setSlot(undefined); setPool([]); setFailure(undefined); }}>{t("change")}</Button>
      </div>
      <div className={styles.fields}>
        {(["project", "binding", "pipeline"] as const).map((field) => <FormField key={field} label={t(field)}>
          <Input name={"new-" + field} required pattern={namePattern} maxLength={63} autoComplete="off" value={draft[field]}
            placeholder={field === "project" ? "commerce" : field === "binding" ? "orders-repo" : "orders-release"} disabled={busy}
            onChange={(e) => setDraft({ ...draft, [field]: e.currentTarget.value })} />
        </FormField>)}
      </div>
      <Typography.Text tone="muted">{t("nameHint")}</Typography.Text>
      <div className={styles.fields}>
        <div>
          <FormField label={t("entry")}><Input name="go-entry" value={draft.entry} required disabled={busy}
            maxLength={69} pattern={entryPattern} onChange={(e) => setDraft({ ...draft, entry: e.currentTarget.value })} /></FormField>
          <Typography.Text tone="muted">{t("entryHint")}</Typography.Text>
        </div>
        <div><strong>{t("verification")}</strong><p>Go 1.26 · Linux/amd64</p>
          <code>go test ./... · go vet ./...</code></div>
        <div><strong>{t("destination")}</strong><p>Zot · {profile.repository}</p>
          <code title={profile.registryPin}>{profile.registryPin.slice(0, 23)}…</code></div>
      </div>
      <div className={styles.actions}>
        <Button type="button" disabled={busy} variant={draft.deploy ? "ghost" : "primary"} aria-pressed={!draft.deploy}
          onClick={() => setDraft({ ...draft, deploy: false })}>{t("publishOnly")}</Button>
        <Button type="button" disabled={busy || !host} variant={draft.deploy ? "primary" : "ghost"} aria-pressed={draft.deploy}
          onClick={() => setDraft({ ...draft, deploy: true })}>{t("autoDeploy")}</Button>
      </div>
      {draft.deploy && host ? <dl className={styles.properties}>
        <dt>{t("target")}</dt><dd>{host.applicationId} / {host.deploymentId} / {host.component}</dd>
        <dt>{t("generation")}</dt><dd>{host.generation} → {host.generation + 1}</dd>
      </dl> : <Typography.Text tone="muted">{host ? t("noHandoff") : t("noGrant")}</Typography.Text>}
      <Typography.Text tone="muted">{t("triggerHint")}</Typography.Text>
      <div className={styles.actions}><Button type="submit" disabled={busy}>
        <CheckCheck aria-hidden />{t("confirm")}</Button></div>
    </>}
    {stage && <p role="status">{t(stage)}…</p>}
    {failure && <Alert status="warning">{t(failure)}</Alert>}
  </form>;
}

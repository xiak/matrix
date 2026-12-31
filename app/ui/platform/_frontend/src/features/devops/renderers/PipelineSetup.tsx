"use client";

import { lazy, Suspense, useEffect, useLayoutEffect, useReducer, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight, Boxes, CheckCheck, GitBranch, Server } from "lucide-react";
import { RefreshButton, Checkbox, ChoiceGroup, NativeSelect, Radio, Alert, Badge, Button, FormActions, FormField, Input, PageHeader, Spinner, Steps, Typography } from "@ui/xiak";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";
import type { DeliveryRoutes, Timeline } from "../repositories/delivery";
import { entryPattern, namePattern, setupClient, type Slot, type Stage, type ResourceChoice, type Location } from "../repositories/provisioning";
import { canVerifyPoolResume, registrationClient, samePoolSettings, type Catalog, type PoolPolicy, type Registration } from "../repositories/registration";
import styles from "./PipelineConsole.module.css";

const PoolDelegation = lazy(() => import("./ExecutorDelegation").then(m => ({ default: m.PoolDelegation })));

type Props = {
  routes: DeliveryRoutes; project: string; projectName: string; backLabel: string; connections: ResourceChoice[];
  hosting: boolean; canProvision: boolean; salesClosed: boolean; manage: boolean; tenant: string; credential: string;
  onClose: () => void; onReady: (result: Timeline) => void;
};
type Failure = "registrationPending" | "deploymentPending" | "invalidSetup" | "changed" | "denied" | "unavailable" | "noSlots" | "observeFailed" | "hookPending";
const resourceName = new RegExp("^" + namePattern + "$");
const entryPoint = new RegExp("^" + entryPattern + "$");
const repositoryPattern = "team/[a-z0-9]+(?:[._\\-][a-z0-9]+)*";
const repositoryPath = new RegExp("^" + repositoryPattern + "$");

export function PipelineSetup(props: Props) {
  // Only the project context and the explanation outlive a rejected source.
  const [attempt, discardSource] = useReducer((value: number) => value + 1, 0);
  const [failure, setFailure] = useState<Failure>();
  return <SetupForm key={attempt} {...props} failure={failure} setFailure={setFailure} discardSource={discardSource} />;
}

function SetupForm({ routes, project, projectName, backLabel, connections, hosting, canProvision, salesClosed, manage, tenant, credential,
  onClose, onReady, failure, setFailure, discardSource }: Props & {
  failure?: Failure; setFailure(value?: Failure): void; discardSource(): void;
}) {
  const t = useTranslations("PipelineConsole");
  const expire = useExpireEffectiveCredential();
  const current = useRef<AbortController | null>(null);
  const [alias, setAlias] = useState("");
  const [pool, setPool] = useState<Slot[]>([]);
  const [catalog, setCatalog] = useState<Catalog>();
  const [selection, setSelection] = useState<Registration>({ executorId: "", repository: "", externalRepositoryId: "",
    authorizeRepository: false, hosting: "none", applicationId: "", deploymentId: "", component: "web" });
  const [targets, setTargets] = useState<Location[]>([]);
  const [slot, setSlot] = useState<Slot>();
  const heading = useRef<HTMLElement>(null);
  const step = slot ? "build" : catalog ? "pool" : pool.length ? "repositories" : "connection";
  useLayoutEffect(() => {
    heading.current?.scrollIntoView?.({ block: "start" });
  }, [step]);
  const [draft, setDraft] = useState({ project, binding: "", pipeline: "", entry: ".", deploy: false });
  const [policy, setPolicy] = useState<PoolPolicy>({ id: "", parallelism: 1, paused: false, version: 0 });
  const [stage, setStage] = useState<Stage | "discover" | "savingPool">();
  useEffect(() => () => current.current?.abort(), []);
  const busy = Boolean(stage);
  const profile = slot?.profile;
  const host = profile?.target;
  const saved = catalog?.policy;
  const nodes = catalog?.capacity.nodes ?? [];
  const managed = nodes.length > 0 && nodes.every((node) => node.power);
  const selected = policy.nodeIds ? policy.nodeIds.split(",") : [];
  const maxNodes = nodes.length ? selected.length : 2;
  const selectNode = (id: string) => {
    const ids = selected.includes(id) ? selected.filter((item) => item !== id) : [...selected, id].sort();
    const limit = Math.min(policy.parallelism, Math.max(ids.length, 1));
    const minNodes = policy.recycleSeconds && !policy.minNodes ? undefined : Math.min(policy.minNodes ?? 1, limit);
    setPolicy({ ...policy, parallelism: limit, minNodes, nodeIds: ids.join(","),
      ...(managed ? { recycleSeconds: policy.recycleSeconds ?? 120 } : {}) });
  };
  const settingsChanged = !saved?.version || !samePoolSettings(saved, policy);
  const dirty = settingsChanged || saved.paused !== policy.paused;
  const verifyResume = !!catalog && canVerifyPoolResume(catalog);
  const canSave = Boolean(catalog && dirty && !busy && maxNodes > 0 &&
    (verifyResume ? !salesClosed && !policy.paused && !settingsChanged : catalog.online || policy.paused) &&
    resourceName.test(policy.id));
  const submit = async (action?: "add" | "save" | "refresh" | "targets" | "provision") => {
    if (busy || current.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    current.current = controller;
    const deadline = setTimeout(() => {
      controller.abort();
      if (current.current === controller) { setFailure("unavailable"); setStage(undefined); current.current = null; }
    }, 180000);
    setFailure(undefined);
    let writingPolicy = false;
    try {
      const client = setupClient(tenant, credential, signal, routes);
      const environment = registrationClient(tenant, credential, signal, routes);
      if (catalog && (action === "targets" || action === "provision")) {
        if (!hosting || dirty || policy.paused || !catalog.online) return;
        setStage("establish");
        const created = action === "provision" && canProvision ? await environment.provision(selection, catalog) : undefined;
        const available = created ? [created] : await environment.targets();
        if (!signal.aborted) {
          setTargets(available.filter((item) => !catalog.members.some((member) => member.target?.deploymentId === item.deploymentId)));
          setSelection((current) => ({ ...current, hosting: "existing", selectedTarget: undefined, authorizeRepository: false,
            applicationId: "", deploymentId: "", component: "" }));
        }
        return;
      }
      const refreshPool = async () => {
        const refreshed = await environment.catalog(alias);
        if (!signal.aborted) {
          setCatalog(refreshed);
          setPolicy(refreshed.policy);
        }
      };
      if (action === "refresh" && !dirty) {
        setStage("discover");
        await refreshPool();
        return;
      }
      if (catalog && (action === "save" || manage)) {
        if (!canSave) return;
        setStage("savingPool");
        if (verifyResume) setPolicy(catalog.policy);
        writingPolicy = true;
        const next = await environment.configure(catalog, { ...policy, version: catalog.policy.version + 1 });
        writingPolicy = false;
        if (!signal.aborted) {
          setCatalog({ ...catalog, canVerifyResume: false, policy: next });
          setSelection((c) => ({ ...c, authorizeRepository: false }));
          setPolicy(next);
          if (verifyResume) await refreshPool();
        }
      } else if (catalog) {
        if (dirty || policy.paused) return;
        const registered = await environment.register(selection, catalog, (s) => { if (!signal.aborted) setStage(s); });
        if (!signal.aborted) {
          setCatalog(undefined);
          setSlot(registered);
          setDraft((value) => ({ ...value, deploy: Boolean(registered.profile.target) }));
        }
      } else if (!slot) {
        setStage("discover");
        const slots = action === "add" ? pool : await client.pool(alias);
        if (manage || action === "add" || !slots.length) {
          const available = await environment.catalog(alias);
          if (!signal.aborted) {
            setPool(slots);
            setTargets([]);
            setPolicy(available.policy.version ? available.policy : { id: alias, parallelism: 1, paused: false, version: 0 });
            setSelection({ executorId: "", repository: "", externalRepositoryId: "", authorizeRepository: false,
              hosting: "none", applicationId: "", deploymentId: "", component: "web" });
            setCatalog(available);
          }
        } else if (!signal.aborted) setPool(slots);
      } else {
        const timeline = await client.create(draft, slot, (s) => { if (!signal.aborted) setStage(s); });
        if (!signal.aborted) onReady(timeline);
      }
    } catch (error) {
      if (signal.aborted) return;
      const problem = error instanceof HttpProblem ? error : undefined;
      const status = problem?.status;
      const denied = status === 401 || status === 403 || status === 404;
      const noSlots = status === 409 && problem?.code !== "SETUP_CHANGED" && !slot && !catalog && !pool.length;
      // A denied management write leaves the last read policy in force. The
      // subsequent capacity read has its own authorization.
      const policyRefused = manage && writingPolicy && status === 403;
      if (status === 401) expire(credential);
      if ((denied && !policyRefused) || (status === 409 && !noSlots)) discardSource();
      setFailure(denied ? "denied" :
        problem?.code === "REGISTRATION_PENDING" ? "registrationPending" : problem?.code === "DEPLOYMENT_PENDING" ? "deploymentPending" :
        noSlots ? "noSlots" : status === 409 ? "changed" : status === 400 ? "invalidSetup" :
        problem?.code === "SOURCE_NOT_READY" ? "observeFailed" : problem?.code === "EXECUTOR_NOT_READY" ? "hookPending" : "unavailable");
    } finally {
      clearTimeout(deadline);
      if (!signal.aborted && current.current === controller) { current.current = null; setStage(undefined); }
    }
  };
  return <form className={styles.setup} data-page-editor="" data-compact={step === "connection" || undefined}
    onFocus={FormActions.revealField}
    onKeyDown={event => {
      if (busy || event.defaultPrevented || event.key !== "Escape" || event.nativeEvent.isComposing ||
        (event.target as HTMLElement).closest("dialog")) return;
      event.preventDefault();
      event.stopPropagation();
      onClose();
    }}
    onSubmit={(event) => { event.preventDefault(); void submit(selection.hosting === "new" && catalog ? "provision" : undefined); }}
    aria-label={t(manage ? "manage" : "create")} aria-busy={busy}>
    <PageHeader key={step} ref={heading} focus title={t(manage ? "manage" : "create")} context={projectName}
      back={{ label: backLabel, disabled: busy, onClick: onClose }} />
    {!manage && <Steps label={t("create")} current={slot ? busy ? 2 : 1 : 0}
      items={(["pickSource", "buildTarget", "activate"] as const).map((id) => ({ id, label: t(id) }))} />}
    {catalog ? <>
      <FormField.Section title={t("sharedPool")} disabled={busy}>
        <div className={styles.line}>
          <strong>{alias}</strong>
          <Badge data-pool-capacity={catalog.online ? "ONLINE" : "OFFLINE"} status={catalog.online ? "success" : "warning"}>
            {catalog.online ? t("online") : t("offline")}
          </Badge>
          {saved?.version ? <Typography.Text tone="muted">
            {t("poolSummary", { count: catalog.members.length, limit: saved.parallelism, version: saved.version })}
          </Typography.Text> : null}
          {manage && saved?.version ? <Suspense fallback={<Spinner />}>
            <PoolDelegation key={JSON.stringify([alias, saved.id])} routes={routes}
              tenant={tenant} credential={credential} catalog={catalog} salesClosed={salesClosed} />
          </Suspense> : null}
        </div>
        <FormField width="medium" label={t("poolName")} error={policy.id && !resourceName.test(policy.id) && t("resourceNameError")}>
          <Input name="poolId" value={policy.id} disabled={Boolean(saved?.version)}
            pattern={namePattern} maxLength={63} required autoComplete="off"
            onChange={(e) => setPolicy({ ...policy, id: e.currentTarget.value })} /></FormField>
        {nodes.length > 0 && <>
          <div className={styles.header}>
            <strong>{t("poolNodes", { selected: selected.length, total: nodes.length })}</strong>
            {manage && <RefreshButton disabled={dirty || busy} refreshing={stage === "discover"} label={t("refreshNodes")}
              onClick={() => void submit("refresh")} />}
          </div>
          <Typography.Text tone="muted">{t(managed ? "hostHint" : "nodeHint")}</Typography.Text>
          <div className={styles.nodeList}>
            {nodes.map((n) => <Checkbox key={n.id} className={styles.choice} name="poolNode" value={n.id} checked={selected.includes(n.id)}
                disabled={!catalog.online && Boolean(saved?.version)} onChange={() => selectNode(n.id)}>
              <strong>{n.name}</strong>
              {n.power && <span title={n.instanceId}>{t(`hostState.${catalog.online ? n.power : "UNAVAILABLE"}`)}
                {n.instanceId ? " · " + n.instanceId.slice(0, 8) : ""}</span>}
              <Typography.Text tone="muted">{t(`nodeState.${catalog.online ? n.state : "OFFLINE"}`)}</Typography.Text>
            </Checkbox>)}
          </div>
          {managed && selected.length > 0 && <ChoiceGroup layout="buttons" legend={t("recycle")}>
            {[30, 120, 600].map((seconds) =>
              <Button key={seconds} type="button" disabled={verifyResume} aria-pressed={policy.recycleSeconds === seconds}
                variant="ghost"
                onClick={() => setPolicy({ ...policy, recycleSeconds: seconds })}>{t("idle", { seconds })}</Button>)}
          </ChoiceGroup>}
          {selected.length > 0 && <ChoiceGroup layout="buttons" legend={t("minNodes")}>
            {managed && <Button type="button" disabled={verifyResume} aria-pressed={!policy.minNodes} variant="ghost"
              onClick={() => setPolicy({ ...policy, minNodes: undefined })}>{t("scaleZero")}</Button>}
            {Array.from({ length: policy.parallelism }, (_, i) => i + 1).map((count) =>
              <Button key={count} type="button" disabled={verifyResume} aria-pressed={policy.minNodes === count}
                variant="ghost"
                onClick={() => setPolicy({ ...policy, minNodes: count })}>{t("warm", { count })}</Button>)}
          </ChoiceGroup>}
        </>}
        {maxNodes > 0 && <ChoiceGroup layout="buttons" legend={t("budget")}>
          {Array.from({ length: maxNodes }, (_, i) => i + 1).map((limit) => <Button key={limit} type="button" disabled={verifyResume} aria-pressed={policy.parallelism === limit}
            variant="ghost"
            onClick={() => setPolicy({ ...policy, parallelism: limit, ...(policy.minNodes ? { minNodes: Math.min(policy.minNodes, limit) } : {}) })}>{t("workers", { count: limit })}</Button>)}
        </ChoiceGroup>}
        {verifyResume ? <Typography.Text tone="muted" data-verify-resume>{t("verifyResume")}</Typography.Text>
          : <Typography.Text tone="muted">{t("poolHint")}</Typography.Text>}
        <FormActions layout="inline" hint={!dirty && (policy.paused || catalog.online) &&
          <Badge status={policy.paused ? "warning" : "success"}>{t(policy.paused ? "poolPaused" : "poolSaved")}</Badge>}>
          <Button type="button" variant="secondary" data-action="toggle-pool-pause" aria-pressed={policy.paused}
            disabled={!!saved?.paused && policy.paused && (salesClosed || (!catalog.online && !verifyResume))}
            onClick={() => setPolicy({ ...policy, paused: !policy.paused })}>{t(policy.paused ? "resumePool" : "pausePool")}</Button>
          <Button type="button" data-action="save-pool" loading={stage === "savingPool"} disabled={!canSave} onClick={() => void submit("save")}>{t("savePool")}</Button>
        </FormActions>
      </FormField.Section>
      {manage ? <>
        <Typography.Text tone="muted">{t("membersHint")}</Typography.Text>
        {catalog.members.map((m) => {
          const member = pool.find((x) => x.profile.id === m.id);
          return <div className={styles.route} key={m.id}>
            <div><strong>{m.binding.repositoryPath}</strong><code>{m.repository}</code>
              {m.target && <code>{m.target.applicationId} / {m.target.deploymentId} / {m.target.component}</code>}</div>
            <div><strong>{m.id}</strong><code>{member?.assignment?.pipelineId ?? t("unassigned")}</code></div>
            <Badge status={member?.online ? "success" : "neutral"}>{t(!member?.online ? "offline" :
              member.assignment?.command.paused ? "paused" : "online")}</Badge>
          </div>;
        })}
        <Button type="button" variant="ghost" disabled={busy} onClick={() => { setCatalog(undefined); setPool([]); setFailure(undefined); }}>{t("change")}</Button>
      </> : <RegistrationFields hosting={hosting} canProvision={canProvision} targets={targets}
        loadTargets={() => void submit("targets")} value={selection} change={setSelection} catalog={catalog}
        busy={busy || dirty || policy.paused || !catalog.online}
        back={() => { if (!busy) { setCatalog(undefined); setFailure(undefined); } }} />}
    </> : !profile ? <>
      <FormField label={t("connection")}>
        <NativeSelect name="connection" value={alias} required disabled={busy}
          onChange={(e) => { setAlias(e.currentTarget.value); setPool([]); setFailure(undefined); }}>
          <option value="">{t("pickConnection")}</option>
          {connections.map((item) => <option key={item.id} value={item.id}>{item.name}{item.name !== item.id ? " · " + item.id : ""}</option>)}
        </NativeSelect>
      </FormField>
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
      <FormActions>
        <Button type="submit" variant={pool.length ? "secondary" : "primary"} loading={stage === "discover"}
          disabled={busy || !alias}>{t(manage ? "openPool" : "discover")}</Button>
        {pool.length > 0 && <Button type="button" disabled={busy}
          onClick={() => void submit("add")}>{t("joinPool")}<ArrowRight aria-hidden /></Button>}
      </FormActions>
    </> : <>
      <div className={styles.line}>
        <GitBranch aria-hidden /><strong>{profile.binding.repositoryPath}</strong><code>{profile.binding.trustedDefaultBranch}</code>
        <Server aria-hidden />{profile.id}<Badge status="success">{t("online")}</Badge>
        <Button type="button" variant="ghost" disabled={busy} onClick={() => { setSlot(undefined); setPool([]); setFailure(undefined); }}>{t("change")}</Button>
      </div>
      <FormField.Group columns={3}>
        <div className={styles.fieldInfo}><strong>{t("project")}</strong><code>{project}</code></div>
        {(["binding", "pipeline"] as const).map((field) => <FormField key={field} label={t(field)}
          error={draft[field] && !resourceName.test(draft[field]) && t("resourceNameError")}>
          <Input name={"new-" + field} required pattern={namePattern} maxLength={63} autoComplete="off" value={draft[field]}
            placeholder={field === "binding" ? "orders-repo" : "orders-release"} disabled={busy}
            onChange={(e) => setDraft({ ...draft, [field]: e.currentTarget.value })} />
        </FormField>)}
      </FormField.Group>
      <Typography.Text tone="muted">{t("nameHint")}</Typography.Text>
      <FormField.Group columns={3}>
        <FormField label={t("entry")} hint={t("entryHint")} error={draft.entry && !entryPoint.test(draft.entry) && t("entryHint")}>
          <Input name="go-entry" value={draft.entry} required disabled={busy}
            maxLength={69} pattern={entryPattern} onChange={(e) => setDraft({ ...draft, entry: e.currentTarget.value })} /></FormField>
        <div className={styles.fieldInfo}><strong>{t("verification")}</strong><p>Go 1.26 · Linux/amd64</p>
          <code>go test ./... · go vet ./...</code></div>
        <div className={styles.fieldInfo}><strong>{t("destination")}</strong><p>Zot · {profile.repository}</p>
          <code title={profile.registryPin}>{profile.registryPin.slice(0, 23)}…</code></div>
      </FormField.Group>
      <ChoiceGroup layout="buttons" legend={t("target")}>
        <Button type="button" disabled={busy} variant="ghost" aria-pressed={!draft.deploy}
          onClick={() => setDraft({ ...draft, deploy: false })}>{t("publishOnly")}</Button>
        <Button type="button" disabled={busy || !host} variant="ghost" aria-pressed={draft.deploy}
          onClick={() => setDraft({ ...draft, deploy: true })}>{t("autoDeploy")}</Button>
      </ChoiceGroup>
      {draft.deploy && host ? <dl className={styles.properties}>
        <dt>{t("target")}</dt><dd>{host.applicationId} / {host.deploymentId} / {host.component}</dd>
        <dt>{t("generation")}</dt><dd>{host.generation} → {host.generation + 1}</dd>
      </dl> : <Typography.Text tone="muted">{host ? t("noHandoff") : t("noGrant")}</Typography.Text>}
      <Typography.Text tone="muted">{t("triggerHint")}</Typography.Text>
      <FormActions>
        <Button type="submit" loading={busy}><CheckCheck aria-hidden />{t("confirm")}</Button>
      </FormActions>
    </>}
    {stage && <p role="status">{t(stage)}…</p>}
    {failure && <Alert status="warning">{t(failure)}</Alert>}
  </form>;
}

function RegistrationFields({ catalog, value, change, busy, back, hosting, canProvision, targets, loadTargets }: {
  hosting: boolean; canProvision: boolean; targets: Location[]; loadTargets(): void;
  catalog: Catalog; value: Registration; change: (value: Registration) => void; busy: boolean; back: () => void;
}) {
  const t = useTranslations("PipelineConsole");
  const options = catalog.capacity;
  const patch = (v: Partial<Registration>) => change({ ...value, authorizeRepository: false, ...v });
  const selected = options.repositories.find((item) => item.externalRepositoryId === value.externalRepositoryId);
  const field = (key: "executorId" | "applicationId" | "deploymentId" | "component", hint: string) =>
    <FormField key={key} label={t(key)} error={value[key] && !resourceName.test(value[key]) && t("resourceNameError")}>
      <Input name={key} autoComplete="off" required disabled={busy} pattern={namePattern}
      maxLength={key === "applicationId" && value.hosting === "new" ? 50 : 63} placeholder={hint}
      value={value[key]} onChange={(e) => patch({ [key]: e.currentTarget.value })}/></FormField>;
  return <>
    <FormField.Section title={t("register")} actions={
      <Button type="button" variant="ghost" onClick={back}>{t("change")}</Button>
    }>
      <Typography.Text tone="muted">{t("registerHint")}</Typography.Text>
      <FormField.Group columns={3}>
        {field("executorId", "orders-runner")}
        <FormField label={t("zotPath")} error={!options.artifactRepositories && value.repository &&
          !repositoryPath.test(value.repository) && t("repositoryPathError")}>{options.artifactRepositories ?
          <NativeSelect required disabled={busy} name="repository" value={value.repository}
            onChange={(e) => patch({ repository: e.currentTarget.value })}>
            <option value="">{t("pickRepository")}</option>
            {options.artifactRepositories.map((path) => <option key={path} value={path}
              disabled={catalog.members.some((item) => item.repository === path && item.id !== value.executorId)}>{path}</option>)}
          </NativeSelect> : <Input name="repository" required maxLength={128} autoComplete="off"
          disabled={busy} placeholder="team/orders" pattern={repositoryPattern}
          value={value.repository} onChange={(e) => patch({ repository: e.currentTarget.value })} />}</FormField>
        <div className={styles.fieldInfo}><strong>{t("environment")}</strong><code>{options.sourceConnectionId} · Linux/amd64</code>
          <code title={options.registryPin}>Zot · {options.registryPin.slice(0, 19)}…</code></div>
      </FormField.Group>
      <ChoiceGroup legend={t("permission")} required disabled={busy}>
        {options.repositories.map((b) => <Radio key={b.externalRepositoryId} name="repositoryId" value={b.externalRepositoryId} required
            description={<code>{b.trustedDefaultBranch}</code>}
            checked={b.externalRepositoryId === value.externalRepositoryId}
            onChange={() => patch({ externalRepositoryId: b.externalRepositoryId, authorizeRepository: false })}>
          <strong>{b.repositoryPath}</strong>
        </Radio>)}
      </ChoiceGroup>
      <ChoiceGroup layout="buttons" legend={t("target")}>
        {(["none","existing","new"] as const).map((mode) => <Button key={mode} type="button"
          disabled={busy || (mode !== "none" && (!hosting || !options.hosting)) || (mode === "new" && (!canProvision || !options.starter))}
          variant="ghost" aria-pressed={mode === value.hosting}
          onClick={() => mode === "existing" ? loadTargets() :
            patch({ hosting: mode, selectedTarget: undefined, applicationId: "", deploymentId: "", component: "web" })}>{t(mode === "new" ? "newApp" : mode === "existing" ? "liveApp" : "publishOnly")}</Button>)}
      </ChoiceGroup>
      {!hosting && <Typography.Text tone="muted">{t("noHosting")}</Typography.Text>}
      {value.hosting === "existing" && <ChoiceGroup legend={t("liveHint")} required={targets.length > 0} disabled={busy}>
        {!targets.length && <p>{t("noTargets")}</p>}
        {targets.map((item) => <Radio key={item.deploymentId + "/" + item.component} name="hostTarget" required value={item.deploymentId + "/" + item.component}
            description={<code>{t("generation")} {item.generation} · v{item.resourceVersion}</code>}
            checked={value.selectedTarget === item} onChange={() => patch({ applicationId: item.applicationId,
              deploymentId: item.deploymentId, component: item.component, selectedTarget: item })}>
          <strong>{item.applicationId} / {item.deploymentId} / {item.component}</strong>
        </Radio>)}
      </ChoiceGroup>}
      {value.hosting === "new" && <>
        <FormField.Group columns={3}>
          {field("applicationId","orders")}{field("deploymentId","orders-production")}{field("component","web")}
        </FormField.Group>
        {options.starter && <div className={styles.line}>
          <Typography.Text tone="muted">{t("starterHint")}</Typography.Text>
          <code>{options.starter.placementPolicyId} · {options.starter.locator} · {options.starter.digest.slice(0,19)}…</code>
          <code>{options.starter.secretId} / {options.starter.secretVersion}</code>
        </div>}
      </>}
    </FormField.Section>
    {value.hosting === "new" ? <FormActions>
      <Button type="submit" disabled={busy || !canProvision || !value.applicationId || !value.deploymentId || !value.component}>{t("provision")}</Button>
    </FormActions> : <>
      <FormField.Section title={t("reviewAccess")} disabled={busy}>
        <div className={styles.line}>
          <code>{catalog.policy.id} · {value.executorId || "—"}</code>
          <strong>{selected?.repositoryPath ?? "—"} → Zot / {value.repository || "—"}</strong>
          <code>{value.hosting === "none" ? t("publishOnly") : value.selectedTarget ?
            value.deploymentId + " / " + value.component : t("noSelection")}</code>
        </div>
        <Checkbox name="authorizeRepository" required disabled={!selected || !value.executorId || !value.repository ||
            (value.hosting === "existing" && !value.selectedTarget)} checked={value.authorizeRepository}
            onChange={(e) => patch({ authorizeRepository: e.currentTarget.checked })}>
          <span>{t("authorizeRepository")} {value.selectedTarget && t("authorizeTarget")}</span>
        </Checkbox>
      </FormField.Section>
      <FormActions>
        <Button type="submit" disabled={busy || !value.authorizeRepository}>{t("grant")}<ArrowRight aria-hidden /></Button>
      </FormActions>
    </>}
  </>;
}

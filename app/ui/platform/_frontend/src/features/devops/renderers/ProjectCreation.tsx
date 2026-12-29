import { useEffect, useId, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Building2 } from "lucide-react";
import { Alert, Button, FormField, Input, Typography, Wizard } from "@ui/xiak";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";
import { pipelineID, type DeliveryRoutes } from "../repositories/delivery";
import { projectNamePattern, setupClient, type ResourceChoice } from "../repositories/provisioning";
import styles from "./PipelineConsole.module.css";

type Notice = "readOnlyDemo" | "createDenied" | "createConflict" | "autoProjectConflict" | "projectLimit" | "createUnconfirmed" | "createdNoRead" | "createdUnconfirmed";

export default function ProjectCreation({ tenant, credential, routes, projects, busy, setBusy, backLabel, onClose, onCreated, onExpired, onPreview }: {
  tenant: string; credential: string; routes: DeliveryRoutes; projects: ResourceChoice[];
  backLabel?: string; busy: boolean; setBusy(value: boolean): void; onClose(): void;
  onCreated(project: ResourceChoice): void; onExpired(): void; onPreview?(project: ResourceChoice): void;
}) {
  const t = useTranslations("PipelineConsole");
  const form = useId();
  const first = projects.length === 0;
  const nameInput = useRef<HTMLInputElement>(null);
  const pending = useRef<AbortController | null>(null);
  const key = useRef<string | undefined>(undefined);
  const [name, setName] = useState("");
  const [customId, setCustomId] = useState("");
  const assigned = useRef<string>(undefined);
  const [notice, setNotice] = useState<Notice>();
  const [created, setCreated] = useState(false);
  const readOnly = notice === "readOnlyDemo";
  const title = name.trim();
  const invalidName = !projectNamePattern.test(title);
  const taken = (id: string) => projects.some(project => project.id === id);
  const idError = !customId ? undefined : !pipelineID.test(customId) ? t("projectIdHint") :
    taken(customId) ? t("duplicateProjectId") : undefined;
  const invalid = invalidName || !!idError;

  function projectId() {
    if (assigned.current) return assigned.current;
    const slug = title.toLowerCase().replace(/ +/g, "-");
    assigned.current = customId || (pipelineID.test(slug) && !taken(slug) ? slug : requestToken("project-").slice(0, 24));
    return assigned.current;
  }

  useEffect(() => {
    if (!first) nameInput.current?.focus();
    return () => {
      pending.current?.abort();
      pending.current = null;
      setBusy(false);
    };
  }, [first, setBusy]);

  function edit() {
    assigned.current = undefined;
    key.current = undefined;
    if (!readOnly) setNotice(undefined);
  }

  async function submit() {
    if (readOnly || invalid || busy || pending.current) return;
    const id = projectId();
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setNotice(undefined);
    const client = setupClient(tenant, credential, controller.signal, routes);
    let committed = created;
    const timer = setTimeout(() => {
      controller.abort();
      pending.current = null;
      setBusy(false);
      setNotice(committed ? "createdUnconfirmed" : "createUnconfirmed");
    }, 30000);
    controller.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
    try {
      if (!committed) {
        key.current ??= requestToken("console-");
        await client.createProject(id, title, key.current);
        if (controller.signal.aborted) return;
        committed = true;
        setCreated(true);
      }
      // A create grant does not authorize the workspace. Retry only the read after a receipt.
      const project = await client.projectById(id);
      if (!controller.signal.aborted) onCreated(project);
    } catch (error) {
      if (controller.signal.aborted) return;
      const { status, code } = error instanceof HttpProblem ? error : { status: 0, code: "" };
      if (status === 401) onExpired();
      else if (committed) setNotice(status === 403 ? "createdNoRead" : "createdUnconfirmed");
      else if (status === 403) setNotice(code === "READ_ONLY_DEMO" ? "readOnlyDemo" : "createDenied");
      else if (status === 409 && code !== "SETUP_CHANGED") {
        setNotice(customId ? "createConflict" : "autoProjectConflict");
      }
      else if (status === 429 && code === "RESOURCE_EXHAUSTED") setNotice("projectLimit");
      else setNotice("createUnconfirmed");
    } finally {
      clearTimeout(timer);
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  const submitButton = readOnly && onPreview
    ? <Button type="button" disabled={invalid} onClick={() => onPreview({ id: projectId(), name: title })}>{t("previewProject")}</Button>
    : <Button type="submit" disabled={invalid || readOnly} loading={busy}>
      {t(created ? "recheckProject" : first ? "openProduct" : "createProject")}
    </Button>;
  const nameError = name && invalidName ? t("projectNameRule") : undefined;
  return <Wizard.Page compact title={t(first ? "activateProduct" : "addProject")}
    back={backLabel ? { label: backLabel, onClick: onClose } : undefined}
    context={<div className={styles.projectTenant}><Building2 aria-hidden />{t("projectTenant")}<bdi>{tenant}</bdi></div>}
    busy={busy} onSubmit={() => void submit()} actions={<>
      {!first && <Button variant="secondary" type="button" disabled={busy} onClick={onClose}>
        {t(created ? "closeProjectForm" : "cancelProject")}
      </Button>}
      {submitButton}
    </>}>
    {first && <Typography.Text tone="muted">{t("activateHint")}</Typography.Text>}
    <FormField id={form + "-name"} label={t("projectName")} error={nameError}
      labelAction={<span className={styles.nameLength}>{Array.from(title).length} / 63</span>}>
      <Input ref={nameInput} id={form + "-name"} name="project-name" required autoComplete="off"
        placeholder={t("projectNameExample")} value={name} disabled={busy || created} invalid={!!nameError}
        aria-describedby={nameError ? form + "-name-error" : undefined}
        onChange={e => { edit(); setName(e.currentTarget.value); }} />
    </FormField>
    <Wizard.Options label={t("projectOptions")} summary={customId} invalid={!!idError} disabled={busy || created}>
      <FormField id={form + "-id"} label={t("projectId")} error={idError} hint={t("newProjectIdHint")} replaceHintOnError>
        <Input id={form + "-id"} name="project-id" autoComplete="off" autoCapitalize="none" spellCheck={false}
          placeholder={t("automaticProjectId")} value={customId} disabled={busy || created} invalid={!!idError}
          aria-describedby={form + (idError ? "-id-error" : "-id-hint")}
          onChange={e => { edit(); setCustomId(e.currentTarget.value); }} />
      </FormField>
    </Wizard.Options>
    {notice && <Alert status={readOnly ? "info" : "warning"}>
      <span role="alert">{t(readOnly && onPreview ? "previewProjectHint" : notice)}</span>
    </Alert>}
  </Wizard.Page>;
}

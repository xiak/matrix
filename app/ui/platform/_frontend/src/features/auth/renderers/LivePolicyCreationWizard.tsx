"use client";

import { useId, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Checkbox, Alert, Badge, Button, Card, ContentPage, FormField, HelpDisclosure, Input, Wizard } from "@ui/xiak";
import type { PolicyCreateClient, PolicyCreateIntent } from "../application/AccountAccessProvider";
import type { AccountPolicyDocument, AuthorizationProfileDirectory } from "../domain/accounts";
import { visualDraftHasIncompleteFields } from "../domain/accountPolicyVisualAuthoring";
import { AccountPolicyDocumentAuthor, type PolicyAuthorMode } from "./AccountPolicyDocumentAuthor";
import { PolicyVisualReview } from "./AccountPolicyVisualEditor";
import { WorkspaceDetail } from "./AccessWorkspaceUi";
import { useAccessDraft } from "./useAccessDraft";
import styles from "./AccountAccessRenderer.module.css";

const emptyDocument: AccountPolicyDocument = { languageVersion: "1", scope: "TENANT", statements: [] };
const initialText = JSON.stringify(emptyDocument, null, 2);

export function PolicyCreateRecovery({ authorizationPending = false, client, pending, onDone, onInspect }: {
  authorizationPending?: boolean; client: PolicyCreateClient; pending: PolicyCreateIntent; onDone(id: string): void; onInspect?(): void;
}) {
  const t = useTranslations("LivePolicyCreate");
  const heading = useRef<HTMLHeadingElement>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  useLayoutEffect(() => { heading.current?.focus({ preventScroll: true }); }, [pending.phase]);
  const busy = pending.phase === "submitting";
  const retry = async () => {
    setFeedback(null); setAcknowledged(false);
    const result = await client.retry();
    if (result.status === "applied") onDone(result.detail.policy.id);
    else if (result.status === "blocked") setFeedback(t("blocked"));
  };
  return <section className={styles.policyVersionRecovery} aria-label={t("recoveryTitle")}>
    <h2 ref={heading} tabIndex={-1} className={styles.stepTitle}>{t("recoveryTitle")}</h2>
    <Alert status="warning">{t(busy ? "submitting" : "unknown", { name: pending.displayName })}</Alert>
    <p className={styles.note}>{t("unknownExplanation")}</p>
    {feedback ? <Alert status="warning">{feedback}</Alert> : null}
    <div className={styles.actions}>
      <Button variant="secondary" disabled={busy || authorizationPending} onClick={() => void retry()}>{t("retryOriginal")}</Button>
      {onInspect ? <Button variant="ghost" onClick={onInspect}>{t("inspectDirectory")}</Button> : null}
    </div>
    {!busy ? <div className={styles.policyVersionAcknowledge}>
      <Checkbox checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)}>{t("acknowledgeUnknown")}</Checkbox>
      <Button variant="secondary" disabled={!acknowledged} onClick={() => { if (client.acknowledge()) onInspect?.(); }}>{t("endOldIntent")}</Button>
    </div> : null}
  </section>;
}

export function LivePolicyCreationWizard(props: {
  preview: true; onBack(): void; client?: never; onDone?: never;
} | {
  authorizationPending?: boolean; preview?: false; client: PolicyCreateClient; onBack(): void; onDone(id: string): void;
}) {
  const t = useTranslations("LivePolicyCreate");
  const w = useTranslations("IamWorkspace");
  const { onBack } = props;
  const client = props.preview ? null : props.client;
  const id = useId();
  const form = useRef<HTMLFormElement>(null);
  const nameInput = useRef<HTMLInputElement>(null);
  const returningFromReview = useRef(false);
  const [name, setName] = useState("");
  const [invalidName, setInvalidName] = useState(false);
  const [text, setText] = useState(initialText);
  const [mode, setMode] = useState<PolicyAuthorMode>("json");
  const [visualReady, setVisualReady] = useState(false);
  const [visualDirectory, setVisualDirectory] = useState<AuthorizationProfileDirectory | null>(null);
  const [review, setReview] = useState<{ name: string; document: AccountPolicyDocument; directory?: AuthorizationProfileDirectory } | null>(null);
  const [createdId, setCreatedId] = useState<string | null>(null);
  const [previewComplete, setPreviewComplete] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const requestLeave = useAccessDraft({ dirty: Boolean(name || text !== initialText) && !client?.pending && !createdId && !previewComplete, busy,
    title: t("cancelTitle"), description: t("cancelHint"), form });
  useLayoutEffect(() => {
    if (!review && returningFromReview.current) {
      nameInput.current?.focus();
      returningFromReview.current = false;
    }
  }, [review]);
  const edit = () => { returningFromReview.current = true; setReview(null); setError(null); };
  if (client?.pending) return <WorkspaceDetail title={t("title")} onBack={onBack}>
    <PolicyCreateRecovery authorizationPending={props.preview ? false : props.authorizationPending} client={client} pending={client.pending} onDone={setCreatedId} onInspect={onBack} />
  </WorkspaceDetail>;

  const openReview = () => {
    setError(null);
    const displayName = name.trim();
    if (!displayName || new TextEncoder().encode(displayName).length > 128 || /[<>\p{Cc}]/u.test(displayName)) {
      setInvalidName(true);
      nameInput.current?.focus();
      return;
    }
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch { setError(t("invalidJson")); return; }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) ||
        Object.keys(parsed).some((key) => !["languageVersion", "scope", "statements"].includes(key)) ||
        !('languageVersion' in parsed) || parsed.languageVersion !== "1" || !('scope' in parsed) || parsed.scope !== "TENANT" ||
        !('statements' in parsed) || !Array.isArray(parsed.statements) || !parsed.statements.length || parsed.statements.length > 64) {
      setError(t("invalidDocument")); return;
    }
    if (mode === "visual" && (!visualReady || !visualDirectory || visualDraftHasIncompleteFields(parsed as AccountPolicyDocument))) { setError(t("incompleteVisual")); return; }
    const document = parsed as AccountPolicyDocument;
    const bytes = new TextEncoder().encode(JSON.stringify({ displayName, document, requestId: `ui-policy-create-${"x".repeat(36)}` })).length;
    if (bytes > 64 * 1024) { setError(t("tooLarge")); return; }
    setReview({ name: displayName, document, directory: mode === "visual" ? visualDirectory! : undefined });
  };
  const create = async () => {
    if (!review || busy || !props.preview && props.authorizationPending) return;
    if (props.preview) { setPreviewComplete(true); return; }
    setBusy(true); setError(null);
    try {
      const result = await props.client.begin({ displayName: review.name, document: review.document });
      if (result.status === "applied") setCreatedId(result.detail.policy.id);
      else if (result.status === "rejected") setError(t(`errors.${result.reason}`));
      else if (result.status === "blocked") setError(t("blocked"));
    } finally { setBusy(false); }
  };
  const title = t(props.preview ? "previewTitle" : "title");
  const steps = [{ id: "edit", label: t("editTitle") }, { id: "review", label: t("reviewTitle") }];
  const complete = previewComplete || createdId !== null;
  const leave = () => { if (complete) onBack(); else requestLeave(onBack); };
  return <>
    <ContentPage.Heading title={title} scrollKey="create-policy" back={{ label: w("back"), parentLabel: w("policies"), disabled: busy, onClick: leave }} />
    <Wizard label={title} steps={steps} currentStep={review ? 1 : 0} onStepChange={edit}
      title={createdId ? t("created", { id: createdId }) : previewComplete ? t("previewCompleteTitle") : t(review ? "reviewTitle" : "editTitle")}
      formRef={form} busy={busy} completed={complete}
      onSubmit={(event) => { event.preventDefault(); if (complete) return; if (review) void create(); else openReview(); }}
      actions={complete ? <>
        <Button variant={createdId ? "secondary" : "primary"} onClick={onBack}>{t("backToDirectory")}</Button>
        {createdId && !props.preview && <Button onClick={() => props.onDone(createdId)}>{t("viewPolicy")}</Button>}
      </> : <>
        <Button type="button" variant={review ? "secondary" : "ghost"} disabled={busy} onClick={review ? edit : leave}>{review ? t("backToEdit") : t("cancel")}</Button>
        <Button type="submit" disabled={busy || Boolean(review && !props.preview && props.authorizationPending)}>{review ? t(props.preview ? "finishPreview" : "confirmCreate") : t("review")}</Button>
      </>}>
      {complete ? t(previewComplete ? "previewDone" : "createdNotice") : <div className={styles.stack}>
        {!props.preview && <HelpDisclosure label={t("scopeHelp")}>{t("scopeNotice")}</HelpDisclosure>}
        {review ? <>
          <Card.Facts layout="summary" className={styles.policyIdentity}><div><dt>{t("name")}</dt><dd>{review.name}</dd></div><div><dt>{t("scope")}</dt><dd>{t("tenant")}</dd></div></Card.Facts>
          <Alert status={props.preview ? "info" : "warning"}>{t(props.preview ? "previewReviewNotice" : "reviewNotice")}</Alert>
          {mode === "visual" && review.directory ? <PolicyVisualReview document={review.document} directory={review.directory} /> : null}
          <section className={styles.policyRawDocument}><h3>{t("document")}</h3>{mode === "visual" ? <details><summary>{t("reviewShowJson")}</summary>
            <pre tabIndex={0}>{JSON.stringify(review.document, null, 2)}</pre></details> : <pre tabIndex={0}>{JSON.stringify(review.document, null, 2)}</pre>}</section>
        </> : null}
        <div hidden={Boolean(review)} className={styles.policyDraft}>
          {props.preview && <div className={styles.previewNotice}><Badge status="warning">MOCK</Badge><span>{t("previewScopeNotice")}</span></div>}
          <div className={styles.policyName}>
            <FormField id={id + "-name"} label={t("name")} hint={t(props.preview ? "previewNameHint" : "nameHint")}
              error={invalidName ? t("invalidName") : undefined} replaceHintOnError>
              <Input ref={nameInput} id={id + "-name"} aria-required="true" invalid={invalidName}
                aria-describedby={id + (invalidName ? "-name-error" : "-name-hint")} maxLength={128}
                value={name} onChange={(event) => { setName(event.target.value); setInvalidName(false); setError(null); }} />
            </FormField>
          </div>
          <AccountPolicyDocumentAuthor text={text} onChange={setText} error={review ? null : error} onClearError={() => setError(null)}
            mode={mode} onModeChange={setMode} onVisualReadyChange={setVisualReady} onVisualDirectoryChange={setVisualDirectory}
            allowEmpty label={t("document")} hint={t(props.preview ? "previewDocumentHint" : "documentHint")} />
        </div>
        {review && error ? <Alert status="danger" tabIndex={-1}>{error}</Alert> : null}
      </div>}
    </Wizard>
  </>;
}

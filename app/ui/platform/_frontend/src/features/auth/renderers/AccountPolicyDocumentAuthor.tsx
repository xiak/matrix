"use client";

import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Alert, Button, FormField, RegionSpinner, Tabs, TextArea } from "@ui/xiak";
import { useAccountAccess, type AuthorizationProfileLoad } from "../application/AccountAccessProvider";
import type { AccountPolicyDocument, AuthorizationProfileDirectory } from "../domain/accounts";
import { visualDraftFromJSON } from "../domain/accountPolicyVisualAuthoring";
import { AccountPolicyVisualEditor } from "./AccountPolicyVisualEditor";
import styles from "./AccountAccessRenderer.module.css";

export type PolicyAuthorMode = "json" | "visual";

export function AccountPolicyDocumentAuthor({ text, onChange, error, onClearError, mode, onModeChange, onVisualReadyChange, onVisualDirectoryChange, allowEmpty = false, label, hint }: {
  text: string; onChange(text: string): void; error: string | null; onClearError(): void;
  mode: PolicyAuthorMode; onModeChange(mode: PolicyAuthorMode): void; onVisualReadyChange(ready: boolean): void;
  onVisualDirectoryChange(directory: AuthorizationProfileDirectory | null): void;
  allowEmpty?: boolean; label: string; hint: string;
}) {
  const t = useTranslations("AccountPolicyDirectory");
  const access = useAccountAccess();
  const id = useId();
  const [visualError, setVisualError] = useState<string | null>(null);
  const [catalog, setCatalog] = useState<{ status: "idle" | "loading" } | AuthorizationProfileLoad>({ status: "idle" });
  const [visualDocument, setVisualDocument] = useState<AccountPolicyDocument | null>(null);
  const catalogRequest = useRef(0);
  const jsonInput = useRef<HTMLTextAreaElement>(null);
  const jsonError = mode === "json" ? error ?? visualError : null;
  useLayoutEffect(() => {
    if (!jsonError) return;
    jsonInput.current?.focus({ preventScroll: true });
    jsonInput.current?.scrollIntoView?.({ block: "center", inline: "nearest" });
  }, [jsonError]);
  useEffect(() => () => { catalogRequest.current += 1; }, []);
  const setVisualFromCatalog = (directory: AuthorizationProfileDirectory) => {
    const result = visualDraftFromJSON(text, directory, allowEmpty);
    if (result.status !== "ready") { onVisualReadyChange(false); onVisualDirectoryChange(null); setVisualError(t(`visualErrors.${result.status}`)); return; }
    setVisualError(null); setVisualDocument(result.document); onVisualDirectoryChange(directory); onVisualReadyChange(true); onModeChange("visual");
  };
  const openVisual = () => {
    onClearError(); setVisualError(null); onVisualReadyChange(false); onVisualDirectoryChange(null);
    if (catalog.status === "ready") { setVisualFromCatalog(catalog.directory); return; }
    if (!access.authorizationProfiles) { setVisualError(t("visualCatalogUnavailable")); return; }
    onModeChange("visual"); setCatalog({ status: "loading" });
    const current = ++catalogRequest.current;
    void access.authorizationProfiles.load().then((result) => {
      if (current !== catalogRequest.current) return;
      setCatalog(result);
      if (result.status === "ready") setVisualFromCatalog(result.directory); else onVisualDirectoryChange(null);
    });
  };
  return <>
    <Tabs.Root value={mode} onValueChange={(next) => { if (next === "json") { catalogRequest.current += 1; onModeChange("json"); onClearError(); onVisualReadyChange(false); onVisualDirectoryChange(null); setVisualError(null); } else if (next === "visual") openVisual(); }}>
      <Tabs.List variant="underline" aria-label={t("editorModes")}><Tabs.Trigger value="json">{t("jsonMode")}</Tabs.Trigger><Tabs.Trigger value="visual">{t("visualMode")}</Tabs.Trigger></Tabs.List>
      <Tabs.Content value="visual">{catalog.status === "ready" && visualDocument ?
        <AccountPolicyVisualEditor document={visualDocument} directory={catalog.directory} onChange={(document) => {
          setVisualDocument(document); onChange(JSON.stringify(document, null, 2)); onClearError();
        }} /> : catalog.status === "loading" ? <RegionSpinner label={t("visualLoading")} /> :
          <div className={styles.policyVisualFailure}><Alert status="warning">{visualError ?? (catalog.status === "idle" || catalog.status === "ready" ? t("visualCatalogUnavailable") : t(`visualCatalogErrors.${catalog.status}`))}</Alert>
            {visualError ? <Button variant="secondary" onClick={() => { onModeChange("json"); onClearError(); onVisualReadyChange(false); setVisualError(null); }}>{t("returnToJson")}</Button> :
              catalog.status !== "expired" ? <Button variant="secondary" onClick={openVisual}>{t("retryCatalog")}</Button> : null}</div>}</Tabs.Content>
      <Tabs.Content value="json"><FormField id={id + "-document"} label={label} hint={hint} error={jsonError ?? undefined} replaceHintOnError>
        <TextArea ref={jsonInput} id={id + "-document"} className={styles.policyVersionEditor} rows={16} maxLength={65536} spellCheck={false} value={text} invalid={Boolean(jsonError)} aria-describedby={id + (jsonError ? "-document-error" : "-document-hint")}
          onChange={(event) => { onChange(event.target.value); setVisualError(null); onClearError(); }} />
      </FormField></Tabs.Content>
    </Tabs.Root>
    {error && mode === "visual" ? <Alert status="danger">{error}</Alert> : null}
  </>;
}

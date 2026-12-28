"use client";

import { useId, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { Alert, Badge, Button, Card, Checkbox, Typography } from "@ui/xiak";
import { Building2, CheckCircle2, KeyRound, PackageCheck } from "lucide-react";
import { serviceWorkspaceMayLoad, type ServiceActivationAccess, type ServiceActivationState } from "../domain/serviceActivation";
import styles from "./ServiceActivationGate.module.css";

export type ServiceActivationGateProps = {
  account: { id: string; name?: string };
  service: { key: string; name: string; description: string; noticeVersion?: string; icon: ReactNode };
  access: ServiceActivationAccess;
  state: ServiceActivationState;
  consent?: ReactNode;
  enableLabel?: string;
  retryLabel?: string;
  unavailableHint?: ReactNode;
  failureHint?: ReactNode;
  unknownHint?: ReactNode;
  replayHint?: ReactNode;
  onEnable(): void;
  onCheckOutcome?(): void;
  onReplay?(): void;
  requestAccess?: ReactNode;
  children: ReactNode;
};

// A product-level workflow. Public controls remain owned by @ui/xiak; a LIVE
// adapter must supply current activation facts and independent capabilities.
export function ServiceActivationGate({ account, service, access, state, consent, enableLabel, retryLabel, unavailableHint, failureHint, unknownHint, replayHint, onEnable, onCheckOutcome, onReplay, requestAccess, children }: ServiceActivationGateProps) {
  const t = useTranslations("ServiceActivation");
  const titleId = useId();
  const [acknowledgement, setAcknowledgement] = useState<string | null>(null);
  const consentKey = JSON.stringify([account.id, service.key, service.noticeVersion ?? "permission-only"]);
  const accepted = consent === undefined || acknowledgement === consentKey;
  const validEnabled = state.status === "enabled" && state.scope.accountId === account.id && state.scope.serviceKey === service.key;
  const validUnobservable = state.status === "unobservable" && state.scope.accountId === account.id && state.scope.serviceKey === service.key;
  const status = (state.status === "enabled" && !validEnabled) || (state.status === "unobservable" && !validUnobservable)
    ? "unavailable"
    : state.status;
  const unknownState = state.status === "outcome-unknown" ? state : null;
  const busy = status === "checking" || status === "enabling" || Boolean(unknownState?.checking);
  if (serviceWorkspaceMayLoad(state, access, { accountId: account.id, serviceKey: service.key })) return <>{children}</>;

  return <Card variant="plain" aria-labelledby={titleId} className={styles.card}>
    <Card.Header className={styles.header}>
      <Typography.Eyebrow>{t("eyebrow")}</Typography.Eyebrow>
      <div className={styles.identity}>
        <span className={styles.icon}>{service.icon}</span>
        <div>
          <div className={styles.serviceTitle}>
            <Typography.Title as="h2" id={titleId} level={2}>{service.name}</Typography.Title>
            <Badge status={validEnabled ? "success" : status === "failed" ? "danger" : status === "outcome-unknown" ? "warning" : busy ? "info" : "neutral"}>{t(`states.${status}`)}</Badge>
          </div>
          <p className={styles.description}>{service.description}</p>
        </div>
      </div>
    </Card.Header>
    <Card.Body className={styles.body}>
      <div className={styles.scope}><Building2 aria-hidden="true" /><div><small>{t("account")}</small><strong>{account.name ?? account.id}</strong>{account.name ? <span>{account.id}</span> : null}</div></div>
      <dl className={styles.facts}>
        <div><PackageCheck aria-hidden="true" /><dt>{t("scopeTitle")}</dt><dd>{t("scopeHint")}</dd></div>
        <div><KeyRound aria-hidden="true" /><dt>{t("permissionTitle")}</dt><dd>{t("permissionHint")}</dd></div>
        <div><CheckCircle2 aria-hidden="true" /><dt>{t("nextTitle")}</dt><dd>{t("nextHint")}</dd></div>
      </dl>
      {status === "unavailable" ? <Alert status="info">{unavailableHint ?? t("unavailableHint")}</Alert>
        : validEnabled ? <Alert status="info">{t("noUsePermission")}</Alert>
          : unknownState ? <Alert status="warning">{unknownState.recovery === "replay" ? replayHint ?? t("replayHint") : unknownHint ?? t("unknownHint")}</Alert>
          : !access.canEnable && !busy ? <Alert status="info">{t("noEnablePermission")}</Alert>
            : status === "failed" ? <Alert status="danger">{failureHint ?? t("failedHint")}</Alert> : null}
    </Card.Body>
    <Card.Footer className={styles.footer}>
      {unknownState ? <div className={styles.status} role={busy ? "status" : undefined}>
        <span>{t(unknownState.checking ? "checkingOutcomeHint" : "unknownFooter")}</span>
        {unknownState.recovery === "replay"
          ? <Button disabled={unknownState.checking || !onReplay} onClick={onReplay}>{t("replayOriginal")}</Button>
          : <Button disabled={unknownState.checking || !onCheckOutcome} onClick={onCheckOutcome} variant="secondary">{t(unknownState.checking ? "checkingOutcome" : "checkOutcome")}</Button>}
      </div> : (status === "not-enabled" || status === "failed" || status === "enabling") && access.canEnable ? <form className={styles.consent} onSubmit={(event) => {
        event.preventDefault();
        if (accepted && !busy) onEnable();
      }}>
        {consent !== undefined ? <div><Checkbox checked={accepted} disabled={busy} onChange={(event) => setAcknowledgement(event.target.checked ? consentKey : null)}>{consent}</Checkbox>{service.noticeVersion ? <small>{t("termsVersion", { version: service.noticeVersion })}</small> : null}</div>
          : <div><strong>{t("permissionOnlyTitle")}</strong><small>{t("permissionOnlyHint")}</small></div>}
        <Button disabled={!accepted || busy} type="submit">{status === "enabling" ? t("enabling") : status === "failed" ? retryLabel ?? t("retry") : enableLabel ?? t(consent === undefined ? "enable" : "enableWithConsent")}</Button>
      </form> : <div className={styles.status} role={busy ? "status" : undefined}>
        <span>{t(busy ? status === "checking" ? "checkingHint" : "enablingHint" : status === "unavailable" ? "unavailableFooter" : validEnabled ? "enabledPermissionHint" : "contactHint")}</span>
        {status !== "unavailable" && !busy ? requestAccess : null}
      </div>}
    </Card.Footer>
  </Card>;
}

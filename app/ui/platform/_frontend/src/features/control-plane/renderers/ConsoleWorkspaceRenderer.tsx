"use client";

import { useId, useState, type FormEvent } from "react";
import {
  Activity,
  Database,
  MapPin,
  PackagePlus,
  ServerCog,
  ShoppingCart
} from "lucide-react";
import { Alert, HelpDisclosure, FormField, Badge, Button, Input, Select, Typography } from "@ui/xiak";
import { useControlPlane } from "../application/ControlPlaneProvider";
import type { ConsoleWorkspaceScene } from "../scenes/consoleScene";
import type { ElasticsearchReference } from "../domain/resources";
import styles from "./ConsoleWorkspaceRenderer.module.css";
import { useTranslations } from "next-intl";
import { useConsoleFormat } from "./useConsoleFormat";
import { ManagedServiceCommandNotice } from "./ManagedServiceCommandNotice";

const installationIDPatternSource = "[a-z0-9][a-z0-9._\\-]{0,61}[a-z0-9]";
const installationIDPattern = new RegExp(`^${installationIDPatternSource}$`);

function QuotaOrder({
  scene, showCommandRecovery
}: {
  scene: Extract<NonNullable<ConsoleWorkspaceScene>, { kind: "quota-order" }>;
  showCommandRecovery: boolean;
}) {
  const t = useTranslations("ServiceWorkflow");
  const format = useConsoleFormat();
  const controlPlane = useControlPlane();
  const initialOffering = scene.options[0];
  const [offeringId, setOfferingId] = useState(initialOffering?.offeringId ?? "");
  const [shapeId, setShapeId] = useState(initialOffering?.shapes[0]?.id ?? "");
  const [instanceCount, setInstanceCount] = useState(1);
  const [accepted, setAccepted] = useState(false);
  const selectedOffering = scene.options.find((item) => item.offeringId === offeringId);
  const selectedShape = selectedOffering?.shapes.find((item) => item.id === shapeId);
  const canSubmit = Boolean(selectedShape && Number.isInteger(instanceCount) && instanceCount >= 1 && instanceCount <= 8);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canSubmit) return;
    setAccepted(false);
    const success = await controlPlane.activateQuota({
      offeringId,
      quotaShapeId: shapeId,
      instanceCount
    });
    setAccepted(success);
  }

  return (
    <div className={styles.workspace}>
      <header className={styles.heading}>
        <div className={styles.headingIcon}><ShoppingCart aria-hidden="true" /></div>
        <div>
          <Typography.Eyebrow>{t("quotaEyebrow")}</Typography.Eyebrow>
          <Typography.Title as="h2" level={3}>{t("quotaTitle")}</Typography.Title>
        </div>
      </header>
      {showCommandRecovery ? <ManagedServiceCommandNotice /> : null}
      {scene.options.length === 0 ? (
        <Alert>{t("catalogEmpty")}</Alert>
      ) : (
        <form className={styles.form} onSubmit={submit}>
          <FormField label={t("offering")}>
            <Select
              onValueChange={(next) => {
                const nextOffering = scene.options.find((item) => item.offeringId === next);
                setOfferingId(next);
                setShapeId(nextOffering?.shapes[0]?.id ?? "");
                setAccepted(false);
              }}
              value={offeringId}
              options={scene.options.map((item) => ({ value: item.offeringId, label: item.offeringName }))}
            />
          </FormField>
          <FormField label={t("shape")}>
            <Select onValueChange={(next) => { setShapeId(next); setAccepted(false); }} value={shapeId}
              options={selectedOffering?.shapes.map((shape) => ({ value: shape.id, label: shape.label })) ?? []} />
          </FormField>
          {selectedShape ? (
            <div className={styles.resourceSummary}>
              <Database aria-hidden="true" />
              <div><strong>{selectedShape.label}</strong><span>{format.resources(selectedShape.resources)}</span></div>
            </div>
          ) : null}
          <FormField label={t("instanceCount")}>
            <Input
              max={8}
              min={1}
              onChange={(event) => { setInstanceCount(Number(event.target.value)); setAccepted(false); }}
              required
              type="number"
              value={instanceCount}
            />
          </FormField>
          <HelpDisclosure label={t("quotaHelp")}>{t("quotaNotice")}</HelpDisclosure>
          {accepted ? <Alert status="success">{t("quotaAccepted")}</Alert> : null}
          <Button
            block
            disabled={!canSubmit || controlPlane.mutation === "quota" || controlPlane.managedServiceCommand?.phase === "unknown" || controlPlane.managedServiceCommand?.checking}
            size="large"
            type="submit"
          >
            <PackagePlus aria-hidden="true" />
            {controlPlane.mutation === "quota" ? t("activating") : t("activate")}
          </Button>
        </form>
      )}
    </div>
  );
}

function InstallationOrder({
  scene, showCommandRecovery
}: {
  scene: Extract<NonNullable<ConsoleWorkspaceScene>, { kind: "installation-order" }>;
  showCommandRecovery: boolean;
}) {
  const t = useTranslations("ServiceWorkflow");
  const controlPlane = useControlPlane();
  const instanceIdField = useId();
  const [entitlementId, setEntitlementId] = useState(scene.entitlementOptions[0]?.entitlementId ?? "");
  const [regionId, setRegionId] = useState(scene.regionOptions[0]?.id ?? "");
  const [name, setName] = useState("service-primary");
  const [id, setId] = useState("service-primary");
  const [elasticsearch, setElasticsearch] = useState<ElasticsearchReference | null>(null);
  const selectedEntitlement = scene.entitlementOptions.find((item) => item.entitlementId === entitlementId);
  const [useSearchOutput, setUseSearchOutput] = useState(false);
  const isPipeline = selectedEntitlement?.offeringId === "logstash-8.19";
  const requiresElasticsearch = selectedEntitlement?.offeringId === "kibana-8.19" || (isPipeline && useSearchOutput);
  const eligibleDependencies = scene.elasticsearchOptions.filter((item) =>
    item.regionId === regionId && item.engineVersion === selectedEntitlement?.engineVersion && item.id !== id);
  const selectedDependency = eligibleDependencies.find((item) =>
    item.id === elasticsearch?.installationId && item.resourceVersion === elasticsearch.resourceVersion);
  const canSubmit = Boolean(selectedEntitlement && scene.regionOptions.some((region) => region.id === regionId) &&
    installationIDPattern.test(id) && name.trim() && (!requiresElasticsearch || selectedDependency));

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEntitlement || !canSubmit) return;
    await controlPlane.createInstallation({
      id,
      name: name.trim(),
      offeringId: selectedEntitlement.offeringId,
      quotaEntitlementId: entitlementId,
      regionId,
      ...(requiresElasticsearch && selectedDependency ? {
        elasticsearch: { installationId: selectedDependency.id, resourceVersion: selectedDependency.resourceVersion }
      } : {})
    });
  }

  return (
    <div className={styles.workspace}>
      <header className={styles.heading}>
        <div className={styles.headingIcon}><ServerCog aria-hidden="true" /></div>
        <div>
          <Typography.Eyebrow>{t("installEyebrow")}</Typography.Eyebrow>
          <Typography.Title as="h2" level={3}>{t("installTitle")}</Typography.Title>
        </div>
      </header>
      {showCommandRecovery ? <ManagedServiceCommandNotice /> : null}
      {scene.entitlementOptions.length === 0 ? (
        <Alert>{t("quotaEmpty")}</Alert>
      ) : scene.regionOptions.length === 0 ? (
        <Alert>{t("regionsEmpty")}</Alert>
      ) : (
        <form className={styles.form} onSubmit={submit}>
          <FormField id={instanceIdField} hint={t("idHint")} label={t("instanceId")}>
            <Input
              id={instanceIdField}
              aria-describedby={`${instanceIdField}-hint`}
              minLength={2}
              maxLength={63}
              invalid={Boolean(id) && !installationIDPattern.test(id)}
              onChange={(event) => setId(event.target.value)}
              pattern={installationIDPatternSource}
              required
              value={id}
            />
          </FormField>
          <FormField label={t("displayName")}>
            <Input onChange={(event) => setName(event.target.value)} required value={name} />
          </FormField>
          <FormField label={t("quota")}>
            <Select onValueChange={(next) => { setEntitlementId(next); setUseSearchOutput(false); setElasticsearch(null); }} value={entitlementId}
              options={scene.entitlementOptions.map((item) => ({ value: item.entitlementId, label: `${item.label} · ${t("available", { count: item.available })}` }))} />
          </FormField>
          <FormField label={t("installRegion")}>
            <Select onValueChange={(next) => { setRegionId(next); setElasticsearch(null); }} value={regionId}
              options={scene.regionOptions.map((item) => ({ value: item.id, label: item.label }))} />
          </FormField>
          {isPipeline ? <FormField label={t("pipelineOutput")} hint={t("pipelineOutputHint")}>
            <Select aria-label={t("pipelineOutput")} value={useSearchOutput ? "search" : "file"}
              onValueChange={(next) => { setUseSearchOutput(next === "search"); setElasticsearch(null); }}
              options={[{ value: "file", label: t("pipelineFile") }, { value: "search", label: t("pipelineSearch") }]} />
          </FormField> : null}
          {requiresElasticsearch ? <>
            <FormField label={t("elasticsearch")} hint={t("elasticsearchHint")}>
              <Select aria-label={t("elasticsearch")} value={selectedDependency ? `${selectedDependency.id}@${selectedDependency.resourceVersion}` : ""}
                placeholder={t("selectElasticsearch")}
                onValueChange={(next) => {
                  const dependency = eligibleDependencies.find((item) => `${item.id}@${item.resourceVersion}` === next);
                  setElasticsearch(dependency ? { installationId: dependency.id, resourceVersion: dependency.resourceVersion } : null);
                }}
                options={eligibleDependencies.map((item) => ({ value: `${item.id}@${item.resourceVersion}`, label: `${item.label} · ${item.id}` }))} />
            </FormField>
            {elasticsearch && !selectedDependency ? <Alert status="warning">{t("elasticsearchChanged")}</Alert> : null}
            {eligibleDependencies.length === 0 ? <Alert status="warning">{t("elasticsearchEmpty")}</Alert> : null}
            <Button disabled={controlPlane.loading} onClick={() => void controlPlane.reload()} type="button" variant="secondary">{t("reloadElasticsearch")}</Button>
          </> : null}
          <div className={styles.resourceSummary}>
            <MapPin aria-hidden="true" />
            <div><strong>{t("localInstall")}</strong><span>{t("serverPolicy")}</span></div>
          </div>
          <Button block disabled={!canSubmit || controlPlane.loading || controlPlane.mutation === "installation" || controlPlane.managedServiceCommand?.phase === "unknown" || controlPlane.managedServiceCommand?.checking} size="large" type="submit">
            <ServerCog aria-hidden="true" />
            {controlPlane.mutation === "installation" ? t("submitting") : t("install")}
          </Button>
        </form>
      )}
    </div>
  );
}

function PlatformStatus({
  scene
}: {
  scene: Extract<NonNullable<ConsoleWorkspaceScene>, { kind: "platform-status" }>;
}) {
  const t = useTranslations("ServiceWorkflow");
  const format = useConsoleFormat();
  const facts = [
    { icon: MapPin, key: "readyRegions", value: scene.readyRegions, status: scene.readyRegions > 0 ? "success" : "warning" },
    { icon: Activity, key: "activeOperations", value: scene.activeOperations, status: scene.activeOperations > 0 ? "info" : "neutral" },
    { icon: Database, key: "serviceCount", value: scene.serviceCount, status: "neutral" }
  ] as const;

  return (
    <div className={styles.workspace}>
      <header className={styles.heading}>
        <div className={styles.headingIcon}><Activity aria-hidden="true" /></div>
        <div>
          <Typography.Eyebrow>{t("statusEyebrow")}</Typography.Eyebrow>
          <Typography.Title as="h2" level={3}>{t("statusTitle")}</Typography.Title>
        </div>
      </header>
      <div className={styles.statusList}>
        {facts.map((fact) => {
          const Icon = fact.icon;
          return (
            <div className={styles.statusItem} key={fact.key}>
              <Icon aria-hidden="true" />
              <span>{t(fact.key)}</span>
              <Badge status={fact.status}>{format.number(fact.value)}</Badge>
            </div>
          );
        })}
      </div>
      <HelpDisclosure label={t("countsHelp")}>{t("statusNotice")}</HelpDisclosure>
    </div>
  );
}

export function ConsoleWorkspaceRenderer({
  scene, showCommandRecovery = true
}: {
  scene: NonNullable<ConsoleWorkspaceScene>;
  showCommandRecovery?: boolean;
}) {
  if (scene.kind === "quota-order") return <QuotaOrder scene={scene} showCommandRecovery={showCommandRecovery} />;
  if (scene.kind === "installation-order") return <InstallationOrder scene={scene} showCommandRecovery={showCommandRecovery} />;
  return <PlatformStatus scene={scene} />;
}

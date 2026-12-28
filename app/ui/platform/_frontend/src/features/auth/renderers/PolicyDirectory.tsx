"use client";

import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type Ref } from "react";
import { useLocale, useTranslations } from "next-intl";
import { Plus } from "lucide-react";
import { Badge, Button, Card, ContentPage, EmptyState, TableSelectionCell, TablePagination, TableToolbar, Select, Table, Tabs, type PageCommandsHandle } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { replaceDirectoryQuery, useDirectoryQuery } from "@/features/control-plane/routes/ConsoleNavigation";
import { defaultPolicyDirectoryView, useAccountAccess, type PolicyDirectoryView } from "../application/AccountAccessProvider";
import { type AccessPolicy, type AccessWorkspace } from "../domain/accessWorkspace";
import { expandPolicyActions } from "../domain/policyLanguage";
import { policyServices } from "../domain/previewAuthorizationCatalog";
import { WorkspaceTime } from "./AccessWorkspaceUi";
import { AccountAuthorizationProfileCatalog } from "./AccountAuthorizationProfileCatalog";
import styles from "./PolicyWorkspace.module.css";

const localizedPresets = ["policy-admin", "policy-read", "policy-delivery", "policy-audit"] as const;
export function usePolicyDescription() {
  const t = useTranslations("PolicyWorkspace");
  return useCallback((policy: AccessPolicy) => {
    const id = localizedPresets.find((id) => id === policy.id);
    return policy.kind === "system" && id ? t(`presetDescriptions.${id}`) : policy.description;
  }, [t]);
}

// Policy-specific directory complexity lives here, not in the generic collection
// used by small identity directories. All controls still use the public UI owner.
export function PolicyDirectory({ workspace, onCreate, onOpen, onAssociate, onPreviewLanguage, createFocusRef }: {
  workspace: AccessWorkspace; onCreate(): void; onOpen(id: string): void; onAssociate(policies: AccessPolicy[], additive?: boolean): void;
  onPreviewLanguage(): void;
  createFocusRef?: Ref<PageCommandsHandle>;
}) {
  const t = useTranslations("PolicyWorkspace"), w = useTranslations("IamWorkspace"), r = useTranslations("PolicyRules");
  const catalog = useTranslations("AuthorizationProfileCatalog");
  const locale = useLocale();
  const toolbarLabels = useTableToolbarLabels();
  const search = useRef<HTMLInputElement>(null);
  const describe = usePolicyDescription();
  const { policyDirectoryView, busy } = useAccountAccess();
  const collection = useTranslations("Collection");
  const requested = useDirectoryQuery()?.get("kind");
  const linkedKind = requested === "system" || requested === "custom" || requested === "all" ? requested : null;
  const [storedView, setView] = useState(() => linkedKind ? { ...defaultPolicyDirectoryView, kind: linkedKind } : policyDirectoryView.read());
  const view = useMemo(() => linkedKind ? { ...storedView, kind: linkedKind } : storedView, [storedView, linkedKind]);
  const [selection, setSelection] = useState<string[]>([]);
  const [section, setSection] = useState("policies");
  const [catalogMounted, setCatalogMounted] = useState(false);
  const deferredQuery = useDeferredValue(view.query);
  useEffect(() => { policyDirectoryView.remember(view); }, [view, policyDirectoryView]);
  const directory = useMemo(() => workspace.policies.map((policy) => {
    const document = policy.versions.find((version) => version.id === policy.defaultVersion)!.document;
    const actions = expandPolicyActions(document.statement.flatMap((statement) => statement.action));
    const services = [...new Set(actions.map((action) => action.service))];
    const description = describe(policy);
    const keywords = [policy.id, policy.name, description, ...policy.tags.flatMap((tag) => [tag.key, tag.value]),
      ...services.map((service) => r(`services.${service}`))].join(" ").normalize("NFKC").toLowerCase();
    return { policy, description, services, keywords };
  }), [workspace.policies, describe, r]);
  const matches = useMemo(() => {
    const words = deferredQuery.normalize("NFKC").trim().toLowerCase().split(/\s+/).filter(Boolean);
    return directory.filter((row) => (view.kind === "all" || row.policy.kind === view.kind) &&
      (view.service === "all" || row.services.some((service) => service === view.service)) &&
      (view.category === "all" || row.policy.systemCategory === view.category) && words.every((word) => row.keywords.includes(word)))
      .sort((a, b) => view.sort === "name" ? a.policy.name.localeCompare(b.policy.name, locale) :
        (view.sort === "newest" ? -1 : 1) * a.policy.updatedAt.localeCompare(b.policy.updatedAt) || a.policy.name.localeCompare(b.policy.name, locale));
  }, [deferredQuery, directory, locale, view.category, view.kind, view.service, view.sort]);
  const pages = Math.max(1, Math.ceil(matches.length / view.pageSize));
  const page = Math.min(view.page, pages);
  const visible = matches.slice((page - 1) * view.pageSize, page * view.pageSize);
  const selected = workspace.policies.filter((policy) => selection.includes(policy.id));
  const allSelected = visible.length > 0 && visible.every((row) => selection.includes(row.policy.id));
  const someSelected = visible.some((row) => selection.includes(row.policy.id));
  const change = (next: Partial<PolicyDirectoryView>) => {
    setView((current) => ({ ...current, page: 1, ...next }));
    if (linkedKind && next.kind) replaceDirectoryQuery({ kind: next.kind });
  };
  const reset = () => {
    change({ ...defaultPolicyDirectoryView, pageSize: view.pageSize, sort: view.sort });
    search.current?.focus();
  };
  const customOnly = view.kind === "custom";
  return <Tabs.Root className={styles.directory} value={section} onValueChange={(next) => { setSection(next); setSelection([]); if (next === "profiles") setCatalogMounted(true); }}>
    <ContentPage.Heading title={w("policies")} scrollKey="policy-directory" actions={section === "policies" ? <ContentPage.Commands label={collection("pageActions")} focusRef={createFocusRef}
      selection={{ label: collection("moreActions"), disabled: busy || !selected.length, hint: !selected.length ? collection("selectFirst") : undefined,
        selectionLabel: selected.length ? t("selected", { count: selected.length }) : undefined, clearLabel: t("clearSelected"), onClear: () => setSelection([]),
        actions: [{ id: "associate", label: selected.length > 1 ? t("batchAttach") : w("associateTargets"), onSelect: () => onAssociate(selected, selected.length > 1) }] }}
      primary={{ id: "create", label: t("createCustomPolicy"), icon: <Plus aria-hidden="true" />, disabled: busy, onSelect: onCreate }}
    /> : undefined} />
    <Card variant="plain">
      <Tabs.List aria-label={w("policies")} variant="underline"><Tabs.Trigger value="policies">{w("policies")}</Tabs.Trigger><Tabs.Trigger value="profiles">{catalog("title")}</Tabs.Trigger></Tabs.List>
      <Tabs.Content value="policies" inset="none">
        <Tabs.Root value={view.kind} onValueChange={(kind) => change({ kind, service: "all", category: "all" })}>
          <Tabs.List className={styles.directoryHeading} aria-label={w("type")}>
            <Tabs.Trigger value="all">{t("allPolicies")}</Tabs.Trigger><Tabs.Trigger value="system">{w("system")}</Tabs.Trigger><Tabs.Trigger value="custom">{w("custom")}</Tabs.Trigger>
          </Tabs.List>
          <Tabs.Content inset="none" value={view.kind}>
            <TableToolbar pageActions={<ContentPage.ActionSlot />} labels={toolbarLabels} searchRef={search} search={{ label: t("searchPolicies"), placeholder: collection("nameOrId"), value: view.query, onChange: (query) => change({ query }) }}
              status={[t("resultCount", { count: matches.length }), ...(selected.length ? [t("selected", { count: selected.length })] : [])].join(" · ")} filters={customOnly ? [] : [
                { id: "service", label: t("product"), value: view.service, onChange: (service) => change({ service }), options: [{ value: "all", label: t("allServices") }, ...policyServices.map((value) => ({ value, label: r(`services.${value}`) }))] },
                { id: "category", label: t("permissionCategory"), value: view.category, onChange: (category) => change({ category }), options: [{ value: "all", label: t("allCategories") }, ...(["global", "product"] as const).map((value) => ({ value, label: t(`categories.${value}`) }))] }
              ]} tools={<Select controlSize="small" aria-label={t("sort")} value={view.sort} onValueChange={(sort) => change({ sort })} options={[{ value: "name", label: t("nameSort") }, { value: "newest", label: t("newest") }, { value: "oldest", label: t("oldest") }]} />} />
          <Table compact={customOnly ? ["main", "detail", "summary"] : ["main", "detail", "summary", "detail", "detail"]} empty={!visible.length && <EmptyState title={w("noResults")} description={w("noResultsHint")} action={<Button variant="secondary" onClick={reset}>{toolbarLabels.resetQuery}</Button>} />}
            aria-label={w("policies")} aria-busy={deferredQuery !== view.query} className={styles.policyTable} data-custom-only={customOnly || undefined} mobileLayout="stack">
            <thead><Table.Row header><TableSelectionCell header label={t("selectPage")} checked={allSelected ? true : someSelected ? "mixed" : false} disabled={busy || !visible.length || (!allSelected && new Set([...selection, ...visible.map((row) => row.policy.id)]).size > 30)} onChange={(checked) => setSelection(!checked ? selection.filter((id) => !visible.some((row) => row.policy.id === id)) : [...new Set([...selection, ...visible.map((row) => row.policy.id)])])} />
              <th scope="col" className={styles.nameCell}>{t("policyName")}</th>{!customOnly ? <><th scope="col" className={styles.productCell}>{t("product")}</th><th scope="col" className={styles.categoryCell}>{t("permissionCategory")}</th></> : null}<th scope="col">{w("description")}</th><th scope="col" className={styles.timeCell}>{t("updatedAt")}</th></Table.Row></thead>
            <tbody>{visible.map(({ policy, description, services }) => <Table.Row key={policy.id} detailLabel={collection("rowDetails", { name: policy.name })} data-selected={selection.includes(policy.id) || undefined}>
              <TableSelectionCell label={t("selectPolicy", { name: policy.name })} checked={selection.includes(policy.id)} disabled={busy || !selection.includes(policy.id) && selection.length >= 30} onChange={(checked) => setSelection(checked ? [...selection, policy.id] : selection.filter((id) => id !== policy.id))} />
              <td data-label={t("policyName")}><div className={styles.policyIdentity}><Table.PrimaryAction title={policy.name} onClick={() => onOpen(policy.id)}>{policy.name}</Table.PrimaryAction>{view.kind === "all" && policy.kind === "custom" ? <Badge>{w("custom")}</Badge> : null}</div></td>
              {!customOnly ? <><td data-label={t("product")}>{policy.systemCategory === "product" ? <span title={services.map((service) => r(`services.${service}`)).join(" · ")}>{services.map((service) => r(`services.${service}`)).join(" · ")}</span> : "—"}</td><td data-label={t("permissionCategory")}>{policy.systemCategory ? t(`categories.${policy.systemCategory}`) : <span data-fold-at="compact">—</span>}</td></> : null}
              <td data-label={w("description")}><span className={styles.description} title={description}>{description || "—"}</span></td>
              <td data-label={t("updatedAt")}><WorkspaceTime value={policy.updatedAt} /></td>
            </Table.Row>)}</tbody>
          </Table>
          <Table.Footer><TablePagination page={page} pages={pages} pageSize={view.pageSize} disabled={busy} onPageChange={(page) => change({ page })} onPageSizeChange={(pageSize) => change({ pageSize })}
            labels={{ summary: matches.length ? w("page", { page, pages }) : "", pageSize: w("pageSize"), previous: w("previous"), next: w("next") }} /></Table.Footer>
          </Tabs.Content>
        </Tabs.Root>
      </Tabs.Content>
      <Tabs.Content forceMount={catalogMounted || undefined} value="profiles">{catalogMounted ? <AccountAuthorizationProfileCatalog /> : null}</Tabs.Content>
    </Card>
    {section === "policies" ? <><p className={styles.note}>{t("batchLimit")} {t("categoryHint")}</p>
      <div className={styles.previewNotice}><p className={styles.note}>{t("previewLanguageHint")}</p>
        <Button variant="ghost" size="small" onClick={onPreviewLanguage}>{t("previewLanguage")}</Button>
      </div></> : null}
  </Tabs.Root>;
}

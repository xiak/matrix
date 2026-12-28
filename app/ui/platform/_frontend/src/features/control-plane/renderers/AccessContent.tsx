import { TenantAffiliation } from "@/features/enterprise/renderers/Enterprises";
import { useSearchParams } from "next/navigation";
import { useConsoleNavigation } from "../routes/ConsoleNavigation";
import { AccountAccessRenderer } from "@/features/auth/renderers/AccountAccessRenderer";
import { accountSettingsSection, type AccountAccessView } from "@/features/auth/domain/accounts";
import type { AccountUserDetailTab } from "@/features/auth/renderers/AccountUserWorkspace";

export function AccessContent({ pendingHref, view, prepareCreate }: { pendingHref?: string | null; view: AccountAccessView; prepareCreate?: boolean }) {
  const { navigate } = useConsoleNavigation();
  const currentParams = useSearchParams();
  const params = pendingHref ? new URL(pendingHref, "https://matrix.invalid").searchParams : currentParams;
  const entityId = params.get("id") ?? undefined;
  const policyMethod = view === "create-policy" ? params.get("method") ?? undefined : undefined;
  const requestedUserTab = view === "users" ? params.get("tab") : null;
  const userTab = requestedUserTab && ["identity", "access", "policies", "groups", "security", "keys"].includes(requestedUserTab) ? requestedUserTab as AccountUserDetailTab : undefined;
  const settingsSection = view === "settings" ? accountSettingsSection(params.get("section")) : undefined;
  const createAccount = view === "tenants" && params.get("action") === "create";
  const viewKey = view === "policies" ? view : [view, entityId, policyMethod, createAccount].join(":");
  return <AccountAccessRenderer affiliation={id => <TenantAffiliation id={id} />} key={viewKey} view={view} prepareCreate={prepareCreate && !entityId && !createAccount} createAccount={createAccount} entityId={entityId} policyMethod={policyMethod} settingsSection={settingsSection} userTab={userTab} onSettingsSectionChange={(section) => navigate(`/console/access/settings/?section=${section}`)} onNavigate={(next, id, method, nextUserTab) => {
    const query = new URLSearchParams();
    if (id) query.set("id", id);
    if (next === "create-policy" && method) query.set("method", method);
    if (next === "users" && id && nextUserTab) query.set("tab", nextUserTab);
    navigate((next === "overview" ? "/console/access/" : `/console/access/${next}/`) + (query.size ? "?" + query.toString() : ""));
  }} />;
}

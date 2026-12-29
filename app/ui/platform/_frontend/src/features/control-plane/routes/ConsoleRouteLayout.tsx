"use client";

import type { ReactNode } from "react";
import { usePathname } from "next/navigation";
import { AuditWorkspace } from "@/features/audit/renderers/AuditWorkspace";
import { previewAccountRepository } from "@/features/auth/repositories/previewIamRepository";
import { useLocalePreference } from "@/i18n/LocaleProvider";
import { uxPreviewEnabled } from "@/infrastructure/runtime/uxPreviewMode";
import { ConsoleHeader } from "../renderers/ConsoleHeader";
import { ConsoleProviders, ConsoleShellRenderer } from "../renderers/ConsoleShellRenderer";
import { previewControlPlaneRepository } from "../repositories/previewControlPlaneRepository";
import { previewExperienceSnapshotForLocale } from "../repositories/previewExperienceSnapshot";
import { parseControlPlanePathname } from "./parseControlPlaneRoute";
import ControlPlaneLayout, { type CombinedProducts } from "./ControlPlaneLayout";
import { httpControlPlaneRepository } from "../repositories/httpControlPlaneRepository";
import { consoleRouteHref } from "../domain/selection";
import { installedWorkspaces } from "../scenes/serviceDirectory";

const combined: CombinedProducts = {
  installedWorkspaces,
  repository: httpControlPlaneRepository,
  href: consoleRouteHref,
  render: (selection, scoped) => <ConsoleProviders selection={selection} scoped={scoped} header={ConsoleHeader} auditWorkspace={AuditWorkspace} />
};

export function ConsoleRouteLayout({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const { locale } = useLocalePreference();

  if (!uxPreviewEnabled) return <ControlPlaneLayout combined={combined}>{children}</ControlPlaneLayout>;
  return (
    <>
      <ConsoleShellRenderer
        auditWorkspace={AuditWorkspace}
        header={ConsoleHeader}
        accountRepository={uxPreviewEnabled ? previewAccountRepository : undefined}
        experience={uxPreviewEnabled ? previewExperienceSnapshotForLocale(locale) : undefined}
        repository={uxPreviewEnabled ? previewControlPlaneRepository : undefined}
        selection={parseControlPlanePathname(pathname)}
      />
      {children}
    </>
  );
}

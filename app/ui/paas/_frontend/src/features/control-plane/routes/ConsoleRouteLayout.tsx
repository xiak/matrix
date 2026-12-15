"use client";

import type { ReactNode } from "react";
import { usePathname } from "next/navigation";
import { AuditWorkspace } from "@/features/audit/renderers/AuditWorkspace";
import { previewAccountRepository } from "@/features/auth/repositories/previewIamRepository";
import { useLocalePreference } from "@/i18n/LocaleProvider";
import { uxPreviewEnabled } from "@/infrastructure/runtime/uxPreviewMode";
import { ConsoleHeader } from "../renderers/ConsoleHeader";
import { ConsoleShellRenderer } from "../renderers/ConsoleShellRenderer";
import { previewControlPlaneRepository } from "../repositories/previewControlPlaneRepository";
import { previewExperienceSnapshotForLocale } from "../repositories/previewExperienceSnapshot";
import { parseControlPlanePathname } from "./parseControlPlaneRoute";

export function ConsoleRouteLayout({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const { locale } = useLocalePreference();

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

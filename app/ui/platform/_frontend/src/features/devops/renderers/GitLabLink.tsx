"use client";

import type { ReactNode } from "react";
import { useTranslations } from "next-intl";
import { ArrowUpRight } from "lucide-react";
import { Table } from "@ui/xiak";
import { gitLabURL, type GitLabTarget, type GitLabWeb } from "../repositories/repositoryBindings";

// An unavailable destination must not hide the text of an authorized record.
export function GitLabLink({ site, binding, target, children }: {
  site?: GitLabWeb; binding: string; target: GitLabTarget; children: ReactNode;
}) {
  const t = useTranslations("DevelopmentTasks");
  const href = gitLabURL(site, binding, target);
  if (!site || !href) return <>{children}</>;
  const label = t(site.intranetHTTP ? "openIntranet" : "openGitLab", { resource: href.slice(site.origin.length + 1), host: new URL(href).host });
  return <Table.PrimaryAction asChild>
    <a data-gitlab-link={target.kind} href={href} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer"
      title={label} aria-label={label} onClick={event => event.stopPropagation()}>
      <bdi dir="ltr">{children}</bdi><ArrowUpRight aria-hidden size={14} />
    </a>
  </Table.PrimaryAction>;
}

"use client";

import Link from "next/link";
import { FileQuestion } from "lucide-react";
import { useTranslations } from "next-intl";
import { Button, EmptyState } from "@ui/xiak";

export default function NotFound() {
  const t = useTranslations("ApplicationRecovery");
  return <EmptyState page="document" icon={<FileQuestion aria-hidden="true" />}
    title={t("notFoundTitle")} description={t("notFoundHint")}
    action={<Button asChild><Link href="/console/">{t("backHome")}</Link></Button>} />;
}

import type { ReactNode } from "react";
import { useTranslations } from "next-intl";
import { Brand, Layout } from "@ui/xiak";
import { ConsoleLink as Link } from "../routes/ConsoleNavigation";
import styles from "./ConsoleHeader.module.css";

export function ConsoleBrand({ inactive = false, home = "/console/" }: { inactive?: boolean; home?: string }) {
  const t = useTranslations("Console");
  return (
    <Link aria-label={t("brandHome")} title={t("brandHome")} className={styles.brand} inert={inactive} href={home}>
      <Brand className={styles.brandSymbol} decorative variant="symbol" />
    </Link>
  );
}

export function ConsoleHeaderBar({ navigation, children, inactive, tools, utilities }: {
  navigation: ReactNode;
  children?: ReactNode;
  inactive: boolean;
  tools: ReactNode;
  utilities?: ReactNode;
}) {
  const t = useTranslations("Console");
  return <Layout.Header data-surface="shell" aria-label={t("globalNavigation")} className={styles.header}>
    {navigation}
    {children}
    <div className={styles.utilities} inert={inactive}>
      {utilities}
      <div aria-label={t("globalTools")} className={styles.tools}>{tools}</div>
    </div>
  </Layout.Header>;
}

import { useTranslations } from "next-intl";
import type { TableToolbarLabels } from "@ui/xiak";

export function useTableToolbarLabels(): TableToolbarLabels & { resetQuery: string; collapseSearch: string; applyFilters: string } {
  const t = useTranslations("Collection");
  return { filters: t("filters"), clearSearch: t("clearSearch"), collapseSearch: t("collapseSearch"),
    clearFilters: t("clearFilters"), applyFilters: t("applyFilters"), resetQuery: t("resetQuery"), removeFilter: (label) => t("removeFilter", { label }) };
}

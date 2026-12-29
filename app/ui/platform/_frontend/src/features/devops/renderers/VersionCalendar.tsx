"use client";

import { useState, type ReactNode } from "react";
import { useLocale, useTranslations } from "next-intl";
import { Archive, CalendarDays, ChevronLeft, ChevronRight, GitMerge, List, Users } from "lucide-react";
import { Button, Table, TableToolbar } from "@ui/xiak";
import { useTableToolbarLabels } from "@/i18n/useTableToolbarLabels";
import { validText, type RequirementState } from "../domain/requirement";
import type { RequirementSummary } from "../repositories/requirements";
import styles from "./ProjectRequirements.module.css";

export type ScheduleView = { release?: string; calendar?: boolean; month?: string; day?: string };

export function ScheduleTools({ view, update, search, inspect, duty, baseline }: {
  baseline?(): void;
  duty?(): void;
  inspect?(): void;
  view: ScheduleView; update(view: ScheduleView): void; search(release?: string): void;
}) {
  const t = useTranslations("VersionCalendar");
  const r = useTranslations("Requirements");
  const [text, setText] = useState(view.release ?? "");
  const toolbar = useTableToolbarLabels();
  const valid = !text || validText("release", text);
  const applied = view.release && text === view.release;
  return <>
    <TableToolbar variant="plain" labels={toolbar}
      search={{ name: "requirement-release", label: r("release"), placeholder: t("exact"), value: text,
        invalid: !valid, "aria-describedby": !valid ? "release-filter-error" : undefined, onChange: setText,
        submit: { label: r("search"), action: "filter-release", clearAction: "clear-release",
          applied: view.release, onSubmit: value => search(value || undefined) } }}
      controls={!!applied && (duty || baseline || inspect) && <>
        {duty && <Button variant="secondary" data-action="release-duty" onClick={duty}>
          <Users aria-hidden />{r("duty.title")}</Button>}
        {baseline && <Button variant="secondary" data-action="baseline-history" onClick={baseline}>
          <Archive aria-hidden />{r("baseline.title")}</Button>}
        {inspect && <Button variant="secondary" data-action="release-integration" onClick={inspect}>
          <GitMerge aria-hidden />{r("releaseIntegration.title")}</Button>}
      </>}
      tools={<div className={styles.switcher} role="group" aria-label={t("view")}>
        <Button variant="ghost" data-action="requirements-list" aria-pressed={!view.calendar}
          onClick={() => update({ ...view, calendar: false })}><List aria-hidden />{t("list")}</Button>
        <Button variant="ghost" data-action="version-calendar" aria-pressed={!!view.calendar}
          onClick={() => update({ ...view, calendar: true })}><CalendarDays aria-hidden />{t("title")}</Button>
      </div>} />
    {!valid && <p className={styles.filterError} role="alert" id="release-filter-error">{r("textError", { count: 64 })}</p>}
    {view.release && view.release !== text && <p role="status">{t("applied", { release: view.release })}</p>}
  </>;
}

export function VersionCalendar({ items, view, update, state, open, paginated }: {
  items: RequirementSummary[]; view: ScheduleView; update(view: ScheduleView): void; paginated: boolean;
  state(value: RequirementState): ReactNode; open(row: RequirementSummary): void;
}) {
  const locale = useLocale();
  const t = useTranslations("VersionCalendar");
  const rows = [...items].sort((a, b) => Date.parse(a.plannedAt) - Date.parse(b.plannedAt));
  const months = Array.from(new Set(rows.map((row) => row.plannedAt.slice(0, 7))));
  const index = Math.max(0, months.indexOf(view.month ?? ""));
  const month = months[index]!;
  const scheduled = rows.filter((row) => row.plannedAt.startsWith(month));
  const active = view.day && scheduled.some((row) => row.plannedAt.slice(0, 10) === view.day) ? view.day : undefined;
  const shown = active ? scheduled.filter((row) => row.plannedAt.startsWith(active)) : scheduled;
  const first = new Date(month + "-01T00:00:00Z");
  const days = new Date(Date.UTC(first.getUTCFullYear(), first.getUTCMonth() + 1, 0)).getUTCDate();
  const weekday = new Intl.DateTimeFormat(locale, { timeZone: "UTC", weekday: "short" });
  const caption = first.toLocaleDateString(locale, { timeZone: "UTC", year: "numeric", month: "long" });
  function move(month?: string, day?: string) {
    update({ ...view, month, day });
  }
  return <section className={styles.calendar} data-calendar-month={month} aria-label={t("title")}>
    <div>
      <div className={styles.month}>
        <Button variant="ghost" iconOnly aria-label={t("previous")} title={t("previous")}
          data-action="previous-month" disabled={!index} onClick={() => move(months[index - 1])}><ChevronLeft aria-hidden /></Button>
        <strong aria-live="polite">{caption} · UTC</strong>
        <Button variant="ghost" iconOnly aria-label={t("next")} title={t("next")}
          data-action="next-month" disabled={index >= months.length - 1} onClick={() => move(months[index + 1])}>
          <ChevronRight aria-hidden /></Button>
      </div>
      <div className={styles.dates}>
        {Array.from({ length: 7 }, (_, i) => <small key={i}>{weekday.format(Date.UTC(2024, 0, 1 + i))}</small>)}
        {Array.from({ length: (first.getUTCDay() + 6) % 7 }, (_, i) => <i key={i} aria-hidden />)}
        {Array.from({ length: days }, (_, i) => {
          const day = month + "-" + String(i + 1).padStart(2, "0");
          const count = scheduled.filter((row) => row.plannedAt.startsWith(day)).length;
          return count ? <Button key={day} data-calendar-day={day}
            size="small" variant="ghost" aria-pressed={active === day} aria-label={t("count", { day, count })}
            onClick={() => move(month, day === active ? undefined : day)}>{i + 1}<small>{count}</small></Button> :
            <span key={day}>{i + 1}</span>;
        })}
      </div>
      <p>{t(paginated ? "page" : "tip")}</p>
    </div>
    <div className={styles.agenda}>
      <div className={styles.month}>
        <strong aria-live="polite">{t("count", { day: active ?? caption, count: shown.length })}</strong>
        {active && <Button size="small" variant="ghost" data-action="show-month"
          onClick={() => move(month)}>{t("all")}</Button>}
      </div>
      {shown.map((row) => <div key={row.id} data-requirement-id={row.id} className={styles.event}>
        <time dateTime={row.plannedAt} title={row.plannedAt}>
          {!active && <>{row.plannedAt.slice(5, 10)} · </>}{row.plannedAt.slice(11, 16)} UTC</time>
        {state(row.state)}
        <Table.PrimaryAction data-action="open-requirement" onClick={() => open(row)}>{row.title}</Table.PrimaryAction>
        <small>{row.release} · {row.id} · v{row.version}</small>
      </div>)}
    </div>
  </section>;
}

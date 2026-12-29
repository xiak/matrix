"use client";

import { createContext, useContext, type ReactNode } from "react";
import { Brand } from "../brand/Brand";
import { Skeleton } from "./Skeleton";
import { DelayedSpinner } from "../progress/Progress";
import { Table, type TableCellShape, type CompactTracks } from "../table/Table";
import styles from "./PageSkeleton.module.css";

export type PageSkeletonLayout = "dashboard" | "table" | "cards" | "list" | "access";

const HasLoadingBoundary = createContext(false);

function LoadingMark() {
  return <div className={styles.mark}><Brand variant="loading" decorative /></div>;
}

// Keep one animation timeline across prerender, session and route remounts.
// CSS starts the delay at first paint, even before hydration.
export function FullPageLoadingBoundary({ children }: { children: ReactNode }) {
  return <div className={styles.boundary}>
    <HasLoadingBoundary.Provider value={true}>{children}</HasLoadingBoundary.Provider>
    <LoadingMark />
  </div>;
}

// Only for an otherwise empty viewport. Mounted workspaces own local feedback.
export function FullPageLoader({ label }: { label: string }) {
  const hosted = useContext(HasLoadingBoundary);
  return <main className={styles.fullPage}>
    <LoadingFeedback label={label} />
    {!hosted && <LoadingMark />}
  </main>;
}

// Reserve only the empty workspace. The surrounding navigation and title
// keep their own dimensions and never receive a second progress indicator.
export function ContentLoader({ label }: { label: string }) {
  return <div className={styles.contentLoader} role="status" aria-live="polite" aria-atomic="true">
    <span className={styles.label} data-visible="false">{label}</span>
    <DelayedSpinner />
  </div>;
}

// A destination/region acknowledges the wait immediately and reserves its
// final geometry with a local placeholder. Stable parent controls stay mounted.
export function LoadingFeedback({ label, children }: { label: string; children?: ReactNode }) {
  // Even a zero-height wrapper creates a track and an extra gap in a grid.
  // Keep an announcement without visible content entirely out of flow.
  if (children == null || children === false) return <div className={styles.label} data-visible="false" role="status" aria-live="polite" aria-atomic="true">{label}</div>;
  return <div className={styles.root} role="status" aria-live="polite" aria-atomic="true">
    <p className={styles.label} data-visible="false">{label}</p>
    {children}
  </div>;
}

// Announce a local read alongside its skeleton, existing rows or busy button.
// When the region is otherwise empty, use RegionSpinner or ContentLoader.
export function LoadingNotice({ label }: { label: string }) {
  return <LoadingFeedback label={label} />;
}

function CardPlaceholders({ cards }: { cards: number }) {
  return <div aria-hidden="true" className={styles.cards}>
    {Array.from({ length: cards }, (_, index) => <div className={styles.metric} key={index}>
      <Skeleton className={styles.avatar} />
      <Skeleton className={styles.title} />
      <Skeleton className={styles.line} />
      <Skeleton className={styles.caption} />
    </div>)}
  </div>;
}

// Fallback for routes whose actual view has not mounted yet. Once mounted,
// use the real Table, toolbar and footer and only swap its pending rows.
export function TableSkeleton({ compact, label, rows = 4, header = true, columns = ["identity", "text", "date", "status"], labels }: {
  compact?: CompactTracks; label?: string; rows?: number; header?: boolean; columns?: readonly TableCellShape[]; labels?: readonly string[];
}) {
  const panel = <div aria-hidden="true">
    {header && <div className={styles.panelHeader}><Skeleton className={styles.search} shape="control" /><Skeleton className={styles.action} /></div>}
    <Table compact={compact} aria-label={label ?? ""} mobileLayout="grid" placeholder>
      {labels && <Table.Head labels={labels} />}
      <tbody><Table.LoadingRows columns={columns} labels={labels} rows={rows} /></tbody>
    </Table>
  </div>;
  return label ? <LoadingFeedback label={label}>{panel}</LoadingFeedback> : panel;
}

// Callers keep their real search, view selector and canvas mounted.
export function TreeSkeleton({ levels = [0, 1, 2, 2, 1, 1] }: { levels?: readonly number[] }) {
  return <div aria-hidden="true" className={styles.tree}>
    {levels.map((depth, i) => <div key={i}>
      {Array.from({ length: Math.min(depth, 6) }, (_, j) => <i key={j} />)}
      <Skeleton shape="icon" /><Skeleton />
    </div>)}
  </div>;
}

export function ChartSkeleton({ hierarchy = false }: { hierarchy?: boolean }) {
  return <div aria-hidden="true" className={styles.chart}>
    {hierarchy ? <div className={styles.nodes}>
      {[0, 1, 2, 3].map(i => <div key={i}><Skeleton shape="icon" /><Skeleton /></div>)}
    </div> : <DelayedSpinner />}
  </div>;
}

// The media element must stay mounted to receive metadata and ready events.
export function VideoRegion({ children, loading, label, poster, ratio = "16:9" }: {
  children: ReactNode; loading: boolean; label: string; poster?: ReactNode; ratio?: "16:9" | "4:3" | "1:1";
}) {
  return <div className={styles.video} data-ratio={ratio} aria-busy={loading || undefined}>
    {children}
    {loading && <div role="status" aria-label={label}>{poster ?? <DelayedSpinner />}</div>}
  </div>;
}

export function CardGridSkeleton({ label, cards = 3 }: { label: string; cards?: number }) {
  return <LoadingFeedback key={`cards:${label}`} label={label}>
    <CardPlaceholders cards={cards} />
  </LoadingFeedback>;
}

// Layout-aware placeholders share the real controls' geometry and theme.
// The label is the only announced content; placeholder rows are not fake data.
export function PageSkeleton({ label, layout = "table" }: { label: string; layout?: PageSkeletonLayout }) {
  return <LoadingFeedback key={`${layout}:${label}`} label={label}>
    <div aria-hidden="true" className={styles.content}>
      {layout === "dashboard" ? <div className={styles.metrics}>{Array.from({ length: 4 }, (_, index) => <div className={styles.metric} key={index}><Skeleton className={styles.caption} /><Skeleton className={styles.value} /><Skeleton className={styles.line} /></div>)}</div> : null}
      {layout === "table" || layout === "list" || layout === "access" ? <div className={styles.toolbar}><Skeleton className={styles.search} /><Skeleton className={styles.action} /></div> : null}
      {layout === "access" ? <div className={styles.account}><Skeleton className={styles.avatar} /><Skeleton className={styles.title} /><Skeleton className={styles.title} /></div> : null}
      {layout === "cards" ? <CardPlaceholders cards={3} />
        : <div className={styles.panels} data-split={layout === "dashboard" ? "true" : undefined}><TableSkeleton />{layout === "dashboard" ? <TableSkeleton rows={3} /> : null}</div>}
    </div>
  </LoadingFeedback>;
}

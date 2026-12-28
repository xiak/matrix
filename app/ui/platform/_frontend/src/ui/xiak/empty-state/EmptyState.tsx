import type { ReactNode } from "react";
import { Inbox } from "lucide-react";
import { Typography } from "../typography/Typography";
import styles from "./EmptyState.module.css";

export function EmptyState({ title, description, icon, illustration, action, compact = false, page = false }: {
  compact?: boolean; page?: boolean | "document"; title: string; description?: ReactNode;
  icon?: ReactNode; illustration?: ReactNode; action?: ReactNode;
}) {
  const standalone = page === "document";
  const Container = standalone ? "main" : "div";
  return <Container className={styles.empty} data-compact={compact || undefined} data-empty-page={page || undefined}>
    {illustration ? <div aria-hidden="true" className={styles.illustration}>{illustration}</div> :
      <div aria-hidden="true" className={styles.icon}>{icon ?? <Inbox />}</div>}
    <Typography.Title as={standalone ? "h1" : page ? "h2" : "h3"} level={standalone ? 2 : 3}>{title}</Typography.Title>
    {description ? <p>{description}</p> : null}
    {action ? <div className={styles.action}>{action}</div> : null}
  </Container>;
}

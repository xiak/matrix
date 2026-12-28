import { cloneElement, type ReactElement, type ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import { Card } from "../card/Card";
import { Skeleton } from "../skeleton/Skeleton";
import styles from "./Statistic.module.css";

function Metric({ label, value, loading = false, loadingHint = false, hint, icon, link, hintAction, status = "neutral" }: { label: string; value: ReactNode; loading?: boolean; loadingHint?: boolean; hint?: string; icon?: ReactNode; link?: ReactElement; hintAction?: ReactNode; status?: "neutral" | "info" | "success" | "warning" | "danger" }) {
  const body = <Card.Body className={styles.body}>
    <div className={styles.heading}><span className={styles.label}>{label}{link ? <ChevronRight aria-hidden="true" /> : null}</span>{icon ? <span aria-hidden="true" className={styles.icon} data-status={status}>{icon}</span> : null}</div>
    <strong className={styles.value} aria-busy={loading || undefined}>{loading ? <Skeleton shape="number" /> : value}</strong>
    {(hint || loadingHint) && !hintAction ? <p className={styles.hint}>{loadingHint ? <Skeleton /> : hint}</p> : null}
  </Card.Body>;
  return <Card className={styles.card} data-secondary={hintAction ? true : undefined}>
    {link ? cloneElement(link, undefined, body) : body}
    {hintAction ? <div className={styles.secondary}>{hintAction}</div> : null}
  </Card>;
}

function Group({ label, children }: { label: string; children: ReactNode }) {
  return <section className={styles.group} aria-label={label}>{children}</section>;
}

export const Statistic = Object.assign(Metric, { Group });

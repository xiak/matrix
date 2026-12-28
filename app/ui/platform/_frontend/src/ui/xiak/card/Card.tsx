import type { ComponentPropsWithoutRef, ReactNode } from "react";
import { classNames } from "../utils";
import { LoadingFeedback } from "../skeleton/PageSkeleton";
import { Skeleton } from "../skeleton/Skeleton";
import styles from "./Card.module.css";

function CardRoot({ className, variant = "outlined", ...props }: ComponentPropsWithoutRef<"article"> & { variant?: "outlined" | "plain" }) {
  return <article className={classNames(styles.card, variant === "plain" && styles.plain, className)} {...props} />;
}

function Header({ className, actions, description, children, ...props }: ComponentPropsWithoutRef<"header"> & {
  actions?: ReactNode; description?: ReactNode;
}) {
  return <header className={classNames(styles.header, className)} {...props}>
    {actions || description ? <>
      <div className={styles.heading}>
        <div className={styles.title}>{children}</div>
        {description && <div className={styles.description}>{description}</div>}
      </div>
      {actions && <div className={styles.actions}>{actions}</div>}
    </> : children}
  </header>;
}

function Body({ className, stacked, ...props }: ComponentPropsWithoutRef<"div"> & { stacked?: boolean }) {
  return <div className={classNames(styles.body, stacked && styles.stacked, className)} {...props} />;
}

function Facts({ className, layout = "rows", ...props }: ComponentPropsWithoutRef<"dl"> & {
  layout?: "rows" | "summary" | "columns";
}) {
  return <dl className={classNames(layout === "rows" ? styles.facts : styles[layout], className)} {...props} />;
}

/** Each option is an article with an introductory header and the same definition list. */
function Comparison({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return <div className={classNames(styles.comparison, className)} {...props} />;
}

function Footer({ className, ...props }: ComponentPropsWithoutRef<"footer">) {
  return <footer className={classNames(styles.footer, className)} {...props} />;
}

// For unknown detail data only. The owner keeps the real title, actions,
// headings and any already known fields mounted around this region.
function Loading({ rows = 3, label }: { rows?: number; label?: string }) {
  const body = <div aria-hidden="true" className={styles.loading}>
    {Array.from({ length: rows }, (_, index) => <div key={index} aria-hidden="true">
      <Skeleton shape="caption" /><Skeleton />
    </div>)}
  </div>;
  return label ? <LoadingFeedback label={label}>{body}</LoadingFeedback> : body;
}

export const Card = Object.assign(CardRoot, { Header, Body, Facts, Comparison, Footer, Loading });

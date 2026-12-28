import type { ComponentPropsWithoutRef, ReactNode } from "react";
import { classNames } from "../utils";
import { Typography } from "../typography/Typography";
import styles from "./ContentLayout.module.css";

function ContentLayoutRoot({ className, variant = "page", ...props }: ComponentPropsWithoutRef<"div"> & { variant?: "page" | "detail" }) {
  const layout = <div className={classNames(styles.layout, variant === "detail" && styles.detail, className)} {...props} />;
  return variant === "detail" ? <div className={styles.detailFrame}>{layout}</div> : layout;
}

function Intro({ title, eyebrow, description, actions }: {
  title: string; eyebrow?: string; description?: ReactNode; actions?: ReactNode;
}) {
  return <header className={styles.intro}>
    <div className={styles.identity}>
      {eyebrow && <Typography.Eyebrow>{eyebrow}</Typography.Eyebrow>}
      <Typography.Title as="h2" level={2}>{title}</Typography.Title>
      {description && <p>{description}</p>}
    </div>
    {actions && <div className={styles.actions}>{actions}</div>}
  </header>;
}

function Main({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return <div className={classNames(styles.main, className)} {...props} />;
}

function Aside({ className, ...props }: ComponentPropsWithoutRef<"aside">) {
  return <aside className={classNames(styles.aside, className)} {...props} />;
}

export const ContentLayout = Object.assign(ContentLayoutRoot, { Intro, Main, Aside });

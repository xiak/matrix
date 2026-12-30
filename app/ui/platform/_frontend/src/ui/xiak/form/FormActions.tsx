import type { FocusEvent, ReactNode } from "react";
import styles from "./FormActions.module.css";

/** Keep secondary actions before the primary action in reading and tab order. */
export function FormActions({ layout = "page", hint, children }: {
  layout?: "page" | "inline" | "dialog";
  hint?: ReactNode;
  children: ReactNode;
}) {
  if (layout === "dialog") return <footer className={styles.row}>{children}</footer>;
  const Container = layout === "inline" ? "div" : "footer";
  return <Container className={styles[layout]}>
    {hint && <div className={styles.hint}>{hint}</div>}
    <div className={styles.row}>{children}</div>
  </Container>;
}

// A field can be in the scrollport but behind a sticky, possibly wrapped action row.
// Check only on focus, never on scroll or while typing.
FormActions.revealField = ({ currentTarget, target }: FocusEvent<HTMLFormElement | HTMLFieldSetElement>) => {
  if (!currentTarget.contains(target) || !target.matches('input, textarea, select, button, summary, a[href], [role="combobox"]')) return;
  const footer = currentTarget.closest("form")?.querySelector(":scope > footer");
  if (!footer || footer.contains(target)) return;
  const rect = footer.getBoundingClientRect();
  // On narrow screens only the row has a box, so a multi-line hint scrolls with the fields.
  const top = rect.height ? rect.top : footer.lastElementChild?.getBoundingClientRect().top;
  if (top !== undefined && target.getBoundingClientRect().bottom > top) {
    target.scrollIntoView?.({ block: "center", inline: "nearest" });
  }
};

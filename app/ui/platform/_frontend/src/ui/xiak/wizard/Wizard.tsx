"use client";

import { Check, ChevronDown, ChevronRight } from "lucide-react";
import { useId, useLayoutEffect, useRef, useState, type FocusEvent, type FormEventHandler, type ReactNode, type Ref } from "react";
import { classNames } from "../utils";
import { Button } from "../button/Button";
import { ContentPage } from "../content/ContentPage";
import { Steps } from "../steps/Steps";
import { Typography } from "../typography/Typography";
import styles from "./Wizard.module.css";

// A field can be in the scrollport but underneath the sticky action bar.
function revealField({ currentTarget, target }: FocusEvent<HTMLFieldSetElement>) {
  if (!currentTarget.contains(target) || !target.matches('input, textarea, select, button, summary, a[href], [role="combobox"]')) return;
  const footer = currentTarget.form?.lastElementChild;
  if (footer && target.getBoundingClientRect().bottom > footer.getBoundingClientRect().top) {
    target.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }
}

/** Page-level workflow chrome. Drafts, validation, permissions and persistence belong to the feature. */
function Workflow({ className, embedded, label, steps, currentStep, onStepChange, title, description, progressLabel, busy, completed, formRef, onSubmit, children, actions, hint, aside }: {
  className?: string; embedded?: boolean; label: string; steps: readonly { id: string; label: string }[]; currentStep: number; onStepChange?(index: number): void;
  title: string; description?: string; progressLabel?: string; busy?: boolean; completed?: boolean;
  formRef?: Ref<HTMLFormElement>; onSubmit: FormEventHandler<HTMLFormElement>;
  children: ReactNode; actions: ReactNode; hint?: ReactNode; aside?: ReactNode;
}) {
  const Heading = embedded ? "h4" : "h2";
  const descriptionId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const progress = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    heading.current?.focus({ preventScroll: true });
    (progress.current ?? heading.current)?.scrollIntoView?.({ block: embedded ? "start" : "nearest" });
  }, [currentStep, completed, embedded]);
  const split = Boolean(aside && !embedded && !completed);
  const stepsBar = !completed && <div ref={progress} className={styles.stepsBar}>
    <Steps compactProgress inColumn={split} label={label} items={steps} current={currentStep} onChange={onStepChange} disabled={busy} />
  </div>;
  return <div className={classNames(styles.wizard, className)} data-page-wizard={!embedded && !completed || undefined}
    data-completed={completed || undefined} data-embedded={embedded || undefined}>
    {!split && stepsBar}
    <form ref={formRef} noValidate onSubmit={onSubmit} aria-label={label} aria-describedby={description ? descriptionId : undefined} aria-busy={busy} data-split={split || undefined}>
      {split && stepsBar}
      <fieldset className={styles.body} disabled={busy} onFocus={revealField}>
        <div className={styles.heading} data-repeated={!completed && title === steps[currentStep]?.label || undefined}>
          {completed && <span className={styles.mark} aria-hidden="true"><Check /></span>}
          <Heading ref={heading} tabIndex={-1} aria-description={completed ? undefined : progressLabel}>{title}</Heading>
          {description && <p id={descriptionId}>{description}</p>}
        </div>
        {completed ? <div className={styles.result} role="status">{children}</div> : children}
      </fieldset>
      {split && <div className={styles.aside}>{aside}</div>}
      <Footer hint={completed ? undefined : hint}>{actions}</Footer>
    </form>
  </div>;
}

function Footer({ hint, children }: { hint?: ReactNode; children: ReactNode }) {
  return <footer className={styles.footer}>
    {hint ? <span className={styles.hint}>{hint}</span> : null}
    <div className={styles.actions}>{children}</div>
  </footer>;
}

function Preview({ title, items, children }: {
  title: string;
  items?: readonly { id: string; icon: ReactNode; name: string; detail: string; active?: boolean }[];
  children?: ReactNode;
}) {
  return <aside className={styles.preview} aria-label={title}>
    <h3>{title}</h3>
    {items?.map(({ id, icon, name, detail, active }) =>
      <div key={id} className={styles.previewItem} data-current={active || undefined}>
        {icon}<div><strong>{name}</strong><small>{detail}</small></div>
      </div>)}
    {children}
  </aside>;
}

function Review({ children }: { children: ReactNode }) {
  return <dl className={styles.review}>{children}</dl>;
}

/** An editor replaces its parent list. Steps are present only for a multi-step task. */
function Page({ title, back, context, compact, progress, busy, onSubmit, children, hint, actions }: {
  title: string; back?: { label: string; onClick(): void }; context?: ReactNode; compact?: boolean;
  progress?: { items: readonly { id: string; label: string }[]; current: number; onChange?(index: number): void };
  busy?: boolean; onSubmit?(): void; children: ReactNode; hint?: ReactNode; actions: ReactNode;
}) {
  return <div className={styles.editor} onKeyDown={event => {
    if (!back || busy || event.defaultPrevented || event.key !== "Escape" || event.nativeEvent.isComposing) return;
    event.preventDefault();
    event.stopPropagation();
    back.onClick();
  }}>
    {(back || context) && <header className={styles.editorHeader}>
      {back && <ContentPage.ReturnLink action="back" {...back} disabled={busy} />}
      <Typography.Title level={3} as="h2">{title}</Typography.Title>
      {context}
    </header>}
    <form data-compact={compact || undefined} noValidate aria-label={title} aria-busy={busy} onSubmit={event => {
      event.preventDefault();
      if (!busy) onSubmit?.();
    }}>
      {progress && <Steps label={title} {...progress} disabled={busy} />}
      <fieldset className={styles.body} disabled={busy} onFocus={revealField}>{children}</fieldset>
      <Footer hint={hint}>{actions}</Footer>
    </form>
  </div>;
}

function Options({ label, disabled, invalid, summary, children }: {
  label: string; disabled?: boolean; invalid?: boolean; summary?: string; children: ReactNode;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const expanded = open || !!invalid;
  return <div className={styles.options}>
    <Button variant="ghost" disabled={disabled || invalid} aria-expanded={expanded} aria-controls={id}
      data-action="advanced-options" onClick={() => setOpen(!open)}>
      {expanded ? <ChevronDown aria-hidden /> : <ChevronRight aria-hidden />}{label}
      {!expanded && summary && <bdi>{summary}</bdi>}
    </Button>
    <div id={id} hidden={!expanded}>{expanded && children}</div>
  </div>;
}

export const Wizard = Object.assign(Workflow, { Page, Options, Footer, Preview, Review });

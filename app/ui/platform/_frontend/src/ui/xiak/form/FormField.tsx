import { cloneElement, isValidElement, useId, type AriaAttributes, type FieldsetHTMLAttributes, type ReactNode } from "react";
import { Input, type InputProps } from "../input/Input";
import styles from "./FormField.module.css";

type FormFieldProps = {
  id?: string;
  label: string;
  labelAction?: ReactNode;
  width?: "medium" | "short";
  hint?: ReactNode;
  error?: ReactNode;
  replaceHintOnError?: boolean;
  children: ReactNode;
};

function Feedback({ id, hint, error, replaceHintOnError }: Pick<FormFieldProps, "id" | "hint" | "error" | "replaceHintOnError">) {
  if (!hint && !error) return null;
  return <div className={styles.feedback} data-replace={replaceHintOnError || undefined}>
    {hint && hint !== error ? <div className={styles.hint} id={id && id + "-hint"}
      aria-hidden={replaceHintOnError && error ? true : undefined}>{hint}</div> : null}
    {error ? <div className={styles.error} id={id && id + "-error"} role="alert">{error}</div> : null}
  </div>;
}

// Bind a single control without registering listeners or walking composite editors.
function withFeedback(control: ReactNode, id: string, hint: boolean, error: boolean) {
  if (!isValidElement<AriaAttributes>(control) || typeof control.type === "symbol" ||
      (typeof control.type === "string" && !["input", "select", "textarea"].includes(control.type))) return control;
  const hintId = id + "-hint", errorId = id + "-error";
  const other = control.props["aria-describedby"]?.split(/\s+/).filter(item => item !== hintId && item !== errorId);
  return cloneElement(control, {
    "aria-describedby": [error && errorId, hint && hintId, ...(other ?? [])].filter(Boolean).join(" "),
    ...(error && { "aria-invalid": true })
  });
}

function Field({ id, label, labelAction, hint, error, replaceHintOnError, width, children }: FormFieldProps) {
  const generated = useId();
  const feedbackId = id ?? generated;
  const control = hint || error
    ? withFeedback(children, feedbackId, !!hint && hint !== error && !(replaceHintOnError && error), !!error)
    : children;
  const caption = <span>{label}<span className={styles.required} aria-hidden="true" /></span>;
  const fieldLabel = <label htmlFor={id}>{caption}</label>;
  return <div className={styles.field} data-form-field={width ?? "full"}>
    {id ? <>
      {labelAction ? <div className={styles.labelRow}>{fieldLabel}{labelAction}</div> : fieldLabel}
      {control}
    </> : <label className={styles.implicit}>{caption}{control}</label>}
    <Feedback id={feedbackId} hint={hint} error={error} replaceHintOnError={replaceHintOnError} />
  </div>;
}

function Group({ legend, columns, children }: { legend?: string; columns?: 2 | 3; children: ReactNode }) {
  const fields = <div className={styles.grid} data-columns={columns}>{children}</div>;
  return legend ? <fieldset className={styles.group}><legend>{legend}</legend>{fields}</fieldset> :
    <div className={styles.group}>{fields}</div>;
}

// A section names one task. Use Group alone for fields that only share a row.
function Section({ title, actions, divided, children, ...props }: Omit<FieldsetHTMLAttributes<HTMLFieldSetElement>, "title" | "className"> & {
  title: ReactNode;
  actions?: ReactNode;
  divided?: boolean;
  children: ReactNode;
}) {
  const heading = useId();
  return <fieldset {...props} className={styles.section} data-form-section="" data-divided={divided || undefined}
    aria-labelledby={heading}>
    <div className={styles.sectionHeader}>
      <h3 id={heading}>{title}</h3>
      {actions}
    </div>
    <div className={styles.sectionBody}>{children}</div>
  </fieldset>;
}

// Keep wall-clock values intact. The owning form interprets the time zone.
function DateTime({ id, label, hint, error, width, ...input }:
  Pick<FormFieldProps, "label" | "hint" | "error" | "width"> & Omit<InputProps, "type" | "step" | "controlSize">) {
  const generated = useId();
  const field = id ?? generated;
  return <Field id={field} label={label} width={width} hint={hint} error={error} replaceHintOnError>
    <Input {...input} id={field} type="datetime-local" step={1} />
  </Field>;
}

export const FormField = Object.assign(Field, { Group, Section, DateTime, Feedback });

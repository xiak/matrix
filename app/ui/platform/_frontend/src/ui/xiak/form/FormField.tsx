import { useId, type ReactNode } from "react";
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

function Field({ id, label, labelAction, hint, error, replaceHintOnError, width, children }: FormFieldProps) {
  const caption = <span>{label}<span className={styles.required} aria-hidden="true" /></span>;
  const fieldLabel = <label htmlFor={id}>{caption}</label>;
  const feedback = <>
    {hint ? <p className={styles.hint} id={id ? `${id}-hint` : undefined}
      aria-hidden={replaceHintOnError && error ? true : undefined}>{hint}</p> : null}
    {error ? <p className={styles.error} id={id ? `${id}-error` : undefined} role="alert">{error}</p> : null}
  </>;
  return <div className={styles.field} data-form-field={width ?? "full"}>
    {id ? <>
      {labelAction ? <div className={styles.labelRow}>{fieldLabel}{labelAction}</div> : fieldLabel}
      {children}
    </> : <label className={styles.implicit}>{caption}{children}</label>}
    {replaceHintOnError && hint ? <div className={styles.feedback}>{feedback}</div> : feedback}
  </div>;
}

function Group({ legend, columns, children }: { legend?: string; columns?: 2 | 3; children: ReactNode }) {
  const fields = <div className={styles.grid} data-columns={columns}>{children}</div>;
  return legend ? <fieldset className={styles.group}><legend>{legend}</legend>{fields}</fieldset> :
    <div className={styles.group}>{fields}</div>;
}

// Keep wall-clock values intact. The owning form interprets the time zone.
function DateTime({ id, label, hint, error, width, ...input }:
  Pick<FormFieldProps, "label" | "hint" | "error" | "width"> & Omit<InputProps, "type" | "step" | "controlSize">) {
  const generated = useId();
  const field = id ?? generated;
  return <Field id={field} label={label} width={width} hint={hint} error={error} replaceHintOnError>
    <Input {...input} id={field} type="datetime-local" step={1} invalid={!!error || input.invalid}
      aria-describedby={error ? field + "-error" : hint ? field + "-hint" : input["aria-describedby"]} />
  </Field>;
}

export const FormField = Object.assign(Field, { Group, DateTime });

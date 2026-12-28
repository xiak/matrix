import type { ReactNode } from "react";
import styles from "./FormField.module.css";

type FormFieldProps = {
  id?: string;
  label: string;
  labelAction?: ReactNode;
  hint?: ReactNode;
  error?: ReactNode;
  replaceHintOnError?: boolean;
  children: ReactNode;
};

function Field({ id, label, labelAction, hint, error, replaceHintOnError, children }: FormFieldProps) {
  const caption = <span>{label}<span className={styles.required} aria-hidden="true" /></span>;
  const fieldLabel = <label htmlFor={id}>{caption}</label>;
  const feedback = <>
    {hint ? <p className={styles.hint} id={id ? `${id}-hint` : undefined}
      aria-hidden={replaceHintOnError && error ? true : undefined}>{hint}</p> : null}
    {error ? <p className={styles.error} id={id ? `${id}-error` : undefined} role="alert">{error}</p> : null}
  </>;
  return <div className={styles.field}>
    {id ? <>
      {labelAction ? <div className={styles.labelRow}>{fieldLabel}{labelAction}</div> : fieldLabel}
      {children}
    </> : <label className={styles.implicit}>{caption}{children}</label>}
    {replaceHintOnError && hint ? <div className={styles.feedback}>{feedback}</div> : feedback}
  </div>;
}

function Group({ legend, children }: { legend?: string; children: ReactNode }) {
  const fields = <div className={styles.grid}>{children}</div>;
  return legend ? <fieldset className={styles.group}><legend>{legend}</legend>{fields}</fieldset> :
    <div className={styles.group}>{fields}</div>;
}

export const FormField = Object.assign(Field, { Group });

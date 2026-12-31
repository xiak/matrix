"use client";

import { forwardRef, useId, type InputHTMLAttributes, type ReactNode } from "react";
import { classNames } from "../utils";
import fields from "../form/FormField.module.css";
import styles from "./Choice.module.css";

type ChoiceProps = Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "size"> & {
  children: ReactNode;
  description?: ReactNode;
};

function caption(children: ReactNode, description: ReactNode) {
  return description ? <span className={styles.caption}>
    <span>{children}</span><span className={styles.description}>{description}</span>
  </span> : <span>{children}</span>;
}

export const Radio = forwardRef<HTMLInputElement, ChoiceProps & { variant?: "default" | "text" }>(function Radio({ children, description, className, variant = "default", ...props }, ref) {
  return <label className={classNames(styles.choice, className)} data-variant={variant}>
    <input {...props} className={styles.input} ref={ref} type="radio" />
    {caption(children, description)}
  </label>;
});

export const Checkbox = forwardRef<HTMLInputElement, ChoiceProps>(function Checkbox({ children, description, className, ...props }, ref) {
  return <label className={classNames(styles.choice, className)}>
    <input {...props} className={styles.input} ref={ref} type="checkbox" />
    {caption(props.required ? <span>{children}<span aria-hidden="true" className={fields.required} /></span> : children, description)}
  </label>;
});

export const Switch = forwardRef<HTMLInputElement, ChoiceProps>(function Switch(props, ref) {
  return <Checkbox {...props} ref={ref} role="switch" />;
});

export function ChoiceGroup({ legend, layout = "stack", children, className, disabled, variant, required }: {
  legend: ReactNode;
  required?: boolean;
  layout?: "stack" | "inline" | "grid" | "buttons";
  children: ReactNode;
  className?: string;
  disabled?: boolean;
  variant?: "default" | "text";
}) {
  return <fieldset className={classNames(styles.group, className)} data-variant={variant} disabled={disabled}>
    <legend>{legend}{required && <span aria-hidden="true" className={fields.required} />}</legend>
    <div className={styles.options} data-layout={layout}>{children}</div>
  </fieldset>;
}

export function RadioGroup<T extends string>({ label, options, value, onValueChange, disabled, variant = "default" }: {
  label: string;
  options: readonly { value: T; label: string; icon?: ReactNode }[];
  value: T;
  onValueChange(value: T): void;
  disabled?: boolean;
  variant?: "default" | "text";
}) {
  const name = useId();
  return <ChoiceGroup legend={label} layout="inline" variant={variant} disabled={disabled}>
    {options.map(option => <Radio key={option.value} name={name} value={option.value} variant={variant}
      checked={option.value === value} onChange={() => onValueChange(option.value)}>{option.icon}{option.label}</Radio>)}
  </ChoiceGroup>;
}

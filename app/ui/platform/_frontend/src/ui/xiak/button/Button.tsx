import { Slot } from "@radix-ui/react-slot";
import { forwardRef, type ButtonHTMLAttributes } from "react";
import { Spinner } from "../progress/Progress";
import { classNames } from "../utils";
import styles from "./Button.module.css";

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "small" | "default" | "large";
  block?: boolean;
  iconOnly?: boolean;
} & (
  | { asChild: true; loading?: never }
  | { asChild?: false; loading?: boolean }
);

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    asChild = false,
    loading = false,
    children,
    disabled,
    iconOnly = false,
    block = false,
    className,
    size = "default",
    type = "button",
    variant = "primary",
    ...props
  },
  ref
) {
  const Element = asChild ? Slot : "button";
  return (
    <Element
      {...props}
      aria-busy={loading || props["aria-busy"]}
      data-loading={loading || undefined}
      disabled={loading || disabled}
      className={classNames(
        styles.button,
        styles[variant],
        styles[size],
        block && styles.block,
        iconOnly && styles.iconOnly,
        className
      )}
      ref={ref}
      type={asChild ? undefined : type}
    >
      {loading ? <><Spinner />{children}</> : children}
    </Element>
  );
});

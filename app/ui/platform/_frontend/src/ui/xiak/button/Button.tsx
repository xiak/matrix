import { Slot } from "@radix-ui/react-slot";
import { Plus, RefreshCw } from "lucide-react";
import { forwardRef, type ButtonHTMLAttributes, type Ref } from "react";
import { Spinner } from "../progress/Progress";
import { classNames } from "../utils";
import styles from "./Button.module.css";

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "small" | "default" | "large";
  block?: boolean;
  iconOnly?: boolean;
} & (
  | { asChild: true; loading?: never; preparing?: never }
  | { asChild?: false; loading?: boolean | "rotate"; preparing?: boolean }
);

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    asChild = false,
    loading = false,
    preparing = false,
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
      aria-busy={!!loading || preparing || props["aria-busy"]}
      data-preparing={preparing || undefined}
      data-loading={loading || undefined}
      data-button-variant={variant}
      disabled={!!loading || preparing || disabled}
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
      {loading === true ? <><Spinner />{children}</> : children}
    </Element>
  );
});

type CreateButtonProps = Pick<ButtonProps, "disabled" | "aria-haspopup" | "aria-expanded"> & {
  label: string;
  onClick: NonNullable<ButtonProps["onClick"]>;
  variant?: "primary" | "secondary" | "ghost";
  ref?: Ref<HTMLButtonElement>;
};

/** Page and section headers can collapse the label while retaining the accessible name. */
export function CreateButton({ label, variant = "primary", ...props }: CreateButtonProps) {
  return <Button {...props} data-create="" variant={variant} size={variant === "primary" ? "default" : "small"}
    aria-label={label} title={label}>
    <Plus aria-hidden /><span>{label}</span>
  </Button>;
}

type RefreshButtonProps = Pick<ButtonProps, "className" | "disabled" | "onClick" | "type"> & {
  label: string;
  refreshing?: boolean;
  preparing?: boolean;
  ref?: Ref<HTMLButtonElement>;
};

/** Also used as the trailing action on an already selected row. */
export function RefreshIcon() {
  return <RefreshCw className={styles.refreshIcon} aria-hidden />;
}

/** The owner supplies the real read state, including failures and cancellation. */
export function RefreshButton({ label, refreshing, preparing, ...props }: RefreshButtonProps) {
  return <Button {...props} data-refresh="" variant="ghost" iconOnly title={label} aria-label={label}
    preparing={preparing} loading={refreshing && "rotate"}>
    <RefreshIcon />
  </Button>;
}

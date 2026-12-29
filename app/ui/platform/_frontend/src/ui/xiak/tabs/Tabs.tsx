"use client";

import * as Primitive from "@radix-ui/react-tabs";
import { forwardRef, type ComponentProps, type ComponentPropsWithoutRef, type ReactNode } from "react";
import { classNames } from "../utils";
import styles from "./Tabs.module.css";

type TabListProps = Omit<ComponentProps<typeof Primitive.List>, "asChild" | "style"> & {
  variant?: "compact" | "underline" | "highlight";
};

// Radix supplies mount-animation and roving-focus styles. Their visual rules
// live in our CSS so SSR stays compatible with the host's style-src 'self'.
const StaticSurface = forwardRef<HTMLDivElement, ComponentPropsWithoutRef<"div">>(function StaticSurface(props, ref) {
  const attributes = { ...props };
  delete attributes.style;
  return <div {...attributes} ref={ref} />;
});

export const Tabs = {
  Bar: function TabBar({ children, actions }: { children: ReactNode; actions?: ReactNode }) {
    return <div className={styles.bar}>{children}{actions && <div className={styles.commands}>{actions}</div>}</div>;
  },
  Root: function TabRoot({ className, ...props }: ComponentProps<typeof Primitive.Root>) {
    return <Primitive.Root {...props} className={classNames(styles.root, className)} />;
  },
  List: function TabList({ children, className, variant = "compact", ...props }: TabListProps) {
    return <Primitive.List {...props} asChild>
      <StaticSurface className={classNames(styles.list, variant !== "compact" && styles[variant], className)}>{children}</StaticSurface>
    </Primitive.List>;
  },
  Trigger: function TabTrigger({ className, ...props }: ComponentProps<typeof Primitive.Trigger>) {
    return <Primitive.Trigger {...props} className={classNames(styles.trigger, className)} />;
  },
  Content: function TabContent({ children, className, inset, ...props }: Omit<ComponentProps<typeof Primitive.Content>, "asChild" | "style"> & { inset?: "none" | "panel" }) {
    return <Primitive.Content {...props} asChild><StaticSurface data-inset={inset} className={classNames(styles.content, className)}>{children}</StaticSurface></Primitive.Content>;
  }
};

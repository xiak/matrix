import type { ComponentPropsWithoutRef } from "react";
import { classNames } from "../utils";
import styles from "./App.module.css";

// Page popovers inherit the app theme without becoming layout children of
// Base. Adding an option list there invalidates the shell's navigation rules.
function AppRoot({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return <div className={classNames(styles.app, className)} data-popover-root="" {...props} />;
}

function Frame({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return <div className={classNames(styles.frame, className)} {...props} />;
}

function Background({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return (
    <div
      aria-hidden="true"
      className={classNames(styles.background, className)}
      {...props}
    />
  );
}

function Layers({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return <div className={classNames(styles.layers, className)} {...props} />;
}

function Layer({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return <div className={classNames(styles.layer, className)} {...props} />;
}

function Base({ className, ...props }: ComponentPropsWithoutRef<"div">) {
  return <div className={classNames(styles.base, className)} data-app-base="" {...props} />;
}

export const App = Object.assign(AppRoot, {
  Frame,
  Background,
  Layers,
  Layer,
  Base
});

import { memo, type ComponentPropsWithoutRef } from "react";
import { classNames } from "../utils";
import styles from "./Skeleton.module.css";

// The caller owns layout. A textual placeholder must never inherit the height
// of a control or create an invalid block inside a status, label or heading.
export const Skeleton = memo(function Skeleton({ className, animated = true, shape = "text", ...props }:
  ComponentPropsWithoutRef<"span"> & {
    animated?: boolean;
    shape?: "text" | "caption" | "number" | "badge" | "avatar" | "control" | "icon";
  }) {
  return <span {...props} aria-hidden="true" data-static={!animated || undefined}
    className={classNames(styles.skeleton, styles[shape], className)} />;
});

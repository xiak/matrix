"use client";

import { useRef, useState, type ReactNode } from "react";
import * as Menu from "@radix-ui/react-dropdown-menu";
import { Check, ChevronDown } from "lucide-react";
import { popoverSurface, menuPlacement } from "../popover/Popover";
import styles from "./SelectionMenu.module.css";

export function SelectionMenu<T extends string>({ label, value, options, onValueChange, children, asChild = false }: {
  label: string;
  value: T;
  options: readonly { value: T; label: string; icon?: ReactNode; disabled?: boolean }[];
  onValueChange(value: T): void;
  children: ReactNode;
  asChild?: boolean;
}) {
  const trigger = useRef<HTMLButtonElement>(null);
  const [placement, setPlacement] = useState<ReturnType<typeof menuPlacement>>();
  return (
    <Menu.Root modal={false} onOpenChange={open => setPlacement(open ? menuPlacement(trigger.current) : undefined)}>
      <Menu.Trigger ref={trigger} asChild={asChild} className={asChild ? undefined : styles.trigger} aria-label={asChild ? undefined : label}>
        {asChild ? children : <>{children}<ChevronDown aria-hidden="true" className={styles.chevron} /></>}
      </Menu.Trigger>
      <Menu.Portal container={placement?.container}>
        <Menu.Content align="end" aria-label={label} className={styles.popup + " " + popoverSurface} data-surface={placement?.surface} collisionPadding={15} sideOffset={7.5}>
          <Menu.Label className={styles.label}>{label}</Menu.Label>
          <Menu.RadioGroup value={value} onValueChange={(next) => {
            const option = options.find((item) => item.value === next);
            if (option && !option.disabled) onValueChange(option.value);
          }}>
            {placement && options.map((option) => (
              <Menu.RadioItem className={styles.item} key={option.value} value={option.value} disabled={option.disabled}>
                {option.icon}<span>{option.label}</span>
                <Menu.ItemIndicator className={styles.check}><Check aria-hidden="true" /></Menu.ItemIndicator>
              </Menu.RadioItem>
            ))}
          </Menu.RadioGroup>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}

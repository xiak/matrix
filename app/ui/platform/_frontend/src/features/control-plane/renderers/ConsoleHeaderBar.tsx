import { createContext, memo, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useTranslations } from "next-intl";
import { Brand, Layout, Skeleton } from "@ui/xiak";
import { Grid2X2 } from "lucide-react";
import { AppearanceControls } from "@/preferences/AppearanceControls";
import { HeaderPopoverTrigger } from "./HeaderPopover";
import { useConsoleUiStore } from "../application/consoleUiStore";
import { PersonalNotificationCenter } from "./NotificationCenter";
import accountStyles from "./AccountMenu.module.css";
import { ConsoleLink as Link } from "../routes/ConsoleNavigation";
import styles from "./ConsoleHeader.module.css";

const BrandMark = memo(function BrandMark() {
  return <>
    <span className={styles.brandMark}><Brand className={styles.brandSymbol} decorative variant="symbol" /></span>
    <span className={styles.wordmark}>Matrix</span>
  </>;
});

export const ConsoleBrand = memo(function ConsoleBrand({ inactive = false, home = "/console/" }: { inactive?: boolean; home?: string }) {
  const t = useTranslations("Console");
  return inactive ? <span className={styles.brand}><BrandMark /></span> :
    <Link aria-label={t("brandHome")} title={t("brandHome")} className={styles.brand} href={home}><BrandMark /></Link>;
});

const HeaderAppearance = memo(function HeaderAppearance() {
  return <AppearanceControls variant="header" />;
});

type HeaderSlots = {
  home: HTMLSpanElement | null;
  scope: HTMLDivElement | null;
  products: HTMLDivElement | null;
  tools: HTMLDivElement | null;
  setReady(value: boolean): void;
};
const Slots = createContext<HeaderSlots | null>(null);

export function usePersistentHeader() {
  return useContext(Slots) !== null;
}

// The static export and hydrated console share one banner. Only the verified
// workspace can supply links and menus. Portals retain its leave guard,
// navigation and personal inbox contexts, and disappear on session change.
export function ConsoleHeaderHost({ children }: { children: ReactNode }) {
  const [home, setHome] = useState<HTMLSpanElement | null>(null);
  const [scope, setScope] = useState<HTMLDivElement | null>(null);
  const [products, setProducts] = useState<HTMLDivElement | null>(null);
  const [tools, setTools] = useState<HTMLDivElement | null>(null);
  const [ready, setReady] = useState(false);
  const slots = useMemo(() => ({ home, scope, products, tools, setReady }), [home, scope, products, tools]);
  return <Slots.Provider value={slots}>
    <ConsoleHeaderBar inactive={ready ? false : "pending"} navigation={<div className={styles.navigation}>
      <span className={styles.brand} ref={setHome}><BrandMark /></span>
      <div className={styles.scope} ref={setScope}>{!ready && <Skeleton animated={false} className={styles.scopePlaceholder} />}</div>
    </div>} utilities={<>
      <div className={styles.slot} ref={setProducts}>{!ready && <PendingProducts />}</div>
      <HeaderAppearance />
    </>} notifications={!ready && <HeaderNotifications inactive />} tools={<div className={styles.slot} ref={setTools}>{!ready && <PendingAvatar />}</div>} />
    {children}
  </Slots.Provider>;
}

export function ConsoleHeaderContent({ home, scope, products, account, notifications }: {
  home: string; scope: ReactNode; products: ReactNode; account: ReactNode; notifications: boolean;
}) {
  const slots = useContext(Slots);
  const t = useTranslations("Console");
  const attach = slots?.setReady;
  useLayoutEffect(() => {
    attach?.(true);
    return () => attach?.(false);
  }, [attach]);
  if (!slots) throw new Error("Console header requires its layout");
  return <>
    {slots.home && createPortal(<Link className={styles.home} href={home} aria-label={t("brandHome")} title={t("brandHome")} />, slots.home)}
    {slots.scope && createPortal(scope, slots.scope)}
    {slots.products && createPortal(products, slots.products)}
    {slots.tools && createPortal(<>{notifications && <HeaderNotifications />}{account}</>, slots.tools)}
  </>;
}

function PendingProducts() {
  const t = useTranslations("ServiceDirectory");
  return <HeaderPopoverTrigger label={t("title")} icon={<Grid2X2 />} open={false} panelId="global-product-launcher" />;
}

function PendingAvatar() {
  return <div className={accountStyles.trigger}><div className={accountStyles.avatar} /></div>;
}

export const PendingConsoleHeader = memo(function PendingConsoleHeader() {
  return <ConsoleHeaderBar inactive="pending" navigation={<div className={styles.navigation}>
    <ConsoleBrand inactive />
    <div className={styles.scope}><Skeleton animated={false} className={styles.scopePlaceholder} /></div>
  </div>} utilities={<><PendingProducts /><HeaderAppearance /></>} tools={<PendingAvatar />} />;
});

function HeaderNotifications({ inactive }: { inactive?: boolean }) {
  const open = useConsoleUiStore(state => state.headerPanel === "notifications");
  const setHeaderPanel = useConsoleUiStore(state => state.setHeaderPanel);
  return <PersonalNotificationCenter open={!inactive && open} onOpenChange={show => setHeaderPanel(show ? "notifications" : null)} />;
}

export function ConsoleHeaderBar({ navigation, children, inactive, notifications, tools, utilities }: {
  navigation: ReactNode;
  children?: ReactNode;
  inactive: boolean | "pending";
  notifications?: ReactNode;
  tools: ReactNode;
  utilities?: ReactNode;
}) {
  const t = useTranslations("Console");
  return <Layout.Header data-surface="shell" aria-label={t("globalNavigation")} className={styles.header}>
    {navigation}
    {children}
    <div className={styles.utilities} inert={Boolean(inactive)} aria-hidden={inactive === "pending" || undefined}>
      {utilities}
      <div aria-label={t("globalTools")} className={styles.tools}>
        {notifications ?? <HeaderNotifications inactive={Boolean(inactive)} />}
        {tools}
      </div>
    </div>
  </Layout.Header>;
}

import { Fragment, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { ArrowRight } from "lucide-react";
import type { SourceID } from "../domain/verificationPreview";
import { stages, type Order } from "../repositories/verificationGraph";
import styles from "./VerificationGraph.module.css";

// The editor and the admitted run use the same dependency layout. Only the
// editor owns the draft. Evidence, status and actions come from the caller.
export function VerificationPath({ order, start, end, children }: {
  order: Order; start: ReactNode; end: ReactNode; children(id: SourceID): ReactNode;
}) {
  const t = useTranslations("VerificationGraph");
  return <div className={styles.drawing} role="group" aria-label={t(order)} data-graph-layout={order}>
    {start}
    {stages(order).map((wave, index) => <Fragment key={index}>
      <ArrowRight className={styles.arrow} size={18} aria-hidden />
      <div className={styles.wave} data-graph-wave={index + 1}>
        {wave.map(id => <Fragment key={id}>{children(id)}</Fragment>)}
      </div>
    </Fragment>)}
    <ArrowRight className={styles.arrow} size={18} aria-hidden />
    {end}
  </div>;
}

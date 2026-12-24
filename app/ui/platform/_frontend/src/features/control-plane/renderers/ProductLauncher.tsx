import { ServiceDirectory } from "./ServiceDirectory";
import { ProductMenu } from "./ProductMenu";
import type { LiveServiceDirectory } from "../application/liveServiceActivation";

type ProductLauncherProps = Readonly<{
  onOpenChange(open: boolean): void;
  open: boolean;
  live?: LiveServiceDirectory;
}>;

export function ProductLauncher({ onOpenChange, open, live }: ProductLauncherProps) {
  return <ProductMenu onOpenChange={onOpenChange} open={open}>
    {(close, navigate) => <ServiceDirectory onClose={close} onNavigate={navigate} live={live} />}
  </ProductMenu>;
}

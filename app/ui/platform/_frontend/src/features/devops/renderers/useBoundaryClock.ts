import { useEffect, useState } from "react";

// Only time boundaries cause a render. No polling and no permission changes based on local time.
export function useBoundaryClock(snapshot: unknown, start?: number, end?: number, expiry?: number) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let active = true;
    function tick() {
      if (!active) return;
      clearTimeout(timer);
      const time = Date.now();
      setNow(time);
      const next = Math.min(...[start, end, expiry].filter((n): n is number => n !== undefined && n > time));
      if (Number.isFinite(next)) timer = setTimeout(tick, Math.min(2147483647, next - time));
    }
    if (start === undefined && end === undefined) return;
    queueMicrotask(tick);
    document.addEventListener("visibilitychange", tick);
    window.addEventListener("focus", tick);
    return () => {
      active = false;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", tick);
      window.removeEventListener("focus", tick);
    };
  }, [snapshot, start, end, expiry]);
  return now;
}

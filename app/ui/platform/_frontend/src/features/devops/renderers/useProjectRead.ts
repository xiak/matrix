import { useEffect, useEffectEvent, useState } from "react";
import { HttpProblem } from "@/infrastructure/http/jsonRequest";

type Failure = "denied" | "missing" | "changed" | "unavailable";
export type ProjectReadResult<T> = { data: T; error?: never } | { data?: never; error: Failure };

// A result belongs to exactly one request. The render that changes selection
// hides the old evidence immediately, even before effect cleanup cancels I/O.
export function useProjectRead<T>(request: ((signal: AbortSignal) => Promise<T>) | undefined, onExpired: () => void,
  accept?: (result: ProjectReadResult<T>) => void, delay = 0, revision = 0) {
  const [response, setResponse] = useState<{ request: typeof request; result: ProjectReadResult<T>; revision: number }>();
  const finish = useEffectEvent((result: ProjectReadResult<T>, source: typeof request, version: number) => {
    if (request !== source || revision !== version) return;
    setResponse({ request, result, revision });
    accept?.(result);
  });
  const expire = useEffectEvent(onExpired);
  useEffect(() => {
    if (!request) return;
    const load = request;
    const controller = new AbortController();
    const { signal } = controller;
    let deadline: ReturnType<typeof setTimeout> | undefined;
    async function read() {
      deadline = setTimeout(() => {
        controller.abort();
        finish({ error: "unavailable" }, request, revision);
      }, 15000);
      try {
        const data = await load(signal);
        if (!signal.aborted) finish({ data }, request, revision);
      } catch (error) {
        if (signal.aborted) return;
        const status = error instanceof HttpProblem ? error.status : 0;
        finish({ error: status === 401 || status === 403 ? "denied" :
          status === 404 ? "missing" : status === 409 ? "changed" : "unavailable" }, request, revision);
        if (status === 401) expire();
      } finally { clearTimeout(deadline); }
    }
    const timer = setTimeout(read, delay);
    return () => { clearTimeout(timer); clearTimeout(deadline); controller.abort(); };
  }, [request, delay, revision]);
  return request && response?.request === request && response.revision === revision ? response.result : undefined;
}

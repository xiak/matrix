import { useCallback, useEffect, useRef, useState } from "react";
import { useExpireEffectiveCredential } from "@/features/auth/application/RoleSessionProvider";
import { subscriptionIssue, type NotificationSubscription, type SubscriptionCenter } from "@/features/auth/domain/notifications";
import { personalNotifications } from "@/features/auth/repositories/httpIamRepository";
import { HttpProblem, requestToken } from "@/infrastructure/http/jsonRequest";

type Problem = "denied" | "conflict" | "unsupported" | "unavailable" | "invalid" | "unconfirmed";
type Intent = { rule: NotificationSubscription; requestId: string };
type Status = {
  center?: SubscriptionCenter;
  busy?: boolean;
  error?: Problem;
  retry?: Intent;
  saved?: "saved" | "unsubscribed";
};

function problem(error: unknown, write: boolean): Problem {
  const status = error instanceof HttpProblem ? error.status : 0;
  if (status === 401 || status === 403) return "denied";
  if (status === 404 || status === 405) return "unsupported";
  if (status === 409) return "conflict";
  if (status === 422 || status === 400) return "invalid";
  return write ? "unconfirmed" : "unavailable";
}

// One mounted personal session owns the snapshot and any unacknowledged
// intent. Switching identity or leaving settings cancels response delivery.
export function useNotificationSubscriptions(credential: string) {
  const expire = useExpireEffectiveCredential();
  const request = useRef<AbortController | null>(null);
  const [state, setState] = useState<Status>({ busy: true });

  const load = useCallback(async () => {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setState(previous => ({ center: previous.center, busy: true }));
    try {
      const center = await personalNotifications.subscriptions(credential,
        AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]));
      if (!controller.signal.aborted) setState({ center });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof HttpProblem && error.status === 401) expire(credential);
      setState({ error: problem(error, false) });
    } finally {
      if (request.current === controller) request.current = null;
    }
  }, [credential, expire]);

  useEffect(() => {
    let current = true;
    void Promise.resolve().then(() => { if (current) void load(); });
    return () => {
      current = false;
      request.current?.abort();
      request.current = null;
    };
  }, [load]);

  async function save(candidate: NotificationSubscription) {
    const { center, retry } = state;
    if (!center || request.current || state.busy) return false;
    const rule = retry?.rule ?? candidate;
    if (subscriptionIssue(rule, center)) return false;
    const intent = retry ?? { rule, requestId: requestToken("ui-notification-") };
    const controller = new AbortController();
    request.current = controller;
    setState({ center, busy: true });
    try {
      const result = await personalNotifications.saveSubscription(credential, rule, intent.requestId,
        AbortSignal.any([controller.signal, AbortSignal.timeout(18000)]));
      if (controller.signal.aborted) return false;
      setState({ center: result, saved: rule.enabled ? "saved" : "unsubscribed" });
      return true;
    } catch (error) {
      if (controller.signal.aborted) return false;
      if (error instanceof HttpProblem && error.status === 401) expire(credential);
      const issue = problem(error, true);
      if (issue === "unconfirmed") setState({ center, error: issue, retry: intent });
      else if (issue === "invalid") setState({ center, error: issue });
      else setState({ error: issue });
      return false;
    } finally {
      if (request.current === controller) request.current = null;
    }
  }

  return { ...state, load, save, clearFeedback: () => {
    if (!state.retry && !request.current) setState({ center: state.center });
  } };
}

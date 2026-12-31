import { isUTCInstant } from "./releaseImpact";

export type JiraRevision = {
  connection: string; grant: string; projectId: string; id: string; key: string;
  statusId: string; status: string; updatedAt: string; digest: string;
};
export type JiraIssue = { revision: JiraRevision; summary: string; description: string };
export type JiraAccount = {
  baseUrl: string; onlyIssue?: string; projectKey: string; projectId: string; team: boolean; managed: boolean;
  connection: string; version: number; allowsTransition: boolean;
  status: "UNLINKED" | "PENDING" | "CONNECTED" | "PAUSED" | "INVALID";
  display?: string; key?: string; state?: string; redirectUri?: string; authorizeUrl?: string;
};
export type JiraCommand = { team: boolean } & (
  { action: "STATUS" } | { action: "ISSUE"; issueKey: string } |
  { action: "AUTHORIZE" | "DISCONNECT" | "ENABLE" | "PAUSE" | "RESUME"; expectedVersion: number } |
  { action: "EXCHANGE"; expectedVersion: number; state: string; code: string }
);
export type JiraView = { scope: { tenantId: string }; projectId: string; account?: JiraAccount; issue?: JiraIssue;
  transitions?: { id: string; name: string; target: string; targetId: string; requiresInput: boolean }[] };

const text = (v: string | undefined) => typeof v === "string" && !!v.trim() && v.length <= 512 && !/[\n\r]/.test(v);
const numeric = (v: string) => typeof v === "string" && /^[1-9]\d{0,18}$/.test(v);
const digest = (v: string) => typeof v === "string" && /^sha256:[a-f0-9]{64}$/.test(v);
export const jiraKey = (v: string) => typeof v === "string" && /^[A-Z][A-Z0-9_]{0,31}-[1-9]\d{0,18}$/.test(v);
export function validRevision(v: JiraRevision) {
  return !!v && jiraKey(v.key) && numeric(v.id) && numeric(v.projectId) && numeric(v.statusId) &&
    text(v.status) && isUTCInstant(v.updatedAt) && digest(v.connection) && digest(v.grant) && digest(v.digest);
}
export function sameRevision(a?: JiraRevision, b?: JiraRevision) {
  if (!a || !b) return a === b;
  return a.key === b.key && a.projectId === b.projectId && a.id === b.id && a.grant === b.grant &&
    a.connection === b.connection && a.status === b.status && a.statusId === b.statusId && a.updatedAt === b.updatedAt && a.digest === b.digest;
}

// Only open the installed HTTPS issuer and the callback of the current console.
// Never render a redirect from an issue, a returned vendor message or a query parameter.
function pending(a: JiraAccount) {
  if (!a.authorizeUrl || !a.state || !/^[a-f0-9]{64}$/.test(a.state) ||
      a.redirectUri !== window.location.origin + "/console/jira-return/" || window.location.protocol !== "https:") return false;
  const url = new URL(a.authorizeUrl);
  const q = url.searchParams;
  return !url.username && !url.password && !url.hash && url.origin + url.pathname === a.baseUrl + "/rest/oauth2/latest/authorize" &&
    q.size === 7 && q.get("state") === a.state && q.get("redirect_uri") === a.redirectUri && q.get("response_type") === "code" &&
    q.get("scope") === (a.allowsTransition ? "WRITE" : "READ") && q.get("code_challenge_method") === "S256" &&
    /^[\w-]{43}$/.test(q.get("code_challenge") ?? "") && /^[\w.~\-]{6,256}$/.test(q.get("client_id") ?? "");
}

export function validJiraView(v: JiraView, cmd: JiraCommand) {
  const { account: a, issue, transitions } = v;
  if (cmd.action === "ISSUE") {
    return !a && !!issue && validRevision(issue.revision) && issue.revision.key === cmd.issueKey &&
      text(issue.summary) && typeof issue.description === "string" && issue.description.length <= 65536 &&
      (transitions === undefined || cmd.team && Array.isArray(transitions) && transitions.length <= 128 &&
        transitions.every(m => !!m && numeric(m.id) && numeric(m.targetId) && text(m.name) && text(m.target) && typeof m.requiresInput === "boolean"));
  }
  if (!a || !!issue || transitions !== undefined || a.team !== cmd.team || !digest(a.connection) ||
      typeof a.allowsTransition !== "boolean" || typeof a.managed !== "boolean" || (!a.team && (a.managed || a.allowsTransition || a.status === "PAUSED")) ||
      (a.onlyIssue !== undefined && (!jiraKey(a.onlyIssue) || !a.onlyIssue.startsWith(a.projectKey + "-"))) ||
      !numeric(a.projectId) || !/^[A-Z][A-Z0-9_]{0,31}$/.test(a.projectKey) || !Number.isSafeInteger(a.version) || a.version < 0 ||
      !/^https:\/\/[a-z0-9.-]+(?::\d+)?(?:\/[a-zA-Z0-9_-]+)*$/.test(a.baseUrl) ||
      ("expectedVersion" in cmd && a.version <= cmd.expectedVersion)) return false;
  if (cmd.action === "AUTHORIZE") return !a.managed && a.status === "PENDING" && pending(a);
  if (a.state || a.authorizeUrl || a.redirectUri || !["CONNECTED", "PAUSED", "INVALID", "UNLINKED"].includes(a.status)) return false;
  if ((a.status === "CONNECTED" || a.status === "PAUSED") && !(text(a.display) && text(a.key))) return false;
  return cmd.action === "STATUS" || a.status === (cmd.action === "DISCONNECT" ? "UNLINKED" : cmd.action === "PAUSE" ? "PAUSED" : "CONNECTED");
}

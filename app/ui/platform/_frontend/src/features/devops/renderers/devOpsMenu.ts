import type { Messages } from "next-intl";
import { Activity, AppWindow, BookMarked, BookOpen, Boxes, Cable, CalendarDays, ChartNoAxesCombined, ClipboardList, FlaskConical, FolderKanban, GitBranch, LayoutDashboard, ListChecks, Logs, Package, Rocket, ScanLine, Server, ShieldCheck, Siren, SlidersHorizontal, Store, Workflow } from "lucide-react";
import type { SiderAction, SiderMenu } from "@ui/xiak";

export type DevOpsView = "overview" | "pipelines" | "environments";
type Command = Pick<SiderAction, "onSelect" | "nested" | "ref" | "disabled" | "pending">;
type Workspace = {
  view(id: DevOpsView): Command;
  projects: Command;
  project(id: string): Command | undefined;
};

const destinations = ["project-desk", "project-access", "knowledge", "connections", "applications", "executors"] as const;
export type Destination = typeof destinations[number];
export function deskPage(tab?: string) {
  return destinations.find(id => id === tab);
}
export function taskPage(tab?: string) {
  return (["my-tasks", "task-management", "iterations", "project-progress", "workflow-runs", "test-management", "defects"] as const).find(id => id === tab);
}

// The same outline drives the shell, the authenticated workspace and deep links.
const sections = [
  { id: "personal", icon: LayoutDashboard, group: undefined, pages: ["overview", "my-tasks"] },
  { id: "projects", icon: FolderKanban, group: undefined, pages: ["projects", "project-desk", "project-progress"] },
  { id: "requirements", icon: ClipboardList, group: "planning", pages: ["requirements"] },
  { id: "iterations", icon: CalendarDays, group: "planning", pages: ["iterations"] },
  { id: "tasks", icon: ListChecks, group: "planning", pages: ["task-management"] },
  { id: "knowledge", icon: BookOpen, group: "planning", pages: ["knowledge"] },
  { id: "repositories", icon: BookMarked, group: "development", pages: ["project-repositories"] },
  { id: "workflows", icon: Workflow, group: "development", pages: ["compose", "workflow-runs", "project-changes"] },
  { id: "pipelines", icon: GitBranch, group: "development", pages: ["pipelines", "pipeline-runs"] },
  { id: "quality", icon: ScanLine, group: "development", pages: ["quality"] },
  { id: "testing", icon: FlaskConical, group: "development", pages: ["test-management", "defects"] },
  { id: "artifacts", icon: Package, group: "release", pages: ["artifacts", "module-usage"] },
  { id: "applications", icon: AppWindow, group: "release", pages: ["applications"] },
  { id: "environments", icon: Server, group: "release", pages: ["environments"] },
  { id: "releases", icon: Rocket, group: "release", pages: ["release-calendar", "release-plans", "software-releases"] },
  { id: "monitor", icon: Activity, group: "operations", pages: ["deployment-watch"] },
  { id: "logs", icon: Logs, group: "operations", pages: ["logs"] },
  { id: "events", icon: Siren, group: "operations", pages: ["alerts", "risk-register"] },
  { id: "insights", icon: ChartNoAxesCombined, group: "governance", pages: ["delivery-insights"] },
  { id: "security", icon: ShieldCheck, group: "governance", pages: ["security"] },
  { id: "market", icon: Store, group: "resources", pages: ["task-market", "node-market"] },
  { id: "integrations", icon: Cable, group: "resources", pages: ["connections", "jira"] },
  { id: "resources", icon: Boxes, group: "resources", pages: ["executors"] },
  { id: "settings", icon: SlidersHorizontal, group: undefined, pages: ["project-access", "plan-policy"] },
] as const;

export type ProjectPage = typeof sections[number]["pages"][number];

export function devOpsMenu(messages: Messages, page: string, standalone: boolean, workspace?: Workspace): SiderMenu {
  const t = messages.ProjectWorkspace;
  const items: SiderAction[] = [];
  const pending = { disabled: true, pending: true, onSelect() {} };
  for (const { icon, pages, group } of sections) {
    for (const id of pages) {
      const view = id === "overview" || id === "pipelines" || id === "environments";
      const command = !workspace ? pending : view ? workspace.view(id) : id === "projects" ? workspace.projects : workspace.project(id);
      if (command) items.push({ id, icon, group: group && t.groups[group], label: id === "overview" ? messages.PipelineConsole.myWork : t.pages[id],
        selected: page === id, dialog: id === "plan-policy" || undefined,
        routeId: standalone || !view ? undefined : id === "overview" ? "devops" : id, ...command });
    }
  }
  return { label: messages.PipelineConsole.workspaceNav, items, outline: () => ({
    sections: sections.map(({ id, icon, group, pages }) => ({ id, icon, label: t.sections[id], group: group && t.groups[group],
      children: pages.map(action => ({ action, label: t.pages[action] })) }))
  }) };
}

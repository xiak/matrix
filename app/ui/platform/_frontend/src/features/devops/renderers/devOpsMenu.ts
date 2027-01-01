import type { Messages } from "next-intl";
import { Activity, BookMarked, Boxes, CalendarRange, ChartNoAxesCombined, FileText, FlaskConical, FolderKanban, GitBranch, GitPullRequest, LayoutDashboard, LayoutGrid, ListChecks, Server, SlidersHorizontal, Tag, Workflow } from "lucide-react";
import type { SiderAction, SiderMenu } from "@ui/xiak";

export type DevOpsView = "overview" | "pipelines" | "environments";
type Command = Pick<SiderAction, "onSelect" | "nested" | "ref" | "disabled" | "pending">;
type Workspace = {
  view(id: DevOpsView): Command;
  projects: Command;
  project(id: string): Command | undefined;
};

// The shell can render the product's own navigation before the route mounts.
// Only a live workspace supplies project actions, refs and authorization state.
export function devOpsMenu(messages: Messages, page: string, standalone: boolean, workspace?: Workspace): SiderMenu {
  const t = messages.PipelineConsole;
  const items: SiderAction[] = [];
  const pending = { disabled: true, pending: true, onSelect() {} };
  function view(id: DevOpsView, icon: SiderAction["icon"], group?: string) {
    items.push({ id, icon, group, selected: page === id,
      label: id === "overview" ? t.myWork : t.views[id],
      routeId: standalone ? undefined : id === "overview" ? "devops" : id,
      ...(workspace?.view(id) ?? pending) });
  }
  function project(id: string, label: string, icon: SiderAction["icon"], group: string, dialog?: boolean) {
    const command = workspace ? workspace.project(id) : pending;
    if (command) items.push({ id, icon, label, group, dialog, selected: page === id, ...command });
  }
  view("overview", LayoutDashboard);
  items.push({ id: "projects", icon: FolderKanban, label: t.manageProjects, selected: page === "projects",
    ...(workspace?.projects ?? pending) });
  project("requirements", messages.Requirements.title, FileText, t.collaboration);
  project("task-management", messages.DevelopmentTasks.title, ListChecks, t.collaboration);
  project("project-repositories", messages.ProjectRepositories.title, BookMarked, t.collaboration);
  project("project-changes", messages.ProjectChanges.title, GitPullRequest, t.collaboration);
  view("pipelines", GitBranch, t.continuousDelivery);
  project("test-management", messages.TaskTesting.title, FlaskConical, t.continuousDelivery);
  project("compose", messages.WorkflowModels.title, Workflow, t.continuousDelivery);
  project("release-plans", messages.ReleasePlans.title, CalendarRange, t.continuousDelivery);
  project("software-releases", messages.SoftwareReleases.heading, Tag, t.continuousDelivery);
  view("environments", Server, t.continuousDelivery);
  project("deployment-watch", messages.DeploymentWatch.title, Activity, messages.DeploymentWatch.group);
  project("delivery-insights", messages.DeliveryInsights.title, ChartNoAxesCombined, messages.DeliveryInsights.group);
  project("module-usage", messages.ModuleUsage.title, Boxes, t.resourcesAndSettings);
  project("task-market", messages.TaskMarket.title, LayoutGrid, t.resourcesAndSettings);
  project("plan-policy", messages.PlanPolicy.title, SlidersHorizontal, t.resourcesAndSettings, true);
  return { label: t.workspaceNav, items };
}

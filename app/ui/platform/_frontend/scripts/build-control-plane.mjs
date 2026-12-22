import { execFileSync } from "node:child_process";
import { cp, lstat, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { normalizeStaticExport } from "./normalize-static-export.mjs";

const project = dirname(dirname(fileURLToPath(import.meta.url)));
const output = resolve(project, "build", "control");
if (basename(project) !== "_frontend" || basename(dirname(project)) !== "platform" ||
    process.env.NEXT_PUBLIC_MATRIX_UX_PREVIEW === "1") {
  throw new Error("the control plane requires its production source tree");
}
await mkdir(output, { recursive: true });
for (const path of [dirname(output), output]) {
  if ((await lstat(path)).isSymbolicLink()) throw new Error("unexpected control-plane build directory");
}
// A separate Next route tree keeps non-installed product code out of the
// browser. Reuse the workspace's dependencies. Never mutate the live app.
for (const path of ["src", "public", "scripts"]) {
  await rm(resolve(output, path), { recursive: true, force: true });
}
const inputs = [
  "package.json", "package-lock.json", "next.config.mjs", "tsconfig.json", "public", "scripts",
  "src/infrastructure", "src/i18n", "src/preferences", "src/styles", "src/ui",
  "src/features/auth", "src/features/audit", "src/features/devops",
  "src/features/control-plane/domain/selection.ts", "src/features/control-plane/domain/resources.ts",
  "src/features/control-plane/domain/managedServiceProduct.ts",
  "src/features/control-plane/renderers/InstalledServices.tsx",
  "src/features/control-plane/renderers/AccessContent.tsx",
  "src/features/control-plane/repositories/installedProducts.ts",
  "src/features/control-plane/routes/ConsoleNavigation.tsx",
  "src/features/control-plane/routes/ControlPlaneLayout.tsx",
  "src/features/control-plane/routes/ControlPlaneLayout.module.css",
  "src/app/layout.tsx", "src/app/page.tsx", "src/app/providers.tsx", "src/app/error.tsx",
  "src/app/not-found.tsx", "src/app/not-found.module.css",
  "src/app/ApplicationLoadRecovery.tsx", "src/app/ApplicationLoadRecovery.module.css",
  "src/app/console/page.tsx", "src/app/console/error.tsx", "src/app/console/access", "src/app/console/audit"
];
for (const file of inputs) {
  await cp(resolve(project, file), resolve(output, file), {
    recursive: true, filter: (path) => !/\.test\.[jt]sx?$/.test(path)
  });
}
await writeFile(resolve(output, "src/app/console/layout.tsx"),
  'export { default } from "@/features/control-plane/routes/ControlPlaneLayout";\n');
for (const name of ["en", "zh-CN"]) {
  const path = resolve(output, `src/i18n/messages/${name}.json`);
  const messages = JSON.parse(await readFile(path, "utf8"));
  // Existing IAM policy documents may refer to permissions from another
  // profile. Keep the labels needed to read them, without its service catalog.
  messages.ServiceDirectory = { services: Object.fromEntries(["audit", "devops", "iam", "applications"]
    .map((key) => [key, { name: messages.ServiceDirectory.services[key].name }])) };
  messages.Console = { managedServices: messages.Console.managedServices };
  for (const key of ["RegionScope", "Dashboard", "ServiceNavigation",
    "ApplicationDeploymentManagement", "LogService", "GlobalSearch", "Notifications",
    "ConsoleMetrics", "ConsoleValues", "ServiceActivation", "ManagedService", "ServiceWorkflow", "CloudExperience"]) {
    delete messages[key];
  }
  await writeFile(path, JSON.stringify(messages));
}
execFileSync(process.execPath, [resolve(project, "node_modules/next/dist/bin/next"), "build"], {
  cwd: output, stdio: "inherit", env: { ...process.env, MATRIX_CONTROL_PLANE_BUILD: "1" }
});
await normalizeStaticExport(resolve(output, "out"));

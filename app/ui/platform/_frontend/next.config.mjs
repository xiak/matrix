import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const project = dirname(fileURLToPath(import.meta.url));
// Missing and explicit zero mean the same mode. Supply that same canonical
// compiler value instead of retaining an unset process.env read in one build.
const uxPreviewMode = process.env.NEXT_PUBLIC_MATRIX_UX_PREVIEW === "1" ? "1" : "0";

function addTree(digest, target) {
  // ECMAScript string comparison is a stable UTF-16 code-unit order. Do not
  // use localeCompare here: its ICU collation differs across build hosts and
  // would make an identical source tree produce a different static build ID.
  const entries = readdirSync(target, { withFileTypes: true }).sort((left, right) => {
    if (left.name === right.name) return 0;
    return left.name < right.name ? -1 : 1;
  });
  for (const entry of entries) {
    const path = join(target, entry.name);
    if (entry.isDirectory()) {
      addTree(digest, path);
      continue;
    }
    digest.update(relative(project, path).replaceAll("\\", "/"));
    digest.update("\0");
    digest.update(readFileSync(path));
    digest.update("\0");
  }
}

function staticBuildId() {
  const digest = createHash("sha256");
  digest.update("NEXT_PUBLIC_MATRIX_UX_PREVIEW");
  digest.update("\0");
  digest.update(uxPreviewMode === "1" ? "enabled" : "disabled");
  digest.update("\0");
  for (const file of ["package.json", "package-lock.json", "next.config.mjs", "tsconfig.json"]) {
    digest.update(file);
    digest.update("\0");
    digest.update(readFileSync(join(project, file)));
    digest.update("\0");
  }
  addTree(digest, join(project, "src"));
  addTree(digest, join(project, "public"));
  addTree(digest, join(project, "scripts"));
  return `matrix-${digest.digest("hex").slice(0, 20)}`;
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  agentRules: false,
  ...(process.env.NODE_ENV === "development" && process.env.NEXT_PUBLIC_MATRIX_DEVOPS_RUN_PREVIEW === "1"
    ? { devIndicators: false } : {}),
  turbopack: {
    ...(process.env.MATRIX_CONTROL_PLANE_BUILD === "1" ? { root: join(project, "../..") } : {}),
    rules: {
      "index.js": {
        condition: { path: /@flowgram\.ai\/(core|editor|utils|free-lines-plugin)\/dist\/esm\/index\.js$/ },
        loaders: ["./scripts/flowgram-styles.cjs"],
      },
    },
  },
  allowedDevOrigins: ["127.0.0.1"],
  env: { NEXT_PUBLIC_MATRIX_UX_PREVIEW: uxPreviewMode },
  generateBuildId: async () => staticBuildId(),
  // Only the CI export lane has a mandatory sibling running next typegen
  // and tsc over the whole project, including test files.
  typescript: {
    ignoreBuildErrors: process.env.GITHUB_ACTIONS === "true" &&
      process.env.MATRIX_CONSOLE_PARALLEL_TYPECHECK === "1",
  },
  output: "export",
  reactStrictMode: true,
  trailingSlash: true,
  poweredByHeader: false,
};

export default nextConfig;

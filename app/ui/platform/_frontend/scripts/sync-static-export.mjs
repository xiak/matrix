import { cp, mkdir, readFile, rm, stat } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { profiles } from "./check-embedded-export.mjs";

for (const { source, target } of profiles) {
  if (!(await stat(source)).isDirectory()) {
    throw new Error("Next.js static export is missing");
  }
  const index = await readFile(resolve(source, "index.html"), "utf8");
  if (!index.includes("Matrix Control Plane") || !index.includes("/_next/static/")) {
    throw new Error("Next.js static export does not contain the control plane entry");
  }

  await rm(target, { recursive: true, force: true });
  await mkdir(dirname(target), { recursive: true });
  await cp(source, target, { recursive: true, force: true });
  process.stdout.write("Next.js static export synchronized into the Go embed boundary\n");
}

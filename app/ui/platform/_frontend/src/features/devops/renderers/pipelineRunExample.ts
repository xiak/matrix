// Local run snapshots for the design preview. Never interpreted as commands or permissions.
export type Outcome = "passed" | "failed" | "active" | "waiting" | "blocked";
export type RunNumber = 128 | 129 | 130;
export const samples = [
  { id: 130, state: "active", time: "11:06", duration: "3m 28s", commit: "8ee03ab" },
  { id: 129, state: "passed", time: "10:35", duration: "14m 16s", commit: "4d2c4b7" },
  { id: 128, state: "failed", time: "10:12", duration: "6m 54s", commit: "d367228" }
] as const;
export const repos = [
  { id: "freight", name: "运费服务", number: 238, tests: ["运费试算", "免运费边界", "优惠叠加", "部分退款", "跨区配送", "运费模板"] },
  { id: "packing", name: "包装服务", number: 114, tests: ["包装计费", "阶梯价边界", "优惠叠加", "退单包装", "超重分箱", "箱型匹配"] },
  { id: "tax", name: "税费服务", number: 86, tests: ["税额试算", "税率边界", "抵扣计算", "退税核算", "地区税率", "舍入精度"] }
] as const;
export const stages = ["源码准备", "持续集成", "代码评审", "多仓集成", "合入主干", "制品构建"];
export const names = ["影子分支", "CI 检查", "人工评审", "跨仓联测", "合入 main", "构建镜像"];
export const statusName: Record<Outcome, string> = {
  passed: "通过", failed: "失败", active: "运行中", waiting: "等待中", blocked: "未执行"
};
export type Job = {
  id: string; name: string; state: Outcome; seconds: number; after: string[];
};
export type Column = { name: string; jobs: Job[] };
export const shortTime = (seconds: number) => seconds >= 60
  ? Math.floor(seconds / 60) + "m " + String(seconds % 60).padStart(2, "0") + "s" : seconds + "s";

export function outcome(id: RunNumber, repo: number, stage: number): Outcome {
  if (stage === 0 || id === 129) return "passed";
  if (stage === 1) return repo ? "passed" : id === 128 ? "failed" : "active";
  if (stage === 2 && repo) return "passed";
  return id === 128 ? "blocked" : "waiting";
}
function durationOf(id: RunNumber, repo: number, stage: number) {
  return [[23, 16, 19], [id === 128 ? 391 : id === 130 ? 185 : 354, 154, 132],
    [62, 33, 47], [179, 179, 179], [12, 8, 14], [224, 197, 204]][stage]![repo]!;
}
export function elapsed(id: RunNumber, repo: number, stage: number) {
  const state = outcome(id, repo, stage);
  if (state === "waiting" || state === "blocked") return "—";
  return shortTime(durationOf(id, repo, stage));
}

type Task = [id: string, label: string, duration: number, dependencies: string[]];
const otherChecks: string[][] = [
  ["读取变更", "锁定提交", "校验基线", "生成影子分支"],
  [],
  ["匹配评审规则", "核对评审人", "人工评审", "记录评审意见"],
  ["锁定三仓基线", "生成试合快照", "结算链路联测", "验证试合结果"],
  ["确认分支保护", "复核合入提交", "合入 main", "核对合入回执"],
  ["提取主干源码", "编译二进制", "构建镜像", "生成 SBOM", "核对制品摘要"]
];

export function jobsFor(run: RunNumber, repo: number, stage: number): Column[] {
  const summary = outcome(run, repo, stage);
  if (stage !== 1) {
    return otherChecks[stage]!.map((name, i, steps) => {
      const total = durationOf(run, repo, stage);
      const seconds = Math.floor(total / steps.length) + Number(i < total % steps.length);
      return { name, jobs: [{ name, id: "step-" + i, seconds, state: summary, after: i ? ["step-" + (i - 1)] : [] }] };
    });
  }
  const labels = repos[repo]!.tests;
  const layout: [string, Task[]][] = [
    ["环境准备", [
      ["source", "拉取源码", 12, []], ["modules", "解析依赖", 18, []],
      ["runner", "准备构建环境", 26, []], ["config", "装载测试配置", 8, []]
    ]],
    ["静态检查与编译", [
      ["format", "代码规范", 9, ["source"]], ["vet", "Go Vet", 21, ["source", "modules"]],
      ["linux", "编译 AMD64", 83, ["modules", "runner"]], ["arm", "编译 ARM64", 93, ["runner"]],
      ["fixtures", "初始化数据", 14, ["config"]]
    ]],
    ["业务测试", [
      ["base", labels[0], 50, ["linux"]], ["boundary", labels[1], 72, ["linux"]],
      ["discount", labels[2], 48, ["linux"]], ["refund", labels[3], 39, ["arm"]],
      ["area", labels[4], 43, ["arm", "fixtures"]], ["defaults", labels[5], 21, ["fixtures"]]
    ]],
    ["集成验证", [
      ["contract", "接口契约", 48, ["base", "boundary"]], ["order", "订单联调", 122, ["boundary", "discount"]],
      ["settle", "结算一致性", 86, ["discount", "refund"]], ["compat", "版本兼容", 42, ["area", "defaults"]],
      ["bench", "性能基线", 53, ["defaults"]]
    ]],
    ["结果汇总", [
      ["api", "契约报告", 7, ["contract"]], ["result", "联测报告", 18, ["order", "settle"]],
      ["compat-result", "兼容性报告", 11, ["compat"]], ["performance", "性能报告", 8, ["bench"]]
    ]]
  ];
  const states = new Map<string, Outcome>();
  return layout.map(([name, items], index) => ({
    name, jobs: items.map(([id, title, duration, after]) => {
      let state: Outcome = "passed";
      if (summary === "failed") {
        if (id === "boundary") state = "failed";
        else if (after.some(key => states.get(key) !== "passed")) state = "blocked";
      }
      if (summary === "active") {
        if (index === 2 && ["boundary", "discount", "refund"].includes(id)) state = "active";
        if (index > 2) state = "waiting";
      }
      states.set(id, state);
      const seconds = state === "active" ? (id === "refund" ? 28 : 55) : Math.ceil(duration * [1, .44, .4][repo]!);
      return { id, name: title, state, seconds, after };
    })
  }));
}

// Include predecessors and descendants, without pulling in unrelated siblings.
export function trace(jobs: Job[], focus: string) {
  const path = new Set([focus]);
  for (const job of jobs) if (job.after.some(id => path.has(id))) path.add(job.id);
  const upstream = new Set([focus]);
  for (const job of [...jobs].reverse()) {
    if (upstream.has(job.id)) for (const parent of job.after) { upstream.add(parent); path.add(parent); }
  }
  return path;
}

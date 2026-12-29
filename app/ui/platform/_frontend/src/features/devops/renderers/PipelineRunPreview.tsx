"use client";

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, CalendarClock, ChevronDown, ChevronRight, Clock3, Crosshair, GitBranch, GitCommitHorizontal,
  CircleCheck, CircleDashed, CircleMinus, CircleX, GitPullRequest, Layers, List, LoaderCircle, Maximize2, Network, Pause, Play, RotateCcw, Route,
  SquareTerminal, UserRound, Workflow } from "lucide-react";
import { Badge, Button, Dialog, NativeSelect, PageHeader, Tabs } from "@ui/xiak";
import { CommandOutput, CommandTail } from "./RunLogDialog";
import { PipelineJobGraph, trace } from "./PipelineJobGraph";
import { elapsed, jobsFor, names, outcome, repos, samples, shortTime, stages, statusName,
  type Job, type Outcome, type RunNumber } from "./pipelineRunExample";
import styles from "./PipelineRun.module.css";

function Mark({ state }: { state: Outcome }) {
  const Icon = { passed: CircleCheck, active: LoaderCircle, waiting: CircleDashed, blocked: CircleMinus, failed: CircleX }[state];
  return <Icon data-mark={state} aria-label={statusName[state]} />;
}

function JobButton({ job, onOpen }: { job: Job; onOpen(job: Job): void }) {
  const elapsed = job.state === "blocked" || job.state === "waiting" ? "—" : shortTime(job.seconds);
  const title = [job.name, statusName[job.state], elapsed].join(" · ");
  return <Button className={styles.job} variant="ghost" data-job={job.id} data-status-key={job.state}
    title={title} aria-label={title} onClick={() => onOpen(job)}>
    <Mark state={job.state} /><span>{job.name}</span><small>{elapsed}</small>
  </Button>;
}

type Pick = { repo: number; step: number };
const initial: Pick = { repo: 0, step: 1 };
const shortSteps = ["准备", "CI", "评审", "联测", "合入", "构建"];

function Junction({ passed }: { passed: boolean }) {
  return <svg aria-hidden className={styles.junction} data-passed={passed} preserveAspectRatio="none" viewBox="-25 0 250 300">
    <path d="M-25 50 C4 50 -4 150 25 150 M-25 150 H25 M-25 250 C4 250 -4 150 25 150" />
    <path d="M175 150 C204 150 196 50 225 50 M175 150 H225 M175 150 C204 150 196 250 225 250" />
  </svg>;
}

function Lanes({ run, pick, change }: { run: RunNumber; pick: Pick; change(selection: Pick): void }) {
  return <section className={styles.scroller} aria-label="多仓工作流">
    <div className={styles.lanes}>
      <div className={styles.repoHeading}>代码仓库 <small>{repos.length}</small></div>
      {stages.map((name, i) => {
        const states = repos.map((_, row) => outcome(run, row, i));
        const status = states.find(s => s === "failed" || s === "active") ?? (states.every(s => s === "passed") ? "passed" : "waiting");
        return <div className={styles.stage} key={name} data-stage={i} data-status-key={status}>
          <Mark state={status} /><span>{name}</span><b>{shortSteps[i]}</b>
        </div>;
      })}
      {repos.map(({ id, name, number }, repo) => <div key={id} className={styles.repo}
        data-row={repo} data-current={pick.step !== 3 && pick.repo === repo}>
        <GitBranch aria-hidden /><div><strong>{name}</strong><small>{id} · !{number}</small></div>
      </div>)}
      {repos.flatMap((repo, row) => stages.map((title, i) => {
        const joint = i === 3;
        if (joint && row > 0) return null;
        const status = outcome(run, row, i);
        const time = elapsed(run, row, i);
        const detail = time === "—" ? (status === "waiting" ? "等待上游" : "未执行") : time;
        const selected = pick.step === i && (joint || pick.repo === row);
        const label = (joint ? "全部仓库" : repo.name) + " · " + names[i] + " · " + statusName[status] +
          (time === "—" ? "" : " · " + time);
        return <div key={title + repo.id} className={styles.hop} data-lane={i} data-status-key={status}
          data-row={row}>
          {joint && <Junction passed={status === "passed"} />}
          <Button variant="ghost" className={styles.step} data-workflow-step={i} data-repo={joint ? "all" : repo.id}
            aria-pressed={selected} aria-label={label} title={label} onClick={() => change({ repo: row, step: i })}>
            <Mark state={status} /><span>{names[i]}<small>{detail}</small></span>
            {i === 1 && <Workflow className={styles.subflow} aria-hidden />}
          </Button>
        </div>;
      }))}
    </div>
  </section>;
}

// Local design example only. These business jobs have no executor identities.
// The real run graph reads signed output for the selected attempt from DevOps.
const casesByJob: Record<string, string[]> = {
  boundary: ["49.99 元 · 收取运费", "50.00 元 · 免运费", "50.01 元 · 免运费"],
  discount: ["满减券 · 核对门槛", "会员折扣 · 计算折后金额", "组合优惠 · 验证抵扣顺序"],
  refund: ["拆单 · 分摊运费", "部分退款 · 重算金额", "退回运费 · 核对明细"]
};

// Local playback only. The command, generated trace and result stay in this
// example and never enter the verified run reader or a real job's evidence.
const batchSize = 1024;
const rates = {
  mixed: { label: "变速", steps: [[90, 1], [290, 6], [100, 48], [100, 120], [240, 1], [130, 320], [100, 144], [540, 384]] },
  fast: { label: "高速", steps: [[80, 32]] },
  burst: { label: "突发 1,024 行", steps: [[350, batchSize]] }
} as const;
type Rate = keyof typeof rates;

function SampleOutput({ task, jobs, open, excerpt }: {
  task: Job; jobs: Job[]; open(job: Job): void; excerpt: string[];
}) {
  const [paused, pause] = useState(false);
  const [rate, setRate] = useState<Rate>("mixed");
  const [{ step, total }, advance] = useState({ step: 0, total: 0 });
  const active = task.state === "active";
  const replay = active || task.state === "failed";
  const steps = rates[rate].steps;
  const done = !active && total >= batchSize;
  useEffect(() => {
    if (!replay || paused || done) return;
    const [delay, size] = steps[step]!;
    const timer = setInterval(() => {
      if (!document.hidden) advance({ step: (step + 1) % steps.length, total: total + size });
    }, delay);
    return () => clearInterval(timer);
  }, [replay, paused, done, total, step, steps]);

  function reset(next: Rate) {
    setRate(next);
    advance({ step: 0, total: 0 });
    pause(false);
  }
  const received = replay ? total : excerpt.length;
  const start = Math.max(0, received - batchSize);
  const cases = casesByJob[task.id] ?? ["等待任务回执"];
  function line(index: number) {
    if (!replay) return excerpt[index]!;
    if (active) return String(index + 1).padStart(5, "0") + "  " + task.name + " · " + cases[index % cases.length];
    if (!index) return excerpt[0]!;
    if (index > batchSize - excerpt.length) return excerpt[index - batchSize + excerpt.length]!;
    return "    shipping_test.go:36: subtotal=" + (4000 + index % 999) + " zone=" + (index % 8 + 1) + "  fee=650";
  }
  const visible = Math.min(16, received);
  const rows = Array.from({ length: visible }, (_, i) => {
    const index = received - visible + i;
    const text = line(index) + "\n";
    return { text, key: String(index), failed: /FAIL|want 0/.test(text) };
  });
  const read = () => Array.from({ length: received - start }, (_, i) => line(start + i) + "\n").join("");
  return <div className={styles.sample} data-sample-output={task.id} data-rate={rate}>
    {replay && <div className={styles.replay}>
      {active && <NativeSelect value={task.id} aria-label="切换并行任务" onChange={event => {
        const target = jobs.find(item => item.id === event.currentTarget.value && item.state === "active");
        if (target) open(target);
      }}>
        {jobs.filter(item => item.state === "active").map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
      </NativeSelect>}
      <div role="group" className={styles.rates} aria-label="日志回放速度">
        {(Object.keys(rates) as Rate[]).map(id => <Button variant="ghost" size="small" key={id}
          aria-pressed={rate === id} onClick={() => reset(id)}>{rates[id].label}</Button>)}
      </div>
      <Button size="small" variant="secondary" onClick={() => done ? reset(rate) : pause(!paused)}>
        {done ? <RotateCcw aria-hidden /> : paused ? <Play aria-hidden /> : <Pause aria-hidden />}
        {done ? "重新回放" : paused ? "继续回放" : "暂停回放"}
      </Button>
    </div>}
    <CommandOutput title={task.state === "failed" ? excerpt[0]! : task.name} name={task.name}
      status={"样例 · " + (start ? "最近 " : "") + (received - start).toLocaleString("en-US") + " 行"} read={read}>
      {raw => raw ? <pre aria-label="样例日志">{read()}</pre> : <CommandTail rows={rows} />}
    </CommandOutput>
  </div>;
}

function Logs({ task, jobs, sample, pick, close, open, fixed }: {
  task: Job; jobs: Job[]; sample: typeof samples[number]; pick: Pick; close(): void; open(job: Job): void; fixed(): void;
}) {
  const canRead = !["waiting", "blocked"].includes(task.state);
  const hasFailed = task.state === "failed";
  const boundary = pick.repo === 0 && task.id === "boundary";
  const upstream = jobs.filter(j => task.after.includes(j.id));
  const downstream = jobs.filter(j => j.after.includes(task.id));
  const repo = pick.step === 3 ? "全部仓库" : repos[pick.repo]!.name;
  const excerpt = hasFailed ? [
    "go test ./shipping -run TestFreeShipping -v",
    "=== RUN   TestFreeShipping/4999",
    "--- PASS: TestFreeShipping/4999",
    "=== RUN   TestFreeShipping/5000",
    "    shipping_test.go:42: got 650, want 0 (cents)",
    "--- FAIL: TestFreeShipping/5000",
    "=== RUN   TestFreeShipping/5001",
    "--- PASS: TestFreeShipping/5001",
    "FAIL    checkout/freight/shipping"
  ] : [repo + " / " + names[pick.step] + " / " + task.name, "读取提交 " + commitFor(pick.repo, sample.id),
    ...(boundary && task.state === "passed" ? ["PASS  4999 → 650", "PASS  5000 → 0", "PASS  5001 → 0"] : []),
    "完成 · 用时 " + shortTime(task.seconds)];
  const links = (name: string, group: Job[]) => <div className={styles.jobLinks}>
    <strong>{name}</strong>
    {group.length ? group.map(j => <Button size="small" variant="ghost" key={j.id} onClick={() => open(j)}>
      <Mark state={j.state} />{j.name}<ChevronRight aria-hidden /></Button>) : <span>无</span>}
  </div>;
  const dependencies = <div className={styles.dependencies}>
    {links("上游任务", upstream)}
    {links("下游任务", downstream)}
  </div>;
  return <Dialog open title={task.name} onClose={close} closeLabel="关闭任务详情" footer={<>
    <Button variant="secondary" onClick={close}>返回流水线图</Button>
    {hasFailed && <Button data-action="inspect-fix" onClick={fixed}>查看修复 #129</Button>}
  </>}>
    <div className={styles.logDialog} data-run-task={task.id}>
      <div className={styles.meta}>
        <span><Mark state={task.state} />{statusName[task.state]}</span>
        <span>#{sample.id} · {repo} · {names[pick.step]}</span>
        {canRead && <span><Clock3 />{shortTime(task.seconds)}</span>}
      </div>
      {hasFailed && <div className={styles.clue} data-status-key="failed">
        订单金额正好为 50 元时，应免运费，实际收取了 6.50 元。
      </div>}
      {boundary && sample.id === 129 && <div className={styles.clue} data-status-key="passed">
        提交 4d2c4b7 修正了免运费门槛。49.99、50.00、50.01 元三个用例均已通过。
      </div>}
      {!canRead && <span>{task.state === "blocked" ? "前置条件未满足，任务未执行。" : "正在等待前置任务完成。"}当前没有执行日志。</span>}
      {canRead ? <Tabs.Root key={[sample.id, pick.repo, pick.step, task.id].join("/")} defaultValue="log">
        <Tabs.List variant="highlight" aria-label="任务详情">
          <Tabs.Trigger value="log"><SquareTerminal aria-hidden />任务日志</Tabs.Trigger>
          <Tabs.Trigger value="dependencies"><Network aria-hidden />依赖关系</Tabs.Trigger>
        </Tabs.List>
        <Tabs.Content value="log" className={styles.taskPanel}>
          <SampleOutput task={task} jobs={jobs} open={open} excerpt={excerpt} />
        </Tabs.Content>
        <Tabs.Content value="dependencies" className={styles.taskPanel}>{dependencies}</Tabs.Content>
      </Tabs.Root> : dependencies}
    </div>
  </Dialog>;
}

function commitFor(repo: number, run: RunNumber) {
  return repo === 0 ? samples.find(s => s.id === run)!.commit : repo === 1 ? "a6bc211" : "09b284a";
}

function History({ sample }: { sample: typeof samples[number] }) {
  const notes = [
    sample.state === "failed" ? "运费服务的免运费边界检查失败，多仓联测未执行" :
      sample.state === "active" ? "运费服务正在执行三项业务测试" : "三个仓库已合入主干，制品构建完成",
    "包装服务、税费服务已通过检查和人工评审",
    "基于三个合并请求创建影子分支，开始并行核验"
  ];
  return <section className={styles.history} aria-label="运行记录">
    <Tabs.Root defaultValue="timeline">
      <Tabs.List variant="highlight" aria-label="运行记录">
        <Tabs.Trigger value="timeline">时间线</Tabs.Trigger>
        <Tabs.Trigger value="commits">关联提交<small>{repos.length}</small></Tabs.Trigger>
      </Tabs.List>
      <Tabs.Content value="timeline" className={styles.records}>
        {notes.map((text, i) => <div className={styles.entry} key={text}>
          <Mark state={i ? "passed" : sample.state} />{text}</div>)}
      </Tabs.Content>
      <Tabs.Content value="commits" className={styles.records}>
        {repos.map((r, i) => <div className={styles.entry} key={r.id}>
          <GitCommitHorizontal aria-hidden /><code>{commitFor(i, sample.id)}</code>{r.name} · !{r.number}
          <span>{i === 0 ? sample.id === 128 ? "调整免运费门槛" : "修正满额判断" : i === 1 ? "调整包装计价" : "调整税费舍入"}</span>
        </div>)}
      </Tabs.Content>
    </Tabs.Root>
  </section>;
}

export default function PipelineRunPreview({ onBack, backLabel = "返回流水线" }: { onBack(): void; backLabel?: string }) {
  const [number, setNumber] = useState<RunNumber>(() =>
    typeof window !== "undefined" && new URLSearchParams(window.location.search).get("diagram") === "130" ? 130 : 128);
  const [pick, setPick] = useState<Pick>(initial);
  const [job, open] = useState<Job>();
  const [route, filter] = useState(false);
  const [list, showList] = useState<boolean>();
  const [collapsed, collapse] = useState(false);
  const [large, enlarge] = useState(false);
  const [width, resize] = useState(0);
  const frame = useRef<HTMLDivElement>(null);
  const maximize = useRef<HTMLButtonElement>(null);
  const sample = samples.find(r => r.id === number)!;
  const checks = useMemo(() => jobsFor(number, pick.repo, 1), [number, pick.repo]);
  const columns = pick.step === 1 ? checks : jobsFor(number, pick.repo, pick.step);
  const jobs = columns.flatMap(c => c.jobs);
  const failed = jobs.find(j => j.state === "failed");
  const path = route && failed ? trace(jobs, failed.id) : undefined;
  const visible = path ? columns.map(c => ({ ...c, jobs: c.jobs.filter(j => path.has(j.id))
    .map(j => ({ ...j, after: j.after.filter(id => path.has(id)) })) })).filter(c => c.jobs.length) : columns;
  const time = elapsed(number, pick.repo, pick.step);
  const compact = width < 640;
  const dense = width < 1000 && !large;
  const key = [number, pick.repo, pick.step, route, dense].join("-");
  const status = outcome(number, pick.repo, pick.step);
  const diagram = !(list ?? compact);
  const showingList = !diagram || pick.step !== 1;
  const title = (pick.step === 3 ? "全部仓库" : repos[pick.repo]!.name) + " · " + names[pick.step];

  useLayoutEffect(() => {
    const container = frame.current!;
    resize(container.clientWidth);
    const observer = new ResizeObserver(() => resize(container.clientWidth));
    observer.observe(container);
    return () => observer.disconnect();
  }, []);
  function restoreSize() {
    enlarge(false);
    requestAnimationFrame(() => maximize.current?.focus({ preventScroll: true }));
  }
  function change(next: Pick) {
    // A short stage must not clamp the scroll position and move the lane
    // that was just clicked. Leave any spare space after the timeline.
    const view = frame.current;
    if (view) view.style.minHeight = next.step === 1 ? "" : `calc(100dvh - ${view.getBoundingClientRect().top}px)`;
    open(undefined);
    filter(false);
    collapse(false);
    setPick(next);
  }
  function switchRun(run: RunNumber) {
    setNumber(run);
    change(initial);
  }
  function locate() {
    change(initial);
    open(jobsFor(number, 0, 1).flatMap(c => c.jobs).find(j => j.id === "boundary"));
  }
  const inspector = <section className={styles.detail} data-expanded={large} aria-label="子流水线">
    <header className={styles.bar}>
      <div className={styles.caption}>
        <Button size="small" variant="ghost" className={styles.fold} onClick={() => collapse(!collapsed)}
          aria-expanded={!collapsed} disabled={large}>
          {collapsed ? <ChevronRight /> : <ChevronDown />}<Mark state={status} /><strong>{title}</strong>
        </Button>
        {time !== "—" && <span>{time}</span>}
        <div className={styles.counts}>
          {(["passed", "failed", "active", "blocked", "waiting"] as const).map(state => {
            const count = jobs.filter(j => j.state === state).length;
            return count ? <span key={state} data-count={state}>{count} {statusName[state]}</span> : null;
          })}
        </div>
      </div>
      {!collapsed && pick.step === 1 && <div className={styles.tools}>
        {failed && <Button data-action="trace-failure" size="small" variant="ghost" aria-pressed={route}
          onClick={() => filter(!route)}><Route />{route ? "全部任务" : "失败链路"}</Button>}
        <Button size="small" variant="ghost" data-action="toggle-list" onClick={() => showList(!showingList)}
          title={showingList ? "依赖图" : "任务列表"} aria-label={showingList ? "依赖图" : "任务列表"} iconOnly>
          {showingList ? <Workflow /> : <List />}
        </Button>
        {!compact && !large && <Button ref={maximize} variant="ghost" size="small" data-action="expand-graph" iconOnly
          title="放大查看" aria-label="放大查看" onClick={() => enlarge(true)}><Maximize2 /></Button>}
      </div>}
    </header>
    {!collapsed && <>
      {failed && <div className={styles.problem}>
        <Mark state="failed" />
        <span>{path ? "免运费边界失败，影响 " + jobs.filter(j => j.state === "blocked").length + " 个下游任务" : "满 50 元仍收取 6.50 元运费"}</span>
        <Button variant="ghost" size="small" data-action="open-logs" onClick={() => open(failed)}>查看日志<ChevronRight /></Button>
      </div>}
      {!showingList && !failed && <div className={styles.problem}>
        <GitPullRequest aria-hidden /><span>{repos[pick.repo]!.id} !{repos[pick.repo]!.number}</span>
        <GitCommitHorizontal aria-hidden /><code>{commitFor(pick.repo, number)}</code>
      </div>}
      {pick.step !== 1 && (status === "blocked" || status === "waiting") &&
        <div className={styles.problem}><Mark state={status} />{status === "blocked" ? "运费服务的 CI 检查失败，当前阶段未执行。" : "运费服务的 CI 检查尚未完成。"}</div>}
      {showingList && <div className={styles.cards} data-tasks={pick.step === 1 ? "grouped" : "steps"}>
        {visible.map(c => {
          const content = c.jobs.map(j => <JobButton key={j.id} job={j} onOpen={open} />);
          if (compact && pick.step === 1) return <details className={styles.group} key={key + c.name}
            open={!!route || c.jobs.some(j => j.state === "failed" || j.state === "active") || (!failed && c === visible[0])}>
            <summary>{c.name}<small>{c.jobs.length}</small>
              {c.jobs.some(j => j.state === "failed") && <Mark state="failed" />}
            </summary><div className={styles.taskList}>{content}</div>
          </details>;
          return <div className={styles.taskList} key={c.name}>
            {pick.step === 1 && <strong>{c.name}<small>{c.jobs.length}</small></strong>}
            {content}
          </div>;
        })}
      </div>}
      {/* The three CI runs share a topology. Only a filter or density change needs a new layout. */}
      {diagram && <PipelineJobGraph key={[route, dense].join("-")} columns={(showingList ? checks : visible)
        .map(c => ({ name: c.name, jobs: c.jobs.map(job => ({ ...job, content: <JobButton job={job} onOpen={open} /> })) }))}
        hidden={showingList} dense={dense} />}
    </>}
  </section>;

  return <div className={styles.root} ref={frame} data-pipeline-sample={number}>
    <div className={styles.intro}>
      <PageHeader title="订单满 50 元免运费" back={{ label: backLabel, onClick: onBack }}
        context={<Badge status={sample.state === "failed" ? "danger" : sample.state === "active" ? "info" : "success"}>
          {sample.state === "failed" ? "检查失败" : statusName[sample.state]}</Badge>}
        actions={<>
          <div className={styles.runSelect}>
            <NativeSelect value={number} name="example-run" aria-label="切换运行记录"
              onChange={e => switchRun(Number(e.currentTarget.value) as RunNumber)}>
              {samples.map(s => <option key={s.id} value={s.id}>运行 #{s.id} · {statusName[s.state]}</option>)}
            </NativeSelect>
            <ChevronDown aria-hidden />
          </div>
          {number === 128 && <Button data-action="locate-failure" size="small" onClick={locate}><Crosshair />定位失败</Button>}
        </>} />
      <div className={styles.meta}>
        <span><Layers />商城结算</span>
        <span><GitPullRequest />feature/free-shipping <ArrowRight /> main</span>
        <span><UserRound />陈晨</span><span><CalendarClock />12 月 29 日 {sample.time}</span>
        <span><Clock3 />{sample.duration}</span>
      </div>
    </div>
    <Lanes run={number} pick={pick} change={change} />
    {large ? <Dialog open size="wide" title={"运行 #" + sample.id + " · 订单满 50 元免运费"} closeLabel="还原"
      onClose={restoreSize}>{inspector}</Dialog> : inspector}
    <History sample={sample} />
    {job && <Logs task={job} jobs={jobs} sample={sample} pick={pick} open={open} close={() => open(undefined)}
      fixed={() => {
        switchRun(129);
        open(jobsFor(129, 0, 1).flatMap(c => c.jobs).find(j => j.id === "boundary"));
      }} />}
  </div>;
}

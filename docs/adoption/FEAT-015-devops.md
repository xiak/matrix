# FEAT-015　原生 DevOps 与独立研发云服务的固定来源采用记录

对应[跨产品架构](../architecture/ADR-0006-devops-composition.md)和[任务、准入与交付设计](../features/devops/FEAT-015-design.md)。以下仅采用经固定 Git 对象核对的行为或边界。无直接代码复用，两个来源都不进入 Matrix 构建、安装、测试或运行依赖。

## 旧 PaaS

[来源登记](sources.yaml)中的 `legacyPaas`，提交 `69336e51f94fa98f6aa278fa4c62382e224dbeaf`。路径相对于 `app/service/paas/internal/`。

| 切片 | 决策 | 适用范围与原因 |
| --- | --- | --- |
| `features/application/domain/owner_command.go` | REFERENCE | 参考业务命令的确定内容、版本与控制操作之间的分工。既有应用目录命令不表达代码托管、构建或制品发布 |
| `kernel/eventlease/delivery/attempt_owner_record.go` | ADAPT | 将尝试编号、租约条件和结果的联合记录用于任务结算防重，保留 DevOps 自己的任务语义 |
| `kernel/eventlease/delivery/attempt_snapshot.go` | REJECT | 旧投递快照绑定旧系统的会话、拓扑和分区，不能成为客户任务输入或执行器公开契约 |
| `kernel/resource/accessset/contract/resolution.go` | ADAPT | 区分明确未覆盖与无法判定，用于能力核验和发布阻断。授权仍由现有 IAM 及资源所有者负责 |
| `datalifecycle/usecase/planner.go` | REFERENCE | 参考确定性保留与清理计划和外部处置分开的做法。清理权归代码或制品服务 |

## Prow

沿用 [FEAT-009 固定来源](FEAT-009-repository-delivery.md#fixed-baseline) 的 `kubernetes-sigs/prow`，提交 `1a000594c40919068dd43a5704f279f273135d18`。这里只记录新增场景的选择。

| 切片 | 决策 | 适用范围与原因 |
| --- | --- | --- |
| `pkg/plugins/trigger/pull-request.go` | ADAPT | 将基线和头提交同时作为评估输入。任务定义从已激活的可信修订解析 |
| `pkg/plank/reconciler.go` 的并发与队列约束 | ADAPT | 领取前核实容量，避免并发观察导致超配。Matrix 用持久预留与执行代次处理多工作进程 |
| `pkg/plank/reconciler.go` 的 Pod 调谐 | REJECT | Pod、ProwJob 和集群访问不能进入产品契约，已有 BuildExecutor 负责执行 |
| `pkg/tide/tide.go` 的批量合并 | REJECT | 暂不采用自动批量合并。多仓版本按独立的真实合并回执判断，部分完成保留可见状态 |

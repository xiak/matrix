# FEAT-015　原生 DevOps 与独立研发云服务的固定来源采用记录

对应[跨产品架构](../architecture/ADR-0006-devops-composition.md)和[任务、准入与交付设计](../features/devops/FEAT-015-design.md)。以下仅采用经固定 Git 对象核对的行为或边界。无直接代码复用，以下来源均不进入 Matrix 构建、安装、测试或运行依赖。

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

## 腾讯蓝鲸 BK-CI

固定来源 [TencentBlueKing/bk-ci](https://github.com/TencentBlueKing/bk-ci/tree/74bdc970a434a54c1c712d32c9dcc22bb18514b4)，提交 `74bdc970a434a54c1c712d32c9dcc22bb18514b4`。

| 切片 | 决策 | 适用范围与原因 |
| --- | --- | --- |
| [项目列表](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/frontend/devops-nav/src/views/ProjectManage.vue) | REFERENCE | 区分查看项目和管理项目的入口。Matrix 从项目进入本人负责或分派的工作，权限核对独立展示，操作时按对象重新授权 |
| [GitLab 仓库设置](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/frontend/devops-codelib/src/components/CodeLibDialog/Gitlab.vue) | REFERENCE | 区分仓库地址、认证方式与凭据引用。Matrix 由已授权的站点连接解析仓库身份 |
| [合并请求示例](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/backend/ci/core/common/common-scm/src/main/kotlin/com/tencent/devops/scm/pojo/GitMrInfo.kt#L80) | REFERENCE | 示例含 `work_in_progress`。Matrix 在项目内核对 MR、双端分支与原提交，按 GitLab 返回的草稿字段显示状态。示例不提供审批或合入证明 |
| [触发记录](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/frontend/devops-pipeline/src/components/PipelineDetailTabs/TriggerEventTimeline.vue)与[事件条目](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/frontend/devops-pipeline/src/components/PipelineDetailTabs/TriggerEventChildren.vue) | REFERENCE | 参考按时间查看触发原因与关联构建的方式。Matrix 按持久回执序号回放，区分流水线结束与流程接收结果 |
| [插件使用流水线](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/frontend/devops-atomstore/src/views/manage/over-view/statistic-pipeline.vue#L41-L70) | REFERENCE | 蓝鲸从插件版本列出使用它的流水线链接和最近修改信息。Matrix 从共享版本的调用回执进入获准读取的流程实例，直接选中调用节点。仅引用交互思路，外部链接不参与授权或定位 |
| [构建历史](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/frontend/devops-pipeline/src/components/BuildHistoryTable/index.vue)和[代码来源](https://github.com/TencentBlueKing/bk-ci/blob/74bdc970a434a54c1c712d32c9dcc22bb18514b4/src/frontend/devops-pipeline/src/components/ExecDetail/MaterialItem.vue) | REFERENCE | 站内查看运行，按需前往代码站点查看 MR 或提交。Matrix 只从核实的站点、仓库与对象标识派生链接 |
| 以 HTML 渲染事件描述、从代码来源字段直接取跳转地址 | REJECT | 外部描述作为文本显示，事件数据不能指定可信跳转目标 |

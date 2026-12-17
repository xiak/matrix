# FEAT-014 云产品组合与解决方案交付 · 固定来源采用记录

来源为[来源登记](sources.yaml)中的 `legacyPaas`，固定提交 `69336e51f94fa98f6aa278fa4c62382e224dbeaf`。以下路径相对该提交的 `app/service/paas/internal/`。决策对应[方案与业务系统设计](../features/cloud-solutions/FEAT-014-design.md)。

| 固定切片 | 决策 | 理由 |
| --- | --- | --- |
| `iam/platformidentity/group/domain/membership.go` | REJECT | 旧成员关系引用平台身份与平台组。业务成员由租户服务实例、企业和主体共同限定，撤权不能影响其他企业或云身份 |
| `kernel/auditevidence/contract/auditeventpayload/contract.go` | REFERENCE | 参考事件格式的显式版本和内容摘要。客户的事件格式与控制面分别演进 |
| `kernel/auditevidence/contract/auditeventpayload/event.go` | REJECT | 事件关联旧平台的操作与证据引用，不能要求客户应用先创建内部操作，也不能据此推断业务租户 |
| `features/application/domain/records.go` | REFERENCE | 项目、应用和服务的显式引用有助于梳理归属。沿用当前 PaaS 的应用身份与修订语义，不再复制旧应用记录 |
| `features/application/domain/create_validation.go` | ADAPT | 将调用方可声明的关系与提交时由拥有方证明的事实分开校验。设计阶段只判断可行性，绑定和交付重新核验当前状态 |
| `features/application/domain/owner_command.go` | REFERENCE | 区分命令内容、版本与外部操作标识。交付命令由当前资源产品解释，保留其真实回执 |
| `features/application/contract/plannercatalogv1/catalog.go` | REJECT | 内置创建应用与服务的固定契约集合不能成为多供应商商品目录，也不应把发布或定价写入控制面 |
| `kernel/controlplanetopology/domain/relationships.go` | REJECT | 控制面单元、故障域和执行分区不表示客户业务系统的部署单元与消费关系 |
| `kernel/resource/accessset/contract/resolution.go` | ADAPT | 保留无法核实、版本过期和不满足条件的不同处理。授权过滤后只返回安全原因，不能把未知状态当作可执行 |
| `datalifecycle/usecase/planner.go` | REFERENCE | 复用确定性计算与实际处置分离的思路。释放、保留和清除必须由当前数据所有者裁决 |

旧仓库不作为构建、测试、安装或运行依赖。云厂商公开架构的适用性与取舍归[整体架构](../architecture/ADR-0005-cloud-solutions.md#5-云厂商实践与取舍)。

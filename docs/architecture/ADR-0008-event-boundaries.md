# ADR-0008　统一事件架构中的事实归属、投递与执行权

**状态　提议，待评审。** 继承 [ADR-0002 平台与产品](ADR-0002-product-boundary.md)、[ADR-0005 两种租户](ADR-0005-cloud-solutions.md#23-两种租户)和 [ADR-0007 分区与写入权](ADR-0007-tenant-partitioning.md)。[FEAT-016](../features/events/README.md) 管理需求、契约、交付和验收。

## 1 五家云厂商的边界选择

选型前先问五件事。原始事实在哪里，谁控制采集，谁负责路由，何处把数据转成安全语义，断开中心后谁能做决定。以下只使用公开的产品行为。每一行表示可以组合的服务层次，不代表厂商内部部署拓扑，也不能据此推断其 IAM 使用何种事务或消息系统。

### AWS

- **本地与身份。** [Outposts 上的本地 EKS](https://docs.aws.amazon.com/eks/latest/userguide/eks-outposts-network-disconnects.html)可在短暂断连时维持本地控制面，依赖云端 IAM 的登录会中断，替代认证需要提前准备。[Greengrass Stream Manager](https://docs.aws.amazon.com/greengrass/v2/developerguide/manage-data-streams.html)允许不同流分别配置优先级、持久化与目的地。
- **审计与路由。** [CloudTrail 组织跟踪](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html)提供多账号治理入口，[数据事件](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)需要显式选择。[EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-bus.html)按总线、规则、目标分发。来源可能[尽力发送或持久尝试](https://docs.aws.amazon.com/eventbridge/latest/ref/event-delivery-level.html)，[回放有独立标识](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-archive.html)。
- **分析与取舍。** [Security Lake](https://docs.aws.amazon.com/security-lake/latest/userguide/open-cybersecurity-schema-framework.html)将支持的来源转成 OCSF 并按区域保存。采纳按区域留证、组织覆盖核对和独立的回放身份。规则收到了事件不能证明源数据完整。普通回放不开放生产效果。

### Microsoft Azure

- **本地与身份。** [Azure Arc](https://learn.microsoft.com/en-us/azure/azure-arc/servers/troubleshoot-connectivity)断连后，已有扩展、策略、身份令牌和管理命令具有不同的可用边界。[IoT Edge](https://learn.microsoft.com/en-us/azure/iot-edge/offline-capabilities)离线存储能力受磁盘与生存期约束。
- **审计与路由。** [Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)区分默认采集的活动日志和需配置的数据面资源日志。[诊断设置](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/diagnostic-settings)选择去向。[Event Grid](https://learn.microsoft.com/en-us/azure/event-grid/delivery-and-retry)对匹配订阅尝试至少一次投递，事件可能乱序。
- **分析与取舍。** [Sentinel ASIM](https://learn.microsoft.com/en-us/azure/sentinel/normalization)允许摄入时和查询时归一化。采纳按功能标注离线能力、按订阅保存进度和两阶段映射。已知来源在入库时校验最小字段，变化频繁的外部来源先在隔离环境试映射。

### Google Cloud

- **本地与身份。** [Distributed Cloud 隔离部署](https://docs.cloud.google.com/distributed-cloud/hosted/docs/latest/gdcag/resources/faq)可以不依赖到公有云的连接。[Fleet](https://docs.cloud.google.com/kubernetes-engine/fleet-management/docs/fleet-concepts)中跨集群同名资源的某些语义要求成员具有共同信任和一致的命名空间治理。
- **审计与路由。** [Cloud Audit Logs](https://docs.cloud.google.com/logging/docs/audit)分管理活动、数据访问、系统事件和策略拒绝。数据访问存在默认未启用的类别。[Eventarc Standard](https://docs.cloud.google.com/eventarc/standard/docs/event-format)采用 CloudEvents 交付，提供统一事件上下文。
- **分析与取舍。** [Google SecOps](https://docs.cloud.google.com/chronicle/docs/event-processing/udm-overview)区分原始日志与 UDM 结构化记录。采纳分层证据与独立本地权威。默认不同集群的同名命名空间和服务账号互不信任。驻留策略要求原文留站时只能交换受控投影。

### 阿里云

- **本地与身份。** [ACK Edge](https://help.aliyun.com/zh/ack/ack-edge/user-guide/configure-node-autonomy)可以显式配置边缘节点自治，断网时已有工作负载的处置依赖该配置。[RAM STS](https://help.aliyun.com/zh/ram/user-guide/what-is-sts)提供临时身份凭据。工作负载继续运行不能推导出访问新资源的权限。
- **审计与路由。** [ActionTrail](https://help.aliyun.com/zh/actiontrail/product-overview/what-is-actiontrail/)区分管控和数据事件，数据事件按跟踪配置采集。[EventBridge](https://help.aliyun.com/zh/eventbridge/product-overview/what-is-eventbridge)以 CloudEvents 连接云服务、应用和 SaaS，通过规则过滤、转换并投递。
- **分析与取舍。** [SLS 数据加工](https://help.aliyun.com/zh/sls/data-transformation-overview)提供日志加工路径。采纳业务继续运行、事件暂存和代执行授权分别判断。映射只影响下游，不得改变来源证明。

### 华为云

- **接入与管理。** [UCS 集群注册与接入](https://support.huaweicloud.com/qs-ucs/ucs_qs_0003.html)区分登记集群和通过代理建立网络连接，可选择公网或私网接入。
- **审计与路由。** [CTS 追踪器](https://support.huaweicloud.com/productdesc-cts/cts_01_0002.html)区分管理事件和受支持的 OBS 数据事件。[事件网格 EG](https://support.huaweicloud.com/intl/zh-cn/usermanual-eg/eg-ug-007.html)通过订阅绑定来源、通道与目标。
- **分析与取舍。** [SecMaster 解析器](https://support.huaweicloud.com/bestpractice-secmaster/secmaster_06_0045.html)负责将来源日志转换为可分析的类型。采纳登记、连通、覆盖和授权四项独立状态。不能根据某个云服务已接入就宣称该云所有数据操作均受审计。

## 2 分层归纳与选型依据

以下七层是对不同方案的比较视角。一次业务不必经过所有层。身份、审计和策略治理贯穿每层，层次也不等于需要部署的进程数。

| 层次 | 输入与输出 | 影响选型的差异 |
| --- | --- | --- |
| 现场与工作负载 | 云账号、站点和集群产生原始操作与结果 | 连接型边缘、临时失联和独立隔离安装需要不同的身份权威 |
| 信任与治理 | 确定来源、区域、用户、服务与可接受的委派 | 组织统一管理不自动授予成员数据读取权。身份同名也可能跨越信任域 |
| 采集与证据 | 采集策略、授权原文、摘要、覆盖与受理回执 | 业务事务、审计跟踪与采集代理能给出的证据等级不同 |
| 契约与交换 | 稳定事件身份、版本、订阅及投递结果 | 传输标准、业务内容和受众授权需要分别演进 |
| 归一化与资产 | 原始动作、身份、资产、时点映射与安全事件 | 写入时转换便于统一检测。查询时转换便于验证新映射，成本随查询放大 |
| 应用与处置 | 检测发现、资源视图、交付意图、用量核对 | 只读投影可重建。产生外部效果需要新的授权、回执和恢复协议 |
| 运营与恢复 | 版本、容量、配额、成本、服务目标、驻留及恢复证明 | 每个责任域分别给出进度与缺口。中心看不到站点时必须明确最后观察时间 |

**影响整体架构的选择。** 将可靠性承诺拆成源端采集、本地提交、跨域交付与业务生效四段。互操作采用标准信封，内容保留领域语言，安全分析独立归一化。连接型站点不能在断网时自行成为权限权威。选型约束、替代方案及升级条件见[组件与协议选型](../features/events/FEAT-016-selection.md)。

## 3 决策背景

同一资源变化可能需要留下证据、更新资源视图、通知团队、驱动下一项工作。各方对成功的定义不同。把审计链当作通用消息队列会扩大读取范围，让停用订阅影响证据留存。把消息到达视为操作完成，又会让重复投递触发第二次发布或扣款。

**决策建议**　采用统一的事件交换契约，各上下文继续掌握原始事实和提交权。源域本地提交，目标域独立确认。关键审计有独立的强制路径。投递允许重试，效果由目标按业务身份去重。订阅关系本身不能授予资源操作权。

## 4 整体架构

```mermaid
flowchart TB
  subgraph owners["事实拥有方"]
    A["IAM · PaaS · DevOps"] --> B["本域事务与持久记录"]
    B --> C["强制审计投递"]
    C --> D["平台 Audit"]
    E["客户应用"] --> F["企业操作审计"]
    G["公有云 · 自建云 · 集群"] --> H["受信接入与来源证据"]
    M["用量拥有方"] --> N["已确认计量记录"]
  end
  subgraph exchange["受控事件交换"]
    P["各域授权出口"] --> Q["事件契约与来源验证"]
    Q --> R["按范围保存已接收事实"]
    R --> S["独立订阅与投递进度"]
  end
  B -->|已提交的可公开业务事实| P
  D -->|批准的证据投影| P
  F -->|工作空间授权| P
  H --> P
  N --> P
  S --> T["云审计与安全分析"]
  S --> U["资源视图与通知"]
  S --> V["自动化与 DevOps 受理"]
  S --> W["用量核对"]
  V -->|新命令与当前授权| X["目标产品"]
  W -->|计量原件与合同复核| Y["账务"]
  Z["运行指标与跟踪"] --> O["独立观测管道"]
```

图中交换部分表示相同的规则，可以在不同域或隔离单元中运行。源域可直接对接获准的接收方，也可通过单独开通的路由产品分发。一个逻辑订阅只选择一条获准路径。业务事实和证据投影即使指向同一对象，也保有各自的身份。由接收方声明哪一种可触发效果。遥测只有经拥有方确认的状态变化才可转为新的领域事实。

## 5 跨域契约和依赖

| 上下游 | 协作方式 | 拒绝的耦合 |
| --- | --- | --- |
| 事实拥有方 → 订阅方 | 拥有方发布版本化语言，按授权生成最小字段集合。接收方将其翻译为本域概念 | 直接复制内部表、凭据、服务私有模型或原始审计文档 |
| 身份与租户 → 各域 | 受信注册关系确定作用域。接收、管理、回放、发送和执行分别做当时的权限检查 | 把路由字段、消息签发时间、关联号或旧许可当作当前授权 |
| 外部环境 → 接入域 | 适配器保存原语义和来源证据，在边界完成转换及覆盖核对 | 允许外部发布者伪装成平台，或由查询映射改写证据 |
| 事件交换 → 分析 | CloudEvents 传递稳定事件身份，安全分析按版本生成 OCSF 投影 | 把分析分类反写为源端事实，要求所有领域使用一套安全数据模型 |
| 事件交换 → 执行方 | 事件表达已发生事实。执行用例独立决定是否接受命令，查询原效果并返回自己的回执 | 用消息确认代替审计追加、资源就绪、交付成功或财务入账 |

发布者拥有内容和允许公开的契约，路由方拥有订阅配置和送达记录，接收方拥有本域效果。控制面安装与恢复继续遵守[产品发现契约](../features/FEAT-010-product-foundation-shell.md#transactions-and-failure-behavior)。跨域使用公开端口，禁止跨库关联。客户购买的总线可因超额或欠费停用，平台强制审计不经过任何客户订阅。

## 6 分布式决策

1. 保持模块化实现。第一片在既有权威内建立有界只读投影。第二个独立生产者和独立消费者通过同一契约后才评估共用实现。遵循[依赖规则](DEPENDENCY-RULES.md)，不建立无边界的共享事件包。
2. 使用稳定的来源与事件身份、独立的消费位置及目标业务幂等键。跨服务不持有数据库锁。一个上下文只能承诺自己已持久化的结果。消息系统和消费进度都不能替代领域账本。
3. 顺序只在有业务要求的范围内保证。不同来源之间保留因果关系与不确定性。分区和切换不能改变身份、削弱唯一性或重置撤销状态。需要跨地域部署时独立评审驻留与提交协议。
4. 首先在已有持久化边界测试有界并行。若吞吐、积压恢复、多方保留或故障隔离仍未达标，再评估独立消息系统。传输更换不能迫使生产者重发已确认事实或让消费者遗忘历史效果。

## 7 取舍与复审

保留强制审计和可选路由两条责任路径，会增加状态核对与存储成本，换取独立恢复和故障隔离。一条大事务覆盖所有产品会把下游故障带入请求。只依靠尽力发送无法解释确认后的数据缺口。按规范重放要保留对应的模式、身份历史和足够长的去重期。

新增全局写入权威、扩大证据可见范围或让平台依赖某个可销售产品前，必须重新评审本决策。参数调整、查询优化和传输实现由所属 FEAT 依据验收数据决定。

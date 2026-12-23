# FEAT-016　统一事件架构 · 组件与协议选型

先读[五家云厂商的边界选择与分层](../../architecture/ADR-0008-event-boundaries.md#1-五家云厂商的边界选择)与[需求](FEAT-016-requirements.md)。已实测范围见[验收证据](FEAT-016-delivery.md)。候选实现须遵循[组件适配提案](../../architecture/ADR-0009-component-adapters.md)的准入与替换条件。

## 1 筛选条件

首先检查四项硬约束。断开公网后安装和恢复仍能完成。权限和数据驻留能按作用域执行。已确认事实可以核对、恢复并区分结果未知。现有生产者不依赖新增可选产品。任何一项不满足就不能承担关键路径。

满足硬约束后，在同一负载、保留策略和故障模型下比较尾延迟、有效吞吐、追赶时间、租户争用、升级停顿、人员维护成本和单位资源开销。没有实测的方案保留为备选。选型理由和性能证明分开评审。

## 2 决策表

| 决策点 | 首选方案与理由 | 备选和重开条件 |
| --- | --- | --- |
| 站点接入 | 自研受控连接器契约。优先厂商归档、API、集群原生后端和本地留证，能说明覆盖与恢复位置 | 文件采集首选 Fluent Bit，已有 OpenTelemetry Collector 时按同一[受限输入契约](FEAT-016-contracts.md#接入适配契约提案)验证。直接读取 APISIX 文件只作为[现有试点基线](FEAT-016-delivery.md#7-t05-linux-文件接入验收)。采集代理不得签发原生事实或替代源端覆盖证明 |
| 身份 | 复用 IAM、受信服务绑定及[服务来源会话](../iam/FEAT-IAM-006-roles-and-sts.md)。接入、读取、发送、执行各有凭据和受众 | 外部工作负载联合另按 IAM 的延期范围准入。现有服务会话不能跨服务转交。首版不新增公有云兼容 STS |
| 交换协议 | 采用 [CloudEvents 1.0.2 规范](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md)与[结构化 JSON](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/formats/json-format.md)。类型和内容按领域独立版本化 | 厂商信封在入口转换。二进制或列式格式只在带宽、CPU 或存储成为瓶颈并通过等价性校验后引入 |
| 提交与收件 | PostgreSQL 本域事务写业务事实和待发项，接收方独立事务去重。先用现有数据库权限与备份体系 | CDC 可传送显式待发记录，原始业务表 CDC 无法补出只读、拒绝和完整主体语义。直接在请求内双写数据库和消息系统不满足原子性 |
| 投递调度 | 先采用有界批次和[带锁跳过已领取项](https://www.postgresql.org/docs/18/sql-select.html)的工作队列。每项独立租约、代次和结果。队列视图不能用于完整性核对 | 独立任务型消费者可比较 [RabbitMQ 仲裁队列](https://www.rabbitmq.com/docs/quorum-queues)。不得借用客户购买的 MQ 实例承载平台强制审计 |
| 多订阅与长回放 | 第一阶段保留有界的持久事件记录和各订阅进度。过滤与路由语义由 MATRIX 掌握 | [单机试点](FEAT-016-delivery.md#6-t04-单机多订阅验收)保留数据库默认路径，JetStream 可选。多方独立历史回放或长保留仍未达标时，再试验 [Kafka 分区日志](https://kafka.apache.org/42/getting-started/introduction/)，有既有运维体系时同测 [RabbitMQ Streams](https://www.rabbitmq.com/docs/streams)。传输确认不得消除目标回执 |
| 安全语义 | 用 [OCSF](https://schema.ocsf.io/) 做安全数据交换和分析投影，保留领域原意、原生标识与映射版本。先选固定版本的小集合 | [ECS](https://www.elastic.co/docs/reference/ecs/ecs-event)按需做出口。UDM、ASIM 用于适配目标系统。内置检测不依赖某一家查询引擎 |
| 检索与留存 | 先用有界数据库索引与历史证据引用。云审计可独立使用已获授权的检索服务和支持对象锁的归档 | 全文与复杂筛选再评估 Elasticsearch，列式聚合再评估 ClickHouse。以读开销、索引重建时间、驻留和成本复审。物理归档须实测锁定、保留及恢复 |
| 检测与处置 | 先做确定性的单条规则和有界时间窗，独立审批与命令回执。可从证据重算 | 大规模多流关联、长状态窗口和乱序处理无法达标时再评估流处理集群。禁止将任意用户代码放入投递路径 |
| 可观测 | 使用[跟踪上下文](https://www.w3.org/TR/trace-context/)与 [OpenTelemetry 信号](https://opentelemetry.io/docs/concepts/signals/)语义。分开链路采样、容量指标、审计证据和计量凭证 | 复用安装已有的兼容出口。遥测故障不能阻塞审计，遥测采样不能用于用量结算 |

## 3 Linux 轻量组合复核

### 组件的实际角色

| 候选 | 本次决定 | 准入前要解决的问题 |
| --- | --- | --- |
| Fluent Bit、OpenTelemetry Collector | 文件日志首选前者，有 OTLP 生态时按需使用后者。厂商 API 由有检查点的专用适配器读取 | 分别验证 [Fluent Bit OTLP 输出](https://docs.fluentbit.io/manual/data-pipeline/outputs/opentelemetry)及 [Collector 文件接收器](https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/v0.167.0/receiver/filelogreceiver)到本地入口的原生记录、轮转、背压和恢复。禁止未经审批直接投递总线 |
| Falco、Linux Audit | 两类独立来源。Falco 对[内核事件与插件](https://falco.org/docs/concepts/event-sources/)做运行时检测，Linux Audit 保留原生主机证据 | 检查内核、BTF、ring buffer、必要权限与[事件丢弃](https://falco.org/docs/troubleshooting/dropping/)。Kubernetes 审计需要单独配置来源。数据库内部动作还须由数据库或可信代理证明 |
| OPA、SPIFFE 与 SPIRE | [OPA 决策日志](https://www.openpolicyagent.org/docs/management-decision-logs)可作为外部准入依据之一。[SPIFFE 身份](https://spiffe.io/docs/latest/spiffe-about/overview/)用于已有受信域内的工作负载认证 | 验证信任域、受众和轮换，过滤决策输入中的机密。保持 MATRIX IAM 负责最终资源授权，不建立并行的账号策略权威 |
| NATS JetStream | **首个可选持久消息系统试点**，针对边缘断联与多个独立消费者。单机首片仍从本域数据库开始 | 必须能量化减轻出口积压或独立回放成本。普通 [Core NATS](https://docs.nats.io/nats-concepts/jetstream) 最多一次，不承担可靠审计。不能把订阅主题当成 CloudEvents 字段级规则引擎 |
| Vector、Benthos 系列 | 接受定时或定量封包思路。首片由归档用例拥有批次、清单和版本回执，优先复用已有 Go 运行环境 | 只有可证明封包可恢复、锁定可回查且交付许可合适时，才委托具体版本的外部进程做转换或压缩 |
| Zot、SeaweedFS | Zot 管理 OCI 制品。SeaweedFS 进入对象锁候选测试，生产优先客户已验收的合规存储 | [Zot 标签不可变策略](https://zotregistry.dev/v2.1.24/articles/immutable-tags/)不能证明归档对象版本受保护。制品热存储与审计档案隔离桶、账号、密钥及回收策略，避免阻塞镜像清理 |

### 审计采集、处理与存储的选择

**默认部署**沿用已有权威和本地事务。先验证可替换的采集入口、受控投递和独立归档。需要验证的增强项按用途逐个加入并单独计量，不捆绑采购或要求客户先开通消息、数据库、检索产品。真实 Kubernetes 不在本轮范围内。

| 能力 | 选择与依据 | 扩容或替换时的准入条件 |
| --- | --- | --- |
| 控制面和应用事件 | 保留 IAM、PaaS、DevOps 的事务和强制审计。SDK 可统一关联号、类型校验和出口编码。外部客户应用沿企业审计授权入口接入 | 应用进程或网络中断后，从本地提交记录恢复。SDK 不持有任意来源签发权，不要求业务域输出 OCSF |
| 主机和异构云 | 区分 APISIX 请求观察、Linux Audit 原生记录与 Falco 检测结果。允许在获准管理站集中拉取，也可在驻留区域就地处理 | 按[来源矩阵](FEAT-016-hybrid.md#3-异构来源接入矩阵)逐一核验。通用 HTTP 或 S3 输入可读取数据，原生授权、游标、分页、限速和核对仍由来源连接器负责 |
| 缓冲与路由 | PostgreSQL 默认，JetStream 可选。[现有代理实现](../../../app/service/audit/internal/data/exchange/jetstream.go)每流一个消费者，不能用一条竞争消费队列承担三个独立目标 | 若采用[三节点 JetStream](https://docs.nats.io/learn/topologies/jetstream-in-a-cluster)，分别核实流和消费者的副本、独立故障域、失去多数派后的行为、保留和恢复。代理故障不得阻断强制审计 |
| 转换与批量处理 | Vector 或 Benthos 系列可作为受限转换、压缩适配器。[Vector S3 输出](https://vector.dev/docs/reference/configuration/sinks/aws_s3/)支持批量处理，仍需验证与本域的分包规则一致 | [Vector NATS 输入](https://vector.dev/docs/reference/configuration/sources/nats/)虽列出 JetStream 配置，但交付标为尽力而为且未声明确认支持。[端到端确认](https://vector.dev/docs/architecture/end-to-end-acknowledgements/)要求输入与输出共同支持。固定版本通过崩溃重投及两目标分离验证前，不能用它保管唯一证据副本 |
| 热查询 | 平台先用受权数据库查询，企业审计沿用[既有 ELK 投影](../../../app/service/businessaudit/internal/data/elk/projection.go)。当聚合、成本或容量超预算时对照 ClickHouse | 查询服务从当前 IAM 授权推导范围。共享表要有独立只读身份、[行策略](https://clickhouse.com/docs/reference/statements/create/row-policy)、写读分权与跨账号反例。索引不能核实授权或进度时停止相应查询 |
| 冷归档 | 以按版本可核验的对象存储为端口。SeaweedFS 继续作为候选。受保护对象、签名清单和密钥恢复各有独立权限 | 按[不可变归档条件](FEAT-016-hybrid.md#4-轻量防篡改归档)验证。S3 协议兼容、启用桶开关、上传成功均不足以证明某一指定版本已受保护 |
| 风险检测与告警 | 规则使用版本化的已授权字段。告警经[通知受理与投递](../../../app/service/notification/internal/usecase/router.go)，以发现和目标身份防止重复 | Webhook 端点需审批，敏感证据仅传受限引用。外部响应未知时按原意图核对。依赖故障告警使用可独立工作的出口 |

### JetStream 验证设计

- 只传已获准投影。发布者先在本地取得稳定事件身份，使用 JetStream 发布接口并等待存储确认。以来源和事件 ID 的无歧义组合生成 `Nats-Msg-Id`。官方[发布语义](https://docs.nats.io/learn/jetstream/publishing)只在去重窗口内抑制重复，目标方需独立保持业务效果身份。
- 每个隔离边界使用受限账号或独立部署。服务端把批准的出口映射为固定主题，禁止客户自选、跨租户通配和未经许可的导入导出。订阅使用独立持久拉取消费者、显式确认、有界未确认数及失败隔离。消息头只传最小身份。接收方持久提交后才能确认消费。
- 文件存储明确字节、时长、最大消息、磁盘同步与满载策略。关键流容量不足时拒绝新写并在本地保留未交付记录。积压不得超过可恢复保留窗口。验证[落盘策略](https://docs.nats.io/reference/config/jetstream/)、非正常重启和[跨节点副本](https://docs.nats.io/learn/clustering/replication-and-r3)。三个副本必须验证真实故障域和多数派可用性，单机副本不承担整机损失承诺。
- 断连站点先写本地持久记录，再按核准范围转发。连接建立、消息存储、消费确认和归档锁定各有回执。[Leaf Node](https://docs.nats.io/running-a-nats-service/configuration/leafnodes)可评估为网络连接方式，不能单独作为跨站补采证明。默认不用跨广域网共享同一写入多数派。

### 商业分发

项目成熟度、仓库许可证和交付物合规分别评审。[NATS](https://www.cncf.io/projects/nats/)、[OpenTelemetry](https://www.cncf.io/projects/opentelemetry/)、[CloudEvents](https://www.cncf.io/projects/cloudevents/)、[Falco](https://www.cncf.io/projects/falco/) 与 [Zot](https://www.cncf.io/projects/zot/) 的项目页面可供选型核查。项目状态不担保某个插件的可用性、许可证或合规性。

[Vector 使用 MPL 2.0](https://github.com/vectordotdev/vector/blob/master/LICENSE)，按 [Mozilla 的分发说明](https://www.mozilla.org/en-US/MPL/2.0/FAQ/)核对受覆盖文件及其源码提供义务。[Falco 库的分项声明](https://github.com/falcosecurity/libs/blob/master/NOTICES)需要核对到驱动与库。采用 Benthos 衍生发行物时须区分具体仓库和版本，例如 [Redpanda Connect](https://docs.redpanda.com/connect/get-started/licensing/) 的部分功能有企业许可要求。即便采用 [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)，分发仍需核对许可证副本、修改声明、版权和适用的 NOTICE 等义务。

按镜像摘要、宿主包和构建产物生成 SBOM。逐项包含基础镜像、静态及动态库、压缩工具、驱动、解析器、规则集、模式、运行脚本、字体和使用的商标。区分仅内部使用、托管服务、原样再分发和修改后分发。交付包附许可清单、归属、需提供的源码或获取方式以及审核记录。未明确再分发许可的构件不得随包提供。客户自备也需核对使用条件。许可证复核、客户合规审查和技术验收分别签署。

## 4 何时值得分布式部署

1. **先验证问题。** 区分算力、连接池、单链串行、持久化、广域网和单个目标限速。先测增加副本能否改善受保护账号的有效吞吐。单链或上游数据缺失无法用新增消息分区解决。
2. **再做可逆试验。** 对相同已提交前缀建立只读旁路，同时跑现有和候选投递，比较身份、顺序约束、字节量、尾延迟、最老缺口和单故障域失效后的恢复。旁路禁止生产效果。所有副本、磁盘、流量、离线升级、备份和恢复工时都计入成本。
3. **按证据决定。** 现有方案达标就保持现状。候选方案必须消除已证明的瓶颈并达到全部安全与恢复预算。切换时固定交接位置、隔离旧发送者、保留原效果身份。回退先查目标回执，再从最后可证明的连续位置恢复。

涉及组件的新发行物必须锁定版本、许可证、来源和漏洞处置责任，通过签名离线安装、回滚、数据恢复和支持周期评审。实际引入前不得把备选件写成平台必装依赖。

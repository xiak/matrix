# ADR-0005 云产品、客户应用与解决方案的整体架构

**状态　提议中** · 2026-12-17 · 承接 [ADR-0002 平台与产品边界](ADR-0002-product-boundary.md)

[需求规格](../features/cloud-solutions/FEAT-014-requirements.md) · [详细设计](../features/cloud-solutions/FEAT-014-design.md) · [任务与验收](../features/cloud-solutions/FEAT-014-delivery.md)

## 决策背景

一个客户可能只开通 MySQL，也可能运行几十个微服务，再把它们组合成独立产品对外销售。解决方案架构师还要把同一组能力配置成不同客户的方案。这里有三种不同的变化速度。平台安装需要长期可信和可恢复，客户应用可能每天发布，报价与合同则要长期保留签署时的内容。将三者绑定到同一个版本或审批流程会让任何一次变化波及另外两方。

**决策建议**　保持 Matrix 可独立运行的私有云控制面。应用组合、多租户服务、企业操作审计、市场交易和方案交付通过各自的显式契约协作。客户可以从任一已满足前提的服务开始使用。一个团队在提供稳定契约并承担交付和支持责任时成为该能力的提供方。

## 1 整体视图

### 1.1 业务协作

箭头表示从业务需求到承接方的主要路径。上半图是客户可选的入口，下半图表示按契约交付。工作台仅组合已有能力。图示为目标结构。

```mermaid
flowchart TB
    SA["架构师与销售"] --> design["解决方案中心<br/>选型 · 设计 · 验证"]
    ISV["官方团队与服务商"] --> market["产品发布与云市场<br/>版本 · 商品 · 审核"]
    customer["云客户"] --> apps["应用中心<br/>系统 · 环境 · 绑定"]
    customer --> market
    customer --> cloud["云产品服务<br/>托管 · DevOps · 数据服务"]
    design --> trade["交易与账务<br/>报价 · 订单 · 权益"]
    market --> trade
    trade --> delivery["授权与履约<br/>按项交付 · 验收 · 恢复"]
    delivery --> cloud
    apps --> cloud
    customer --> saas["可独立开通的 SaaS<br/>多租户服务 · 企业操作审计"]
    delivery --> saas
    delivery --> partner["服务商<br/>托管服务 · API · 人工交付"]
    cloud -.-> foundation["Matrix 控制面<br/>安装与发现 · IAM · 审计"]
    saas -->|团队采购资源| cloud
    classDef role fill:#edf2f7,stroke:#94a3b8,color:#172554
    classDef decision fill:#fef3c7,stroke:#b45309,color:#78350f
    classDef product fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef core fill:#115e59,stroke:#115e59,color:#ffffff
    class SA,ISV,customer role
    class design,market,trade,delivery decision
    class cloud,apps,saas,partner product
    class foundation core
```

虚线表示云资源管理依赖的控制面。团队采购资源和客户使用 SaaS 走各自的授权路径，业务数据只进入选定的产品。所有控制台和 API 操作都经过相应的身份、权限与审计边界，图中省略重复连线。

用户有三条可并存的路径。云客户直接开通官方服务。服务商使用云资源向自己的客户交付产品。SA 在获得客户委托后编制计划，交易完成后由受托执行方调用原产品接口。运行中的客户应用直接连接已绑定资源，访问请求不经过市场、报价或方案编辑器。

### 1.2 部署位置与授权

以甲未来向乙销售的合同审批应用为例，可由甲托管，也可部署到乙的环境。下图实线是日常业务流量，虚线是经过授权的管理动作。甲、乙的环境可在同一私有云的不同账号内，也可属于各自独立的安装。不同安装不自动互信。

```mermaid
flowchart TB
    users["乙的企业员工"]
    users -->|订阅 SaaS| S["甲 · 服务商业务入口"]
    users -->|客户部署| C["乙 · 客户业务入口"]
    S --> shared["甲运营的审批应用"]
    C --> local["乙托管的审批应用"]
    issuer["甲的交付身份"] -.->|自有环境| shared
    operator["乙侧受限执行身份"] -.->|客户批准| local
    shared --> storeA["甲持有的云资源"]
    local --> storeB["乙持有的云资源"]
    classDef own fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef delegated fill:#fef3c7,stroke:#b45309,color:#78350f
    class storeA,storeB own
    class issuer,operator delegated
```

交易记录只能触发交付申请。服务商托管时，甲负责容量、运行和数据隔离。客户部署时，由乙侧的执行身份调用本地已准入产品。代运维沿用乙的现有实例和客户授予的限时操作范围，单独审计。无跨安装信任或网络连接时，交给客户在目标侧验证并执行，凭可核验回执对账。

## 2 业务边界与决策权

| 要回答的问题 | 唯一决定方 | 不随之产生的权利 |
| --- | --- | --- |
| 此安装信任并运行哪些产品代码 | `installation` 的签名准入与提交记录 | 入驻、上架、购买均不能加载代码到控制面 |
| 谁能操作某个账号的资源 | IAM 的授权决定与资源所属产品的约束 | 设计者、产品作者、销售、购买者均无隐含运维权限 |
| 客户系统由什么组成，谁能发布哪个服务 | 应用组合持有逻辑关系，应用托管持有部署事实，DevOps 持有构建事实 | 图上的连线不转移资源所有权，不改变部署 |
| 客户具体购买了什么 | 服务商发布能力，市场发布可购条件，交易锁定双方承诺 | 合同不能替代运行配额、容量、数据授权和执行回执 |
| 哪家企业能使用某个 SaaS | 由选定的企业身份源证明成员关系，应用裁决业务操作 | 企业管理员不会因此获得平台账号或其他企业数据 |
| 谁承担成本或付款 | 用量归属、成本中心和结算协议分别决定 | 付款、分摊和团队关系均不赋予资源访问权 |

### 2.1 产品与商品

官方与合作方均可通过版本化能力、支持责任和验收证据提供产品。控制面内部组件没有对客身份。由供应商运营的 SaaS 可通过市场交付，买方控制面无需安装供应商代码。确实需要在买方环境运行的内容，只能进入受信产品安装或受限客户工作负载两条既有路径之一。

产品版本描述能力，商品版本描述销售条件，方案版本描述多项能力如何满足某位客户的约束。一个产品可只供内部消费，也可有多个商品。一个方案可以引用多个卖方。产品内部依赖仅在履约所需的边界内解析，买方不能因此浏览服务商的内部资源或被重复收取已含在套餐中的成本。

### 2.2 系统与服务

[应用托管](../features/FEAT-001-apphosting-contracts.md)的 `Application` 保持原有身份与修订语义。应用中心以业务系统组织一个或多个独立发布单元，按环境引用已有应用、部署和资源。一个部署中的多个组件共享部署代际。要求独立回滚的服务必须拥有独立发布边界。跨系统共享以绑定表达，删除组合只解除获准解除的引用。

### 2.3 两种租户

[云账号](../features/iam/FEAT-IAM-000-product-contract.md)持有云资源。一个软件公司的 SaaS 实例可以有许多业务租户。相同企业可能同时是云账号和多个 SaaS 的买方。它们之间只通过明确的订阅和业务租户映射关联。云身份与业务身份分别校验签发者、受众、作用域和撤销状态。业务身份不得反向管理平台。

### 2.4 设计与执行

模板用于复用，客户设计锁定本次依赖，报价锁定经济条件，交付记录锁定授权目标与实际结果。每一步引用上一环的不可变版本并记录增量。实际执行前重查权限、服务可用性、版本、配额与目标状态。变更触及承诺时，明确给出差异并重新取得受影响方的同意。解决方案不接管应用发布、数据库创建或服务商自身的事务。

### 2.5 生命周期与故障

停售、停止续订、暂停访问、解除绑定、卸载软件、清除数据是不同的决定。跨域只发送带版本和稳定身份的意图，资源拥有方在本地事务内执行约束并签发结果。未知结果必须查询或对账。退款、删除和恢复分别需要独立的依据。市场、交易或 SaaS 租户产品故障不得改变空控制面的就绪条件。

### 2.6 客户产品与平台自用能力

多租户服务和企业操作审计各自拥有版本、开通、授权、存储、运维与退役边界。它们面向客户，均可单独交付。组合时，前者提供经过验证的业务租户身份与成员关系，后者只接受客户应用事件，独立决定谁能写入、查阅和导出。已有企业身份体系的客户可直接接入审计产品。禁止从技术组件存在与否推导已开通任一产品。

控制面自用的 IAM、[平台 Audit](../features/FEAT-006-platform-authorities.md#audit-authority)及其原有契约保持原状。客户事件不进入平台审计链，企业操作审计不读取或复制平台记录。客户产品故障不参与控制面就绪判定。Elasticsearch、Logstash、Kibana 仍可分别交付，组合使用时遵循各产品契约，业务应用无需获得引擎管理权限。

### 2.7 统一云账号与独立成本责任

**统一到 `Account`，把操作者、资源持有人、提供方和付款方分开。** 公司内部业务团队和外部企业都通过受控的产品接口申请资源，统一经过身份、配额、计量和审计。内部团队没有旁路，平台运营权限显式授予。一个账号在采购时是消费者，在通过准入后也可以作为服务商。内外部关系取决于归属和合同，不在用户或账号上固化互斥类型。

沿用 [IAM 的账号语义](../features/iam/FEAT-IAM-000-product-contract.md#对象命名与归属)。现有 `Organization.ID` 和 `Account` 指向同一云资源归属。企业集团与团队的关系通过独立的归属记录表达，不改变已发布 ID，也不把企业组织、成本中心或 SaaS 业务租户当作新的 IAM 账号。

```mermaid
flowchart TB
    org["Matrix 公司"] --> tm["多租户产品团队账号"]
    org --> au["审计产品团队账号"]
    tm --> tr["应用托管 · PostgreSQL"]
    au --> ar["应用托管 · PostgreSQL · ELK"]
    tr --> tc["多租户成本中心"]
    ar --> ac["审计成本中心"]
    tc --> payer["公司统一结算"]
    ac --> payer
    buyer["软件公司甲的账号"] --> sub["多租户服务和审计订阅"]
    sub --> bill["甲的合同账单"]
    classDef cloud fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef internal fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    classDef customer fill:#fef3c7,stroke:#b45309,color:#78350f
    class tm,au,tr,ar cloud
    class tc,ac,payer internal
    class buyer,sub,bill customer
```

图中展示两条经济关系。团队可以共用结算账号并拥有独立预算。客户购买 SaaS 不会获得底层团队账号、资源或内部成本单。双方另行约定客户自持资源时，需明确标出付费项和责任方。核算口径见[团队成本与客户计费](../features/cloud-solutions/FEAT-014-design.md#75-团队成本与客户计费)。

## 3 限界上下文与依赖方向

| 领域及协作方 | 持有的事实 | 通过何种契约协作 |
| --- | --- | --- |
| 基础控制面 | 安装、已准入目录、云身份、授权、审计 | 复用 [FEAT-010](../features/FEAT-010-product-foundation-shell.md) 和 [IAM](../features/iam/README.md) 的公开契约 |
| 既有产品 | 构建、部署、技术规格、配额、实例与资源健康 | 应用中心和受托交付方调用产品公开 API。保持 [DevOps → PaaS](../features/FEAT-012-paas-continuous-delivery.md) 的单向依赖 |
| 应用组合 | 业务系统组成、环境映射、消费关系与发布计划 | 读取资源授权视图，向资源方申请绑定。产品无需反向查询应用中心 |
| 产品发布与市场 | 服务商资格、产品公开契约、上架审查和商品分发 | 为方案与交易提供可见版本的只读投影，不能自行签发平台权限 |
| 多租户服务 | 业务租户生命周期、企业身份关联、租户隔离策略 | 以独立产品身份对接业务入口、应用回调与授权的资源接口 |
| 企业操作审计 | 客户应用事件、可信接收回执、审计查询与导出 | 按企业授权接入身份源，使用受管 ELK 维护可重建的检索视图 |
| 解决方案 | 模板、客户设计、分项清单、交付批次、验收记录 | 按合同读取价格、按授权发起交付，管理多产品间的先后关系 |
| 交易与账务 | 报价、订单、订阅权益、用量与账务凭据 | 按已锁定的商品和方案生成购买项，消费履约回执，不直接访问产品表 |
| 成本归集 | 团队归属、成本中心、预算、分摊及内部转移结果 | 消费可信计量事实和生效规则，独立对账。不会写入客户订单或更改 IAM |

这里的“履约”由购买项所属的产品用例和多产品交付用例协作完成。普通客户直接使用云服务时不需要方案定义。独立的 SaaS 订阅也不需要先生成一个虚构的多产品方案。

## 4 部署与信任

- **模块化单体优先。** 先在所属业务模块内定义纯领域规则、用例事务和外部端口。遵循[源码依赖规则](DEPENDENCY-RULES.md)，不共享数据库表、内部类型或通用工作流引擎。只在独立发布、故障隔离、隔离运行或数据边界成立时拆进程。
- **按产品交付。** 平台自有模块由可信构建和签名渠道演进。租户自研代码在应用托管的约束内执行。市场内容只能引用受审的交付能力，禁止远程脚本、控制台插件、任意回调和主机配置。平台内置服务、客户应用和第三方商品使用不同的信任链。
- **私有部署优先。** 无公网、无市场或没有任何租户产品时，已安装系统仍沿原路径运行。离线环境只接受可验证的本地版本和明确授权的履约条件。依赖外部确认的交易在断连时保留待核验状态。
- **数据最小化。** 供应方只获得交付所需的购买项与受限引用。客户数据保留在约定环境。方案模板、报价导出、审计和支持材料均不得携带资源密钥、业务数据或未获授权的拓扑。
- **渐进启用。** 增量引入可选能力，不迁移已有应用标识、账号、实例、数据卷或签名安装记录。能力停用后保留既有权益和运维入口，卸载需有资源方出具的安全退出证明。

## 5 云厂商实践与取舍

以下官方资料查阅于 2026-12-17。右列是 Matrix 的架构选择。引用只提供设计依据，没有引入云账号、供应商 SDK 或在线服务依赖。

### 5.1 客户可直接接入的租户和审计产品

| 对标对象 | 已核对的能力 | Matrix 取舍 |
| --- | --- | --- |
| [WorkOS 组织与成员](https://workos.com/docs/authkit/modeling-your-app)、[应用审计事件](https://workos.com/docs/audit-logs)和[企业管理入口](https://workos.com/docs/audit-logs/admin-portal) | 应用按组织管理用户关系，开发者提交操作者、动作、目标等结构化事件，企业客户可在限定组织的入口查看和导出 | **优先参考客户体验**。一套应用对接多家企业，提供托管查询页及受限 API。写入身份与查询、导出权限分离 |
| [Google Cloud Identity Platform 多租户](https://docs.cloud.google.com/identity-platform/docs/multi-tenancy) | 一个项目内可以划分多组用户和独立身份配置 | 租户服务独立开通，登录与成员关系限定到企业。登录成功不能单独证明业务数据或检索索引已隔离 |
| [SAP BTP Audit Log](https://help.sap.com/docs/btp/sap-business-technology-platform/audit-logging-in-cloud-foundry-environment)与[客户应用数据保留](https://help.sap.com/docs/btp/sap-business-technology-platform/retention-of-audit-data-written-from-customer-s-applications-in-sap-btp) | 高级服务计划支持客户自建 BTP 应用写入审计数据，保留期限可配置 | 应用提交业务事实，审计产品管理接收、保留和取证。支持云外客户应用，无需搬迁业务系统 |
| [Azure Monitor Logs Ingestion API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview) | 客户应用通过 REST 或客户端库提交数据，采集规则定义输入和映射 | 为每个来源固定事件版本、必填字段、脱敏和目的地。客户仅持提交权限，不能控制底层写入目标 |
| [阿里云 SLS 采集](https://help.aliyun.com/zh/sls/data-collection-overview)与[Project 隔离](https://help.aliyun.com/zh/sls/manage-a-project) | 支持应用 SDK 或 API 采集，项目可以限定资源访问范围 | 用明确的企业审计空间隔离数据。通用日志采集经验可以复用，事件完整性、可核查回执和导出授权由审计产品承担 |

**管道连接。** [阿里云 Logstash](https://help.aliyun.com/zh/es/user-guide/getting-started-1)单独创建实例，在管道里指定专有网络可达的目标及其凭据。[AWS OpenSearch Ingestion](https://docs.aws.amazon.com/opensearch-service/latest/developerguide/pipeline-security-overview.html)把上报权限和管道投递角色分开。Matrix 保留独立的采集和检索产品，连接是可撤销的消费关系。审计产品通过公开契约选择目标，连接的建立、凭据保管和删除保护由基础产品承担。

**产品规格。** [WorkOS Audit Logs](https://workos.com/docs/audit-logs)支持按企业设置保留期，其[计量维度](https://workos.com/pricing)区分存储的事件量与外部安全系统连接。[Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cost-logs)区分摄入承诺、查询和长期保留。[阿里云 SLS](https://help.aliyun.com/zh/sls/billing-items-in-the-pay-per-data-write-mode)区分写入和分层存储。Matrix 据此分开描述客户的[审计服务规格](../features/cloud-solutions/FEAT-014-design.md#54-企业操作审计的服务规格)、可选加购项和内部技术配置。各厂商的价格和默认期限不沿用。

这些产品各自覆盖一部分问题。首版按客户应用能否独立接入、企业能否自助核查操作、停用能否在约定时限内阻断访问来验收。技术分层见[首条产品路径](../features/cloud-solutions/FEAT-014-design.md#11-独立多租户服务与企业操作审计)。

### 5.2 应用、方案与交易

| 参考架构 | 借鉴的机制 | Matrix 的适配与限制 |
| --- | --- | --- |
| [华为云 ServiceStage](https://support.huaweicloud.com/intl/zh-cn/ally-visitor-1-usermanual-servicestage/servicestage_02_0001.html) | 环境组织基础资源，应用包含可独立运行的组件 | 通过系统与发布单元组织已有托管应用。保留 PaaS 部署代际，一个组件并不天然拥有独立回滚能力 |
| [阿里云云速搭 CADT](https://help.aliyun.com/zh/cadt/getting-started/getting-started) | 从架构画布到资源校验、询价和部署 | 图和表共同编辑同一修订。客户确认、生产授权和执行回执相互独立，支持离线评估 |
| [阿里云计算巢](https://help.aliyun.com/zh/compute-nest/overview-of-service-publishment) | 区分客户环境部署、服务商托管和对现有环境的代运维 | 把运行归属、付款方和委托权限分开。纯代运维只创建授权关系，不能借机购买或重建资源 |
| [Azure Managed Applications](https://learn.microsoft.com/en-us/azure/azure-resource-manager/managed-applications/overview) | 区分内部目录与市场分发，发布方可获限时管理权限 | 默认无服务商运维权限。按资源、动作、目的和时限授权。拒绝把删除托管应用等同于删除整组客户资源 |
| [AWS SaaS Lens](https://docs.aws.amazon.com/wellarchitected/latest/saas-lens/silo-pool-and-bridge-models.html) | 独享、共享可在不同层或微服务中组合 | 每项依赖须有实际隔离证明。用最薄弱的环节限制整体承诺，禁止仅凭账号、路由或命名空间推断安全 |
| [SAP BTP SaaS Provisioning](https://help.sap.com/docs/btp/sap-business-technology-platform/set-up-your-application-for-multitenancy) | 产品接收订阅与取消回调，执行自身初始化 | 固定已审核的交付接口，要求幂等、可查回执和异常恢复。取消先进入退出流程，不能直接清库 |
| [AWS Marketplace SaaS 接入](https://docs.aws.amazon.com/marketplace/latest/userguide/saas-product-customer-setup.html) | 服务端核实购买身份，独立跟踪订阅和权益变化 | 一次性交接凭证只关联购买项，不能替代业务身份。按可信交易版本查证权益，断连期间保留待核验状态 |

### 5.3 成本管理

| 官方资料 | 借鉴的机制 | Matrix 取舍 |
| --- | --- | --- |
| [AWS Organizations 合并账单](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/consolidated-billing.html) | 集中支付同时保留各成员账号的费用报告 | 团队使用独立资源账号，可由同一企业结算 |
| [阿里云费用与成本](https://help.aliyun.com/zh/user-center/bill-view) | 部门和项目分账用于内部管理，区别于结算、开票 | 产品团队的成本单同客户购买凭证分开 |
| [Azure 成本分配](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/allocate-costs)和[成本责任分工](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/organize/raci-alignment) | 成本展示与内部预算扣转可分步启用，分配不改变原账单 | 先验证分摊可复算，再试行内部结算。财务有核算权，资源访问仍由拥有方决定 |

## 6 取舍与后果

| 备选 | 取舍依据 | 必须承担的后果 |
| --- | --- | --- |
| 让每个微服务都注册为平台产品 | 只有承担独立对客契约、版本与支持的能力才需要产品身份 | 需要维护业务系统到部署单元的显式关系 |
| 用单一租户目录同时管理云客户和 SaaS 员工 | 两者的授权人、退出时机与数据责任不同 | 企业单点登录要有明确映射，不能靠同名或邮箱自动绑定 |
| 让客户方案实时跟随最新目录 | 报价与验收必须能复现签约时的条件 | 需要版本保留、漂移检查和受控升级 |
| 让市场直接驱动任意供应方代码 | 软件准入与商品上架具有完全不同的风险 | 新的执行类型需要显式契约、适配与验收 |
| 跨域强事务与级联删除 | 有外部服务、离线安装和客户持有资源，无法共享原子提交 | 需要逐项回执、可恢复的部分完成状态和人工接管 |

若未来要托管不受信的公共租户、允许跨云执行、托管真实资金或动态载入供应方代码，必须重新评估信任和责任边界。本提议不改变已接受的安装、身份、托管与发布决策。

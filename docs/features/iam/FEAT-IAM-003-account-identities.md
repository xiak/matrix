# FEAT-IAM-003：主账号、用户与凭据生命周期

- 状态：实施中；Account/RootIdentity/User 命名、生命周期、显式管理能力、User 详情/资料/安全删除及不确定响应的只读完成查询已实现。当前消费源码的独立 CI、同 Profile 签名生命周期和重启证据归[011](FEAT-IAM-011-acceptance.md)及原安装 owner；User 资料/状态与 Group Membership 恢复的真实浏览器证据由[010](FEAT-IAM-010-console.md#user-与-group-恢复真实浏览器验收)拥有，不再列作未执行。日常改密选项、原 Root 恢复最终提交及010矩阵其余非Deferred路径仍未全部验收，因此整体未验收。
- 依赖：002。
- Owner：IAM 账号/身份与安装 primary 的接口协作。

## 需求

| ID | 行为 |
| --- | --- |
| IAM-ID-01 | Account 是现有 Organization 的统一名称，稳定 ID 和资源归属不变，不创建第二个 tenant |
| IAM-ID-02 | RootIdentity 指向原始 primary，不能转让、删除、入组或通过租户 API 获得平台权威 |
| IAM-ID-03 | 管理员为可撤销策略授权的 User；root 可恢复日常管理，日常交接不转让 root |
| IAM-ID-04 | 平台开通/查询/暂停/恢复账号，初始化原 root；不重新跑安装 bootstrap |
| IAM-ID-05 | User 创建、详情、分页、资料、停用/恢复/删除，初始无权限，允许不同账号同名 |
| IAM-ID-06 | `loginName@account-id-or-alias` 明确 realm；失败防枚举，认证后 scope 不可切换 |
| IAM-ID-07 | 改密/重置/恢复保持 generation 单调，forced 必撤其他临时会话，普通默认撤其他可选 |
| IAM-ID-08 | 删除/停用用户不改变已有资源、Operation 和审计归属；恢复不激活旧 session |
| IAM-ID-09 | 原 root 凭据恢复不换 owner、不授平台、不启用暂停账号；平台 primary 仍需离线限定能力 |
| IAM-ID-10 | 账号开通、停复用、原 root 凭据恢复及 User 资料/状态命令在提交结果不确定后，原 USER 可在新的浏览器会话中按原操作、目标、requestId 和预期版本只读查询永久完成事实；查询不重放写入、不证明秘密输入相同，也不替代当前权限校验 |
| IAM-ID-11 | 平台在一个事务中开通企业、首租户、独立 Root 与日常管理员。增开租户受企业限额约束，保留无企业归属的账号 |
| IAM-ID-12 | 首租户指定管理员只维护本地部门、归属和岗位调整。企业名下其他 Account 的授权及登录仍独立 |

## 详细设计

复用现有 `login_index.account_owner` 所证明的原 primary、原 USER ID 与 credential generation，并迁移成显式、不可转让的 root relation；不把该旧索引布尔值继续当领域真相。Account 与 User 有独立 resourceVersion。不可撤销的 root 关系取代旧管理员 binding 保底，日常管理员附件可正常撤销。

### 企业归属与本地目录

开户、创建用户、重置密码和恢复主账号时的规则读取、拒绝原因及授权要求见 [IAM-009 设置新密码时读取适用规则](FEAT-IAM-009-security-governance.md#设置新密码时读取适用规则)。

遵循 [ADR-0005 §2.7](../../architecture/ADR-0005-cloud-solutions.md#27-统一云账号与独立成本责任)。`Enterprise` 保存企业资料、首租户、指定管理员、Account 上限及并发版本。Account ID 仍标识唯一的资源和安全边界。企业归属、部门归属、成本责任和授权各自独立。读写均使用现有 IAM 会话。接口字段、请求和响应以 [IAM OpenAPI](../../../api/iam/v1/openapi.json) 为准。

| 操作 | 权限和约束 |
| --- | --- |
| 平台 `GET /v1/enterprises`、`/{enterpriseId}`、`/{enterpriseId}/accounts` 及 `GET /v1/accounts/{accountId}/enterprise` | 安装级 `iam.account.read` 集合查询。历史账号和系统账号返回 `enterprise: null`，不存在返回 404。平台视图不返回成员目录 |
| 平台 `POST /v1/enterprises` | 安装级 `iam.account.create`。沿用开户、凭据散列和 Root 生命周期回执。独立管理员使用首租户普通 USER、显式策略附件和独立初始密码。Root 用全局唯一的裸登录名，普通 USER 用 `loginName@accountId` 或别名，两者均强制首次改密。无代登接口 |
| 平台 `POST /v1/enterprises/{enterpriseId}/accounts`、`/limit` | 同一安装级开户权限。上限 1～10000，已停用的租户仍计数。只接受本事务同一操作者、授权决定和请求下新建的 Account，禁止收编任何既有账号。企业行锁、版本及唯一归属约束保护并发增开 |
| 首租户 `GET /v1/enterprise` | IAM Profile 15 的 `iam.enterprise.directory.read`，资源为本租户 ACCOUNT 实例。额外检查指定管理员关系。返回企业及所属租户元数据、本租户部门与非 Root 的本地 USER。服务主体和已删除人员不可见 |
| 首租户 `POST /v1/enterprise/departments`、`/{departmentId}`、`/{departmentId}/delete` 与 `POST /v1/enterprise/members/{userId}` | 同时需要目录读取、`iam.enterprise.directory.manage` 和指定关系。主体限定登录会话，租户从会话取得。父部门和成员必须在本租户。禁止环、同级重名、删除含子部门或人员的部门。一个成员至多一个部门。显式 null 表示移至顶层或解除归属，缺字段拒绝。停用成员可解除归属 |

仅指定管理员具有有效目录读取权限时，`GET /v1/auth/me` 返回 `enterpriseAdministrator: true`。每次请求均重新鉴权，Root、平台管理员及其他账号同名用户不因其身份得到目录权限。普通成员的授权与撤销见 [004](FEAT-IAM-004-groups-and-delegation.md#部门成员的显式组授权)。外部目录及跨账号组织策略范围归 [012](FEAT-IAM-012-external-integrations.md)。

企业从版本 1 开始。其后的限额、增开租户、部门树及成员归属写入携带同一企业的 `resourceVersion` 和 `requestId`。变更在 IAM 可串行化事务内验证并推进版本，写入审计 outbox 和去重记录，任一步骤失败整体回滚。操作、目标、公开字段和预期版本相同的重试须通过当前鉴权，返回当前视图，不重复写入、轮换密码或证明密码输入相同。复用请求号改变意图、版本过期、超额或树冲突返回 409。账号自身的状态、User 和组授权继续使用各自的版本。平台变更进入安装审计链，人员和部门变更进入首租户审计链。

#### 增量部署与验证

在隔离还原库预演并保留升级前可恢复备份。先完成 Audit 迁移与消费者更新，使其识别新增事件。暂停旧 IAM 写入和调度，使用本次同一版本的 IAM 迁移器及原安装凭据、产品授权目录执行完整 apply 与 verify，再启用新 IAM API 和工作进程。迁移 `000025_enterprise_directory` 与既有迁移共同提交，不单独执行 SQL，不重复初始化，不复制或重置历史密码，不自动绑定存量租户。核验旧账号、原服务身份、授权 Profile 与审计消费后再开放入口。Profile 14 保留供历史证据解释，旧进程无法使用新的当前 Profile。迁移失败保留原事务状态，升级后回退需隔离新写入并恢复配套数据与二进制，禁止直接降级旧 IAM。

`TestIAMEnterpriseDirectoryPostgres` 在独立 PostgreSQL 18.4 上用受限运行角色验证开户末尾故障回滚、重试、末位并发竞争、两种登录、同名异租户隔离、目录变更和重复迁移。通过真实 IAM HTTP 处理链检查账号保留、实际授权和撤权。两家企业的 19 条变更事件在独立 Audit 库通过 `audit.assert_event`。使用 `c4a8c6872` 的迁移器和服务创建旧库及历史租户后，增量迁移前后的 Account、Root、用户、凭据和安装回执快照一致，原有登录与服务身份仍可用。浏览器和签名安装验收分别归控制台与安装 owner。

在开发安装的隔离副本上用 `b73434585` 复验 IAM Profile 15。PostgreSQL 18.4 重跑迁移和校验前后，`accounts`、`account_roots`、`principals`、`user_credentials`、`service_credentials` 和 `bootstrap_receipts` 的行数和内容摘要一致。存量系统账号没有被纳入新企业。通过控制台会话并发争用企业最后一个租户名额，一次 200、一次 409。失败方查询归属返回 404。成功方重放不再增加租户数和版本，修改原意图重放或满额增开返回 409。

两家企业使用相同的本地管理员登录名和相同的部门 ID，目录各自独立。双向跨企业调岗和读取对方企业、租户归属均返回 403，成员归属和版本保持原值。同一企业的第二租户 Root 无法访问首租户目录。按事件 ID 对账，开户与配额变更落在安装链，部门变更落在首租户链。组授权的独立验证见[部门成员的显式组授权](FEAT-IAM-004-groups-and-delegation.md#部门成员的显式组授权)。

### 对象与投影

`Account` 是唯一资源与安全归属聚合，直接包含稳定 `id`、展示名、状态、登录别名、`RootIdentity` 关系、资源版本和时间。`RootIdentity` 只投影原 primary 的稳定 `principalId` 与不可变登录名；它没有第二套凭据或主体 ID。`User` 是 Account 内可管理的日常 USER 投影，包含 `accountId`、稳定 `id`、登录名、展示名、状态、强制改密、资源版本和时间。服务主体不进入 User API。

RootIdentity 仍由底层 USER principal 承载认证，但不出现在日常 User 目录，也不能进入 User 状态、重置、删除、组或普通附件管理命令。Group 首片只接收 User；如果未来调用方提交 RootIdentity，服务端以稳定限制原因 `ROOT_IDENTITY_PROTECTED` 拒绝，不把 root 转换成普通成员。当前身份投影显式返回 `identityKind=ROOT_IDENTITY|USER`；不能由策略名称、是否管理员或 loginName 推断 root。管理员始终是获得管理策略附件的 User，不是第三种身份类型。

控制台不得从某个系统策略 ID、显示名、角色名或业务服务名推断管理能力。服务端返回 actor-relative `ActionCapability {action, resource, available, restrictionReason}`：当前身份投影承载集合/自身动作，User 与 Account 目录项承载准确目标动作。它只供界面解释和隐藏无效入口，不能缓存为 permit；提交时仍须重新认证、按当前策略鉴权并在同一事务锁内验证目标保护不变量。`AUTHORITY_REQUIRED`、强制改密、自保护、安装级权限保护、系统 Account 保护、目标停用及目标待改密使用封闭原因，不暴露策略名称。

能力集合是 API 契约而不是任意 action bag：当前身份必须完整返回账号目录读、账号创建、别名设置、用户目录读、用户创建和租户策略目录读；User 项必须返回详情读取、资料更新、删除、状态、密码、tenant/platform 附件创建和每个当前附件对应 scope 的撤销动作；Account 项必须返回状态和原 root 凭据恢复。缺项、额外项、重复项、错误资源种类或错误目标整体失败关闭。账号目录可读与账号创建是不同能力，不能因为能列出租户就显示开通入口。

本 FEAT 只拥有 Matrix 当前 Account/User 管理契约，不复制供应商研究，也不把当前静态产品/系统策略集合写成最终接入模型；版本化产品 Profile 与服务角色由 008 拥有。

首个纵向替换只改变已有账号/用户闭环的当前契约，不抢先实现 Group、Role 或 AccessKey：

- 平台面：`GET|POST /v1/accounts`、`GET /v1/accounts/{accountId}`、`POST /v1/accounts/{accountId}:set-status`、`POST /v1/accounts/{accountId}:recover-root-credentials`。列表和详情返回 `AccountAccess`，把 Account 数据与该 actor 对该目标的状态/恢复能力分开。
- 账号命令完成面：`GET /v1/accounts/{accountId}/lifecycle-completions/{commandRequestId}?operation=ACCOUNT_CREATE|ACCOUNT_SET_STATUS|ACCOUNT_ROOT_CREDENTIALS_RECOVER&expectedResourceVersion=...`。`commandRequestId` 是原写请求 body 的 `requestId`，不是本次 GET 的传输 request ID；开通的预期版本固定为 0，其他操作必须大于 0。响应只返回原 actor、操作、目标、原预期/结果版本、提交时结果状态、可选原 root、事件和完成时间，不返回密码、哈希、输入 commitment、当前 Account 快照或授权结论。Root 凭据恢复记录当时真实的 `ACTIVE|DISABLED` Account 状态，不能把恢复完成误写成账号已启用。
- 当前账号面：`POST /v1/account:alias`；Account 只能由当前有效 session 推导，body/query 不接受 `accountId`。
- 用户面：`GET|POST /v1/users`、`GET /v1/users/{userId}`、`POST /v1/users/{userId}:update`、`POST /v1/users/{userId}:delete`、`POST /v1/users/{userId}:set-status`、`POST /v1/users/{userId}:reset-password`。详情返回与列表同形的 `UserAccess`；资料更新首片只允许显示名称，登录名与 Account 不可变。
- User 命令完成面：`GET /v1/users/{userId}/management-completions/{commandRequestId}?operation=USER_UPDATE|USER_SET_STATUS&expectedResourceVersion=...`。响应是原事务返回的非敏感 `User` 快照、原 actor、目标、操作、版本、事件和提交时间；它不是当前 User 状态、写入重放许可或 Audit 已投递证明。查询重新验证当前同一动作权限，并严格绑定原 Account/actor/target/operation/requestId/version；另一个 Account 的管理员只能得到不存在语义，不能枚举目标事实。
- `GET /v1/auth/me` 返回 `Account`、当前 USER 投影、显式 identityKind、策略附件与完整当前能力集合；不再保留 `canCreateAccounts` 单一提示或任何角色枚举。

现有 `/v1/organizations*`、`/v1/organization:alias`、`/v1/principals*` 及对应 Organization/OrganizationAccount/Principal 管理 DTO 在切换提交中删除，不保留别名或双响应。Bootstrap、ServiceIdentity、AuthorizationDecision 和历史 Audit 中已经发布的 organization/tenant 字段属于历史或跨服务契约，不因管理面改名重编码；它们与新管理 DTO 的映射在单一 adapter 内完成。

当前 Action 目录使用 `iam.account.*` 与 `iam.user.*`；被替换的 `iam.organization.*`、`iam.principal.*` 只进入历史决定解码目录，不可用于新 Policy、请求或决定。现有 tenant lifecycle Audit bytes 不改写；新命令使用封闭的新事实名，不能在旧 action 上漂移含义。

删除 User 是明确的二步安全操作：目标必须先处于 `DISABLED`，再以最新 resourceVersion 删除；`TARGET_MUST_BE_DISABLED` 是稳定的能力限制原因。删除在 principal 行写入不可逆 `deleted_at` tombstone，保留 principal ID、Account、loginName、显示名、资源版本和审计关联；移除密码哈希，撤销全部会话/角色会话与未撤销附件。第一版永久保留 loginName 和 ID，不允许重用，避免历史人员混淆。返回的 `UserDeletion` 只含非敏感删除收据；已删除 User 不再出现在列表或详情。RootIdentity、当前 actor、拥有未撤销平台附件的主体和服务身份不进入普通 User 删除/重置流程。

Account 更新以 scope/account 锁序列化；User 安全变更在 principal 锁内再次检查平台附件并与并发授予互斥。根身份名与 Account alias 独立。系统 home Account 暂停在效果前拒绝，保证服务身份和平台恢复入口不会锁死。

账号写入锁序固定为 actor home Account → actor USER → target Account → target root USER → credential/session/attachment；同一 Account 内用户写入为 Account → actor USER → target USER → credential/session/attachment。平台附件 grant/revoke 与用户状态、重置、恢复和删除都服从相同 principal/attachment 顺序。任何 CAS、资格或审计校验失败时，账号、用户、凭据、session、附件、完成身份和 outbox 均不发生部分变化。

跨账号争用全局登录别名时，唯一保留记录决定归属；受控竞争门禁必须得到一个成功和一个明确冲突，失败方不改变原别名、资源版本或成功事实。Serializable 的 `40001` 与死锁 `40P01` 只允许重新执行完整事务，包括当前身份、权限和数据库时间读取；不能只重放最后一条 SQL 或复用旧 Allow。默认最多五次尝试，可重试失败之间采用有界抖动退避（首次 25–50ms，随后 50–100ms、100–200ms，单次上限 200ms），释放连接后等待并响应请求取消。成功、明确业务拒绝和最后一次失败不再等待；持续争用耗尽仍失败关闭，不能把未知结果伪装成 409，也不承诺任意负载下必然完成。

管理路由从旧 principal/organization 命名到目标 account/users 的替换与 schema、UI、生成契约原子收口；没有平行兼容别名。公开历史 Audit action 不重命名；新删除/身份命令定义新的封闭事实。

账号生命周期完成事实与对应成功 Audit outbox 在同一事务提交并永久保留，使用原 actor Account、原 USER、原 requestId 作为唯一意图边界；同一 actor 不能把已成功的生命周期 requestId 换操作、目标或版本再次使用。只为新命令生成完成事实；旧成功 Audit 不猜测缺失的原版本和开通显示输入，也不反向补造完成记录，但其 requestId 仍视为已消费。读取时重新验证当前 session、当前同一 action 权威、原 actor/目标/版本和不可变 Audit/decision 证据；当前 User 被停用、会话失效或权限撤销后失败关闭。`404`、`403`、`401`、协议错误和不确定响应都不能据此签发替代意图。Root 凭据恢复只修复原 Root USER 的凭据/租户管理员关系并推进 Account 版本，完成记录必须保存恢复事务提交时的 Account 状态；即使目标为 `DISABLED` 也不能启用账号。完成事实不随 Account 后续状态变化而改写，也不能被 runtime role 直接读写、更新、删除或 truncate。

User 资料和状态命令遵循同一不确定结果原则，但使用独立的封闭 `UserManagementCompletion`，避免把 Account lifecycle、密码重置或任意业务 receipt 混成通用框架。完成记录与对应 `iam.user.updated|iam.user.status-set` 事实同事务提交；成功 requestId 在 operation 间也只能消费一次。前驱版本已经成功的 User 命令不补造结果快照，但原 requestId 仍由历史 Audit 保持消费。完成表强制 RLS、不可更新/删除/truncate，runtime 角色没有表权限；公开读取只能通过 API 角色的目的限定函数，并逐次核对原决定、请求摘要和 Audit 事实。缺表、触发器、RLS、列权限或证据任一损坏时 readiness 与读取均返回 unavailable。

User 完成表、受限读取函数和公开 GET 是新的数据库/wire 形状，因此当前组合是 IAM87/Audit39/PaaS7、`contractRevision=37`；唯一滚动前驱为固定 `08e1dc4a6ce81386ea7223e62d03356f82aeee58` 的 IAM86/Audit39/PaaS7+r36。固定 `1fc35c6c17b76b12d3352fdd46f1bd3bd76eafb2` 已取得 IAM87+r37 同 Profile 签名 A/B 生命周期与重启证据；这不把 IAM86+r36 签名包变成可直接跨 Profile 升级的发布前驱。开发期更早版本不继续累积兼容矩阵。

## 验收

两个 Account、各原 root/管理员 User/普通 User，同名登录、别名竞争、改密、退出、越租户 ID/cursor/body 攻击；平台与租户权限互不继承。错误版本、非原 root、并发状态/密码/平台授予无部分变更。旧 binary 状态升级、重放、重启和签名保留数据回滚通过，工作负载及 Audit 归属保持。

首个命名替换门禁还必须证明旧管理路径全部 404、严格解码拒绝旧 selector/字段、RootIdentity 不出现在 User 目录且不能被普通 User 命令命中、同名 User 只能经显式 realm 登录。能力门禁必须证明读/写拆分、self/installation/system/disabled/must-change/must-disable 限制，客户端拒绝缺失、额外、重复或错目标能力；增加产品、策略或角色名称不能要求通用 evaluator 或控制台新增名称分支。详情/资料/删除门禁还须证明跨 Account ID、RootIdentity、当前 actor、平台附件主体、错误版本和并发 status/update/delete 全部失败关闭；删除前失败或提交冲突时凭据、session、附件、tombstone 和 outbox 无部分变化，成功后旧密码/会话不能使用，登录名不能重建，Account 资源、Operation 与 Audit 归属不变。当前源码进程、OpenAPI、静态控制台和安装测试消费者必须在同一提交只使用新路由/DTO；残留扫描允许的旧词只限冻结的 Bootstrap、ServiceIdentity、历史决定/Audit 和迁移读取证据。

账号生命周期不确定结果门禁还须覆盖三个操作：成功响应丢失后，原 USER 在新登录会话以精确 operation、accountId、commandRequestId 和 expectedResourceVersion 取得同一非敏感事实；错误 actor、跨 Account、错误操作/目标/版本、重复 query、请求 body、旧或撤销权限、停用身份及被篡改的 receipt/Audit/decision 全部失败关闭。相同 requestId 跨操作重用不得产生部分账号、密码、session、附件、完成事实或 outbox 变化；完成后目标继续演进不改变旧事实。完成表和读取函数必须保持强制 RLS、无 runtime 表权限、只给 API 角色执行封闭读取函数，apply-twice 与进程重启保持原事实；旧成功历史不补造 receipt，但必须拒绝用其 requestId 创建新意图。

User 资料/状态不确定结果门禁须分别证明：原结果可按精确 operation、userId、commandRequestId 和 expectedResourceVersion 读取；错误 operation/version、另一个 Account、当前撤权和篡改证据失败关闭；后续状态或资料变更不得改写旧结果。完成记录和成功 Audit/outbox 必须同事务出现，缺一时提交失败；前驱成功命令没有回填结果但 requestId 不可重用。直接前驱真实 executable、当前迁移/runtime、重启和旧 Audit canonical bytes 必须在唯一滚动门禁中共同验证。

## 当前候选证据

固定实现 `10fad2aadb3c060d438ca97658e20cec2dde0fef` 增加严格 `UserManagementCompletion` 契约、封闭读取路由、同事务 PostgreSQL receipt/Audit 证据及唯一 IAM86→IAM87 滚动前驱门禁。受影响 API、HTTP、use case、迁移、release profile 和架构门禁通过；任务独立 PostgreSQL 18 中，User 资料/状态纵向切片证明精确原结果、跨 Account 防枚举、强制 RLS、runtime 零表权限、不可变触发器、receipt/Audit 篡改拒绝及契约损坏时 readiness/读取同时失败关闭。固定 IAM86 executable→IAM87 migrator/runtime 又证明旧完成记录不被猜测补造、旧 requestId 保持消费、原 canonical Audit 不变，新资料/状态结果在后续变更和重启后保持原值。

后继固定 `1fc35c6c17b76b12d3352fdd46f1bd3bd76eafb2` 的 [Verification 39002693982](https://github.com/xiak/matrix/actions/runs/39002693982) 已完成 19 项作业且全部成功；新前驱进程根和 User-management PostgreSQL 纵向根均真实运行通过。相同源码的 IAM87/Audit39/PaaS7+r37 签名 A/B 又完成 1569.78 秒离线效果门禁及仅重启本任务引擎后的 126.43 秒复验；唯一发布证据由 [FEAT-005 当前 IAM87 门禁](../FEAT-005-offline-platform-lifecycle.md#current-iam87-foreground-session-and-recovery-gap-release-consumer-gate)维护。010 已在消费分支完成新 User 完成读取和 Group Membership 原命令恢复的源码接入、77 个文件/1954 项测试、完整 type/lint/architecture/234 组对比度、两次生产导出、324 个嵌入文件一致性及 Go UI test/vet；该结果仍须固定提交后的独立 CI、同 Profile 签名运行和真实浏览器效果验证，故不接受整体 FEAT。

固定回滚点 `79b37949300c686617694f52abff9a08626043e2` 已在独立 `feat/iam` 工作树完成当前管理面的破坏性替换：公开管理 DTO/路由只使用 Account、RootIdentity 和 User，旧 Organization/Principal 管理路由返回 404；Bootstrap、ServiceIdentity、AuthorizationDecision、旧 Audit 事实与 canonical bytes 保持冻结。数据库把旧 `login_index.account_owner` 迁移为强约束的 `account_roots`，并从封存 bootstrap receipt 为实际 9fd/a36 旧状态还原唯一 root；缺失或冲突关系失败关闭。该提交的 Verification `34599945505` 中 go、authority-process、node-process 三项均成功。

固定实现 `4201989773b6ca24829506b7e60dc3f9c4f20446` 以同一策略 evaluator 生成 action/resource 对，并以私有目标事实增加 self、installation、system account、disabled 和 must-change 限制；控制台只消费这些值，不读取 policy ID、policy name、role name 或业务 service name。API/OpenAPI、服务、受限 SQL、安装测试消费者和静态页面已原子切换到 `AccountAccess` 与完整能力集合。全仓 Go test/vet/race、API 生成一致性和架构测试通过；前端 type/lint/架构/20 组对比度、87 项测试及 59 个嵌入文件的 2-worker 静态导出一致性通过。独立 PostgreSQL 18.6、2 CPU/768 MiB 下，IAM HTTP 全量 race（67.932s）、策略存储 race、Audit 权威数据库（5.321s）及 IAM/Audit/PaaS 独立进程（35.740s）通过；真实用例覆盖账号读写能力分离、当前 User 自保护、停用/待改密目标、安装权威 User、系统 Account 和错误能力形状失败关闭。[Verification 34605172417](https://github.com/xiak/matrix/actions/runs/34605172417) 已核实精确 SHA，go、authority-process、node-process 全部 `completed/success`。

固定实现 `384d6d76b65498ed6b428ba9a2905ef67831b919` 在上述能力契约上增加 `GET /v1/users/{userId}`、显示名 CAS 更新和禁用后永久删除。API、OpenAPI、服务事务、受限 SQL、Audit 事实、静态控制台与既有测试 owner 已同步替换；IAM readiness 为 8、Audit readiness 为 5，PaaS 仍为 1。全仓 Go test/vet/race、API 生成稳定、Linux amd64 构建、前端 type/lint/架构/20 组对比度、90 项测试与 59 个嵌入文件一致性通过。独立 PostgreSQL 18.6、2 CPU/768 MiB 下，IAM HTTP 全量 race（66.814s）、Audit 权威数据库（5.757s）、Audit HTTP（2.950s）、实际 9fd 旧 IAM executable 保留升级（13.560s）、实际 a36 旧 IAM executable 保留升级（14.781s）及 IAM/Audit/PaaS + 双 dispatcher 五进程 race（35.749s）通过；后者实际证明删除成员前创建的应用、数据库、配额、Operation、outbox 与租户 Audit 归属不变。[Verification 34796922149](https://github.com/xiak/matrix/actions/runs/34796922149) 已核实精确 SHA，go、authority-process、node-process 全部 `completed/success`。

契约收口提交 `25202188f33ca5892880b72d6f6831e476c0bfb1` 将已实现的 `TARGET_MUST_BE_DISABLED` 纳入唯一 `CapabilityRestriction` 枚举 owner，并由同一值集生成校验器和 OpenAPI，补齐所有当前限制值的 schema 回归，未改变删除事务或运行语义。[Verification 34797635592](https://github.com/xiak/matrix/actions/runs/34797635592) 已核实精确 SHA，go、authority-process、node-process 全部 `completed/success`。因此本片最终可消费契约以 `25202188f33ca5892880b72d6f6831e476c0bfb1` 为准。

本任务独立浏览器以鼠标完成用户详情、显示名修改、禁用前隐藏删除、禁用后展示不可逆确认说明和删除后目录消失；未做已降优先级的键盘专项。最终破坏性确认没有在浏览器中代用户点击，而是在同一合成测试环境通过服务 API 执行：收据不含秘密，旧密码登录返回 401、详情不再可读、同名重建返回 409；数据库保留唯一 principal/login tombstone 和一条 `iam.user.deleted` 事实，密码、有效会话及未撤销附件均为零。浏览器使用的一次性本地进程和临时目录已清理，未占用共享或其他 Phase 服务。

上述用户资料/删除切片的源码 Profile 为 IAM8/Audit5/PaaS1；当时安装发布 Profile 保持最后已发布值并拒绝这个不匹配组合，未把 SQL 升级或源码进程门禁冒充签名发布、跨 profile 兼容或最终发布验收。最终发布 Profile 仍按 011 首版基线规则冻结。

### 别名竞争与事务退避

2026-09-14，时间条件候选的独立 CI 暴露原别名竞争门禁返回 503/200。PG 日志中同一 backend 在 36ms 内连续五次 `40001`，失败位于别名更新；原实现立即重试，在赢家提交前耗尽。修复只在现有完整事务重试拥有者增加有界抖动退避及等待取消，不增加 attempt、请求超时或数据库连接预算，不修改 API、SQL、schema/profile 和权限语义。

现有 service tests 使用虚拟时间证明可重试争用让出执行后重新观察到明确冲突；该用例与等待中取消用例先失败、修复后通过，race 重复 20 次通过。成功、业务冲突、禁止和 unavailable 不重试；配置上限 1/5/10 的耗尽仍返回可重试错误并由 HTTP 失败关闭，不伪造业务结果。虚拟时间只证明调度预算，不替代实际数据库验收。

专属受限 PG18（1 CPU、768 MiB、128 PIDs、64 连接）的原账号 HTTP 门禁扩为八轮不同账号争用同一个新别名：每轮严格一个 200、一个 409；失败方 Account/资源版本和别名保留记录不变，双方原 USER 与登录索引不变，赢家精确一条成功事实、失败方零条。原版本/requestId 重放返回 409，状态及成功事实数量不再改变；该 CAS 路由不承诺成功收据重放。测试连接只记录 `40001`/`40P01` 计数，不保留 SQL、参数或错误细节。聚焦门禁 70.43s（父门禁 73.33s、包 76.342s）通过，八轮中的七轮实际遇到 `40001` 并收敛，未放宽 503 为合格结果。

最终新增 USER/登录索引和 CAS 重放检查经完整串行真库回归通过：Audit 数据层 7.611s、Audit HTTP 3.083s、IAM integration race 233.732s、双 IAM/PaaS/Audit 独立进程 55.976s、PaaS 数据层 7.149s；保留现有时间策略、凭据并发、历史 proof、受限 runtime 身份和多租户隔离门禁。全仓 Go race/vet、模块校验、API 稳定生成及 Linux amd64 构建通过；默认跳过数据库的测试不替代前述真实门禁。未运行未发布 schema 全历史链，也不据此宣称容量 SLO、签名安装或新 UI 验收。全部本地测试客户端结束后，任务专属 PG 容器、网络和合成数据卷已按精确 ID/标签清理。

固定 `581ce7584527470e1fe377040eb98ffe161e83de` 的 [Verification 34833032924](https://github.com/xiak/matrix/actions/runs/34833032924) 已核实精确 SHA，Go/authority-process/node-process 全部 completed/success；该固定对象包含 005 的时间条件及本次事务竞争修复，不包含计划中的字符串条件。

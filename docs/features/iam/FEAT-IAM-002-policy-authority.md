# FEAT-IAM-002：策略权限权威替换

- 状态：单一策略权威的语言、持久化、迁移、当前求值、管理入口、历史证据及关联写入结果不确定时的封闭完成查询已经实现；旧 RoleBinding 只保留为不可变历史词汇，不再是在线授权入口。直接 USER 附件已增加 Root/同边界委派的不可变完成证据；非 root Group 附件也具有封存上限、成员闭包和 `GROUP_BOUND` 完成证据，两类命令证据摘要均绑定到附件成功事实的 Audit canonical 内容。CUSTOMER Role 的非 Root 同边界关联已经实现，并封存 `ROLE_BOUND` 目标证据；精确准入与锁序由[006](FEAT-IAM-006-roles-and-sts.md)拥有。现有签名生命周期 owner 已逐阶段读取并核对备份前 USER CREATE/REVOKE 与 GROUP CREATE 完成回执，当前 Profile 的签名 A/B 安装、失败升级回退、升级、回滚、所选备份恢复及任务自有引擎重启实跑通过；GROUP 成功事实的非空合法 `authorityEvidenceDigest` 也进入原租户链和保留哈希。完整 LIVE UI/浏览器门禁仍由 010/011 与 UX/UI owner 完成，因此整体暂不标记验收。
- 依赖：001 已验收的 CAT-01–04，固定安装消费者已对齐当前策略附件 wire；完整产品 Profile 的集成仍由 008 证明。
- Owner：IAM `authority`、`identityaccess`、PostgreSQL；Audit 只保存事实。

## 需求与详细设计

| ID | 需求 | 设计 |
| --- | --- | --- |
| IAM-POL-01 | 单一策略评估器 | 纯函数评估 typed statements；无旧 RoleAllows fallback |
| IAM-POL-02 | 系统管理策略 | 平台发布稳定 ID、不可变文档与默认版本；普通用户不可编辑 |
| IAM-POL-03 | 策略附件 | 账号/主体/策略 ID + 状态/修订；吊销是保留历史的终态 |
| IAM-POL-04 | 等价迁移 | 六种旧角色映射为明确权限集合；仅原有有效绑定成为有效附件，撤销历史仍撤销 |
| IAM-POL-05 | 决定证据 | 绑定 subject、原始主体、scope、Action/resources、policy version/profile revision 和 digest |
| IAM-POL-06 | 查询权限来源 | 区分直接/组/角色来源；隐藏无权查看的主体/策略详情 |

系统策略映射：ORGANIZATION_ADMIN → AccountAdministrator；PAAS_DEVELOPER → PaaSDeveloper；PAAS_VIEWER → PaaSViewer；AUDIT_READER → AuditReader。PLATFORM_OPERATOR 与 INSTALLATION_VERIFIER 使用各自封闭 scope 的系统策略，不能通过租户附件 API 授予。

以上六种只是旧安装的迁移对照，不是产品内置策略的固定数量，也不是外部供应商的策略分类。产品可按需求新增、替换或停用系统策略；策略内容与通用求值器分离。已有策略 ID 的内容变化必须产生新不可变版本，默认版本切换与附件影响必须显式审核、审计和验证；新增 Action 不自动修改既有版本或扩张已授权主体。下架不删除已提交决定引用的历史版本。

表目标为 policies、policy_versions、policy_attachments 与必要的不可变历史映射。迁移在一个 profile-bound 事务内保存原 ID/撤销证据，替换旧 put/revoke/load functions 并删除旧权威表和 API。策略语言版本、内容版本、SQL schema 与 release revision 各自验证。旧审计 `iam.role-binding.*` 保持既有 bytes 和证据语义，新附件事实使用新 Action。

## 用例/锁/接口

### 首版策略语言与求值

`PolicyDocument` 使用 `languageVersion=1`、`scope` 和 `statements`；每条语句有唯一 `sid`、`effect=ALLOW|DENY`、精确 Action 集合及资源选择器。选择器包含 `kind` 和 `match=EXACT|ANY_IN_AUTHORITY`；EXACT 必须有合法 ID，ANY_IN_AUTHORITY 禁止 ID。它仅匹配当前权威范围内的资源，不证明业务对象归属，真实归属仍由产品 PEP 验证。

首版上限为 64 KiB 文档、64 条语句、每语句 128 个动作和 64 个资源选择器。拒绝重复/未知字段、重复 sid/action/selector、未知动作、混合 scope、无对应动作的资源种类、未知语言版本以及未实现的条件/模式。自定义条件与通配扩展由 005 增补同一语言，不在此提前接受后忽略。

API owning codec 规范化语句/动作/选择器的集合顺序，输出唯一 JSON 和域分离内容摘要，不修改调用者对象。`PolicyVersion` 绑定 policyId、versionId、文档和摘要；版本 ID 与 languageVersion 独立。语法有效不代表任何人有权发布/关联此策略。

纯求值器检查整个输入状态后计算匹配语句：无 Allow 即拒绝，任意匹配 Deny 覆盖 Allow。未知或冲突版本、摘要不符、无效资源及目录不一致失败关闭。相同 policyId 的同一有效版本可经多个来源出现并去重，不同有效版本并存是权威状态冲突。输出命中的版本引用，用于下一步事务证据；它不是可缓存的 permit。多个 scope 的策略可以属于同一主体，但只参与该次 Action 对应 scope 的计算。

求值位于现有 `internal/authority`；策略 JSON/版本编码在 `api/iam/v1`。这两个新文件分别承载此前没有的策略语言边界与纯求值复杂度，不新增服务、框架或平行权限入口。

### 用户目录的请求内编译校验

`ListUsers` 在当前事务内为一次串行的用户能力投影创建独立校验集。只复用已通过规范化和内容摘要校验的策略编译输入。摘要仅用于定位，策略文档、编译内容和冻结的权限声明必须与首次校验时的私有深拷贝逐项一致。未命中时重新完整校验，失败时不写入校验集。请求结束即丢弃，不跨请求、协程或租户共享。

每个用户、动作、资源仍逐项鉴权。当前主体、请求和权限声明的兼容性、条件匹配、显式拒绝、用户权限边界及最终决策均按原规则重新计算。访问密钥路径不参与复用。

### 事务

控制台策略目录使用 `GET /v1/policies`（`iam.policy.list`，当前 Account 的 ORGANIZATION target）和 `GET /v1/platform-policies`（`iam.platform-policy.list`，封存 INSTALLATION target）。两者仅允许 IAM 作为调用服务，独立验证当前 USER 决定，不接受任何账号、安装、scope、排序或过滤 selector。平台目录读取不隐含租户目录读取或关联写入权限。

`PolicyList` 返回权威 accountId/scope（平台另有封存 installationId）和稳定 ID 排序的完整元数据列表，包含退休记录但不返回策略内容或授权许可。当前单次读取预算为 256 项，SQL 取 257 项检测超限；溢出整体失败，不提供伪造的完整目录或静默截断。大目录搜索/分页在 005 的策略管理读取面接入真实游标后扩充，当前不声称此目录满足无限容量。UI 仅允许选择 ACTIVE 条目，提交其真实 policyId/resourceVersion；未读取到目录时不硬编码版本或回退到旧角色菜单。新目录动作只显式加入对应系统管理策略的新不可变内容，种子重放不替换已有默认指针。

目录 API、用例、SQL 和生成 OpenAPI 已接通，并固定在可回滚候选 `121e68373951a9261755661329a8e4e41bb6206c`。现有 `TestIAMPolicyAuthorityStoragePostgres` 在新建、1 CPU/768 MiB 的 PostgreSQL 18.4 数据库通过完整 race（32.31s）；目录子项 3.28s，补齐撤权及 outbox 断言后在另一新库专项复验 3.64s。真实受限 API 登录证明双租户同名自定义策略隔离、普通服务凭据不能作为 USER 读取、平台/租户目录分权、只读策略不能创建关联、退休策略仍返回当前元数据且不再授予读取权限、平台关联撤销后的下一请求拒绝。256 项完整返回，257 项整体 503，决定及 outbox 均无部分新增，另一账号不受该容量影响；旧决定不能作为下一事务或另一 scope 的读取许可，worker/本地恢复角色没有执行权限。HTTP 拒绝 query/body selector，严格输出 schema 排除内容、主体集合及 permit；账号 header 不改变权威结果。

目录增量后的 API/IAM/Audit owning packages 与架构默认无缓存 race、对应 vet、生成一致性及 diff 检查通过。真实固定 `5721b7b` executable 的保留数据升级/本地恢复/重启复验 20.37s，原权限与撤销历史不复活；这不证明跨 release-profile 安装准入。上述默认测试跳过的数据库用例不计作实跑。本轮专属 PG 容器、网络和一次性数据卷已核对归属后清理；其他 Phase、远端及 UX 的 MOCK 实例未改变。控制台源码已消费新目录和精确策略修订；当前源码的独立多服务门禁已通过，真实浏览器和签名完整 Profile 门禁仍待完成。

USER/GROUP/ROLE 目标关联管理共用 `POST /v1/policy-attachments` 与 `POST /v1/policy-attachments/{id}:revoke`；不保留旧 RoleBinding 或 Group 专用附件路由。创建关联 ID 由账号、操作者及 requestId 的域分离摘要稳定生成，策略 ID/目标/预期策略版本进入输入摘要。仅相同未撤销关联和原输入可重放返回；改变输入、已撤销关联或另一现存有效关联冲突，不因重试分配新 ID 而复权。撤销检查预期关联版本；完成后仅原版本加一、相同输入和操作者的事实可精确重放，其余陈旧版本冲突。两种写入都在当前授权事务内验证 target、策略 scope、封存 installation、策略/关联修订和原 primary 保护；非 Root Group 必须满足004/005的同 ceiling 成员闭包，非 Root CUSTOMER Role 必须满足006的同一封存权限上限及当前Role边界。

创建的未知结果处理边界：固定`42035189eb823e388509f54525889c1a18c6b79d`已要求必填requestId，客户端须保留同一操作者的原requestId、目标、policyId与预期策略修订；未知回包不能每次自动换意图。当前实现增加按原requestId查询不可变完成结果的只读入口，但它不把404/403/5xx解释为原事务未提交，不根据当前关系存在与否自动重发，也不允许客户端复制私有ID生成算法。查询资格与原执行资格严格分离，不能借历史结果重新授予权限或绕过当前读取授权。

#### 关联命令完成查询

当前纵向切片使用单一路由 `GET /v1/policy-attachment-changes/by-request/{requestId}`。请求只含原 `requestId`，不接受 Account、actor、target、policy、scope、installation 或操作类型 selector；Account、原操作者和当前 installation 都从有效 USER LOGIN_SESSION 推导。一个操作者在同一 Account 内的 policy-attachment 命令必须使用跨 CREATE/REVOKE 唯一的 requestId；复用已存在 requestId 但改变操作或任何输入时冲突，不能形成两个可供查询的结果。

响应 `PolicyAttachmentChange` 是严格互斥联合：公共字段为 `apiVersion/kind/operation/accountId/actorPrincipalId/requestId/completedAt`。`operation=CREATE` 必须同时返回原 `target/policyId/policyResourceVersion` 和创建完成时的不可变 `attachment`；`operation=REVOKE` 必须返回原 `attachmentId/expectedResourceVersion` 和不可变 `revocation`。它不返回密码、Session、策略正文、决定正文、Audit event 或可重用 permit，也不把关系当前是否仍有效混入原完成。后继撤销、重新关联、策略退休、主体停用或资源删除都不能改写已完成结果。

查询先用当前认证得到的 Account/USER 在受限函数内定位同 actor 的原 receipt；不存在、旧开发版本没有 receipt、错误 actor 或错误 Account 均统一为 `404 NOT_FOUND`。找到后才按 receipt 封存 scope 对准确 POLICY_ATTACHMENT 资源执行只读动作：tenant 使用 `iam.policy-attachment-change.read`，installation 使用 `iam.platform-policy-attachment-change.read`。这两个动作不属于创建/撤销能力，不自动进入既有系统策略版本；需要使用者显式采用包含它们的新不可变策略版本。当前 Session 无该只读权限返回403；损坏、重复或无法与原关系事实核对的 receipt 返回503并失败关闭。查询不产生新的业务 Audit 事实、不重新执行原命令，也不把原操作者曾有写权限当作今天仍有读权限。

首版 receipt 没有 TTL、过期列、清理 worker 或删除入口；UPDATE、DELETE 和 TRUNCATE 均由数据库常开保护拒绝。在当前保留数据中，同一 actor 使用新的正常 LOGIN_SESSION 仍可在当前读取授权下取得原结果；相同完整 Profile 的备份恢复只能保留所选备份内已经存在的 receipt，不能为备份时点之后的命令合成结果。若未来需要有界保留，必须以新的契约修订先定义“尚未确认的客户端状态如何在删除前取得终态”，不能直接增加后台清理。当前只有准确 `200` completion 能解除 UNKNOWN；`404/403/5xx`、当前关系状态、本地等待时长或恢复到较早备份都不能证明原事务回滚，也不能成为重放写请求或自动清除未知锁的依据。

PostgreSQL 新增一个不可变 `policy_attachment_changes` owner，而不是从可变 `policy_attachments` 或可投递 outbox 临时拼接结果。主键为 `(account_id,actor_principal_id,request_id)`，同时保存 operation、输入承诺、准确原输入、结果文档、attachment ID、scope/installation、原 decision/event ID 和完成时间；CHECK、复合外键、FORCE RLS、拒绝 UPDATE/DELETE/TRUNCATE 及受限函数 ACL 进入同一 schema verifier。创建或撤销必须在原关系、决定、Audit outbox 的同一事务中写入唯一 receipt；receipt 写入失败则整笔业务变化回滚。查询只返回保存的结果文档，并重新验证输入承诺、结果字段、关系身份及原 event/requestDigest 对应，不以今天的关系状态补字段。

开发期只保留 011 定义的一个准确滚动前驱，不为每个中间数字保留兼容函数、双表写入或可选旧版本列表。当前 completion 为 Root 保存封闭 `ROOT` 证据，为安全委派的直接 USER 保存 actor/target 精确 `BOUND` 证据，为安全委派的 Group 保存 actor 边界和 `GROUP_BOUND` 目标证据，为 CUSTOMER Role 保存 actor 边界和 `ROLE_BOUND` 目标证据；四类附件成功事实还必须携带由原输入承诺和锁内委派证据派生的 `authorityEvidenceDigest`。它只把该次事实绑定到一份不可变证据，不暴露边界正文或成员列表、不是 permit，也不能缓存后重用。新写入不能省略或伪造。

受支持数据前驱已经拥有的 receipt 边界证据与事件级摘要必须逐字节保留，包括既有 Audit canonical 内容；历史没有的 ceiling 或委派证据不能根据今天的成员、Role、边界或策略补造。更早缺少边界证据的历史只能保留 `PREDECESSOR_UNPROVEN`，不能伪装成 `BOUND`、`GROUP_BOUND`、`ROLE_BOUND`、`ROOT` 或事件级承诺，也不能据此取得新写入资格。NOT_FOUND 不证明原事务回滚，客户端不得自动重发。完整 release profile 在任何效果前拒绝形状不匹配的旧二进制；schema 数字不能替代函数、Profile 和 receipt 形状核对。准确滚动来源与范围由011拥有。

最低验收包含：CREATE/REVOKE 提交后断开回包，再以同一和新有效 Session 查询精确原结果；后继撤销、重新关联、策略退休、主体停用后的历史不改写；错误 actor/Account/requestId、跨 scope、错误 installation、错误当前只读权限与 Role/AccessKey/ServiceIdentity 均拒绝；同 requestId 跨操作或变体竞争至多一个完成；事务末端、receipt/outbox/关系任一失败均零部分效果；篡改输入承诺、结果、event、scope 或 ACL 后失败关闭；固定即时前序保留数据升级不复活权限且不伪造历史 receipt。UI 对明确完成解除原未知提示，对404/403/5xx继续保持未知，绝不因当前目录状态自动重发。

新事实为 `iam.policy-attachment.created/revoked`（tenant chain）与 `iam.platform-policy-attachment.created/revoked`（installation chain），target 均为 POLICY_ATTACHMENT；必须有当前 USER 决定，不接受 SYSTEM、probe 或 target.tenantId 变体。平台关联 ID 的物理 owner 仍为调用身份的 home Account，不允许用跨账号 target ID 借平台权限修改其他租户。事实、关联和决定/outbox 同事务；公开命令不提供系统策略发布或服务主体授权旁路。

用例负责系统策略装配、附件授予撤销、当前来源收集和决定持久化。USER/GROUP 写入按 scope → 完整 USER 集合（同类按稳定 ID 一次排序）→ policy → attachment 锁序；Group 附件的集合包含 actor 与全部当前成员，membership 创建的集合包含 actor 与候选，不能分别先锁各自 actor 后再交叉等待。Role 目标还须在 Policy 锁前锁定当前 Role 与 Role boundary，其精确锁序及委派不变量由006拥有。撤销与密码/状态保护使用相同 principal 锁。账号级普通变更对 organization 使用共享锁，不把不同成员的所有写入串成独占队列；租户生命周期与安装 primary 恢复需要独占 scope。凭据变更继续按 principal → credential → session 加锁，退出先读取不可变主体引用，再按 principal → session 重新锁定当前记录。API/worker/verifier 无越权 DML，查询走 RLS/受限函数。安装恢复用例要查询新的显式平台附件，保持封存 primary tuple 与原 receipt。

任何未撤销 INSTALLATION scope 的 USER 关联均阻止普通租户管理员通过状态/密码接口接管该身份；保护不依赖策略显示名、某个预置策略 ID、策略是否仍 ACTIVE 或用户当前是否可登录。仅退休策略或先停用用户不能绕过，关联正式撤销后才恢复普通成员管理规则。离线恢复仍只消费原封存 platform attachment ID/修订及安装归属，不因此允许任意平台关联转化成恢复资格。

多实例的授权一致性依赖每次请求在权威库的同一事务中读取当前身份、关联和默认版本，再保存决定/outbox，不依赖进程内会话或缓存的 Allow。撤销提交并确认后开始的新请求必须拒绝；与撤销重叠的在途请求由事务串行化结果决定，不能声称已实时取消此前接受的业务 Operation 或长连接。事务因明确回滚的并发冲突重试时，必须重新读取整个身份/策略快照，不能沿用上次计算结果。未知提交结果不能按普通冲突重试。

如果后续加入策略编译缓存，只缓存精确 policy/version/contentDigest 对应的不可变内容，不缓存关联有效性、默认版本指针或可复用授权许可。没有已验证的一致性屏障前，不将异步只读副本用于当前权限决策。权威库不可用、关系损坏和预算溢出返回失败关闭的不可用结果，不能降级成旧 Allow；容量和故障实测归 011，不用这些设计声明代替 HA 验收。

### 读取结果进入评估器的契约

创建普通 USER 只创建身份、独立凭据和首次改密要求，不附带权限。旧 `CreateUserRequest.initialRole` 字段、其请求摘要字段和用例中的隐式 RoleBinding 写入已删除；严格解码拒绝该字段，而不是忽略后接受。账号开通对原 primary 的显式系统策略初始化是独立用例，不由普通成员创建承担。

该路径在现有 PG18 policy storage 门禁实跑通过：六种旧 initialRole 值均被 HTTP 400 拒绝，主体与 outbox 无部分新增；合法创建后的实际关联数为零。含既有密码竞争与策略存储检查的最新 race 整项 14.89s。新的关联请求 Go/schema 正反例、API/HTTP/usecase race、架构、vet 和生成一致性通过；该成员创建门禁不替代后文直接策略关联管理及完整场景的验收。

关联创建契约为 `CreatePolicyAttachmentRequest {target, policyId, policyResourceVersion, requestId}`；修订必须是正的安全整数。管理命令由当前有效 USER 登录会话发起，目标支持 USER、GROUP 与 CUSTOMER ROLE，分别使用直接主体闭包、004/005的同 ceiling 成员闭包及006的Role上限闭包。ROLE 是被管理目标，不表示 RoleSession 或 SERVICE_ACCOUNT 获得该管理入口。`RevokePolicyAttachmentRequest {resourceVersion, requestId}` 绑定准确关联修订，旧版本冲突不能静默撤销当前状态。两者都不接受 account/tenant/installation/scope/ceiling selector；数据库内的策略、target 当前关系与操作者边界共同决定权威范围，传入平台策略 ID 本身不授予平台权限。请求校验、生成 schema、HTTP 路由、用例和 SQL 修订检查已接通，旧 RoleBinding 管理路由及实际写入用例已删除。当前 Go/OpenAPI 的 `BuiltinRole`、`RoleBinding` 对象和旧请求 DTO 均已删除；固定旧 executable 只由测试私有 wire 读取历史响应。保留的旧 Action/Target 与恢复 `platformBindingId` 只能验证已发布历史，不能进入当前求值或授予。当前进程、安装测试客户端和控制台 repository adapter 也已切到策略关联；当前独立CI与签名组合证据归011，未完成页面归010，不把局部管理门禁当作整个替换验收。

`Policy` 保存 management=SYSTEM/CUSTOMER、稳定 ID、显示名、scope、ACTIVE/RETIRED、默认版本 ID、资源修订与时间。CUSTOMER 必须属于一个 Account 且只能是 tenant scope；SYSTEM 无客户所有者并使用保留的 `system.` ID 命名空间。显示名不决定权限。退休仍保留默认版本和历史引用，不等于删除内容。

`PolicyAttachment` 保存 Account、稳定关联 ID、target(kind/id)、policy ID、scope、封存 installation ID（仅平台/probe）、修订和创建/更新/撤销时间。平台关联只接受 USER，probe 只接受 SERVICE_ACCOUNT；租户 target 的 USER/SERVICE_ACCOUNT/GROUP/ROLE 描述授权载体，不扩展可登录主体类型。已撤销关联必须有更新后的修订与一致撤销时间，不提供恢复为活跃状态的变体。

数据库的当前来源查询返回 `AttachedPolicy`：关联、策略元数据和精确默认内容版本。`EvaluateAttachedPolicies` 先检查所有关系的 Account/主体/安装归属、状态和默认版本一致，再调用已有唯一语句评估器；任一损坏关系不能留下部分 Allow 或证据。USER 当前快照包含直接附件与004已证明的 GroupMembership/Group attachment；RoleSession 按006的Trust、角色附件、boundary及SessionPolicy求值，不并入来源USER的业务权限。结果绑定准确关联 ID/修订以及命中的 policy/version/digest；GROUP 还绑定 membership ID/修订，按关联 ID 排序，不把允许权限重新解释为策略名称。

以上对象、严格解码与关系校验已由现有 API/domain owner 实现。Go loader、`Decide`/`DecideService`、管理路由和固定消费者均读取 `policies`、`policy_versions`、`policy_attachments` 的当前关系快照；生产鉴权不再通过旧角色名装配权限。契约测试覆盖跨 Account、错主体、伪造安装、未证明继承、非默认版本、退休/撤销、摘要替换、重复关联、预算、Deny 证据顺序及未知提交结果的封闭查询；最终组合验收仍是必要剩余项。

成员目录 `PrincipalAccess.policyAttachments` 返回同 Account、同 USER 的未撤销直接关联，替换旧 `roleBindings` 投影；不按策略名推断角色，不把元数据 RETIRED 或主体 DISABLED 当成关系撤销。每成员最多 256 条，SQL 读取 257 条用于检测溢出，不能静默截断关系。Go/schema 拒绝错误主体类型、跨账号/主体、重复关联或同策略重复有效关系、撤销关系及超预算结果。目录是管理快照，不是有效权限或可复用许可。

该目录与新管理路径在专属 PG18 的 `TestIAMPolicyAuthorityStoragePostgres` 通过 race（整项 23.20s）。实际 HTTP 证明关联 ID/修订/scope 投影一致，撤销后移出目录；重新显式授权分配新关联，旧撤销请求精确重放不能撤掉新关联。策略退休及 USER 停用不隐藏未撤销的平台保护关系。原有平台授权与密码重置/停用竞争已迁移到新接口并通过（4.20s），核对最终状态与成功授权不能同时落在被停用或待改密身份上；这不是 grant/revoke/local-recovery 全部锁顺序的控制调度证明，受控恢复/撤权的双向顺序证据见下文。全仓测试包编译通过，但空选择器不代表全仓运行验收。最新 API/IAM/Audit owning packages 与架构无缓存 race、对应 vet、生成稳定及 diff 检查通过；默认跳过的真实门禁不因此视为通过。本轮带唯一标签的 PG 容器、网络和数据卷已确认独占后清理，没有操作其他 Phase 或共享服务。

`lookup_session` 最后一列为 `policies jsonb`，服务读取使用 `lookup_service_policies`；主体验证只采用当前凭据和封存安装归属。快照严格解码并限制总字节与 256 条关联；SQL 最多返回 257 条用于检测溢出，不能截掉后面的 Deny。CurrentIdentity 以 `policyAttachments` 替换旧 `roles`，返回当前 USER 的关联引用而非可复用 permit；其 OpenAPI 和 Go 校验同步拒绝旧字段、跨账号/主体、重复或撤销关联。

领域求值结果将公开 AuthorizationDecision 与私有 PolicyEvidence 分开。`record_authorization` 在同一事务核对关联 ID/修订、主体与 scope、当前默认版本/digest，并保存 `authorization_decisions.policy_evidence` 和原 outbox；没有证据的 Allow、重复/额外字段、错误关联或摘要失败关闭。决定及其证据禁止 UPDATE/DELETE/TRUNCATE。已有历史决定保留 NULL，不按迁移时的权限补造原始证据，也不重写原 decision document 或 Audit canonical bytes。新管理动作已接入，产品 Profile revision 的完整决定证据仍待后续同片完成；不宣称此列已覆盖全部最终证据字段。

初始契约增量固定于 `3b370ca2c3ab299ec80b554ef970e70d609e2b29`，其独立 Verification `34570914253` 已核实 `completed/success`。默认版本改为另一不可变内容后，同一关联产生对应的新求值结果与版本证据；坏记录位于有效 Allow 之后仍整体拒绝。当前存储、运行时及累计证据以下述验收段为准，不把该早期纯契约结果单独当作交付结论。

### 目录批次的写入设计

[应用目录](FEAT-IAM-008-product-enforcement.md#当前纵向切片租户-application-目录与安全游标)的实例判决在一个 IAM 串行化事务中完成。每个判决持久化自己的证据。当前和历史核对先按产品、摘要收窄，再比对完整声明引用、动作、目标形状与使用方式。历史记录按其原始修订核验。

数据库只在判决函数及历史绑定校验的调用范围内复用参数化执行计划。每次仍读取事务可见的策略、附件及边界证据，不缓存判决。50 个实例重复 6 轮的隔离回放中，600 次历史绑定检查的规划次数由 601 降至 1。旧修订、缺失摘要、多余成员、错配资源均按完整引用检查。目录与实例证据严格分开，批内尾项失败整批回滚。

发件箱按创建时间、事件 ID 建立局部索引，只覆盖尝试次数小于 100 的待投递、重试和租用中记录。领取时仍按当前事务时间判断是否到期，跳过锁定行，接管后旧令牌不能确认。终态行继续保存。存量安装首次建索引需要扫描历史数据，应在维护窗口评估写锁时间与磁盘余量。

## 验收

### 应用目录的逐资源授权

PaaS 先校验集合访问权，在租户范围内按游标读取候选应用，再把同一主体的候选项按顺序交给 IAM。返回前重新读取候选应用并核对授权时的资源版本与标签。分页、返回和重试都使用当前凭据重新授权。跨租户游标、换主体和快照漂移均不能返回旧数据。

- 每次批量请求在一个串行化事务中确认当前声明和主体。对外部传入的声明，批次校验先验证完整内容，再逐项核对产品、版本和摘要。内置声明只使用进程私有的不可变原文及其对应引用。登录用户仅在本批次内复用不可变策略编译输入的完整性校验。每项仍独立检查账号、主体、动作、目标、网络、标签、权限边界及显式拒绝，并绑定自己的请求、决策与审计事件。无论允许还是拒绝，输入和结果都须先逐项校验，再按原序核对请求与决策。
- PostgreSQL 由不可变声明的原文生成 `declared_actions`。迁移回填历史版本，验证生成列属性和逐版本内容。当前声明仍由带锁的产品版本选择决定。生成列没有独立写入入口。安装或升级需为声明表预留重写及锁定时间。
- 常规 IAM 事务在业务回调前通过 pgx 一并发送 UTC 时区设置、认证恢复状态检查与数据库事务时间读取。检查失败时回滚。每次重试都重新获取事务时间，专用恢复事务仍按原路径取时。租户上下文沿用统一的 ASCII 标识校验和原有行级隔离。
- 会话恢复和当前身份查询只在本次顺序投影中复用策略编译校验和每个内置产品的私有声明副本。进程只预计算可执行文件内置的规范原文。每次请求仍在事务中锁定当前版本，逐个验证产品、版本、摘要和原文，并检查内置产品全覆盖。与已锁定引用完全相同的策略声明可以复用。其余历史版本用 pgx 流水发送查询，逐份校验引用和规范原文。其他产品仍严格解码。数据库选择的当前版本、凭据和允许或拒绝结果均不跨事务缓存。
- PostgreSQL 适配器累计编码量达到 1 MiB 后发送已编码的一组，单条证据保持完整。同一登录用户在同一账号下的有序实例列表，策略和边界证据逐字节一致时由 `iam.record_authorization_batch` 一次接收最多 50 项。数据库校验当前声明、共同授权证据、动作、网络上下文、关联标识、目标顺序及请求标识唯一性，并逐项复核请求、决策和对应审计。单项和不同证据仍用 `iam.record_authorization`，共用同一校验入口。所有组在同一事务提交。任何一项失败都回滚本批次，独立完成的集合鉴权仍有审计。先应用并验证 IAM 迁移，再更新服务。
- 目录授权与审计投递共享 PostgreSQL 时，投递进程用 pgx 的一次隐式事务完成上一组回执并领取已到期事件，每组最多 4 条。数据库用一次有序的锁定读跳过已锁定记录，成组更新并按创建时间和事件 ID 返回。逐条校验事件、worker 和 fencing token。任一过期回执都会回滚整组，只有事务确认提交后才向 Audit 发送。外部调用期间不持有数据库事务，队列为空仍提交最后一组回执。提交结果未知时通过租约回收和事件幂等恢复。逐资源授权与审计事实在原事务内同步持久化。先在原停写窗口应用并验证 IAM 迁移，再更新投递进程。已安装的两参数调用默认只领一条。新进程必须使用显式上限，空值或范围外请求整批拒绝。
- PostgreSQL 18.4 上用 `b619250ab` 的 HTTP 业务流程建库，再连续执行两次升级与验证。31 条主体、257 条授权决策、482 条审计发件箱记录和 1 条初始化回执的行数与逐表内容摘要均一致。`TestIAMHTTPPostgresVerticalSlice` 验证两参数调用持锁时新 worker 跳过其记录，两个事务回滚后仍按原序领取，空值、零及超限均被拒绝。末项失效时 4 个原租约均可独立完成，重试、失联接管与物理归属保持正确。延迟约束触发器在提交阶段拒绝新租约时，调用方收不到未提交事件，旧租约仍可完成。排空后核对最后一条回执，伪造租户或安装归属的事件进入死信。参见[投递与接收约束](../FEAT-006-platform-authorities.md#iam-dispatch-under-directory-load)和[目录实测](../FEAT-007-control-plane-console.md#directory-search-and-audit-contention)。
- 事务对 `authentication_recovery_state` 的单行状态和 `authorization_profile_heads` 的当前版本集合持有表级共享锁，直到提交或回滚。认证关闭、协调恢复、重新开放先取得排他锁，声明发布保留写入互斥。访问分析、自动处置和个人会话共用认证状态屏障。串行化快照可能早于取锁。若可见行的 `xmax` 非零，交给 PostgreSQL 的锁定读复核，遇到快照冲突须重新开始整个事务。不能从非零值推断更新已提交。旧版运行过的库在停写迁移时仅对留有行锁标记的上述小表按主键执行 `CLUSTER`，需为排他锁留窗口。
- 同一窗口在锁内选择当前动作声明。插入后的语句级触发器通过过渡表独立打开存档，相同声明引用及动作只展开一次。每项仍须匹配完整声明、主体、目标形状和条件，任一失败回滚整个语句。两条路径共用条件校验。写入时从决策中移除仅属决策的字段，再与白名单内的完整请求逐值比对，缺失与显式空值分开处理。共同网络上下文仅在精确匹配的窗口内复用地址检查。在可重复读或串行化事务的同一快照内，第一次允许用户访问时检查强制改密状态，即使前面已有拒绝。读已提交仍逐项检查。常规 8 KiB 及更大的数据库页为新写入的决策设置 3,900 字节的 TOAST 目标，构建支持时用 LZ4 压缩策略证据。大对象仍可行外存储，历史决策和审计记录保留。同步提交、完整页写入和刷盘策略保持不变。
- `TestIAMPolicyAuthorityStoragePostgres` 验证已有声明回填、重复应用、不可变版本和当前权限。以 `ac3b0addd` 生成的独立旧库再做两次升级，42 份声明、7 个当前版本、486 条决策、699 条审计发件箱记录、129 个应用和 137 个策略版本的既有字段逐行一致。
- 同一测试还验证允许与拒绝窗口、错配目标和网络、重复请求、乱序以及末条审计写入冲突时的原子性。以 `4e44c1cdb` 生成的 PostgreSQL 18.4 隔离库连续两次应用并验证迁移，111 张表、9,959 行内容摘要逐表一致，含 4,479 条授权决策、4,696 条审计发件箱记录及 3 条会话。在同一实例的原库与升级副本上，使用同一组 50 个不同应用的真实授权输入交替回放 6 对，每轮预热 1 次后计时 6 次，验证决策和发件箱各增加 50 条后回滚。数据库函数调用的 P50/P95 从 83.4/128.8 降至 26.5/30.8 毫秒，每版 36 个窗口，未计网络和提交时间。
- 同一目录用例在两套本地隔离库的 `pg_stat_statements` 记录显示，授权写入的顶层调用由 4,528 次降为 620 次单项及 86 次批量，历史声明查询由 6,058 次降为 3,430 次。当前声明查询均为 853 次，会话查询均为 987 次。两版都持久化了 4,479 条决策并完成 4,696 条审计投递。调用次数包含注入失败的尝试。
- `e10e83153` 产生的 PostgreSQL 18.4 旧库副本用 `d1a8c257f` 连续迁移并校验两次。111 张表、9,959 行的摘要集合均相同，包括 4,479 条决策、4,696 条发件箱记录及 3 个会话。`TestIAMPolicyAuthorityStoragePostgres` 覆盖已使用的元数据、并发发布阻塞、旧快照冲突、第 50 项目标错配及归档触发器失效。认证关闭和两次真实备份恢复验证了并发屏障、凭据与重放限制。
- 同一 PostgreSQL 实例上交替访问旧库与升级副本。每版 6 组，每组预热 1 次后执行 50 个独立的串行化事务，仅检查认证状态与当前声明。按当前后端的 WAL 与 I/O 计数差，300 次检查从 2,700 条 WAL 记录、139,800 字节、300 次同步刷盘降至三项均为 0。涉及会话刷新或其他写入时仍须持久化。
- 另取同一组 50 个应用的真实授权输入，分别向两个副本交替写入，每版 6 组，每组预热 1 个事务后计时 20 个。计入预热，两版各提交 6,300 条决策与等量审计记录。数据库计时的批量 SQL 加提交 P50/P95/P99/最大值由 27.01/34.01/46.89/63.47 降至 23.14/26.32/30.51/36.89 毫秒，提交本身由 3.19/5.00/11.33/13.26 变为 3.19/4.61/7.45/10.38 毫秒。整组客户端连接的 WAL 记录数由 72,100 降至 46,005，字节由 37,300,348 降至 36,028,196。计数含准备临时输入和预热。
- `TestIAMDirectoryPerformance` 在隔离库对首个窗口的最后一条决策注入写入失败，断言 503、无应用数据、只留下集合决策和对应审计。重试得到 50 个应用并验证全部 51 组决策与审计绑定。[FEAT-007](../FEAT-007-control-plane-console.md#directory-performance-budget) 维护浏览器性能口径及测量结果。

### 用户目录的请求内校验

- `TestCompilationChecksRejectChangedInputsWithOriginalDigest` 和 `TestDirectoryProjectionEvaluatesEachTargetAndCurrentAuthority` 覆盖嵌套输入变更、旧摘要、不同资源、显式拒绝、权限边界、强制改密和跨租户场景。
- `BenchmarkDirectoryCapabilities` 每批对 80 个不同用户执行读取鉴权，`GOMAXPROCS=2`，三轮中位数由 46.58 ms 降至 21.11 ms，分配量由 13,636,770 降至 3,094,576 字节。此基准不包含网络或数据库。
- 以 `7a26d6559` 的同一控制台对照原 IAM 与请求内校验。隔离的 PostgreSQL 18、IAM、审计和控制面进程使用同一批经 IAM 创建并持久化的 80 位业务操作员，无生产数据。新旧目录响应含全部操作权限标记逐字节相同。跨四页选择并筛除一人后保留三人。另选结算和账务两位操作员创建对账角色，仅一次写入返回 201。新会话回读的两个主体标识完全匹配，审计链校验通过。
- Chromium 登录后预热一次，每组 20 次，三组按正序和逆序交替执行，按最近秩报告 p50 / p95。固定控制台后，用户接口耗时从 385.2 / 654.8 ms 降至 165.7 / 308.3 ms。页面刷新至首批 10 行就绪从 532.8 / 863.2 ms 降至 332.4 / 620.0 ms。每次仍有七次 IAM 读取。第三组采用 [FEAT-007](../FEAT-007-control-plane-console.md) 的原控制台和原 IAM，同场刷新为 553.7 / 1027.6 ms。以上为本机样本，不能外推为线上承诺。

### 已实现的单一权威与完成查询；未完成的发布闭环

策略语言、规范编码/摘要、不可变内容版本与唯一 deny-first 求值器已经实现。当前授权决定读取持久化策略、当前默认版本和未撤销关联；`RoleAllows`、旧绑定名到内容的运行时映射及旧公开管理 DTO 已删除。在线管理 API、成员目录、进程测试客户端和控制台 repository adapter 使用 `Policy`、`PolicyVersion` 与 `PolicyAttachment`；求值器不限制策略数量为六种，也不按显示名判断权限。系统策略列出显式 Action 集合，新增目录 Action 不会自动扩张既有版本。

固定替换实现起点为 `121e68373951a9261755661329a8e4e41bb6206c`；当前累计后端来源 `08469334a8f31362cd04dde7e482972c3ea52b26` 的 [Verification 37170446801](https://github.com/xiak/matrix/actions/runs/37170446801) 已核实精确 SHA，Go、node-process、十二项串行 authority 门禁及最终汇总共十五项全部 `completed/success`。动态 storage 门禁为每个非白名单 IAM PostgreSQL 测试提供独立数据库，并在测试出现 `SKIP` 时失败，不能把被发现但未运行的 fixture 计为通过。

现有 `TestIAMPolicyAuthorityStoragePostgres` 与累计 HTTP/独立进程门禁覆盖空库迁移、等值重放、旧关联确定性迁移、受限运行登录、双租户隔离、显式关联/撤销、默认版本切换、Deny 优先、退休与撤权不复活、256/257 关系预算、不可变决定证据、历史 Audit bytes、原 primary/platform 保护及错误版本/跨 Account 攻击。固定旧 executable 的保留数据门禁证明撤销历史、NULL 历史证据、恢复 receipt、会话和凭据不会在迁移或重启后复活；SQL 可重放仍不等于跨完整 release profile 获准。

关联完成查询的本地候选已通过严格契约、HTTP/usecase、架构与生成一致性检查，并在真实PostgreSQL18中证明同事务receipt、CREATE/REVOKE断链查询、当前只读再授权、后继撤销/重新关联不改写历史、actor/Account/scope攻击、篡改/ACL/RLS失败关闭和旧历史不补造。专项`TestIAMPolicyAttachmentChangePostgres`为22.05s（包25.555s），累计`TestIAMPolicyAuthorityStoragePostgres`为329.47s（包333.089s）；API、authority、PostgreSQL adapter、HTTP、usecase、release及architecture聚焦race与对应vet通过。

滚动即时前序门禁以固定`9044bd6610b8f2c0cfe0887daf45e8ccf9a4ff90`的IAM65真实程序产生数据，再由IAM66双迁移、等值bootstrap和重启，149.47s通过（包152.950s）。旧认证恢复qualification因系统策略/授权投影变化而按预期失败关闭，当前schema重新取得有界qualification后才能完成；迁移只采用准确IAM65默认系统策略版本，未来产品Profile产生的另一不可变版本不会被误选，后继显式默认版本也不会被等值重放覆盖。该门禁同时证明旧命令不补造receipt、会话/凭据/撤销历史不复活；它不等于跨完整release profile安装准入。

当前签名发布组合的详细版本、归档和运行证据只由[FEAT-005](../FEAT-005-offline-platform-lifecycle.md)与[011](FEAT-IAM-011-acceptance.md)维护，本文件不复制会随发布候选变化的数值。固定`8dee0a2c1b85b080657064b9f4ecffda9301ad7d`已在现有`phase1e2e` owner 中使用同一原 actor 的新有效 Session，保存并逐字段核对备份前 USER CREATE/REVOKE 两条完成回执；当前测试后继`f7d76d53b988ead3e15a4fa8061376e286a999fb`沿用同一 owner，新增 GROUP CREATE 回执及对应 Audit 证据摘要核对，并要求每次安装生命周期状态核对读取原不可变结果。它以保持生产包不变的当前签名 A/B 完成 474.53 秒效果型生命周期和仅重启任务自有引擎后的 64.85 秒只读复验；关系现状、服务健康或 Audit 存在均不能替代完成回执。该精确 SHA 的[独立 Verification 38096855001](https://github.com/xiak/matrix/actions/runs/38096855001)已核对，17 项全部`completed/success`。完整 LIVE UI/真实浏览器则继续由 010/011 与 UX/UI 验收；完成前本 FEAT 不标记 Accepted。

首个固定候选`2e18b09293adf9bdf7ffbd3fa0042de566f76e9b`的[Verification 37528963643](https://github.com/xiak/matrix/actions/runs/37528963643)不计为通过：`go`与`node-process`成功，但`authority-storage`动态发现新增真库fixture后，因工作流未创建其独立数据库及注入DSN而明确SKIP并按设计失败，后继分片不替代这一缺口。修正只为该准确fixture增加独立数据库/DSN，不放宽SKIP失败规则；同一入口在本任务PG18以CI形状重新运行22.63s通过（包26.301s），最终累计固定`8dee0a2c1b85b080657064b9f4ecffda9301ad7d`的独立CI已按上文确认全部成功，原失败仍不回填。

纯求值基线在 Windows/amd64、Core Ultra 5 125H、GOMAXPROCS=2、20 Action 的策略文档、1/16/64 个有效版本下，单次有界测量分别约 5.6/126.6/564.6 µs，分配约 7.6/125.2/502.2 KB；不可变内容只编码一次但每次仍校验 digest。它不是端到端容量、SLO 或 HA 验收，负载/复杂条件/数据库路径需由 011 后续实测。

末次聚焦 API/authority/usecase/architecture 的无缓存 race 回归、Linux/amd64 全仓构建通过；同一 grammar 的有界双 worker fuzz 通过 192,454 次执行（12.173s 含收尾）。未启动其他 Phase 的环境或改变共享服务；本轮独立 PG 容器、网络和卷已清理。

### 策略发布与关联修订的并发证据

现有 policy storage 门禁新增真实 USER HTTP 与 fixture 发布事务的并发验证；不新增在线策略编辑旁路。以数据库实际等待状态确认请求已阻塞，再提交默认版本切换或退休：旧 `policyResourceVersion` 请求分别返回 409/403，关联、授权决定及成功事实均无部分写入。发布事务回滚后原修订正常授予；明确确认新修订的新请求可以创建关联，但有效权限由新的默认内容计算，不由“关联成功”推断 Allow。

切换至匹配 Deny 的版本后，下一次真实鉴权拒绝；决定保存精确 attachment ID、policy/version/digest。先前 Allow 的证据 bytes 保持不变。该用例在两份新 PG18 数据库通过 race（聚焦 2.51s，完整 storage 中 3.17s）；完整 `TestIAMPolicyAuthorityStoragePostgres` 26.31s，保留所有凭据竞争、平台保护、RLS、预算和不可变性门禁。发布侧仍是隔离 fixture owner，不将此证据写成自定义策略在线发布、并发编辑或完整默认版本管理 API 已交付。

租户原 primary 恢复的内部变更字段改为 `AttachmentID`/`PolicyAttachmentID`，新 ID 使用 attachment 命名；已发布离线恢复的 `platformBindingId`、封存 expected/receipt 和旧历史编码不变。

本次变更后 API/IAM、当前进程与安装测试客户端、架构的默认无缓存 race，以及对应 vet/diff 检查通过；默认跳过的真实场景不计为实跑。上述保留升级和策略测试使用的同一本任务专属 PG 容器、网络及卷已核对唯一标签、精确 ID 和独占挂载后清理，临时数据库不保留。没有停止其他 Phase 的服务或操作远端。

### 最终功能门禁

- 现有每个 role/action/service 允许拒绝矩阵在替换前后等价，新增无权限主体仍默认拒绝。
- 真实旧 binary 生成已授予/已撤销/已禁用状态后升级，两次迁移、bootstrap replay、重启不复活权限。
- 当前权限、historical proof 和原始 Audit 哈希各自正确；没有第二 evaluator 或旧在线 API。
- 并发 revoke/reset/status/grant、错误版本和跨 Account ID 无部分变更。
- PG18 受限登录、架构、security/race、独立进程与签名 profile 匹配门禁通过后 Accepted。

固定采用归既有 adoption。准确 schema/profile 数值及签名生命周期由正在交付该组合的子 FEAT 与安装 owner 记录，本 FEAT 不复制会随纵向切片推进的数字。`/v1/authorize` 和严格 `{event}` 的 `/v1/audit-producer:resolve` 已与当前消费者适配；不留下旧组织 selector 旁路。完整 profile 不匹配仍须在任何效果前拒绝，不能以 SQL 可迁移或版本数字较大代替真实兼容证明。

原始 bootstrap 的 primary/platform 关系保留为显式系统策略附件。旧 binding 的 ID、resourceVersion、created/revoked 历史必须确定性迁移；平台凭据恢复只能使用仍未撤销的等价平台附件。若改动私有 `LocalCredentialRecoveryExpected` 中的 binding 字段，须在同一候选中更新 API、安装消费者、SQL、签名 codec 和旧 receipt 迁移，不能并存两套授权状态。首次授权与撤销后重新授权不因重构获得入口。

## 保留数据与活跃权限的分离

迁移依据真实 `role_bindings` 的 `(tenant_id,id)`、principal、role、resourceVersion 和 created/updated/revoked 时间；不能以“当前还能登录”推断历史有效状态。原安装 primary 的 local-recovery expected/receipt 已封存具体平台 binding ID 与版本，附件继承同一身份而不重新分配；历史完成的查询不重新判断当前附件是否有效。

当前实现已将关联写入/撤销、本地恢复及密码/状态/退出路径调整为一致的 scope/主体优先锁序，不再让恢复和撤销先持有关联再等待主体。实际 SQL、Go 管理契约与固定在线消费者均已切换；新接口的授予/凭据竞争及受控恢复/撤权双向顺序已有下述真实证据，默认版本切换/退休与关联修订竞争由现有 fixture 发布门禁证明。

既有 `TestIAMLocalCredentialRecoveryPostgres` 已替换旧角色调用/状态读取，真实受限恢复角色与 API 登录使用当前策略关联。原 `platformBindingId`/修订仍是已发布私有 expected/receipt 的字段，内容指向保留原 ID 的附件，不重命名或重签历史记录。新请求对已经有效的同策略关联返回冲突，不伪装成等值授予；恢复先完成时目标处于强制改密状态，新授予拒绝。负向 SQL 事实使用事务内撤销附件证明资格失效，不删除受保护历史。

在专属 PG18、1 CPU/768 MiB 环境，两次新库整项 race 通过（19.59s、37.91s），涵盖实际恢复、严格能力/来源/目标及版本攻击、API/worker 越权拒绝、重复/不同意图并发、在线重置/租户恢复/授予/旧密码登录/改密/退出竞争。通过实际数据库等待观测控制恢复先和撤权先两种顺序；撤权先不得改变凭据，恢复先只执行一次凭据变更。bootstrap/迁移重放及原完成 receipt 重放不恢复撤权，也不覆盖后续密码。两个顺序之间仅通过真实强制改密和独立平台操作者的新显式关联重置前提，不复活旧附件。对应 integration vet 和 diff 检查通过；本轮独占 PG 容器、网络及卷已核对后删除。本门禁不证明跨 release profile 的安装升级许可；真实浏览器与签名组合仍须独立验收。

2026-09-11 同一 policy storage owner 在新的限额 PG18 库复用既有五组真实 HTTP 凭据竞争矩阵（change/reset/original-primary recovery/logout/old-password login），连同策略存储与拒绝门禁通过 race，整项 18.95s、竞争子项 13.60s。额外原生 fixture 系统策略采用不同于 PlatformOperator 的 ID，实际状态/重置 API 在其 ACTIVE、策略 RETIRED、USER DISABLED 三种情况下均拒绝且密码、generation、会话和成功事实无部分变化；撤销该附件后正常成员启用成功。锁序调整后的实际旧 5721 binary 保留数据升级/本地恢复/重启整项 race 复验 16.78s，IAM/Audit 双 schema 门禁复验 4.74s，相关 vet/diff 检查通过；本轮专属临时数据库容器、网络和卷已清理。此片不新增在线系统策略发布能力，不代表新的关联 HTTP API 或完整 HA 已验收。

### 当前切换片的数据库边界

`policies` 保存稳定身份、管理者类别、所属 Account（自定义策略必填，系统策略无用户所有者）、scope、默认版本及修订；`policy_versions` 保存不可变文档/语言版本/digest；`policy_attachments` 保存准确主体、权威范围、policy ID、原关联 ID/RV/时间与撤销状态。版本归属必须由复合外键和受限读取验证，不能以任意 version ID 拼接另一 Account 的策略。系统策略可复用内容不等于附件可跨 Account 生效。

种子文档使用现有 Go 策略编码拥有者生成，SQL 不复制第二套 Action 权限集合或摘要编码。第一次迁移显式确定每种旧绑定对应版本；后续发布新版本不因重放种子而切换已有默认版本。历史附件/决定引用的版本不能下架后物理删除；当前有效来源读取不能返回撤销附件或多个冲突默认版本。

IAM `migrations.Source()` 现在拥有一个实际 BEGIN/COMMIT 边界，包住全部现有权威 SQL 片段与最终 schema/权限验证；片段不再分别提交。角色 bootstrap 仍是独立安装前置，runtime 登录仍由原安装流程在 Up 成功后配置；本片没有改变共享 migration executor、发布 profile 或跨版本准入。

固定旧 executable 保留数据门禁包含两种受限数据库故障：事务中断，以及 SQL 完成但最终权限/RLS verifier 拒绝。失败分支保持封存 receipt、账号/主体、凭据、会话、旧关联、原授权决定与 outbox 不变且不暴露新表；正常迁移、等值重放、当前恢复及重启则保留准确关联历史。它证明数据库替换的原子性，不证明跨完整 release profile 升级或回滚获准。

后续新权威结构/数据映射/函数替换/readiness 更新必须纳入同一事务，扩充此失败门禁。等值重放不能重建可写旧 RoleBinding 权威或导入迁移后才出现的旧写入；旧 executable/readiness 需失败关闭。

原 `local_credential_recoveries.expected_state` 保存了精确 `platformBindingId` 与版本，但没有指向旧 role_bindings 的外键；这是已发布完成证据，不是可删除字段。新附件继承原 ID/RV，当前恢复检查查询附件，历史 receipt 仍按原 bytes 独立返回，不重签已完成意图。SQL 保留数据资格不等于跨完整 release profile 的安装准入。

删除的是旧在线 RoleBinding 权限权威，不是不可变历史词汇。旧 Audit action/target、authorizations 和 receipt 的严格读取由原历史契约继续验证，不重编码、不新增授予能力。

当前 API/领域/SQL 已区分活跃操作与历史决定：`iam.policy-attachment.create/revoke` 分别绑定 PRINCIPAL/POLICY_ATTACHMENT、tenant scope；`iam.platform-policy-attachment.create/revoke` 使用相同资源种类和 installation scope。这四个动作只属于 IAM 调用方；相应系统策略显式采用新动作，probe 不获得业务权限。策略与关联的真实 scope 决定后续管理用例使用哪个动作，调用方不能以 scope selector 选择授权。

四个旧 `iam.role-binding.put/revoke`、`iam.platform-role-binding.put/revoke` 只在封闭的历史定义中保留。AuthorizationDecision 的 Go/schema 读取接受其精确旧 resource/scope；AuthorizationRequest、策略编码、服务 admission 和实际求值均只用当前目录。SQL `record_authorization` 及 `assert_allowed_decision` 同样拒绝退休操作；最终迁移 verifier 检查新映射及旧映射关闭。不能通过 unknown action、混合/替换 scope、错资源类型或平台 SERVICE_ACCOUNT 扩张历史读取。旧在线路由/实际用例已删除，新关联接口和控制台只使用当前动作；仅实际固定旧 executable 的升级准备保留私有测试内的旧 wire，不能恢复退休动作让旧路径通过。

本次分离的 API/schema、领域与架构 race 通过，生成稳定、对应 vet/diff 检查通过。专属 PostgreSQL 18.4 的实际 IAM HTTP/策略存储 race 23.44s：旧动作返回既有语义错误 422，不产生新决定；保留凭据并发与平台保护。双 authority 数据库 race 6.30s：受限 IAM 登录对每个旧动作的新 Allow/Deny 写入均被 SQLSTATE 22023 拒绝，无 decision/outbox 部分效果；新目录写入与原审计证据仍可读取。实际固定 5721 旧 executable 保留数据升级/重放/本地恢复/重启 race 24.17s 通过。没有修改旧 Audit canonical/claim 或发布 profile；这些历史动作分离证据不替代后文的新在线关联管理门禁或尚未完成的完整组合验收。

`TestIAMCoreUsecasesBindCredentialsAndRecordClosedAuthorization` 已迁移到新关联用例和实际策略快照，不再借旧 RoleBinding 获得决定。直接 USER 管理 HTTP 门禁在受限 PG18 登录上证明授权可读、撤销后新请求拒绝、CAS 冲突无部分效果、精确重放只有一份成功事实、旧创建不能复活撤销关联、普通成员和租户管理员不能自授权限或平台策略。平台关联事实使用独立 installation chain，并通过封闭 Audit 契约验证；这些固定局部证据由前述累计 CI 继续运行，但仍不单独代表完整 UI 或签名安装验收。

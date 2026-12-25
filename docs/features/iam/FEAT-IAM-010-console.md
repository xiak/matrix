# FEAT-IAM-010：IAM 控制台

- 状态：实施中；当前已接受的签名产品源码为`a45f6abf8ec7d532dd56ff707d8989eb2dc6d441`，IAM87/Audit39/PaaS7、`contractRevision=37`。同源A/B完整离线生命周期2250.65秒、仅重启任务引擎后的99.26秒复验，以及精确SHA的十九项独立CI均通过，发布证据归FEAT-005。当前签名Release A还从真实页面完成AccessKey创建、一次性Secret确认、精确CIDR、签名允许、页面停用及停用后拒绝；Secret未进入截图、Git、marker或普通日志。其余页面只按本文件各固定版本的真实浏览器与数据库/Audit后验接受，签名、组件测试或静态导出不把未执行旅程自动标绿，因此整个FEAT仍为实施中。
- 依赖：各后端 FEAT 先通过对应真实路径；在现有控制面 UI owner 内增量替换。
- Owner：UX/UI 工程师统一负责 IAM 页面、客户端交互、样式与浏览器验收；IAM 工程师负责后端契约、服务端权限及真实进程支持。全局导航/视觉体系沿用控制台 FEAT-007，不平行实现另一套 UI。

## 需求

| ID | 可操作路径 |
| --- | --- |
| IAM-UI-01 | 平台开通账号/初始化主账号、列表/详情/暂停恢复，与租户页面明确区分 |
| IAM-UI-02 | 当前 Account/root/User/RoleSession 清晰；同名不同 realm 登录、强制改密/退出 |
| IAM-UI-03 | Users、Groups、Membership、附件和权限来源管理 |
| IAM-UI-04 | 系统/自定义策略、版本、JSON/可视化编辑、语法错误、边界 |
| IAM-UI-05 | Role/trust/AssumeRole、会话时长/原始身份/返回身份 |
| IAM-UI-06 | AccessKey 一次性展示、状态/删除/轮换、登录安全/TOTP/session 下线 |
| IAM-UI-07 | 正常成员看到允许的真实业务资源；拒绝和过期可恢复，不泄露其他账号 |
| IAM-UI-08 | 未交付 SSO/微信等显示明确未启用信息，不展示可成功提交的假表单 |
| IAM-UI-09 | 按当前身份与精确资源能力展示导航、页面和操作；产品发现、读取、写入及业务前置条件分离 |
| IAM-UI-10 | 无权限、功能不可用、临时读取故障、真正空目录与结果未知有不同的说明和恢复动作 |
| IAM-UI-11 | 个人安全入口不依赖全账号管理权限；仅有精确资源读取权时仍能通过已知目标进入 |
| IAM-UI-12 | 权限变化、切换身份和迟到响应不保留旧 Allow，不丢失既有原命令和完成回执 |

### 当前交付矩阵

当前首用结论以[首次改密修复与验证](#首次改密修复与验证)为准；
下表其他路径的固定版本证据仍限定于各自实际执行范围。

| ID | 当前结论 | 仍需闭合或明确延期的边界 |
| --- | --- | --- |
| IAM-UI-01 | LIVE平台Account目录、Root初始化、受保护详情及停复用/恢复控件已接入；本地真实进程已证明三类命令的跨来源UNKNOWN恢复，固定IAM86+r36签名APISIX已证明Account开通和停用的完整页面组合，并证明原Root凭据恢复的单写响应半断、第二来源只读恢复、强制改密及权威状态/Audit边界；后继独立真实浏览器已完成原Root凭据恢复的纯页面最终提交、UNKNOWN呈现、非秘密摘要导入、跨来源只读核查及权威详情回读 | 三类生命周期恢复只接受各自准确命令和安全后验；恢复启用的受控收尾不能冒充另一条UNKNOWN门禁，也不外推为其他Account写路径 |
| IAM-UI-02 | realm登录、强制改密、退出及Account/Root/User/Role身份已接入；固定IAM86+r36签名页面由真实`admin`登录并读取当前Root/Account、准确权限来源和有效Session，且明确Session不等于设备；策略最终创建时遇到已过期Session会回到登录且不产生部分效果；后继独立真实浏览器已从普通User首次登录完成纯页面强制改密，并验证仅保留调用Session、撤销另一受限Session、旧密码失效和新密码重新登录；日常主动改密的默认撤销及显式保留其他有效Session两种正常结果也已分别通过。当前冻结前端只在可信、可见的指针/有效键盘/历史导航交互上触发`current:touch`，一分钟合并且401准确结束当前Session；生产签名生命周期已证明同一服务端touch契约。固定`6efc6c8fe`的独立真实浏览器又证明页面静置跨过合并窗口不产生touch，连续可信指针交互只形成一次有效touch，且仅推进准确当前Session，未触碰对照Session或被其普通受保护读取误续租 | 其他敏感写入的过期Session及权威异常恢复仍需组合门禁；对照Session的自然空闲失效继续由服务端集成门禁拥有，不能从本轮有界浏览器观察外推 |
| IAM-UI-03 | Users、Groups、Membership、附件和权限来源均为LIVE；IAM87+r37已通过前端/嵌入构建与独立CI。User资料/停用以原意图只读恢复，Membership添加/移除只显式等值重放原命令，Group附件CREATE/REVOKE已有响应丢失与下一请求权限效果。固定9621页面进一步证明Group删除的1+1级联及准确可见回执，以及GROUP/USER附件撤销的一次提交、一次原回执读取、零再写、明确完成导航与唯一outbox/Audit；User、Policy及不在级联范围内的资源保持。后继分别通过Role普通策略关联及附件撤销UNKNOWN的原回执恢复；固定`76b166b2d`又在两套干净PG18.6上完成USER/CREATE和ROLE/CREATE的相同页面及权威后验，至此GROUP/USER/ROLE三类目标的CREATE/REVOKE响应丢失恢复矩阵全部有独立真实浏览器证据 | 附件恢复矩阵不再保留未跑组合；普通关联、各自CREATE/REVOKE只接受其准确页面与独立后验，不扩大为其他关系操作。批量User不在本轮需求 |
| IAM-UI-04 | 系统/自定义策略、版本、JSON/可视化编辑和边界客户端已接入；固定IAM86+r36签名页面读取八项系统Policy及`AuditReader`默认版本、摘要、冻结产品声明、结构化statement和原始JSON，从纯页面创建一个未关联身份的自定义策略并读取首个默认版本，另在零附件测试策略上从页面发布第二个不可变版本；缺少statement的文档在页面审阅阶段失败且未产生Policy/Version。后继候选UI已在同一r36后端从页面创建零附件Policy、改名并整策略退役，稳定ID/默认版本/摘要及不可变版本保持，活动目录移除且三条outbox/Audit事实和完整租户链均已核对；独立真实浏览器门禁进一步证明改名与整策略退役各自在响应半断后的双标签排他、关闭持锁标签和完全相同原命令恢复，并以188.14秒的准确页面旅程接受零引用CUSTOMER Policy的默认版本最终切换、UNKNOWN原命令重试和权威投影。固定`a15623010`又在同一测试owner中接受普通USER作为活动权限边界消费者时的默认版本切换：独立正向授权保持，同一Session下一业务请求由200变403，当前身份投影从v1更新到v2，原Allow证据不可变且只产生唯一变更事实。固定`5255a6ed1`保留409后的原草稿并在详情/目录权威修订一致前关闭再次提交；固定`6ae11ab43`再以直接USER附件Policy从纯页面发布非默认DENY v2、显式切换使同一Session下一请求200→403，并退休旧v1而保留不可变历史和三项唯一Audit事实；固定`a48255c2c`通过真实并发写者证明旧修订只发送一次并得到409且零生命周期事实，原草稿保持，在详情与目录达到同一新修订后才允许显式重审，新requestId发布一个非默认版本且默认不移动。固定`a508bfa7b`与`2678cc307`使5/5容量时发布入口原位禁用并解释非默认版本释放规则，任何成功版本变更都必须重新读取同一修订的`PolicyAccess`与目录；固定`9b04835bb`的Root页面旅程真实完成5/5→退休非默认版本至4/5→发布唯一DENY版本回到5/5，默认未切换、历史未复活且Audit链完整；固定`8d9947253`又使发布与退休版本在响应丢失后可跨同actor的新bearer恢复原意图，且只允许显式等值重放，同一命令恰有一个权威状态转移与唯一Audit事实；固定`1be335c0c`再以直接ROLE附件Policy证明默认版本切换后旧RoleSession下一受保护请求准确401、显式恢复原User、Sibling会话同步失效、切回旧版本不复活、同requestId等值重放不返回凭据且新requestId产生按新授权求值的独立RoleSession，Role/Trust/附件/边界/发行证据及原Allow决策保持不可变；固定`419981e9b`进一步以只经GROUP附件获得P的User证明P默认版本切换会让同一UserSession下一请求重新求值，同时围栏此前由该User签发的浏览器与兄弟RoleSession；恢复v1不复活旧角色凭据，相同签发requestId不返回凭据，新requestId才发出新RoleSession，Group关系、来源Session、Role侧权威和历史决定/Audit事实均保持 | 默认版本切换、直接USER附件消费者下的版本发布/退休、版本发布并发409恢复、Root五版本容量恢复及发布/退休响应丢失恢复不再列为未跑；直接ROLE与GROUP附件默认版本切换及旧RoleSession围栏不再列为未跑；User/Role权限边界其他组合、其他RoleSession失效组合、其余语法/语义错误及当前签名组合仍需各自完整浏览器门禁。`PolicyAccess.capabilities`只提示当前可尝试的动作，服务端仍在事务锁内重检附件闭包、actor ceiling、权限边界和目标状态；AuthorizationProfile不得伪装成租户策略 |
| IAM-UI-05 | Role/trust/AssumeRole、原始身份/当前身份和返回入口已接入；固定IAM86+r36签名页面按权威空目录显示零Role。当前后端与真实PG已证明Role附件变化使原RoleSession失效，显式新承担才按新授权求值，历史发行记录不被改写。固定382243922的独立真实页面完成CUSTOMER Role/准确USER Trust创建、PaaSViewer上限、正向策略关联、一次显式承担、应用允许/Audit拒绝、准确RoleSession撤销、BLOCKED及显式返回原User后业务403；固定b3bd039的新库ROLE/REVOKE另通过响应丢失后的原回执恢复。固定`d8d75b849`在同一真实旅程继续从页面完成资料与会话时长更新、Trust版本替换、停用/启用及最终删除；权威墓碑、级联附件数量、旧Sibling拒绝、不可变Trust历史及完整Audit链均通过。Issue #4仍按原精确消费者关闭 | 当前独立旅程不替代签名APISIX组合。跨Account、角色链、服务/外部身份trust明确Deferred |
| IAM-UI-06 | AccessKey、可信联系人、TOTP、恢复码和本人Session均为LIVE；IAM86+r36签名页面读取已验证通知地址、本人TOTP状态和有效Session，并对缺少读取权限显示真实拒绝。固定`a119ffdb`的独立真实浏览器已证明普通User首次绑定、换绑、主动移除、重新绑定、四次MFA登录及跨浏览器撤销其他Session；固定`49bbada39`又沿同一真实旅程完成用途限定的恢复码重新生成、一次性材料确认清除和独立权威登录后验。固定`3e9324389`进一步从Account策略启用强制MFA后，以零授权普通User完成受限首次通知地址验证、TOTP绑定、一次性恢复码确认、强制重新认证和正常MFA登录；固定`5ef1c4dec`再以普通User保存的恢复码完成丢失认证器后的自助恢复、新因子绑定、新恢复码交付及强制重新认证。固定`9bb412e10`继续从Account强制MFA且User已处于`RECOVERY_REQUIRED`的真实状态完成第二恢复码消费、丢失恢复流程取代、新因子绑定、恢复码交付和正常MFA重登。准确因子/恢复码代次、Session围栏和Audit证据由[本人安全与会话](#live-本人安全与会话浏览器闭环)拥有。后继最小权限普通User已完成Account安全设置的真实TOTP step-up、完整版本替换、旧Session围栏和重新登录后权威读取。AccessKey正常创建、一次性Secret、双Key轮换及三类原命令恢复已分别通过[本轮真实门禁](#本轮消费者与真实恢复证据)；固定`a45f6abf8`再以当前IAM87+r37签名APISIX完成页面创建、一次性Secret确认、精确来源CIDR、首次签名允许、页面停用、停用后拒绝及恢复后不复活 | 其他敏感用途step-up仍需各自浏览器门禁；当前签名组合不替代AccessKey网络限制修改、删除及响应丢失恢复各自已有的独立进程页面证据。受保护Root/平台身份丢失全部因子后的目的限定恢复与强制重新绑定、外部物理认证器及WebAuthn明确Deferred |
| IAM-UI-07 | 四个真实产品、协议、授权/撤权、错误矩阵和五类命令恢复已有分层证据；固定IAM86+r36签名页面又以`offline.alpha.primary`从真实RabbitMQ配额创建`iam-r36-terminate-test`并观察QUEUED→INSTALLING→RUNNING和AMQP端点，同一签名运行时已证明终止单写响应丢失、跨来源结果恢复、物理清理与配额归还；后继独立真实浏览器已完成PostgreSQL实例终止的纯页面审阅、最终提交、UNKNOWN呈现、跨来源只读恢复和权威终态回读 | 已接受的页面恢复仍只绑定相同Account/actor和原幂等键；不支持跨主体恢复，查无结果不得推断原写未发生，也不把接受请求或完成回执冒充资源访问授权 |
| IAM-UI-08 | 固定IAM86+r36签名入口再次证明角色SSO、用户SSO和跨账号协作直达路由只有明确“尚未接入后端”EmptyState且没有提交控件 | 企业微信/外部IdP、Passkey/WebAuthn、跨账号与角色链保持禁用和Deferred；新增Deferred入口仍须沿同一边界验收 |

## 详细设计

复用当前组件和客户端契约生成。页面可见性是上下文绑定的保守提示，服务端每个请求仍真实鉴权。删除全局 roles → allowActions 的本地权威判断，以 resource/profile/version 绑定的能力或实际请求响应驱动。

编辑保留输入但在版本冲突时明确刷新，不静默选另一个账号、角色或资源。敏感创建流程说明一次性材料，普通提示和错误不持久存储秘密。角色会话的 Account/有效身份/原始身份显示分开。

### 平台个人消息中心

**范围与职责。** 当前登录人可以从顶栏和消息中心查看自己的站内信，筛选未读，标记单条或本次快照内全部消息为已读。同一身份的多个会话共享收件箱。可以单独订阅资源告警和部署结果。强制通知来源为[用户组实际成员关系](FEAT-IAM-004-groups-and-delegation.md#部门成员的显式组授权)。入组和移组只说明成员关系发生变化，权限仍由资源接口实时判定。控制面无需购买或启动[消息通知 SaaS](../cloud-solutions/FEAT-014-design.md)。不转发审计正文、来源凭据、邀请令牌、用户邮箱、任意链接或 HTML。

**事件与规则。** 依照[事件边界](../../architecture/ADR-0008-event-boundaries.md#4-整体架构)和[事件交换设计](../events/FEAT-016-design.md)，控制面内使用 PostgreSQL 直达。成员关系发生变更时，由受信适配器根据实际记录确定租户和目标成员，按[领域规则](../../../app/service/iam/internal/authority/personal_notifications.go)选择通知类型，并在同一事务写入个人收件箱。组删除引起的成员移除遵循同一路径。未提交操作、只有策略变化而成员关系不变的操作、审计回放和升级时已有的历史成员不会触发本路径。

| 来源事实 | 契约版本 | 接收关系 | 通知类型 |
| --- | --- | --- | --- |
| `iam.group-membership.created` | 1 | 受影响成员 | `GROUP_JOINED` |
| `iam.group-membership.removed` | 1 | 受影响成员 | `GROUP_LEFT` |

组通知按租户、收件人、来源事实和成员关系 ID 去重。相同事实重试保持首次内容和已读时间，同键异义拒绝。各收件箱用独立的事务内序号定序，不依赖各主机的时钟。收件人与模板由服务端推导，组通知只返回消息 ID、类型、组 ID、投递时间和可选已读时间。当前提供组标识，不对撤权后的用户开放查询组名称的额外权限。

**可订阅来源。** [统一消息规则与订阅中心](#统一消息规则与订阅中心)定义跨域接入、个人配置和渠道授权。组事件只走原事务内路径，用户调整服务订阅不影响这项能力。

**身份与数据边界。** 使用 IAM 普通登录会话。服务端从会话得出 Account 和 Principal，不接受指定租户或用户。强制改密、失效、已撤销和不符合当前 MFA 条件的会话不能读取。等待请求在返回时重新鉴权，不延长空闲会话。PostgreSQL 为收件箱和消息强制执行行级安全，接口和投递进程没有表读写权，运行身份不能直接调用内部个人收件箱写入函数。访问其他收件人的对象与对象不存在同样返回 404。响应禁止缓存。前端退出、切换身份时取消等待并清理旧视图，服务不可用时不展示虚构的未读数量。

**接口与并发语义。** [OpenAPI](../../../api/iam/v1/openapi.json) 使用同源网关前缀 `/api/iam` 和当前会话 Bearer。收件箱操作均以 `/v1/auth/notifications` 为基础路径。

| 方法和后缀 | 约束与结果 |
| --- | --- |
| GET 基础路径 | 按投递位置倒序，`pageSize` 可选 10、20、50，默认 20。上一页的 `nextAfter` 作为 `after`，可叠加筛选。打开列表不改变已读状态。 |
| GET `/unread-count` | 返回全部未读数和最新投递边界 `through`，空箱边界为 `empty`。 |
| POST `/{notificationId}:read` | 请求体为 `{}`，只确认本人的一条消息。重试保留第一次阅读时间。 |
| POST `:readAll` | 传回全局 `through` 和当前筛选。只确认边界内符合筛选的消息，覆盖该筛选的所有页。无筛选才确认整个邮箱。重试不覆盖后续到达的消息。 |
| POST `:watch` | 发送当前 `through` 和 `unreadCount`。状态变化立即结束等待，否则约 12 秒返回摘要。客户端断开后用最近一次观察重新订阅。 |

`category` 支持 `ACCOUNT_ACCESS`、`RESOURCE_ALERT`、`DEPLOYMENT_RESULT`。`type` 为该分类下的单个模板代码。`status` 可选 `READ` 或 `UNREAD`，与已有的查询参数 `unread` 互斥。省略条件表示不限。关键词 `q` 为 1 至 128 个可打印字符，去除首尾空白后按标识做大小写不敏感的字面子串匹配。控制台可把本地化标题命中的模板作为 `titleTypes` 传入，GET 用逗号分隔，确认命令使用数组。标题和标识满足任一即匹配关键词，不能越过分类、类型、状态和收件人边界。空值、重复字段、非法组合均被拒绝。

列表的 `through`、`unreadCount` 和七种模板的 `unreadByType` 始终覆盖本人的整个收件箱。`totalCount` 和 `filteredUnreadCount` 覆盖当前筛选的所有页。列表和批量已读共用筛选规则。已读筛选的确认命令不改动任何记录。

[等待适配器](../../../app/service/iam/internal/data/postgres/inbox_watch.go)在有等待者时每 400 毫秒批量核对一次收件箱变化，不为每个浏览器保留数据库连接或事务。每个 IAM 实例最多 512 个等待请求，同一租户下每个收件人最多 8 个，超出返回 429 和重试间隔。批量核对只返回变化标记。消息正文和已读状态始终以重新鉴权后的读取为准。该设计依赖共用同一 PostgreSQL 权威库，尚未覆盖跨地域复制。

**升级与验收。** [增量迁移](../../../app/service/iam/internal/data/postgres/migrations/000026_personal_notifications/up.sql)与[权限校验](../../../app/service/iam/internal/data/postgres/migrations/000026_personal_notifications/verify.sql)进入现有 IAM 原子升级。先执行迁移与校验，再更新 IAM 和 UI。新状态独立保存，切回旧界面时不删除收件箱。188 独立 PostgreSQL 18 副本连续两次升级，含 18 个账户和 24 条既有成员关系，14 张原表的有序内容指纹一致，新增历史通知为零。[真实回归](../../../app/service/iam/internal/integration/enterprise_postgres_test.go)覆盖跨页未读数、会话注销、未登记来源、版本和受众不匹配、重复与冲突投递、跨租户拒绝及再次迁移。

| 隔离试验 | 观察结果 |
| --- | --- |
| 五个 Chromium 上下文，组织管理员、同成员的两个会话、同租户另一成员和异租户成员 | 绑定 `system.group-reader` 后两次入组与移组。受保护组查询在 403 和 200 间按预期变化。管理员及两个非收件人对单读、全读和翻页的九次越权请求均为 404。 |
| 桌面与 390 像素窗口，无手动刷新或切换焦点 | 最终轮四次成员变更从收到写入成功响应到两个窗口都显示变化分别为 192、202、444、374 毫秒。单条和全部已读在另一端分别为 439、139 毫秒。重载后历史及已读状态保留。 |
| 两个 IAM 进程，共用隔离数据库 | 一次中断后重订阅在 62 毫秒取得新摘要。持续等待 19 次，从写入成功响应到另一实例的等待响应中位数 99 毫秒，最大 409 毫秒。四个并发全读保留快照之后四条通知。第九个等待返回 429，等待期间注销返回 401。 |

上述时间来自开发副本，包含本地代理和 SSH 路径，测量起点为客户端收到写入确认。样本仅验证功能和时效，不承诺生产延迟或吞吐。

#### 统一消息规则与订阅中心

**职责。** 业务域认定已发生的状态变化并保存可重试的来源事实。安装方决定哪个服务能为哪个租户、资源和主题发布，指定一个已有 IAM 用户组作为这项资源的通知受众。平台规则把事实映射到固定等级和展示模板。当前登录人只能进一步缩小范围，不能通过订阅取得资源访问权限或为他人配置投递。组成员关系通知和 IAM 强制安全邮件独立，个人退订不影响它们。规则随代码评审发布，首批不开放自定义脚本、任意正文、链接或收件地址。

| 主题 | 业务事实 | data.result | 站内信类型 | 等级 |
| --- | --- | --- | --- | --- |
| RESOURCE_ALERT | resource.warning | FAILED | RESOURCE_WARNING | WARNING |
| RESOURCE_ALERT | resource.critical | FAILED | RESOURCE_CRITICAL | CRITICAL |
| RESOURCE_ALERT | resource.recovered | SUCCEEDED | RESOURCE_RECOVERED | INFO |
| DEPLOYMENT_RESULT | deployment.succeeded | SUCCEEDED | DEPLOYMENT_SUCCEEDED | INFO |
| DEPLOYMENT_RESULT | deployment.failed | FAILED | DEPLOYMENT_FAILED | CRITICAL |

**服务接入。** 复用 [FEAT-016 的事件交换边界](../events/FEAT-016-design.md)和 [CloudEvents 1.0 信封](../../../api/audit/v1/types.go)。跨域只选择受信服务直达这一条路径。无需购买事件总线或消息通知产品。新增业务服务可复用[构造函数](../../../api/iam/v1/notification_subscriptions.go) `NewNotificationEvent`。服务端应把稳定的原生事件 ID 和首次发生时间随本域事务持久化，超时或临时不可用时重发原始信封。新增事实种类需同时更新来源契约、[规则表](../../../app/service/iam/internal/authority/personal_notifications.go)、公开 API、界面翻译及正反向用例。告警仅由监测服务认定，部署以发布服务确认的终态为准。原始探针、审计回放和用户操作请求都不能直接发消息。

1. [运维边界](../../../app/service/iam/migration/migration.go)通过 `matrix-iam-migrate configure-notification-route` 处理受保护的 `MATRIX_MIGRATION_NOTIFICATION_ROUTE_FILE`。沿用当前安装的迁移身份、安装 ID 和平台凭据。严格 JSON 的 `apiVersion` 为 `iam.matrix.xiak.com/v1`，`kind` 为 `NotificationRoute`。其余必填字段为 `installationId`、`accountId`、`serviceId`、`certificateDigest`、`resourceId`、`displayName`、`groupId`、`topic`、`requestId`、`operation`。证书指纹为客户端叶证书 DER 的 `sha256:` 加小写十六进制。登记用 `ENROLL`，撤销用 `WITHDRAW` 并提供原绑定和新请求键。每个资源主题只有一个有效发布者。证书与租户内的服务身份绑定，不能以同一身份覆盖已有绑定。更换证书需先撤销原路由，再以新服务标识登记。登记回执永久区分旧意图和新授权，重放已经撤销的登记不会复活路由。
2. IAM 默认不开启外部事件监听。同时配置 `MATRIX_IAM_NOTIFICATION_EVENTS_ADDRESS`、`MATRIX_IAM_NOTIFICATION_EVENTS_CA_FILE`、`MATRIX_IAM_NOTIFICATION_EVENTS_CERT_FILE` 和 `MATRIX_IAM_NOTIFICATION_EVENTS_KEY_FILE` 后，在专用内网入口使用 TLS 1.3 双向认证。私钥仅属主可读写。该入口不经过控制台代理，拒绝浏览器来源、Cookie、Bearer 和代传身份。证书链、叶证书指纹、租户、发布者、主题与资源必须同时相符。
3. `POST /internal/v1/notification-events` 使用 `application/cloudevents+json`，上限 4096 字节。来源为 `urn:matrix:notification:<accountId>/<serviceId>`，主题对象为 `resources/<resourceId>`，类型为 `com.xiak.matrix.<业务事实>.v1`，模式为 `urn:matrix:schema:<业务事实>:1.0.0`，`datacontenttype` 为 `application/json`。数据只含表中的结果码。发生时间使用 UTC 微秒精度，生产者需对时。首次接收限定在有效登记之后、服务端当前时间之前的 24 小时内。迟到的事实不补投给后来加入的成员或修改后的订阅。
4. 原生来源与事件 ID 唯一。匹配人数为零也写入回执。相同事件返回 204，同键不同内容返回 409，越权返回 403，格式错误及规则不匹配分别返回 400 和 422。提交回执、站内信和邮件发件箱在同一事务完成，响应不泄露命中人数。204 仅表示服务端持久接纳。未收到确定响应时按相同事件 ID 重试，禁止用新 ID 重放历史。

**个人设置。** 复用当前登录会话、同源 `/api/iam` 和现有收件箱等待协议。GET `/v1/auth/notification-subscriptions` 返回本人当前获准资源、是否可用邮件和两项独立订阅。新安装默认版本 0、关闭、空渠道。POST `/v1/auth/notification-subscriptions/{topic}` 以 `resourceVersion` 条件更新一项，返回完整快照。相同请求键与意图幂等，返回当前状态。同键异义和过期版本返回 409。请求不能携带用户、租户、邮件地址或发件正文。

- `ALL` 随当前和未来的授权变化，`resourceIds` 为空。启用 `SELECTED` 需 1 至 50 个不同的已授权资源。失权后从列表和选中项隐去，绝不回落到全部资源。退订可以清空资源和渠道。保存、接收和发信前分别检查当前资格。
- `minimumLevel` 包含本级及以上等级。启用至少一种渠道，可选 `INBOX` 和 `EMAIL`。服务端只向已验证的本人邮箱发送。站内信仅含消息 ID、类型、资源 ID、等级、时间和可选已读时间。已投递记录在退订后仍保留。
- 邮件须由安装方在 IAM 邮件工作进程显式启用 `MATRIX_IAM_SUBSCRIPTION_EMAIL=enabled`。复用现有安装绑定和 TLS SMTP 适配器，独立领取队列和发送容量。可用信号是已验证联系方式与 90 秒内的工作进程租约，不保证下游邮箱在线。队列保存订阅版本、成员关系和联系方式版本，不保存地址。对应关系已变化、路由已撤销或超过一天的待发邮件取消。仅确认尚未提交的暂时不可用允许有限重试，最多尝试 5 次。已提交给 SMTP 的邮件无法撤回，结果不确定时记录 UNKNOWN 并停止自动重发。

**部署和回归。** [增量迁移](../../../app/service/iam/internal/data/postgres/migrations/000027_notification_subscriptions/up.sql)及[权限校验](../../../app/service/iam/internal/data/postgres/migrations/000027_notification_subscriptions/verify.sql)随 IAM 原子升级。先迁移及验证，再升级 IAM、邮件工作进程和控制台，最后启用专用监听并按资源登记。对既有数据不回填消息、不默认订阅。暂停新投递可撤销对应路由，保留已读状态、设置和回执。接入端和邮件端分开启用，邮件不可用不阻断站内消息。

| 188 隔离副本验证 | 结果 |
| --- | --- |
| 同租户成员、同一成员两端、另一个订阅了同名资源的租户 | 互相读取消息返回 404，无权限的成员看不到目录。同一身份两个会话同时更新同版本得到一次 200 和一次 409。 |
| [应用托管的部署和资源变化](../FEAT-004-compose-application-execution.md#deployment-notifications) | 订单服务部署成功、暂停、恢复、停止、重启，库存服务因缺少密钥版本而部署失败。双端站内由 53 条、26 条未读变为 59 条、32 条未读。告警 4 条、部署结果 2 条。同租户无权用户保持零条。 |
| 专用双向 TLS 入口 | 未登记证书、错误发布者、错误租户、错误主题和越权资源均拒绝。同一成功发布事件 12 路同时提交，均返回 204，只有 1 份回执和 1 条站内信。指定收件人、任意正文、回放字段、未知版本与同键异义均无新增投递。撤销路由后重放旧登记无效，重新登记后恢复。 |
| 两个独立 Chromium 会话持续在前台，无手动聚焦或刷新 | 从 188 PaaS 发件箱的 `occurred_at` 到两端列表均出现同一消息，按事件顺序为 199、252、647、312、322、431 毫秒，中位 317 毫秒。四个上下文共 19 次有效等待响应，无页面异常。时间来自服务器和浏览器墙钟，含本地代理与 SSH 路径，存在时钟误差，不含检测和部署启动时间。 |
| 专用 Postfix 3.10.13 | STARTTLS、SASL 及邮箱验证实际通过。UI 成员 6 封邮件和 6 条站内信逐项一致。三个独立邮箱共收到 24 封业务邮件，24 个不同的 Message-ID，队列清空。断开 Postfix 时，两封邮件首次未提交，恢复后均在第二次尝试接收。独立进程回归重放同一部署事件，只产生一封邮件和一条站内信。 |
| 退订与权限 | 邮件进程暂停时产生一条部署失败消息。浏览器退订两个主题后恢复进程，待发邮件取消，发送尝试为零。重新产生 6 个事实，收件箱总数保持 3，邮箱未新增。异租户的消息 ID、游标和确认边界均返回 404。使用 A 租户的合法客户端证书向 B 租户发布事件被拒，未写入收件箱或邮件。 |
| 分类与已读 | 真实入组、移组生成 53 条历史，10、20、50 条分页及标题搜索通过。从第二页按条件确认 26 条移组消息，其他 27 条入组消息保留未读。另一端在 232 毫秒内同步。 |
| PostgreSQL 18 | 已有规则的体验副本和独立验收副本连续两次迁移并验证，分别比对 24 张身份、权限、收件箱及订阅相关表，数据指纹均一致。原体验副本保留 77 条消息。 |

验收使用隔离的应用托管、IAM、审计服务和 Postfix。本地测试域以外禁止中继，未向外部收件人发信，原安装未变更。以上观测用于功能验收，未覆盖公网邮箱到达率、吞吐或生产延迟承诺。

### 企业开通与组织架构

同一套控制台按当前身份和服务端能力组织导航。拥有账号集合读取权限的平台管理员进入平台门户，分别从企业目录与租户目录处理企业和账号生命周期。开通还须具备账号集合创建能力。租户主账号管理本租户，普通 IAM 用户只见已授权的入口。只有当前身份响应明确指定的企业管理员可以进入组织架构。角色会话和主账号都不继承这个入口。

平台开通企业时一并设置租户上限、首租户主账号与企业管理员。增开租户和调整限额从企业详情发起。提交后核对回执中的企业和租户归属，成功页只提供登录名和后续入口。初始密码不进入导航、回执展示或持久缓存。结果不确定时展示请求 ID，阻止重复提交，引导重新读取。企业与租户边界由 [IAM-003](FEAT-IAM-003-account-identities.md) 定义。

组织架构默认打开组织图。组织图、部门目录和成员表共用当前选中范围。部门搜索按名称或 ID 匹配并展开祖先路径，清空后恢复原折叠状态。成员表支持仅看直属成员或包含下级部门，按姓名、登录名、部门和有权读取的用户组筛选。选中部门或成员后，在右侧属性栏编辑，窄屏使用抽屉。切换节点或视图时保留当前工作区的未提交修改。

组织变更、撤销和重做均使用当前版本提交，回执须与变更对象和预期结果相符。调岗不改变权限。企业管理员创建 IAM 用户时按当前租户的授权选择权限边界。组成员调整须单独核对目标成员、用户组和关联策略，不纳入组织变更的撤销记录。组成员、策略与委派规则由 [IAM-004](FEAT-IAM-004-groups-and-delegation.md) 定义。

### 浏览器登录持久化

IAM-UI-02 的最小企业目标是刷新、同一浏览器新标签及浏览器重启后可以恢复仍有效的
登录，同时保留强制改密、空闲/绝对期限、撤销、账号状态和角色权限边界。
本片复用 PostgreSQL 的 Session/RoleSession 权威，不增加 Redis 或另一套会话数据库。
浏览器恢复只读取原会话；页面装载和恢复请求都不能续租、重新签发或重放业务命令。

生产浏览器使用同源 HttpOnly Cookie；HTTPS 同时要求 Secure、`__Host-`、Path `/`、
无 Domain 和 SameSite=Lax。有效期取现有 Session 的绝对期限，空闲失效仍由服务端
判定。JavaScript 只持有 `mxb1.s/r` 非秘密引用，每次请求同时匹配该页面引用和 Cookie；
其他标签的新登录不能把旧页面的操作变成新主体的操作。明确的浏览器传输头、精确
安装 Origin 和 Fetch Metadata 限制写入来源；普通 Cookie 不能单独授权业务请求。
已发布的 CLI/服务 Bearer 契约继续有效，浏览器登录和承担角色的响应不返回可复用 bearer。
当前传输与恢复接口由 [IAM OpenAPI](../../../api/iam/v1/openapi.json) 拥有。

启动时先验证登录，401 返回登录页，临时故障显示“重新连接”，不伪装成密码错误。
成功退出通过同源标签消息同步，陈旧会话的退出/失败响应不能抹掉新会话；消息不可用
时，服务端下一次鉴权仍拒绝已撤销会话。角色标签仅保存非秘密引用和退出命令标识，
刷新后读取原角色的当前权威；失效或结果不明时阻断业务，必须显式验证并返回来源用户。
正在进行的 MFA 验证仍有自己的期限，刷新不等于已经完成 MFA。

2026-11-04 本分支候选已在原生 Docker 本地环境通过真实密码登录、刷新保持同一
Session、新标签恢复、HttpOnly/无前端持久 bearer、跨标签退出和退出后的 401。
同一真实环境的已有子账号另通过密码与 TOTP 登录、承担巡检角色、刷新后保持角色，
以及服务端撤销该角色后刷新进入阻断态、显式重新验证并返回来源用户；测试会话已退出。
恢复接口按当前账号的 Root 关系保留完整子账号登录标识，避免刷新后把成员误标为主账号。
独立 PostgreSQL 18 的 `TestIAMOwnSessionPostgres` 全根复验通过 77.485 秒；新增浏览器
子例通过两个独立 IAM 实例验证受限登录恢复、首次改密仅保留调用会话、恢复不推进
活动水位、旧页面与替换 Cookie 不匹配时拒绝、另一会话撤销和退出后不可恢复。
原有自然绝对到期、凭据代次与恢复并发子例同时通过。组件/传输测试另覆盖角色恢复
失败阻断、来源身份变化和迟到结果。该证据不替代本分支完整 CI、用户 UI 验收或
新签名 Release 的 HTTPS 生命周期门禁；线上 DEMO 尚未部署本片。

### 权限感知控制台架构

本增量的最小目标是：当前普通成员、只读管理员及精确资源操作者看到可用而准确的控制台；没有权限不会被表现为系统故障，未知状态不会被表现为拒绝或空目录。沿既有 IAM 权威、客户端 provider/scene/renderer 与 `@ui/xiak` 交付，不新增菜单权限、前端 PDP、通用 permission endpoint、审批系统或第二套控制台。

### 用户手册的团队授权与凭据复核

2026-10-30，在本机已安装 `.3` 私有签名候选，经 APISIX 的真实页面创建
“数据库只读组”、加入 `reader` 并关联 `PaaSViewer`。撤销同一用户的重复直接
PaaSViewer 后，仍可读取 PostgreSQL 与 MySQL；移出组后准确 MySQL 详情返回
403，重新加入并重新读取返回 200。截图只记录非秘密成员与策略数量。

同一页面创建“数据库巡检角色”、准确 USER Trust、15 分钟时长，显式设置只含
`managedservice.service-installation.read` 的权限边界与正向策略，并给来源成员
关联仅针对该 Role 的 `iam.role.assume`。承担请求及角色身份读取均为 200。
后续真实实例详情读取 200，但附带服务授权卡片误用 Role bearer 调用只接受 User
Session 的 IAM 模板接口，401 导致有效 Role 被错误围栏。来源 User 重新验证仍为
200。控制台 provider 现按身份模式隔离这个不适用的管理读取，卡片说明需要用户
身份，保留产品读取与真实 401 围栏；回归证明不会探测来源 User 或悄悄切换身份。
修复固定于 `cb08643262d93fd312e6f4abebcbc956c074bd05`，完整前端检查通过
83 文件 / 2,137 项测试、9 项 Node 测试、类型、lint、架构与样式检查，322 个
生产导出文件逐字节一致，Go UI 嵌入服务测试通过。由该干净提交构建并实际升级
安装的 `matrix-v0.3.0-handbook.4-cb08643262d9` 经 APISIX 复验：承担角色 200，
实例目录及准确 MySQL 详情各 200，规格、区域、配额的无权限读取各 403；没有发送
用户专用模板请求，Role 保持有效，退出角色及来源 User 身份读取各 200。
生产嵌入 build ID 为 `matrix-cd0b1a53c472a13dd938`。安装证据归 FEAT-005。

同一本机安装还完成以下页面与独立请求后验，截图归
[团队与账号手册](../../user-guide/access-management.md)：

| 旅程 | 实际结果 |
| --- | --- |
| 密钥创建与轮换 | 成员显式取得测试专用维护策略与 `AuditReader`；页面创建两把 key 各 201。独立客户端按当前签名规范经 APISIX 查询当前租户审计，两把各返回 200 / `AuditRecordPage`。旧 key 停用 200 后新签名 403，删除 200 后新签名 401；新 key 在各阶段仍返回 200。截图仅为创建前表单与一停一启列表 |
| 通知地址与首次绑定 | 成员的新通知地址经本地 TLS SMTP 实收 8 位码并确认 200；页面开始 TOTP、提交真实动态码、保存十条一次性恢复码，绑定确认 200。旧会话终止，新密码挑战加新动态码返回 `AUTHENTICATED`，没有绕过登录 |
| 会话自管理 | 两次密码加 TOTP 登录建立不同 Session；一页撤销另一条 200，另一页下一次 `current:touch` 返回 401 并回到登录；当前页面继续可用，同一独立 key 的审计读取仍为 200 |
| 丢失认证器恢复 | 登录页的“无法使用当前身份验证器”消费一条保存码，取得受限重绑页面 200；确认新动态码 200 / `COMPLETED`，安全保存新十码并重新登录。旧因子为 `REVOKED`，新因子为 `ACTIVE`，原会话下一请求 401；新的密码挑战加新动态码最终返回 `AUTHENTICATED`，本人安全显示已绑定 |

连续安全演练期间，恢复后的一个普通登录挑战两次返回 401，随后自然等待并从密码
重新开始的新挑战成功；只读后验显示原挑战未消费、新挑战已消费。本轮没有直接改写
数据库、时钟、验证预算或因子状态来取得成功，不把重新登录成功当作原拒绝的根因证明。
动态码由独立本地计算器按真实发行材料生成，不冒充手机扫码兼容性验收。
邮件只证明本地测试收件服务，不外推公网投递。

两把测试 key 已从页面停用并删除，临时密钥维护与审计策略附件已撤销；保留组只读
授权、角色示例及成员的新认证器。清理后再次通过密码与新动态码登录 200，密钥管理
页显示无管理权限，组授权下准确 MySQL 实例读取仍为 200。所有 Secret、种子、动态码、二维码、恢复码仅在
受保护本机测试材料或页面内存中处理，没有进入截图、Git 或文档。此处接受列明的
手册旅程，不扩张为全部 IAM 组合、普通换绑/主动解绑、手机认证器或完整公共 Release。

### 首次改密修复与验证

2026-10-29，从干净提交 `bafc3491f441281b24b2e0059d9e3bc5815dd0f5`
构建的私有签名候选 `matrix-v0.3.0-handbook.2-bafc3491f441`，在本机 Docker
实际安装后，经 APISIX 的生产控制台完成以下页面验证：

- 初始平台管理员 `admin` 登录、填写三个密码框、提交改密后直接进入控制台；
  旧初始密码登录被拒绝，新密码重新登录成功。
- 从页面开通 `handbook-team`，其 Root `handbook.owner` 首次输入不触发普通
  `current:touch`，改密请求返回 200 并直接进入控制台；同一用户另一条受限会话
  随后的改密请求返回 401，新密码可以建立新会话。
- 页面创建普通 User `reader`，首次改密后进入控制台；关联 `PaaSViewer` 后
  可读取真实托管实例，激活配额被明确拒绝。管理员从页面重置其密码后，旧会话
  在重新检查权限时失效；临时密码登录、再次强制改密和返回原账号均成功。
- Root 的安全通知地址经本地 TLS SMTP 收到真实验证码，页面验证成功。
  这只证明本地测试收件服务，不代表公网邮件可达，也没有在本轮绑定 TOTP。

修复前的固定主线 `e1145c2c25f5a22ae8002ca8e1ffb8f1ed9d1264` 在首次输入时
触发普通会话续租，受限会话被服务端拒绝后退回登录页，未发出改密请求。
当前 `SessionProvider` 仅在 `authenticated` 阶段注册续租；受限改密与提交中
不调用普通接口，服务端认证限制保持不变。新增回归在旧实现先失败，修复后相关
52 项测试通过；完整前端检查通过 83 文件 / 2,136 项测试，以及生产导出等价检查。

本次接受的是上述签名安装中的正常首次使用、会话撤销及重置后改密路径；
其他敏感操作、恢复因子和独立 CI 仍按各自门禁接受。用户步骤归
[首次使用](../../user-guide/getting-started.md)与[成员管理](../../user-guide/access-management.md)。
### 前台交互续租边界

当前冻结客户端只把可见页面中的可信`pointerdown`、非修饰键且可识别的`keydown`和`popstate`视为明确前台活动。`focus`、`visibilitychange`、定时器、数据轮询、页面装载、程序合成事件和隔离MOCK都不得证明人在场。客户端对同一当前Session只允许一个在途touch，并以60秒尝试间隔合并事件；浏览器请求携带当前非秘密会话引用，并由 HttpOnly Cookie 绑定原凭据，不接受Account、User或Session selector，不渲染或持久化活动时间。服务端返回仍须精确匹配当前Session、Account、User、绝对期限及5至60分钟的分钟级空闲窗口；401只结束原认证所有者，其他失败不延长客户端权威期限、不登出替换身份，也不把失败显示成成功。

实现固定于`8fbf2fcc049244cb719ae902f26127c69b87fdf6`，确定性导出固定于`3ec28ae6a7ed225423c8e89ef56827127adf76e2`，当前发布消费者源码为`a45f6abf8ec7d532dd56ff707d8989eb2dc6d441`。组件测试覆盖可信事件、隐藏/合成/修饰键拒绝、节流、在途合并、owner替换和401；HTTP适配测试覆盖`no-store`及所有身份/时间字段的严格响应校验。Verification [40143754826](https://github.com/xiak/matrix/actions/runs/40143754826)的准确head SHA、整轮及十九项job均为`completed/success`，同源签名生命周期另接受构建和服务端契约。

同日，固定`6efc6c8febc8221e5cf2b9ecf737c8192643c26b`在既有`authorityprocess` owner 增加显式opt-in的`TestIAMSessionActivityConsoleBrowser`，不改变生产API、SQL、发布Profile或冻结UI。全新PostgreSQL 18.6使用精确镜像`postgres@sha256:fc973eb97c9fd04bfa1840e0f510719a584ccb3be8debfe6a4144637a9dfe8cf`、1 CPU、768 MiB及PIDs 192运行真实IAM/Audit/PaaS和同源控制台。浏览器真实登录普通User后，页面静置至Session签发时间后61秒，代理观测到零次`current:touch`；随后三次连续可信指针交互恰好产生一次HTTP 200及一个通过严格校验的非秘密`SessionActivity`。数据库证明只有该浏览器Session的`last_activity_at`推进且与响应相同；另一条未触碰Session的水位不变，其普通`/auth/me`读取也未续租。测试/包分别为131.21/133.641秒。探针不保存bearer或请求正文，只保留有界状态码和经校验的非秘密响应；自然空闲失效仍由既有服务端集成门禁拥有，本轮不以等待完整5至60分钟冒充该证据。默认CI不执行需要真人输入的opt-in旅程，但会编译该测试并运行其邻近路由/监听回归；固定源码的[Verification 40097217325](https://github.com/xiak/matrix/actions/runs/40097217325)已按精确SHA核实十九项作业全部`completed/success`。该CI接受代码、编译及自动化回归，真实指针交互结论仍只由前述独立opt-in浏览器实跑拥有。

控制台按模块展示能力，所有操作都以当前主体和具体资源的精确权限判断为准，并明确区分禁用、只读和不可见状态；这些交互原则不能替代本产品的运行证据，也不能扩张 IAM 契约。

[Google Cloud 权限申请](https://docs.cloud.google.com/iam/docs/request-missing-permissions)在拒绝信息中提供申请入口：已配置联系人及通知时可发送请求，否则复制请求交给已有受理渠道；[Microsoft Entra](https://learn.microsoft.com/en-us/entra/id-governance/entitlement-management-request-access)则以管理员预先发布的访问包和相应申请规则承接请求。它们证明“拒绝后给出可执行的求助路径”，不代表任意403都能申请或自动获权。本片不新增审批系统；未接入真实受理渠道时明确联系管理员并提供安全诊断。

```text
当前有效 Session / repository owner
    └─ IAM 当前权威快照 + 单一 PDP
         ├─ CurrentIdentity.capabilities：固定且有界的入口/账号动作
         └─ 已授权具体资源读取：该资源当前 ActionCapability
                  ↓ 严格解析、准确 Account/actor/resource、丢弃迟到响应
控制台 provider → scene → 现有导航/页面/组件
                  ↓ 用户显式发起真实请求
产品/IAM 用例重新鉴权 + 状态校验 + 原子事务/既有审计
```

三个轴必须分开：

| 轴 | 真值与消费者 | 禁止推断 |
| --- | --- | --- |
| 功能及产品可用性 | 客户端是否有已接入适配器；真正的服务开通/委派状态由现有产品接口提供 | `supportsLive*` 不是当前用户权限，也不证明后端健康；404/未知路由不等于产品未开通 |
| 当前操作能力 | IAM 对准确 action/resource 的 `available` 与封闭 `restrictionReason`；服务端仍是最终权威 | 读允许不推出写允许，SELF 不推出 AccessKey 权限，角色名不推出菜单；能力不是可缓存的操作许可 |
| 当前读取结果 | loading、ready、成功且为空、forbidden、unsupported、unavailable；凭据失效仍归现有身份 owner | 权限查询失败不是 DENY，目录失败不是零行，旧成功结果不是当前授权；UNKNOWN 写入不是可重新提交的读取错误 |

导航保留产品发现与本人入口。账号级管理菜单只消费准确入口能力；已知精确目标的详情读取不得依赖目录可见性，目录拒绝也不能证明该类型所有实例都不可读。AccessKey 的本人入口查询准确当前 USER；其他 USER 从已授权目录或已知目标进入，不能要求全局 User.list、扫描所有用户来推断权限，或把本人拒绝放大为对所有用户的拒绝。已知User的“查看密钥”只是读取入口：选择后调用实际目标的Key目录，分别处理loading、403和成功；User.read不证明Key.list。创建能力继续由成功的 `AccessKeyList.capabilities` 唯一提供，每把Key的操作由其 `AccessKeyAccess` 提供；不在 `UserAccess` 复制Key能力。安全报告的生成是 ACCOUNT 动作，读取/下载是准确 SECURITY_REPORT 动作；分析器的创建/列表是 ACCOUNT 动作，读取/更新是准确 ACCESS_ANALYZER 动作，不能伪造一个 account-global read 能力。服务角色模板目录和当前账号关系目录分别授权，任何一块可用时保留该块，不以 AND 依赖整页关闭。

CurrentIdentity 的固定入口集合沿既有十项增加九项，最终共十九项：当前 USER 的 `iam.access-key.list`；当前 ACCOUNT 的 `iam.access-analyzer.list/create`、`iam.security-report.create`、`iam.service-role-template.list`、`iam.service-linked-role.list`、`iam.security-settings.read/update`、`iam.policy.create`（斜线表示两个既有独立动作）。wire 名称与现有 action catalog 完全一致，不能为 UI 添加业务权限。服务端与客户端同时严格校验完整集合、重复项、目标归属和拒绝原因；缺失字段或非法响应使投影不可用，不填充 false 或 Allow。新集合只进行有界纯 PDP 求值，复用一次已认证权威快照，不逐菜单调用接口、不读取业务资源、不生成新的授权决定或成功审计事实。

具体资源上的写操作由现有资源读取 owner 提供独立准确能力；缺少能力时不得从 read 成功、系统策略名、资源状态或“创建过该对象”猜测。Analyzer、Finding、SecurityReport 的精确能力投影与持久业务对象、不可变报告正文/digest 和原完成回执分离；不将短暂 UI 权限写入历史快照、数据库或 Audit canonical。没有真实目标 ID 时不构造任意或通配目标来试探。

P2 的只读响应边界沿现有 GET 详情扩展：`AccessAnalyzerDetail` 包含 analyzer 与固定的 update、set-disposition、access-finding.list 能力；`AccessFindingDetail` 包含 finding 与 archive/unarchive 能力；`AccountSecurityReportDetail` 包含 report 与 download 能力。每项使用内层真实对象 ID，仍先执行该详情原有 read 授权。列表、持久对象、所有变更响应和原完成回执保持原业务事实；只在选中对象后读取对应详情，不逐行请求能力。详情成功不授予其关联目标的修复权限，归档也不等于处置底层资源。业务状态、资源版本及发布内容检查继续独立执行，能力只是不绕过这些条件的当前权限提示。

策略页面同样不能从已接入客户端方法推断发布或编辑权。当前 ACCOUNT 的 `iam.policy.create` 保留现有受限发布的主体前置条件；已授权 POLICY 的 GET 返回 `PolicyAccess {apiVersion,kind,detail,capabilities}`，提供更新、删除、版本列表/读取/创建/删除及默认版本切换的七项准确能力。版本操作的授权目标仍是 POLICY，不发明 POLICY_VERSION 权限。系统策略、非本账号对象、不可变版本和委派发布约束继续适用；普通委派主体须有当前有效权限上限且无活动安装级附件，不能编辑自己的上限策略。正向授权仍独立必需；实际发布内容、目标被引用状态及并发修订由原写事务重新检查，当前能力不保证这些业务条件全部满足。不扩张现有业务授权，不将动态能力写入 PolicyDetail 原完成事实或版本正文。User/Group/Role/AccessKey 已有的具体能力继续复用。客户端只接受最终十九项和四类完整详情，不保留十项或十八项兼容路径；后端候选不能单独作为可发布控制台。

主视图和标签保持稳定标题，加载仅作用于数据区域；每个失败区域最多一个主状态和一个适用恢复动作。403 提供返回、已知安全上下文、授权后显式重新检查，不持续自动 Retry；临时故障提供唯一读取 Retry；unsupported 明确功能当前不可用，不宣称未开通。只有权威开通或委派结果才能显示对应引导。真正空目录才使用空状态和准确创建能力。当前有效 bearer 的401交给已有Session/RoleSession owner；密码/OTP错误不自行触发全局退出。隐藏入口不替代直接URL的友好拒绝，拒绝页不得泄露未经授权的目标名称、其他账号数据或确认对象存在。

404 不能仅按状态码全部归为功能未接入。现有 `iam.route.notfound` 与 `iam.access-analyzer.not-found`、`iam.access-finding.not-found`、`iam.security-report.not-found` 等封闭错误码已区分路由与目标：明确路由缺失才显示功能不可用；具体目标404只说明当前目标不可用，请核对标识或访问范围，不确认其存在、已删除或未开通，也不据此重发原UNKNOWN命令。前端不得读取任意错误detail来推断原因。

诊断复用现有 Problem 的稳定 code、status 和经过语法/长度校验的 requestId，以及客户端已经拥有的当前身份、当前账号与实际请求 action/resource；不展示任意 detail、原始响应、Bearer、Secret、OTP、cursor 或策略正文。没有真实权限申请渠道时只提供联系管理员和复制诊断，不生成假审批。正常 LIVE 页面移除“未回退 MOCK”等工程验收文案；显式预览标识、一次性秘密提示、危险操作说明及 UNKNOWN 结果警告继续保留。

授权或身份变化后重新读取能力；不同 Account、User、RoleSession、Session 修订及 repository 之间不得共享旧结果。能力未知时禁用写入并显示正在确认/读取失败，不先显示可操作再闪退。既有非秘密原意图、UNKNOWN 围栏和完成回执独立保留；菜单改变、401/403、详情失败及重新登录不能清掉它们，更不能把“重新检查”实现成重放写请求。已完成操作的回执不因为后续资源读取失败而改写为失败。

显式权限重查也覆盖正在展示的精确资源：即使十九项入口能力逐项不变，资源的更新或下载权仍可能已撤销，不能仅比较入口布尔值而保留旧详情能力。重查待完成期间关闭新写入，成功后重新读取当前目标的准确能力；旧读取迟到不得覆盖新结果。该失效边界只属于显式权限重查或身份变化，不把无关目录的分页/重试升级为全局重置，不丢失原命令和已完成回执。

Finding的已知目标读取使用现有analyzerId与findingId二元路径，不要求Analyzer目录、父Analyzer详情或Finding目录权限；仍由准确Finding read及返回的archive/unarchive能力决定可读可操作范围。原UNKNOWN命令的后续等值请求即使收到403/409，也不能据此判定首次未生效或清除原requestId；首次确定拒绝与未知后的拒绝须区分，不能恢复为可提交全新意图的状态。

### 权限感知增量需求与切片

P0–P2 已选择性接入 UX/UI 固定源码，后端投影及最终十九项客户端完成下述本地检查；P3 的权限感知与受影响退役恢复真实页面均已通过。固定9062的独立CI已完成精确SHA、十九项job及全部必需日志核对并封存；本权限感知增量接受，不扩张为整个010、IAM-UI-01–08其余页面或新签名发布完成。本表不重开或扩大此前已接受页面路径。

| 切片 | 需求和实现 owner | 必须通过的结果 |
| --- | --- | --- |
| UX-P0 语义状态 | IAM-UI-10；UX/UI 在现有 HTTP、读取边界、Analysis/AccessKey/服务授权 renderer 和消息 owner 替换重复实现 | 403 不再显示临时故障或双 Retry；局部失败不遮蔽可用内容；安全 requestId 可复制，恶意/缺失值不透传；空数据、未知路由、503、过期严格区分 |
| UX-P1 入口投影 | IAM-UI-09/11；IAM 用例/API/生成 owner 提供固定能力，UX/UI 严格解析并接入现有导航 | 普通User、只读委派、显式Deny、边界限制和受保护Root结果准确；本人Key无需User目录；模板和关系可局部访问；不能凭Read推断Write |
| UX-P2 精确操作与身份刷新 | IAM-UI-09/11/12；各既有资源读取及对应UI owner | 已知ID不依赖目录；Analyzer/Finding/Report准确能力不污染持久对象和历史digest；撤权后新请求拒绝；切换身份丢弃迟到响应，UNKNOWN原意图与完成回执保持 |
| UX-P3 组合验收 | 测试负责人复用既有 unit/contract、HTTP/PG、authorityprocess 与浏览器 owner | 最小权限普通用户、只读/可写、服务局部授权、直接URL、授权/撤权、503和真实空态逐条闭合；记录固定SHA/精确CI与可见页面证据，清理不再使用的自有临时资源 |

P1 固定 `3826eaf4b5628945dd210419fb96f743a5e13da1` 的十八项入口前置通过[独立 Verification39364150243](https://github.com/xiak/matrix/actions/runs/39364150243) attempt1，当前终态为 `completed/success`。现有 `service_test.go` 逐项证明无授权拒绝、准确 Allow、显式 Deny、边界限制、强制改密、他人目标不扩权、Root 密钥保护以及投影不持久化额外决定。API/usecase/authority/HTTP/architecture 本地测试及相关 vet 已通过。既有 `TestIAMAccessKeyPostgres` 在专属受限 PostgreSQL18 上真实通过 83.86s，其中新增跨副本入口矩阵 1.28s：SELF 无 Allow 拒绝，只有他人目标时本人入口仍拒绝，模板读取不授予关系目录读取，本人仅 list 能读取真实空目录而没有 create/User.list，撤权后另一副本的 me 与实际请求同时关闭。该证据只覆盖前置后端候选；最终客户端必须一次性消费十九项，不能继承未执行的新组合浏览器验收，也不能单独发布十八项后端。

P2 固定 `12f706780a1400068e85cb9481e111d566c5ba31` 在原 API/OpenAPI、用例和 GET owner 完成最终十九项以及四类具体资源投影；完整数组、重复/替换动作、错误目标类别和矛盾拒绝原因均由 Go 与发布 schema 检查，跨字段真实 ID 绑定仍由严格运行时校验负责。Policy 创建/管理能力另证明正向 Allow、委派权限上限和安装身份保护互相独立；策略正文、报告 canonical/digest/CSV 与原变更回执不含当前 UI 权限。相关 API/usecase/HTTP/architecture、全仓编译、vet 和聚焦 race 均通过；数据库/readiness/发布 profile 未变。[Verification39367958497](https://github.com/xiak/matrix/actions/runs/39367958497) attempt1 已独立封存为 `completed/success`：精确SHA、十九项job、十四lane的57个实际根及33个JSON包均通过，1164个Test的JSON/plain终态一致。该固定源码的前端仍为77文件1999项，不混入后继本地2010项；Postfix缺失的七个邮件子例与默认关闭的十四个浏览器根不计真实运行。不得用本片CI代替最终十九项客户端、组合浏览器或5935之后的新签名验收。

专属 PostgreSQL18 的完整 `TestIAMSecurityReportPostgres` 通过7.90s，新增精确读取路径0.25s：仅 read 可读取已知报告但没有生成或下载能力，精确 download 授予/撤销改变当前能力而正文逐字不变，实际下载及跨报告请求继续拒绝。`TestIAMPolicyAuthorityStoragePostgres` 的发布、元数据更新和终态删除三条受影响流程在新库定向通过56.49s，证明已知 Policy ID 的读取不依赖目录、read 不授予版本/修改权、撤权即时生效及既有并发/回滚边界。首轮全量探针中两个旧 GET 测试消费者未适配新包装而失败；修复后上述定向复验通过，不将首轮记为全量成功。该证据不是新 UI、完整 P2 独立 CI 或签名发布组合的验收。

`TestIAMAccessAnalyzerPostgres` 使用同一专属 PostgreSQL18、Windows 真实后台 worker 和任务专属 SSH 转发；新增精确 Analyzer/Finding 读取子用例通过21.73s，证明没有目录权限仍能读取准确对象，读取不授予更新/归档或底层目标操作，撤权后的下一请求关闭且持久 finding 不变。但父门禁在末尾持久状态核对触及原有三分钟期限，180.02s失败，不能登记为整项通过。未提高期限、缩减原断言或将其当作已定位的生产缺陷。固定12f的[原生Ubuntu门禁](https://github.com/xiak/matrix/actions/runs/39367958497/job/118451321647)另有独立完整证据：Policy全根367.22s及194个子例均通过；Analyzer全根55.33s、精确读取子例1.80s通过；Report全根11.05s、精确读取子例0.58s通过。JSON/plain已逐项核对，不回填Windows探针或旧消费者首轮结果。后台进程和任务专属连接必须先结束，再清理不再使用的临时数据库、容器及转发。

最终消费源码为已推送的`9062f83bc114c1f79e829fb2018e0b94f6bd651b`，父提交为已接受的后端P2。完整固定来源及`ADAPT/REFERENCE/REJECT`边界由[既有adoption owner](../../adoption/FEAT-007-control-plane-console.md)拥有。保留本分支测试差异，删除被替换的目录失败组件，不保留十/十八项或裸详情兼容实现；生成资产只从本分支完整源码重建。该片不修改API、SQL/readiness、安装或发布profile，不继承donor验收或当前签名产品的发布状态。

Policy新写必须通过当前精确能力、目标版本及对应版本目录检查；重查期间保留草稿但暂停派发，取得异步Web Lock后再次检查当前围栏。原UNKNOWN恢复独立于新写：已提交退役使既有ACTIVE-only详情不可读，不应因此堵住严格原请求的恢复。重核完成且当前Session/actor owner有效后，只能显式等值重试原requestId、目标、版本及内容承诺，仍由既有后端执行当前授权及原结果判定；不新增回执API，不以当前状态读取冒充完成证明。版本的只读观察不要求写能力。必要修正为`a453890e9`和`dae784524`，不能单独采用会堵住退役恢复的`a13e336f7`。

| 验收边界 | 本分支实际证据 | 结论限制 |
| --- | --- | --- |
| 聚焦源码 | 四文件353项221.39s；最终异步锁hook32项5.45s；typecheck/full lint、architecture及234组主题对比通过 | 历史中间候选的测试数量不累加为当前覆盖 |
| 构建与嵌入 | Node22.22.2/2GiB、两worker生产unset/0各生成59页，324文件逐字一致；8项Node边界通过3.58s；嵌入同步核对通过 | 不导入donor资产，不等于重新验收签名发布 |
| Go消费者与夹具 | 最终嵌入Go UI race13.945s；architecture race3.348s；完整无数据库authorityprocess race3.998s及vet通过；监听/探针/relay三根race3.750s通过 | 默认跳过的外部数据库/browser根不计真实运行 |
| 独立CI | [Verification39559359986](https://github.com/xiak/matrix/actions/runs/39559359986) attempt1绑定准确9062，十九项job及全部必需日志已独立核对封存；前端2057 Vitest、8 Node及双导出/嵌入324一致 | 逐根证据及默认跳过边界归[011](FEAT-IAM-011-acceptance.md#当前独立ci)，不继承5935的签名发布验收 |
| 权限感知真实页面 | 同一9062源码的`TestIAMPermissionAwareConsoleBrowser`376.61s、race包380.128s通过，UX/UI owner完成下述可见观察 | 不以marker、API准备或组件测试代替页面；不是额外Finding worker正向或签名APISIX验收 |
| 受影响退役恢复页面 | 同一9062源码的`TestIAMPolicyMutationRecoveryConsoleBrowser` RETIRE模式719.44s、race包722.991s通过 | 只接受下述准确原意图恢复；不代替默认版本、其他Policy动作或签名APISIX门禁 |

真实页面使用本机专属PostgreSQL18.6（2CPU/1GiB/Pids128）、真实受限IAM/Audit/PaaS、双dispatcher和嵌入控制台；Go并发与内存沿既有限额。仅两个准确GET注入各一次503，成功数据、身份和授权均来自实际服务，不注入Bearer、成功payload或导航脚本。

| 阶段 | 可见页面与真实后验 |
| --- | --- |
| 初始最小权限 | 独立Policy深链接读取准确策略/默认版本/摘要后关闭；Analysis主会话读取已知Analyzer90天、ACTIVE、REVIEW_ONLY，写控件禁用。Finding目录403只影响该区域；缺失Analyzer和已知双ID Finding显示不确认对象存在的404。本人Key首次503、唯一读取重试后真实空且不可创建；模板目录可读、关系目录不可读；已知Report只读且不可下载。无需User/Policy/Analyzer目录权限 |
| 同会话授权 | 恰好两次初始登录后，只走应用内可见导航/原SPA history。显式Recheck后me、Analyzer、Report和LinkedRoles200；页面仅一次把窗口90改14，保持ACTIVE/REVIEW_ONLY。POST成功后的首个GET503不覆盖“已更新”，唯一Retry只读得到revision2/14天 |
| 精确写权撤销 | 独立撤销Analyzer写附件，十九项入口能力逐项不变。停留原页面Recheck，准确详情重新读取，revision2/14天保留，更新/处置/保存禁用；下一实际更新请求403，无额外页面写入 |
| 最终撤权 | 仍使用原Analysis Session重核；本人Key入口消失，已知Report显示当前会话无权。未退出、未重新登录，未用另一既有Session代替 |
| 其他准确User | 完成原会话撤权观察后，才第三次独立深链接登录：已授权他人Key目录真实空且不可创建，侧栏仍无本人Key/User目录入口。此登录不是权限刷新证据 |

relay只保存封闭路径/状态/阶段计数，并用不输出、不持久化的内存摘要证明整个授权/撤权仍来自原Analysis Session；不保存认证输入、Bearer或回包正文。五个marker严格在观察后创建；后端另证唯一Analyzer版本推进和成功outbox/Audit、准确附件终态、其余资源与不可变Report不变、原Session有效及完整Account链。各阶段浏览器console warn/error为零。已知不存在Finding的测试只证明精确路径可达与目标404负向边界，不伪造Finding或声称分析worker的新正向验收。

受影响退役恢复复验另用全新数据库及两个同源标签页。二者先正常登录并读取准确测试Policy的ACTIVE/revision1及零消费者；A从页面只提交一次整策略退役，后端成功但代理保持半段回包，A进入UNKNOWN并持续持有Web Lock。B尝试同一原命令只显示忙态，没有排队或额外写。关闭A后，B明确读取当前目标得到403，页面仍保留原requestId、目标、版本和UNKNOWN恢复区；只有再显式点击等值重试才返回活动目录，目录恰有八项系统Policy且无测试目标。原request为`ui-policy-metadata-a4509209836cd0af673766519cf59823`。浏览器console warn/error为零；只在这些可见观察后创建完成marker。后端证明总共只有初始提交和一次byte-identical replay、Policy仅推进一次、不可变版本保持、唯一outbox成功事实及完整租户Audit链准确。这直接验证ACTIVE-only详情不可读不会阻断原已提交意图恢复；不把403当作原请求未生效或重新创建请求的理由。

失败观察保留原结果：Windows经SSH访问远端PG的首探74.94s停于PaaS安装验证HTTP期限；原生Linux首轮630.09s因夹具错误要求所有深链接共享一次登录而主动停止，第二轮370.00s暴露探针错误使用`/auth/session`而非真实`/auth/login`；工作中断的一轮1800.03s超时。9062本机首轮因浏览器整页跳转丢失内存Session，零写/零marker，主动终止于438.16s；随后从全新数据库完整重跑才得到上述376.61s通过。未放宽产品鉴权或HTTP期限，后继成功不回填旧失败。

清理仅限本任务对象：旧超时运行的两只容器和空网络已按准确身份删除，可重建传输包约71MiB及依赖副本约15MiB已清理。上述本机复验结束后，子进程退出、临时目录由夹具回收，PG外部客户端为零；按准确ID与任务标签正常停止并删除唯一PG容器，其tmpfs中的三份合成数据库一并清除，没有遗留持久卷或新增网络。结果日志保留；没有重启远端机器、共享Docker或其他任务服务。

### 有效凭据失效与角色返回

产品资源、服务开通状态及Audit查询/完整性校验的受保护请求返回401时，必须使发起请求且仍为当前所有者的有效凭据失效；不能只展示局部“会话过期”却继续使用该凭据。复用现有Session与RoleSession上下文，不另建身份状态机。Role凭据失效进入`role-expired`并阻断业务请求，来源User保持独立；禁止自动重新承担角色或静默退回来源User。用户明确返回后仍须重新验证来源User，不能因持有旧来源凭据而推定其有效。

请求所有者同时包含其有效凭据、来源User凭据、当前Session修订/Role身份及repository边界，并通过Session owner的稳定谓词核对当前来源。组件局部ref不能独自证明请求仍有效：身份变化重挂子树后，旧Promise仍持有已卸载组件的旧ref。成功、失败及收尾都必须先核对实际来源和有效身份；旧请求迟到的401或成功回包不得使后来身份退出、删除其持久化待核对原意图或覆盖新页面状态。403表示当前身份没有业务权限，不等于凭据失效；显式重新承担后得到的403也不能被解释成旧RoleSession重新可用。返回来源User或新承担不能重放先前的业务写入。

该处理只适用于证明请求Bearer无效的认证失败；当前密码、TOTP、恢复码或用途限定step-up校验失败的401，不足以证明Bearer已撤销，仍由各自认证流程处理。验收沿现有真实消费者测试，覆盖当前Role的401、旧请求迟到401、403不升级为退出、显式返回及来源验证失败；组件测试不替代管理员撤权后的真实Role业务页面与权威后验。

本分支选择性采用UX固定`c5f858d64ddb7ea4355fec794d950401e85edb1d`及必要后继`3ddbd9911eb144f36eeecb4bbf8596df286b8ed9`的九个既有源码/测试/消息路径，保留本分支renderer原交互，不导入对方生成物或验收状态。消费者复核先在c5上证明两条真实组件回归：同Bearer替换repository后，旧请求迟到401错误退出当前User；USER模式保留的旧失效回调在Role生效后错误清除来源User。前者在固定父实现通过，两条原样回归在3dd修复后均通过。当前请求必须同时匹配repository、Session修订及actor owner；共享失效回调读取提交后的当前USER/ROLE归属，而非调用闭包捕获的旧模式。

本分支本地Node22.22.2、2GiB heap、单worker的七文件282项相关回归以64.72秒通过，覆盖Role/Session、ControlPlane、Audit、服务开通及专用TOTP路径。类型/lint/架构、234组样式对比度及八项静态导出Node测试通过；2-worker生产构建的preview unset/0两种模式逐字等价，324项嵌入资产由本分支重新生成并匹配。Go UI/architecture/authorityprocess默认race分别7.303/2.398/3.941秒及相关vet通过，未开启的外部数据库/浏览器门禁不计真实运行。命令与后续资源读取保持分离：当前401使身份失效且不重放已完成命令；403/503/协议错误保留各自拒绝或不可用语义。未改变后端API/SQL/完整Profile。此证据不等于后继候选精确CI、签名发布或真实Role撤权页面已验收。

固定消费提交`5384e4421877069f9ad4bc4e47ca219d46be9798`后的消费者复核发现[Issue #4](https://github.com/xiak/matrix/issues/4)：旧创建请求挂起、同User重新登录并恢复UNKNOWN后，旧401或成功回包仍清除新Session保留的非秘密原意图；当前身份和内存UNKNOWN未丢失不代表持久恢复边界安全。本分支仅选择性消费UX固定`ad8cd9c3cd846d8556d0c3974826ff49bc4fc32d`的两个生产文件，父blob均与本分支一致，保留两条原始消费者断言和本地测试布局。两条回归在修改前1.94秒确定失败，修改后1.81秒原样通过，同时证明原requestId/UNKNOWN/持久化记录保持且没有第二次创建调用。未引入新Session模型或持久凭据。

修复固定为`e1a96db06142f62508a26870edd8ce36cdc32780`，精确[Verification 39258833606](https://github.com/xiak/matrix/actions/runs/39258833606) attempt 1于2026-10-19 13:48:00 UTC完成，19项job全部成功。独立消费者复核核对了两个采用生产路径及其父blob、保留的正常`it.each([401, success])`和无筛选Vitest入口；本轮目标文件48/48、完整77文件1973/1973及八项Node测试实际通过。默认日志只给文件级事件，不编造两条参数化用例的独立CI耗时。Issue #4于13:52:57 UTC按该精确固定缺陷证据关闭；完整CI日志/根用例审计仍由011拥有，关闭该问题不接受尚未运行的真实Role页面或新签名发布。

真实Role页面沿现有附件fixture的ROLE/REVOKE组合验收，不新增测试账号模型或第二套框架。两个标签各持独立的内存Session：普通User从`/console/access/role-access/`显式发现、审阅并承担只信任自己的Role，在`/console/applications/`通过Role读取真实PaaS目录；管理员在精确Role详情内联撤销原附件，响应丢失后只读核对原requestId的不可变回执。普通User标签再读同一业务资源必须得到401并进入全局BLOCKED，不得静默用来源User重试；点击“验证并返回用户模式”后由IAM重新验证来源，成功后才返回USER，业务读取应呈现真实403且不确认其他资源存在。角色、主体、附件与原请求都必须对应同一fixture；完成上述可见状态后才能创建已有结束标记。标记后的旧Role401、原发行记录、新显式承担和唯一Audit属于后台后验，不能替代页面动作。UX/UI固定源码走查确认这些路由和操作已具备，MOCK交互及源码检查本身仍不算真实验收。

准备该门禁时发现原浏览器relay缺少`/api/paas/`，应用请求会错误落到UI上游。固定`176097677b5f73b63f3d47c7b4f218585feb050a`在原`authorityprocess` owner提取既有路由装配并补齐该前缀，保留IAM/Audit/managed-services/UI原映射；短回归先证明PaaS路径错误返回UI的200，再证明准确上游、方法、cursor原字节、原Bearer及401/403响应保持且无注入tenant selector，相关response-loss race门禁3.749秒及vet通过。该测试使用loopback测试上游，只验证fixture转发，不冒充真实PaaS权限或浏览器已通过；没有改变生产APISIX、API或安装契约。

本轮在同一个ROLE/REVOKE入口补充浏览器专属观察：只有经过实际页面relay的一次明确承担、准确Account/User/Role的发行结果、该Role凭据的业务200、管理员撤权后原Role401、同一来源User的重新验证及业务403才满足后验。独立API准备/前后承担仍可证明后端资格，但不能通过这个观察器；无页面承担、替换来源/角色凭据、未经来源验证的业务回退或再自动承担均拒绝。只保存有界计数及不输出的内存凭据摘要，一次性发行响应有界观察后清除临时字节，不存正文或Bearer。观察器不注入身份、不改变成功payload，也不代替UX对BLOCKED与明确返回按钮的可见检查。

### 当前身份的权限上限投影

现有 `/console/access` 客户端严格消费 `CurrentIdentity.permissionBoundary`，匹配当前 Account、User 和 User resourceVersion；缺失字段、错误归属/修订或非法版本摘要直接使当前身份读取失败，不能降级为无边界。原 Account Root 仅允许明确无边界。页面独立展示“租户权限上限”及精确 Policy/默认版本 ID，不把它加入正向附件或从名称推导权限。

无边界不等于拥有权限，有边界不等于获得授权；目录和按钮继续消费服务端逐资源 capability/实际响应，不在浏览器实现策略求值。无 Policy 读取权限时仍可展示自身的版本引用，但不能因此读取正文或另一个账号的内容。刷新重新读取当前状态；失败清除该投影，不以旧的 null 或引用当作当前事实。User 边界设置/替换/移除由下节管理交互拥有；策略编辑和 Role 页面的当前实现与缺口以交付矩阵为准，当前身份展示不替代它们的真实浏览器验收。

### User 边界管理交互

沿现有 User 详情和后端三条 permission-boundary 路由增量接入，不创建顶层边界目录或全局管理许可。UserAccess 的能力集合增加精确 USER 的 set/remove：由当前 PDP 与同事务读取的原 Account Root 关系共同计算，普通管理员即使具有动作 Allow 仍提示不可写；主账号目标保护，停用普通 User 不隐式禁用边界管理。能力仅说明主体可尝试该动作，不承诺所选 Policy、修订或当前关系仍有效，实际写入继续完整锁内验证。

详情独立读取当前边界；未成功读取不显示“无边界”，当前 User 修订与边界修订不一致时先刷新，不把任一值覆盖到另一个请求。策略选择只取已授权可见的 ACTIVE/TENANT 目录，保留选中 Policy ID 与 resourceVersion；替换明确说明上限变化，移除明确说明其他正向授权可能重新生效，均需显式提交。停用/恢复、凭据和正向附件不能作为该表单的副作用。

同一次提交保留 requestId、目标和全部预期修订；网络/503/不确定回包不能自动生成另一意图重试。页面显示待核对状态，通过准确原请求重试或当前状态刷新处理，不以客户端显示判断服务端是否提交。401 清除敏感管理状态，403 不猜跨账号对象，409 保留输入并要求刷新/重新确认，未知或非法响应不得显示成功。当前 User 边界表单不等于完整 Policy 编辑器、安全委派或 Role 边界。

### AccessKey 变更的原意图恢复

沿用[007 的 K1 契约](FEAT-IAM-007-programmatic-credentials.md#k1管理入口与原子事实)，在既有 provider/renderer 内补齐状态变更、网络限制修改和删除的恢复流程，不新增通用回执接口、秘密恢复能力或第二套凭据模型。固定消费者`f31267814e6449772ded8c785aed897531329533`已修正离页或重新登录丢失原意图、已提交删除的key从目录消失后不能恢复的问题。后继固定消费者`2d853754ab0f1f0608355665fbb9011315b3779f`在其基础上选择性采用固定`fd3cf32c70f608b4048749a5289750e473975825`的准确User导航、原意图所属User读取和一次性Secret离页保护；具体采用边界归既有adoption owner。[Issue #5](https://github.com/xiak/matrix/issues/5)仍保持打开，独立CI状态归[011](FEAT-IAM-011-acceptance.md#当前控制台与发布门禁)，三类变更的真实浏览器故障注入及后验见[本轮恢复证据](#本轮消费者与真实恢复证据)，不等于正常创建与轮换已验收。

待核对意图只保存非敏感的Account、actor、目标User/key、预期资源版本、操作、冻结输入、requestId及阶段；严格解析，不保存Secret、Bearer、OTP或密文。真正没有记录与存储不可读、畸形或错误绑定必须区分；后三者不得被当作空闲状态允许新写，发送前必须成功持久化原意图，清除失败不得解锁。离页、重挂载和同actor重新登录必须保留原意图，其他Account/actor不得消费它。UNKNOWN期间禁止自动重试或新意图替代；操作者只能明确重放完全相同的原请求，不能编辑原CIDR、状态或版本后继续沿用requestId。

该恢复允许既有POST返回`APPLIED`或`EQUAL_REPLAY`，并不要求所有操作都使用只读GET回执。重放结果只证明原完成事实，不能补发Secret、代替当前key状态或把历史`CURRENT`覆盖今天的`RECOVERY_FENCED`。收到完成后进入“已完成、待重新读取”，独立GET/list成功后才解除操作锁；回读失败只允许重新读取，不自动再次写入。完成态只要求当前读取权限，不得因原写权限已撤销而禁用只读回查；UNKNOWN的原写重放仍由后端按当前授权判断。原key已不在目录时，恢复入口仍由冻结意图提供，不要求从已消失的行重新打开表单；实际权限继续由服务器在当前请求判定，目录无行或一次拒绝不能独自证明原命令完成。

创建意图与后续变更意图必须正确衔接：为处理未取得Secret的已创建key，仍允许对其准确目标进行显式禁用/删除。只有该key的删除完成事实及后续权威读取均成功，才能解除对应的recovered-create锁，不能因目录暂时无行或其他key删除成功而解锁。所有成功、失败和收尾还须经过现有精确来源Session围栏，旧Session迟到的成功、401或finally不得清理新Session保留的意图。

本分支保留原renderer用例及登录交互，未导入对方生成物或验收状态。既有四条独立消费者回归继续覆盖存储读失败、写失败、畸形记录仍派发新写，以及completed状态错误依赖原写权限：前一候选7.72秒确定失败、必要修正上原样8.37秒通过。本轮另在旧消费者证明四条页面连接回归失败，采用修正后原样通过；旧client清理用例保持通过。增加的三条负向用例证明exact-owner读取失败或返回错误User时保留原锁、零密钥写入，以及旧client的迟到User回包不能打开新身份的目录。七个生产文件与固定fd3cf32c逐字一致；两个完整测试文件285项85.99秒通过。Node22.22.2、单worker、2GiB heap下类型/lint/架构、234组对比度及八项导出Node测试通过，两个2-worker生产构建的324项资产逐字一致并由本分支重新嵌入。Go UI/architecture/default authorityprocess race分别7.277/2.342/3.910秒，vet及Linux UI编译通过；未启用的数据库和浏览器用例不计真实运行。这些证据不等于LIVE命令效果、Audit唯一性或签名发布验收。后端API、SQL和IAM87/Audit39/PaaS7+r37完整Profile没有变化。

真实生产入口复核发现，仅前端消费`tab`仍不完整：Go静态服务在用户详情HTML与Next文本预取上拒绝`tab=keys/policies`，浏览器实际返回400 `INVALID_REQUEST`。固定消费者`0a79a9cd35ca96dd9ce9755ff228aee1ad1cd706`选择性采用`14dccb1df71952fed5f6eb5581114a82c3da6ad1`的唯一生产文件修正，前后blob均与固定donor匹配，保留本分支四条原样红例：修复前2.532秒失败，修复后3.505秒通过。仅用户详情、单一非空id与现有六种页签组合可用，未知/重复页签、其他路由和authority selector继续拒绝；返回内容和CSP不受查询参数影响。完整UI/architecture/default authorityprocess race分别7.300/2.340/3.962秒及vet通过，不改变前端生成物、API、SQL或发布Profile。

既有authorityprocess owner新增可选AccessKey浏览器恢复入口，选择SET_STATUS、NETWORK或DELETE之一，API只准备可丢弃User、密钥及显式Policy/Attachment；冻结bootstrap策略不能隐式取得新增密钥权限。响应丢失后必须实际操作页面，沿原意图精确重放一次并另做授权目录读取；结束标记只触发原版本单增、唯一完成/outbox/Audit及租户完整链的后验，标记本身不构成验收。默认observer回归拒绝变化的请求体、来源、目标、失败重放、额外写以及重放前的读取。该门禁不声称浏览器创建密钥、保存一次性Secret或程序访问已完成。

此前Windows服务经SSH访问远端数据库的准备在PaaS installation verify处71.75秒超时；改为同机独立PG18.4后修正夹具遗漏的显式密钥授权，没有放宽产品权限。该2CPU/4GiB、Go1.26.3/GOMAXPROCS2的非race运行仅取得登录页证据，SET_STATUS最终以1800.02秒浏览器超时失败（package1800.038秒、exit1、OOM=false）；不接受UNKNOWN或密钥效果，也不能据此断言产品命令失败。已核对身份并关闭转发、删除该轮独占runner/PG/空网络；先前工具拒绝删除的源码、依赖和SDK归档仍保留，不计已清理。后继本机新鲜空库的三类成功页面证据由下表拥有，不回填这次失败；签名组合仍独立验收。

最小验收沿原provider/repository/renderer及真实进程owner，不另建测试框架：

- 三类命令分别覆盖UNKNOWN→离页/重挂载→同actor新登录→显式原请求重放；替换Account、actor、目标、版本或冻结输入均不得执行另一意图。
- 覆盖旧Session迟到成功/401及并发收尾，原requestId和后来Session的待核对状态保持。
- 覆盖recovered-create→删除已提交丢包→目录无key→原删除重放→权威回读后解锁；回读失败保留完成状态且不再写。
- User详情已消费`policies`/`keys`目标区块；原意图的User不在当前目录页或目录失败时，明确操作沿既有exact getUser/loadUser读取准确目标，失败保持锁定而非重放命令。一次性Secret使用既有内部离页保护，Session/client改变仍立即清除秘密，不受离页确认阻挡。这三项当前已有组件证据，仍须真实浏览器验证；Access Analysis只有keyId时不得猜测owner或伪造精确深链。
- 分别证明一次性Secret清除、完成事实与当前状态分离、命令效果及Audit唯一性。组件红绿、独立CI与真实浏览器证据分开记录，任何一层都不能冒充其他层已通过。

### AccessKey与Role本轮闭环

本轮从已验证固定`9062f83bc114c1f79e829fb2018e0b94f6bd651b`继续，只完成IAM-UI-05/06中长期程序凭据与同账号用户角色的可操作路径。007拥有密钥生命周期和签名规则，006拥有Role/Trust/RoleSession规则；本文件只定义它们的控制台组合验收，不复制PDP、秘密托管或角色会话模型。UI仍由UX/UI owner实现，IAM owner提供真实服务、原测试夹具及权威后验。

| 切片 | 真实可操作结果 | 不可替代的证据 |
| --- | --- | --- |
| UI-K1 正常密钥与轮换 | 已授权操作者进入准确普通User，页面创建第一把Key、观察一次性Secret并明确结束展示；离页/重进只能读非秘密元数据。创建第二把后，两把分别用于真实PaaS签名请求；明确禁用、启用、再禁用并删除旧Key，新Key保持可用 | 两把未删除Key的上限及删除释放名额、每次当前授权与立即失效；Secret不进入日志、持久浏览器状态或Audit。只在测试进程内存使用真实创建响应的材料，不从数据库解密或伪造用户凭据 |
| UI-K2 原命令恢复 | 现有SET_STATUS、NETWORK、DELETE三种操作各在独立空库完成单写响应丢失、UNKNOWN、离页/同actor新登录、一次完全相同原命令恢复及独立当前读取 | 原request/actor/目标/版本/冻结输入、单次效果/完成/outbox/Audit；目录无行不能确认删除，历史完成不能清除恢复围栏，失败回读不能重发写。API预建Key不算UI创建或Secret验收 |
| UI-R1 创建与显式承担 | 当前获授权的同账号管理员从已有Role工作区创建CUSTOMER Role、审阅准确Trust及权限上限、显式关联租户Policy；被信任普通User从自服务入口承担，并在真实业务页面验证Role范围内Allow/Deny及身份/来源/期限显示 | Trust命中、承担许可、Role正向授权与boundary分别成立；角色不继承来源User业务权限。准备User和可见Policy可用API，所宣称的Role创建/关联/承担必须实际从页面提交 |
| UI-R2 撤权与退出 | 沿现有ROLE/REVOKE夹具完成管理员附件撤销UNKNOWN及只读原回执，原Role下一受保护请求401进入BLOCKED；仅显式重新验证来源后返回USER，来源没有业务权时应用读取呈现403。已有精确Role会话工作区另验证单Session撤销 | 不自动重新承担、静默换用来源身份或重放业务写；原发行/历史事实保持，重新授予不能复活旧RoleSession，完成回执不等于当前权限 |

先复用已具备的UI-K2和UI-R2夹具，再在原`test/authorityprocess` owner补UI-K1/UI-R1缺失的观察和效果断言，不另造浏览器框架或生产调试端点。默认单元/契约/组件门禁证明输入围栏和迟到响应，独立真实PG/HTTP门禁证明当前授权和事务；它们与真实浏览器分别登记。每条旅程必须有可见页面观察和准确数据库/Audit后验，完成marker只触发后验。测试日志不得保存Secret、Bearer、认证输入或完整敏感响应。

本轮不引入SSO、WebAuthn、跨Account承担、角色链、服务身份信任或完整签名发布；也不将未执行的Role资料/Trust后续编辑/停复用/删除、密码/MFA与其他010矩阵路径自动标绿。现有错误或缺少消费者能力先在原owner修复并固定，再实跑相关路径；不得用新的权限绕过掩盖页面缺口。固定代码的必要CI与独立开发并行，涉及契约/安全失败先修正。每次重型运行串行且限额，结束后确认进程与连接归零，清理不再使用的自有容器、空网络、数据库及临时包；保留精简真实日志，不触碰其他任务或保留的安装现场。

#### 本轮消费者与真实恢复证据

本分支选择性采用UX固定`d11da0ce92617d677ec62077975eb15910be9a15`的四个既有源码/测试路径。Role客户端只依赖LIVE repository及经验证的身份owner，不再要求目录或创建权限；目录仍独立要求list，已知Role详情直接执行准确read。消费者新回归在修复前因错误的目录门禁失败，原样修复后通过，并证明不发生Role目录读取或显示创建入口。另补AccessKey准确read的路径、Bearer、no-store和返回归属断言；不增加权限、API或兼容分支。

四文件558项组件/客户端回归以161.51秒通过；Node22.22.2、2GiB/单worker，类型、lint、架构、234组对比度及八项Node边界通过。明确以本机Node22执行两次2-worker生产导出，preview unset/0的324文件逐字一致并重新同步Go嵌入；先前未确认终态的构建不作证据，误经npm包解析使用Node26的那次导出也不算Node22验收。最终Go UI/architecture/default authorityprocess race分别7.414/2.743/3.943秒及vet通过；外部数据库和浏览器的默认跳过不计真实运行。Role观察器另有十三条输入/凭据转换场景和有界响应透明转发回归，仍不替代实际页面。

UI-K2沿现有入口分别使用新鲜独立数据库，真实IAM/Audit/PaaS、双dispatcher、受限数据库登录及嵌入控制台。数据库为本机PostgreSQL18.6、2CPU/1GiB/Pids128、tmpfs；Go使用GOMAXPROCS2、`-p 2`及race。UX观察完成后才触发后验，不用marker或API准备替代页面。

| 操作 | 实际页面结果及精确原请求 | 后验 |
| --- | --- | --- |
| SET_STATUS | 禁用后UNKNOWN，SPA离页/返回，当前目录已DISABLED但原意图仍保留；明确重试`ui-access-key-status-4c91bf42ad877f046b9cf9b11793541e`一次，再读当前状态并解除恢复围栏 | 218.61秒、race222.308秒通过；初始提交及一次相同重放只推进版本1→2一次，唯一完成/outbox/Audit与完整租户链 |
| NETWORK | 设置`192.0.2.0/24`后UNKNOWN，同actor正常重新登录恢复原key/version1/网络输入；明确重试`ui-access-key-network-446571fe1a5eeea8d83cd31295c7ef14`一次，另读ENABLED及准确网络限制 | 249.04秒、race252.934秒通过；一次版本推进及唯一原意图/成功事实/完整链 |
| DELETE | 已禁用Key由页面一次删除后UNKNOWN，SPA离页/返回时目录已无Key但原意图仍锁定；明确重试`ui-access-key-delete-a659c3b83899106c9ec5896d5e4cd676`一次，独立读零Key目录后才解除围栏并释放名额 | 407.70秒、race411.236秒通过；唯一效果/完成/outbox/Audit及完整租户链。此前准备后中断的尝试无成功终态，仍不计通过 |

前两条运行使用固定9062的嵌入消费者与本轮测试源码；DELETE使用随后固定为`640f0f59045b194466807329a12f7bc6c6b58a08`的消费者和测试源码，未包含后继正常Key生命周期夹具。Role修正后的生成物不能倒推为前两条的运行版本。浏览器整页重载仍清除内存Session并要求正常登录，不为恢复体验持久化Bearer。上述结果不证明UI-K1的页面创建、一次性Secret和实际签名使用，也不证明UI-R1/R2或签名发布；剩余切片按原矩阵继续。

UI-K1在同一authorityprocess owner提供独立opt-in正常旅程：准备无Key普通User及准确管理/业务授权，七条写命令必须来自页面，依次为创建两把、禁用/启用/再禁用第一把、删除第一把、创建替代Key。各阶段可见观察后，独立真实PaaS签名读取验证两把重叠、禁用403、删除401与其他Key继续200；两把未删除上限由实际拒绝第三把及删除后真实新建证明。测试relay只在内存有界捕获创建响应材料以签名，最终清理，不从数据库解密、不记录Secret或Bearer；普通详情/目录严格拒绝秘密字段。各命令准确actor/target/request、单调版本、完成/outbox和Audit链独立核对。默认观察器回归不替代以下实际页面证据。

2026-10-22在干净固定`113a2299faa3f7846f65a03f955a11f1cda73453`（代码`08e0d76bbea2d63c59b790e61c2870162d928c19`、嵌入消费者`e22d7481fec9ecaa33d0cdfe6df7942cabc6c064`）上完成UI-K1。全新专属PostgreSQL18使用2CPU/1GiB/PIDs128和tmpfs；Go以GOMAXPROCS2、GOMEMLIMIT512MiB、`-race -p 2`启动真实IAM/Audit/PaaS、双dispatcher和嵌入UI。原UX执行端从准确普通User的零Key页面实际完成全部七次写；三次创建均明确结束一次性Secret展示，第一把和替代Key展示结束后另作SPA离页/返回，只见非秘密元数据和不可再次返回Secret的提示，没有重登录或持久化Bearer代替。`TestIAMAccessKeyLifecycleConsoleBrowser`以727.31秒通过，race包730.876秒、exit0；各可见阶段之后才触发独立后验。

| 实际页面阶段 | 真实PaaS签名响应（Key1 / Key2 / Key3） | 准确状态 |
| --- | --- | --- |
| 创建Key1、结束展示并离页返回 | 200 / — / — | 仅Key1，版本1/ENABLED |
| 创建Key2并结束展示 | 200 / 200 / — | 两把均版本1；页面2/2禁用创建，服务端另一次超额请求409且目录不变 |
| 禁用Key1 | 403 / 200 / — | Key1版本2/DISABLED，Key2版本1不变 |
| 启用Key1 | 200 / 200 / — | Key1版本3/ENABLED，Key2不变 |
| 再禁用并删除Key1 | 401 / 200 / — | 精确版本4的Key1删除，nonce/ciphertext为NULL；仅Key2并释放名额 |
| 创建Key3、结束展示并离页返回 | 401 / 200 / 200 | 只保留Key2和Key3，均版本1/ENABLED；页面2/2再次禁用创建 |

七条原request各自恰有一条准确actor/目标/decision关联的intent和成功outbox，Audit中成功事实不与同request的授权决定混计；完整租户链验证通过，原测试owner的秘密明文存储及日志检查通过。结束后进程、监听及数据库外部连接归零，本轮独占PG容器和空网络已按准确ID/标签删除，合成数据库随tmpfs销毁；测试页已关闭。测试临时文件已由正常收尾清除，仅任务目录内两个空子目录因工具策略拒删而保留，不宣称全部磁盘清理完成。此证据只接受UI-K1，不回填此前超时，也不接受尚未执行的R1/R2、后继独立CI或签名发布。

选择性接入UX固定`7a704f5f2f3deb25e7972015a495a503288f4733`的两个既有测试文件增量，保留本分支准确owner读取和拒绝分类回归。状态化Key组件测试从空目录连续创建两把、明确结束Secret展示、卸载重挂载后无Secret，使用第一把的准确版本1/2/3停启停、版本4删除，再由权威目录释放名额并创建替代Key；每条命令的requestId和确认绑定分别核对。原RoleSession UNKNOWN恢复测试增加另一条服务会话，证明只移除准确目标，Sibling仍未撤销且不调用Role/附件/上限变更。消费分支两文件54项以21.42秒通过，Node22.22.2、2GiB、单worker，typecheck及两文件ESLint通过；默认process/architecture race3.980/2.510秒及vet通过，默认opt-in跳过不计真实运行。没有改变生产交互逻辑，不替代K1真实签名/浏览器及R1/R2实际会话撤销验收。

现有`next.config.mjs`的构建指纹递归包含src/public/scripts完整字节，因此测试源码增量也必须重新生成嵌入交付，不能豁免。消费分支使用Node22.22.2/npm11.6.4、2GiB及两个构建worker，两次preview unset/0导出324文件逐字一致，并由原脚本同步和再次精确验证；八项既有Node检查通过。相对前一嵌入树，32文件字节不变，其余292文件仅构建ID由`matrix-b2c1e74f2bdfbcea33b9`变为`matrix-f0c6f4f1a804dcfebbf2`，完整树逐文件核对没有其他差异。新嵌入的Go UI/architecture race7.247/2.291秒及vet通过；没有修改指纹算法、生成器或一致性门禁。准确独立CI结论仍归011。

K1后验区分同一原request的授权决定与密钥变更事实，不能把合法`iam.authorization.decided`误计为重复变更或当成变更已完成。只接受同Account、IAM来源、原USER管理者的ALLOWED决定，且target必须是其准确decisionId；密钥成功事实仍严格匹配原action/key/actor，跨分页重复成功、错误归属或其他action都失败。原判定在三条合法决定顺序/仅决定场景以race2.433秒确定失败，修正后19种Audit归因场景及15种页面命令/非秘密读取场景以race3.474秒通过，默认process/architecture race3.955/2.688秒和vet通过。没有修改生产权限、Audit契约、SQL或秘密处理；这些默认回归与上述真实创建及双Key页面证据分开记录。

固定640f消费者的首条ROLE/REVOKE页面旅程发现导航缺口：普通成员真实承担成功，但没有可见入口从当前IAM工作区进入应用；整页改地址会清除内存凭据，不能替代同Role的业务读取。未进行附件撤销，数据库核对原附件仍未撤销；既有观察器因缺少真实Role业务200及后继转换以361.16秒失败（race363.704秒），子进程随后正常清理。该失败不补填为验收，也不以注入链接、直接API调用或持久化Bearer绕过；由原UX/UI导航owner修复后再新库实跑。

后继选择性采用UX固定`ceb38eab2cb3075573dcea640d9ca5d38e097a3e`的九个源码/测试路径，六个最终blob相同，保留消费分支Shell测试及两份消息文件的既有差异。平台工作区与受管产品发现的边界归FEAT-007，未向受管目录注册假的Applications/IAM/Audit。消费侧先只加入原样回归：目录pending时进入Applications及同Role跨工作区两项均在旧实现缺少链接，以10.01秒失败；接入修正后8.69秒通过。三文件174项49.90秒、type/lint/architecture、234组对比度及8项Node边界通过。Node22、2GiB/单测试worker、两个构建worker的双导出324文件逐字一致并从本分支重建嵌入，Go UI/architecture/default process race分别7.376/1.797/3.909秒及vet通过。这些是消费者组件/构建证据，新的真实Role旅程尚未完成，也不继承donor验收。

R2当前观察器只认可同一页面发行Role的实际GET：应用目录、本夹具通过真实API创建的准确应用详情、受管服务目录或当前Role身份。首次401后控制台应立即停止使用旧凭据，不能要求它再向另一路由发送旧凭据；仍须先前业务200、已发生撤权、显式原来源核验200及来源应用403。其他应用ID、403/503、错误方法/凭据和撤权前401均不能替代。响应结束时还须处于原RoleSession自然有效期内，不能把等待确认或请求期间的自然到期冒充撤权；已及时观察到的证据不因最后marker延迟而失效。不改变生产权限、会话寿命、API/SQL/Profile，也不记录秘密或任意请求。

当前准确详情路径与自然到期判定由原owner的41种身份/路由/时序场景保护：五条过期负例和两条正常详情顺序分别先暴露错误通过与缺失观察，修正后的race3.499秒、默认process/architecture race4.016/2.555秒及vet通过。R2只准备自己的真实应用，R1绑定已有的准确应用；没有通配URL或放宽原身份、动作、完成记录及审计后验。更早因缺失详情观察或等待动作确认超时的运行仍为失败，固定证据留在Git，不因后继运行成功而回填。

2026-10-22在干净固定`dea0af7fdcdb82533c20704015fafaa6ec3ff81c`（代码b3c3、同一嵌入消费者）的新PG18.4执行ROLE/REVOKE，页面完成一次承担、准确应用目录/详情读取、附件撤销UNKNOWN、一次原回执读取和零附件目录；真实探针已证明准确详情上的原Role401、显式同来源200及来源应用403。原request=`role-revocation-4a81ce83e5b53341b9be37d51ee3236b`，数据库附件版本1→2/已撤销、REVOKE完成记录及成功outbox各一条。但response-loss后验为`lost=false/recovery_reads=0`，因此根554.94秒/race557.535秒、exit1，该次完整R2未验收；不能用DOM补作连接截断或回执HTTP观察，也没有执行后续完整链断言。进程/监听/外部DB连接归零、两页关闭；本次专属PG/网络/空目录清理被工具策略在执行前拒绝，仍保留且不绕路重试。

该失败的确定夹具原因是Role观察器位于故障注入层之外，其ResponseWriter只提供Unwrap，不直接实现Flusher/Hijacker；原截断函数因此返回false，客户端收到空200而非已提交半截响应。现有owner提取同一实际装配入口，以真实HTTP连接回归同时覆盖凭据转换、成功状态/Content-Length/半截正文与unexpected EOF、唯一写入、准确原回执GET及零再写。旧组合先以race2.553秒失败（实际body0/length0/无unexpected EOF）；固定`b3bd03958f7e3b6f251d78693abdad1b5d23cbcc`修正为外层故障注入拥有真实连接、内层观察权威响应后，相关探针race3.795秒、默认process/architecture race5.541/2.772秒及vet通过。没有改变生产UI/API/SQL、会话时长、权限或后验标准；该固定源码的新库页面复验如下，独立CI状态归011。

同日从干净固定b3bd03958启动唯一全新PG18.4（2CPU/1GiB/PIDs128/tmpfs768MiB）、真实IAM/Audit/PaaS与双dispatcher，实际进程数据库登录仍为各受限runtime。原UX执行端在新目的地/新普通User的直接确认后，只承担预置CUSTOMER Role一次，通过SPA读取真实应用目录和准确`browser-attachment-application`详情。管理员审阅唯一预置的`system.paas-viewer`附件版本1，提交原request=`role-revocation-09bf265dc0180a1419cbb3b010ea174a`一次。真实响应截断后页面进入UNKNOWN，只点击一次原请求结果检查，显示不可变REVOKE回执与关系版本2，再返回当前零附件详情；上限仍为`system.paas-viewer`、Role管理修订仍为2。

同一页面发行的RoleSession下一次准确应用详情GET得到401/BLOCKED，发生在其自然到期前；仅点击显式返回后，原来源USER验证200、应用详情及目录403。没有重新登录、整页刷新、二次承担、静默回退或被BLOCKED后追加旧凭据请求。严格探针确认`attempts=selected=mutation_ledger=1`、成功backend200被截断、`lost=true`、同源精确原request的GET200恰一次、`post_loss_writes=0`，没有替代Idempotency-Key。独立SQL及HTTP后验确认准确附件版本2/撤销、唯一原完成记录、原RoleSession发行记录不变；独立新承担按无附件的当前权限返回应用403，不能复活旧RoleSession。原request各恰一条准确actor/target成功outbox与IAM来源tenant Audit事实，完整租户链VERIFIED且Complete。

`TestIAMPolicyAttachmentRecoveryConsoleBrowser`实际PASS325.73秒、race包329.294秒、exit0。实际页面RoleSession为`role-session-16c00076d7767f5edf0c28ea573d8f0c`，拒绝路由为`/api/paas/v1/applications/browser-attachment-application`；本次只接受UI-R2附件REVOKE恢复，不回填旧失败或扩展为签名发布。结束后任务子进程、浏览器监听与外部DB连接归零；两页已关闭，唯一专属PG及tmpfs合成数据库、空网络和空任务目录均已删除，标签复查无残留。其他轮次被工具拒删的对象保持原状，不能据此宣称所有历史清理已完成。

UI-R1与UI-R2单Session撤销复用同一个新鲜进程旅程，减少重复启动：API只准备普通User、一个真实应用和可选Policy，页面创建CUSTOMER Role及准确USER Trust、设置PaaSViewer上限并显式关联允许应用与Audit读取的租户Policy。随后才为成员授予该实际Role的精确assume权限；成员从页面承担，以应用200/Audit403证明正向授权与上限的交集。管理员最终只撤销该页面发行的准确RoleSession，原角色下一请求401/BLOCKED、显式验证来源后业务403，另一条独立发行的Sibling Session继续200。原Role、Trust和附件不变，五类原命令唯一outbox/Audit及完整链分别核对；默认观察器覆盖错误Session、等值回执冒充首次撤销、缺失拒绝观察等负向路径。

准备后的角色定位只匹配本Account、未删除的CUSTOMER Role及当前metadata中的准确名称。真实PG18.4预检确认旧夹具误查不存在的独立name列会报SQLSTATE42703；当前查询返回准确Role，另一Account返回零行。修正只在原process测试owner，默认process/architecture race5.452/1.917秒及vet通过，不改变生产模型、UI或权限，也不能替代页面创建/承担/撤销。

2026-10-22在干净固定`38224392281c0f4d86b6c0b60095b493c35597ed`（代码`b3c3d157fd58af0743f4ef4721123b27de05abf8`、嵌入`matrix-f0c6f4f1a804dcfebbf2`）完成UI-R1和UI-R2的准确RoleSession撤销。全新专属PG18.4为2CPU/1GiB/PIDs128/tmpfs768MiB；Go以GOMAXPROCS2、GOMEMLIMIT512MiB、`-race -p 1`启动真实IAM/Audit/PaaS、双dispatcher和嵌入UI，实际数据库登录为各受限runtime。初始Role、ROLE附件、RoleSession及Role成功事实均为零。原UX执行端取得新目的地及准确对象的直接确认后，从页面完成全部五个主动作，不以API准备代替它们。

页面创建的CUSTOMER Role仅信任原普通USER，设置`system.paas-viewer`上限并关联包含应用与Audit读取的正向Policy；原夹具独立核对准确Role版本2、Trust、边界及唯一附件后，才授予该User对此实际Role的精确assume许可。页面仅承担一次并显示准确Role/来源/期限，经SPA应用列表200且包含真实应用、Audit403，证明上限与正向授权的交集。管理员只撤销该页面发行的RoleSession；成员同一凭据下一受保护请求在`/api/managed-services/v1/services`得到401并进入BLOCKED，显式验证原来源200后返回USER，应用读取403。没有重新登录、整页刷新、再次承担或静默回退；原来源Session在独立SQL中仍ACTIVE、未撤销/未到期、idle有效且credential generation一致。

`TestIAMRoleLifecycleConsoleBrowser`实际PASS834.25秒，race包837.760秒、exit0。后验确认目标RoleSession终态revoked，独立Sibling的IAM/应用仍200、Audit仍403；Role、Trust及正向附件完全不变。五类原页面命令各恰有一条准确actor/target/request/decision关联成功outbox，Audit归属、唯一事实与完整租户链均通过。收尾时Role1、活动ROLE附件1、RoleSession2（准确撤销1、有效Sibling1），外部数据库连接、任务子进程及浏览器监听均归零，两个测试标签已关闭。后续PG/网络/空目录清理命令在执行前被工具策略拒绝，三者仍保留，不以其他执行器重试，也不宣称全部资源已清理。旧未执行或失败的旅程不回填；该证据不接受R2附件撤销UNKNOWN恢复、Role其他变更或新签名发布。

新增正常Key/Role夹具的最终默认进程race3.971秒、架构race2.683秒及vet通过；Key观察器十五种场景、Role观察器十九种场景及响应有界/透明转发在原owner执行。浏览器根默认opt-in跳过，不计实际生命周期通过。首次K1准备因夹具使用非规范应用名返回400，未进入页面；修正后另一空库成功启动，但创建密钥的具体浏览器确认未完成，以1800.06秒观察超时结束（race1802.516秒）。数据库仍零Key，进程、监听和外部连接均归零后删除该独占库，不能视为产品创建失败或页面通过；上述后继新库K1成功不改变该次失败终态。

### Role删除的服务器完成回执

本分支选择性采用UX/UI固定`f0dbf742cb14bd5ff20d928c63798dd1b0e623f7`的五个既有源码、测试和文案路径，固定来源与采用边界归[既有adoption owner](../../adoption/FEAT-007-control-plane-console.md)。三个Role文件与donor逐字一致，两份语言文件保留本分支其他差异；生成资产只从本分支完整源码重建。此片不改API、SQL、IAM87/Audit39/PaaS7或`contractRevision=37`，也不导入MOCK角色预览路径。

LIVE删除只接受准确Role ID、Account、名称、下一resourceVersion、非负安全整数撤销数量及有效删除时间的`RoleDeletion`。成功后先关闭原确认框并保留独立完成页，展示服务器返回的稳定身份、原request、结果修订、撤销直接附件数及时间；只有明确“完成并返回角色列表”才独立读取目录。目录为空不是原命令完成证明。UNKNOWN保留当前工作流中的同一冻结请求显式重试，不换request ID；替换client后的迟到成功或失败不能显示回执或导航。该片不新增跨刷新回执查询或通用恢复接口。

消费端先只采用测试，在旧生产实现上准确得到三项失败：没有完成回执、错误Account响应被当成成功、替换client后的迟到结果仍导航。采用生产增量后，同一Role组件28项通过15.69秒；连同现有AccountAccessRenderer与HTTP客户端共三个文件533项通过116.01秒，使用Node22.22.2、单worker和原测试预算。类型、lint、架构、234组对比度及八项导出边界测试通过；未设置与显式`0`的两次生产构建均限两个worker、生成59页，324项导出逐字相同并与重新生成的嵌入资产一致。Go UI包与架构测试分别通过1.396/0.762秒，UI vet及diff检查通过。该固定消费提交的独立CI终态已确认，准确SHA与日志审计边界归[011](FEAT-IAM-011-acceptance.md#当前独立ci)，不继承donor计数或补造完整日志证据。真实Role删除的页面最终提交、准确级联效果、唯一outbox/Audit与完整租户链仍未验收；既有R1/R2不替代它，当前已接受签名发布的状态也不改变。

2026-10-24固定`d8d75b849b553ad114f0e8aee9f3daf61ca59f1b`在原`TestIAMRoleLifecycleConsoleBrowser`和同一真实进程旅程内闭合该缺口。全新PostgreSQL 18.6使用固定镜像摘要、1 CPU、768 MiB及PIDs 192；管理员和成员使用两个独立浏览器标签，避免管理登录覆盖待验证的Role会话。R1/R2既有创建、Trust、权限上限、附件、承担、业务Allow/Deny、准确Session撤销及显式返回USER全部重新通过后，管理员从页面恰好提交一次资料更新、一次Trust替换、停用与启用各一次、删除一次，并在完成marker前保留服务器Role删除回执。页面把名称改为`Browser lifecycle role managed`、说明改为`Browser managed lifecycle`、会话时长改为1800秒；创建页文案同步明确显示名可改而稳定Role ID不变。

该门禁以race模式实际PASS234.30秒、package237.753秒。独立后验证明Role最终版本7、删除前状态ACTIVE、墓碑存在、直接附件撤销数1、Trust历史2版；删除后准确Role读取403，已保留的Sibling RoleSession在IAM与PaaS下一请求均401，旧会话未复活。RoleUpdated、RoleTrustSet、RoleDisabled、RoleEnabled、RoleDeleted与既有创建/承担/撤销事实各有准确目标和actor，outbox全部投递且租户Audit链完整验证。完整前端门禁另通过81个文件/2123项Vitest、9项Node测试、类型、lint、架构、234组样式对比，以及两次322文件生产导出与嵌入树逐字一致。专属数据库容器按准确标签停止并由`--rm`回收；该结果接受Role资料/Trust/停复用/删除页面，不外推为签名APISIX、跨Account、角色链或服务/外部身份Trust。

### User删除回执与同标签页未知结果保护

此片承接IAM-UI-03、10、12及[003的不可逆User删除](FEAT-IAM-003-account-identities.md)：只替换既有LIVE删除客户端和页面结果处理，不修改后端API、SQL或完整Profile。目标必须先停用，再按准确resourceVersion确认删除；Root、当前actor和平台受保护身份不进入普通删除流程。成功只接受准确Account、User、loginName、下一版本及有效deletedAt的`UserDeletion`，独立展示服务器完成回执，显式完成后才重新读取目录。requestId是原请求关联信息，不伪称为响应返回字段；不编造级联数量。MOCK只操作隔离预览工作区，明确无真实服务器回执，不写LIVE恢复存储。

现有User删除没有等值重放或按requestId查询完成结果的入口，因此不能复用Role的重放按钮或User资料/状态的完成GET。发送前须在同标签页sessionStorage保存并读回严格有界的非秘密原意图：Account、actor、User、loginName、expectedResourceVersion和commandRequestId。存储不可读写、损坏、错误归属或同目标已有意图时关闭删除，不影响无关读取；不把不可用当作无记录。导航、组件重挂、reload及同owner重新登录保留原意图，其他owner不展示或清除；当前Session/repository另行围栏迟到响应。

网络、协议或服务故障后的UNKNOWN不自动或手工重发，也不换requestId。首次拒绝只有匹配当前IAM协议的状态码和封闭错误码才能释放原意图；格式损坏、缺少有效错误码或状态/错误码不匹配均保持UNKNOWN，不因裸401/403而清记录、退出或开放新意图。403、404、目录缺失、后续冲突或权限改变均不证明已经UNKNOWN的原命令结果；只展示原意图和调查线索，不伪造恢复成功或权限审批。已验证成功即使本地清除失败仍保持成功回执，同时关闭继续删除。sessionStorage只保护同标签页连续性，不承诺关闭标签页、清除浏览器数据、跨标签或跨设备的持久性；服务器授权、版本和墓碑仍是权威。

消费验收覆盖准确wire与错误回执、先写存储再POST、不可用/损坏/已存在记录零写入、导航与同owner重新登录保留、owner切换和迟到结果、成功后清除失败，以及独立MOCK精确名称确认。本地目标版本已经过期时，必须在存储和HTTP之前返回明确冲突；零副作用不能误报为已发送命令的UNKNOWN。真实IAM最终删除、不可逆凭据/会话效果、资源归属与唯一outbox/Audit仍须独立进程和浏览器后验，组件测试或MOCK截图不替代。

独立LIVE验收沿用`test/authorityprocess/process_e2e_test.go`的真实IAM/Audit/PaaS、受限数据库登录和同源浏览器入口，新增目的限定的`TestIAMUserDeletionConsoleBrowser`，不另造环境框架。`MATRIX_IAM_USER_DELETION_BROWSER=1`显式启用，`MATRIX_IAM_USER_DELETION_BROWSER_OUTCOME=NORMAL|RESPONSE_LOSS`选择两条分别使用全新数据库的旅程；每条只有一个准确停用User、一次页面删除POST。API只准备合成身份、业务资源和停用前置条件，不代替页面提交。正常旅程须呈现与实际响应相符的不可变收据，显式完成后独立读取目录；响应丢失旅程在真实事务成功后截断响应，同标签页导航、reload和同owner重新登录均保持UNKNOWN与原意图，零重发、零虚构完成查询，不能因目录缺失推断成功。页面观察归UX，线上的请求/响应计数和权威后验归IAM；完成marker本身不是验收证据。

前置条件先证明目标的密码、多个Session、RoleSession和AccessKey实际可用，再经现有状态API停用并证明下一请求拒绝。删除后独立检查唯一tombstone、版本恰增一、密码材料移除、Key秘密清除和关联附件终止；旧密码、原Session、RoleSession和Key均不得获得访问。停用已造成的拒绝不得归功于删除，也不把历史RoleSession发行记录仍存在等同于仍有效。目标曾创建的租户应用、配置及Operation通过另一有效身份读取，原归属、创建者与内容保持。每条原request只允许一条`iam.user.deleted`成功outbox及相同Audit记录；Key级联事实按现有封闭动作单独核对，不误称所有动作总计一条。成功事实须绑定原actor、target、requestId和允许的IAM决定，完整租户链必须验证通过。

本片只证明当前发布契约，不重跑已移除的全历史schema链，不新增完成API或改变原删除重放语义。真实浏览器之前先跑观察器的正常、真实半截响应、重复写入和不匹配回执负向检查；重型旅程串行、唯一命名、显式限额。每次结束只按准确身份清理该次新建的进程、容器、网络和临时目录，不复用或触碰此前工具明确拒绝清理的历史残留。此片独立于AccessKey/Role本轮闭环，不扩大其验收范围。

固定`571692dd277317091af077beba79fe13f509738d`只补充并修正上述process测试owner，没有改变生产UI/API/SQL/Profile。停用响应和权限投影分别解码到新值，避免省略字段在复用对象中保留旧值；合法MAC的停用User返回403，删除并清除Key材料后返回401，不能将两者或任意失败混作同一通过条件。正常/真实响应截断及六项负向观察检查最终race通过3.581秒，默认authorityprocess/architecture分别通过5.327/1.899秒，相关vet及diff检查通过；默认跳过的真实数据库/browser入口不构成验收。独立CI准确终态及其证据边界归[011](FEAT-IAM-011-acceptance.md#当前独立ci)。

固定`3afe9624808d323e2d8988dfd033d8544509183a`在两套相互独立的全新PostgreSQL18.6数据库中完成NORMAL和RESPONSE_LOSS真实浏览器旅程；每套限制为1CPU/768MiB/PIDs128和512MiB tmpfs，Go为GOMAXPROCS2、GOMEMLIMIT1024MiB，准确入口均为`go test -v -count=1 -timeout=35m -run '^TestIAMUserDeletionConsoleBrowser$' ./test/authorityprocess`。NORMAL页面只提交一次准确DISABLED User删除，呈现匹配登录名、稳定User ID、原requestId、版本4和删除时间的服务器回执；显式完成后独立目录回读不再包含目标。准确结果为`USER_DELETION_BROWSER_VERIFIED outcome=NORMAL request=ui-user-delete-d4fbbe7959e97d3ea212408c56871a71 user=principal-81984a5e26a70204e8851522579720fc version=4`，根测试280.99秒、包283.297秒。RESPONSE_LOSS页面也只提交一次；真实事务提交后响应被截断，页面保留登录名、稳定User ID `principal-cb32b18e54418f01365ae071f9661ceb`、原requestId `ui-user-delete-9cd0dedbcee1d28945f8e12dd052abd3`和提交版本3的UNKNOWN记录，经页面导航、reload及同owner重新登录仍完整存在，未重发、未换requestId、未调用完成查询，也未把目录缺失冒充成功回执。准确结果为`USER_DELETION_BROWSER_VERIFIED outcome=RESPONSE_LOSS request=ui-user-delete-9cd0dedbcee1d28945f8e12dd052abd3 user=principal-cb32b18e54418f01365ae071f9661ceb version=4`，根测试389.42秒、包391.715秒。两条权威后验都证明墓碑和版本恰增一、密码/Session/RoleSession/AccessKey不可再访问且Key秘密已清除、直接附件终止、租户应用/配置/Operation及Role信任历史保持、一条`iam.user.deleted`与一条Key级联事实绑定同一允许决定且完整租户Audit链通过。验收owner还显式发送`permissionBoundary:null`，使删除后登录名保留探针进入预期409冲突而非因缺少必填wire字段被400拒绝；这只修正测试请求，不改变生产契约。两次任务专属PG都在终态后按准确ID与标签清理。NORMAL与RESPONSE_LOSS因此分别接受，User删除的该组真实浏览器门禁闭合。

本分支选择性采用固定`8c40091ec1d48ecb81281c4ffa55d8bcd5b9ee9d`的17个前端路径及修正`09640c6cefce7361574206753fdb0b2bd1133847`、`3dec632876828d87a785319043881ff65f00ce5e`，保留五个既有差异文件及两条消费端协议回归；固定来源边界归[既有adoption owner](../../adoption/FEAT-007-control-plane-console.md)。旧HTTP客户端接受错误Account回执的回归先以1.63秒失败；初始增量的四个相关文件727项通过176.89秒后，额外协议回归仍准确暴露两个403错误码清除原意图的缺口，以6.29秒失败。采用目的限定状态/错误码分类后，同两条回归以6.90秒通过，三个受影响文件535项通过91.76秒。随后仅先采用本地过期版本回归，旧生产实现以7.96秒暴露冲突误报UNKNOWN；采用对应一行修正后，该项与两条协议回归共三项以6.98秒通过，均证明不开放另一删除意图。

Node22.22.2、2GiB/单worker下类型、lint、架构、234组主题对比度及八项导出边界测试通过；最后一行修正后再次通过类型、受影响文件lint及架构。两次限两个worker的生产导出在preview未设置与显式`0`时324文件逐字一致，57项segment路径规范化，重新同步的Go嵌入与324项生成文件一致，build ID为`matrix-a6f26f9b65bd7e6b26c1`。最终Go UI/architecture分别1.611/0.877秒、UI vet和diff检查通过。本消费提交的独立CI准确终态已核对，证据归[011](FEAT-IAM-011-acceptance.md#当前独立ci)，不继承donor或前一Role切片的结果；后继`3afe96248`的NORMAL与RESPONSE_LOSS真实User删除浏览器证据见上，Profile与已接受签名发布不变。

## 验收

单独端口、独立 IAM/Audit/PaaS+PG18 的真实浏览器完成平台→root→管理员→成员→资源路径，涵盖授权、撤销、组继承、policy/version、role、key、TOTP、改密与多设备下线。资源路径必须创建当前产品目录实际支持的 PostgreSQL 18 托管实例，等待真实 worker 将其调谐到 READY 并完成 SQL 读写；目录可见、配额可见、命令进入 QUEUED/PENDING、伪造 endpoint 或仅数据库行存在都不是资源接入成功。403/401/409/503 对应页面状态，无空白/健康页代替业务。

前端类型/lint/组件测试/构建、正常桌面和 360px 路径随片验证。用户已将键盘专项降优先级，记录待补但不阻塞高优先级安全和业务流程；不得据此宣称键盘已验收。不得使用其他 Phase 的固定端口或运行实例。

### 企业与组织架构浏览器验证

2026-12-24，独立 PostgreSQL 18 和 IAM 上的 Chromium 完成企业开通、首登改密、部门层级维护、成员分配、用户组授权与移除、部门和成员独立搜索。检查桌面、360px 与 390px 视口的导航、组织架构和开通结果，清空部门搜索后折叠状态恢复。开发环境原安装保留现有账号和数据，通过真实网关验证平台首页、企业列表、开通向导取消和租户列表。写入测试仅在隔离环境执行。此处不覆盖正式发布门禁。

### 当前身份边界消费证据

2026-09-14，使用固定后端 `119f232e` 的当前响应结构更新原 HTTP 客户端测试，旧解析器因不接受 permissionBoundary 的三项正向流程先失败；修复后该 owner 的25项测试通过。新增门禁同时拒绝字段缺失、null 外层、错误 Account/User/User 修订、root 带边界、非法 Policy/版本/digest、额外正文/permit/selector；明确 null 不产生授权，合法引用也不加入 policySources。页面测试证明无普通授权时展示边界不会开放用户/策略目录，默认版本刷新、移除与读取失败分别替换或清除当前投影，不从边界策略名称计算许可。

本片全前端103项测试、类型检查、lint、架构及20组样式对比度检查通过；两次使用2 workers的静态导出一致，59个生成文件与 Go 嵌入交付物逐文件匹配。Go UI/架构 race、UI vet 与 Linux amd64 UI 构建通过。只变更现有 auth 客户端/domain/scene/renderer 和其嵌入产物，没有修改全局页面结构、样式、IAM API/SQL 或其他任务工作区。当前证据是客户端和组件/构建检查，不是独立真实浏览器、User 边界管理表单或完整 IAM-UI-04 验收。

固定 `ef51b1d509e7e38dfb2146416c7e057a97638765` 的 [Verification 34850453837](https://github.com/xiak/matrix/actions/runs/34850453837) 已通过 GitHub API 核实精确 SHA，Go、authority-process、node-process 全部 completed/success。该对象仅当前身份消费，不包含后续边界管理表单。

### 完整控制台快照集成

UX/UI owner固定`d7d6b09a4c056c5380d6e0c1d87b9fc97ab9a9e5`后，没有把其844个历史提交或后端/安装/文档状态并入本分支。隔离候选`db13087079b98d10dfcc544bc26d11b64d3df318`以独立CI全绿的`b377d34a282e581fb8cbdbc6461e7da31c10aaf5`为唯一父提交，只用同一树快照替换`app/ui/paas/**`：652个路径，范围外差异为0；候选UI树`e44e128e4c4776f37bdfd5af20a8a1712d7cf148`与UX固定源逐字一致。常规receive-pack两次得到GitHub 500后，候选通过Git Data API从IAM根树替换准确子树；取回后再次核对父提交、根树、UI树、路径范围和内容。当前分支以带来源记录的`74e3c0983`消费该候选，没有移动或改写任一原分支。

候选在IAM基线的独立临时检出中通过typecheck、lint、架构检查、228组多主题对比度、63/63文件共1155/1155项测试和3项归一化测试；Next 16.3.3生成47个静态页面、规范化45个分段，259个嵌入文件逐字一致；全仓`go test ./...`与`go vet ./...`通过。独立DEV在1280、390×844和320×720检查无页面横向溢出，移动操作收敛到统一Page actions，新建Account在内容区而非伪Dialog，320px详情保留身份事实，浏览器warning/error为0。临时预览、快照和归档均已删除，原UX MOCK预览未被替换。首次用工作区外`node_modules` Junction构建被Turbopack拒绝，改用候选目录内`npm ci`后上述生产构建通过；不能把该环境失败写成代码通过，也不能手改可重复生成的minified产物。

Account开通、状态与原主身份恢复客户端严格要求原`requestId`及目标`resourceVersion`，成功只消费裸`Account`；目标GET只表示当前状态/capability，不冒充命令完成回执。UNKNOWN冻结完整非秘密原意图并禁止重发写请求；同一原actor可以在当前来源，或在另一个浏览器/Session显式导入摘要后，以原`requestId`、operation和版本边界调用唯一completion GET。结果必须逐字段匹配，404、409或当前目标状态均不得推断成功，也不授权替换意图；401只失效准确Session。root恢复不改变Account状态或角色。未有真实endpoint的能力继续保持独立MOCK或失败关闭，不能借完整页面快照宣称后端已经实现。

### User 边界管理增量证据

UserAccess 的九项基础能力与附件撤销能力由同一事务的当前 PDP、准确 Account Root 关系和目标构造；每页仅读取一次 root 所属关系，不逐用户额外查询。新 set/remove 能力绑定 USER ID，缺失任一能力的严格契约/客户端投影拒绝。可用性只表示管理者可以尝试，不把“尚未设置边界”或所选 Policy 状态猜成写入成功条件。

专属 PG18（1 CPU、768 MiB、PIDs128、64连接）的原边界流程聚焦通过2.57s（父7.39s、包9.993s）：主账号实际 GET User 返回可管理，普通管理员在明确授予管理动作且边界允许后仍返回不可管理、实际移除仍403；停用目标后主账号能力保持且移除不启用。没有改变已有写事务、schema、函数形状、Audit action 或安装 profile。该聚焦能力检查不替代以下完整相关回归或后续真实浏览器，也不能用这些提示替代服务端授权。

同一专属 PG18 的全新独立数据库上，完整 IAM integration race 通过182.539s，保留组/策略容量分页、当前 schema/bootstrap 带数据重放、凭据/会话/恢复并发及平台保护；独立双 IAM/PaaS/Audit 真实进程 race 通过44.791s，保留两应用边界交集、下一请求撤权、真实受限登录和双租户资源/Operation/outbox/历史链。未运行未发布 schema1 逐版升级矩阵。全仓 Go race/vet、模块校验及 Linux amd64 构建通过；数据库门禁与广域构建串行。测试结束确认精确对象 ID/标签与零客户端后，仅删除本轮专属容器、网络和合成数据卷，没有用户或其他任务资源变更。

最终前端109项测试、类型/lint/架构/20组对比度通过；两次2-worker导出逐文件匹配59项嵌入产物。真实 HTTP 客户端测试覆盖 GET/PUT/DELETE 的方法/目标、无 Account selector、精确修订、错误归属/结果/版本拒绝，以及原请求重试字节一致。组件覆盖设置/替换/移除前确认、已授权目录选择、移除扩大权限的提示、读取失败不猜 NONE、陈旧 User 修订不提交、503 不报告成功且保留原 requestId、刷新后权限撤销停用确认、401 清除管理场景。最初重试测试复用了已经消费的 Response body，修正为每次返回新的测试响应后通过，未放宽生产解析。

固定 `6292fa09ad286960a1098ad3383a896c9374bffe` 的 [Verification 34853775664](https://github.com/xiak/matrix/actions/runs/34853775664) 已通过 GitHub API 核实精确 SHA，Go、authority-process、node-process 全部 completed/success。源码保持 IAM18/Audit12/PaaS1，UserAccess 新闭合能力集合需要客户端随固定对象同步，不能凭相同 schema 数字声称旧客户端兼容。仍不是完整 IAM-UI-04/010、安全委派或 Role 边界验收。

### User 边界真实浏览器验收

沿现有 authorityprocess 启动与安全门禁增加显式 opt-in `TestIAMConsoleBrowser`，使用全新合成数据库、实际受限 runtime 登录、IAM/Audit/PaaS 与两个 dispatcher 和嵌入 UI 进程。仅测试用 loopback 路由转发真实 API，不注入凭据、tenant selector 或授权响应；不代表 APISIX、签名安装或正式 release profile 验收。默认自动门禁不等待浏览器；手工 fixture 最多30分钟，超时失败，正常结束检查实际 set/replace/remove Audit 事实、当前明确无边界与完整链。页面行为必须另外观察，不能只凭 completion marker 或测试 PASS 宣称视觉通过。

首轮真实浏览器观察完成主账号设置 A、替换 B、明确移除，以及同一成员会话刷新后对应 A/B/无边界，正向 PaaSDeveloper 附件没有被当作边界或删除。普通 AccountAdministrator 能读成员，但边界区显示无操作权限且不提供设置/移除控件。受限 PG18 与独立进程 fixture 最终通过585.15s（包586.466s），两个设置事实和一个移除事实已投递且 Audit 链验证通过。此轮360px截图发现长 Policy/版本 ID 被裁切，未将该轮记为窄屏通过。

在原 auth renderer 的 detail/note 文本容器补可断行规则，109项前端测试、type/lint/架构/20组对比度通过，两次2-worker嵌入构建逐文件匹配59项。全新数据库与重建 UI 的第二轮浏览器，在实际360×800视口完成设置 A、替换 B、移除和同一成员会话刷新；截图显示完整换行，详情边界容器 clientWidth/scrollWidth均212，自身投影均262，右边界均在视口内。fixture通过154.51s（包155.986s），实际事实和 Audit 链再次验证通过。只证明该边界交互，不包括完整策略编辑器、所有错误页面或整个010验收。

集成后的工作树重新执行`npm ci`并从头通过`npm run check`：typecheck、lint、架构、228组对比度、63/63文件共1155/1155项测试、3项归一化、47页生产构建、45项规范化和259文件嵌入一致性均成功；随后以`GOMAXPROCS=2`通过`go test -count=1 -p 2 ./...`与`go vet -p 2 ./...`。本机Node 23.11.1不在项目声明的受支持engine范围，因此这些是组合回归证据，不是正式Node运行时或release验收。该快照当时尚未实跑平台→root→管理员→成员→资源的真实IAM进程浏览器路径；当前`0d9d0b12`已补足下述首个真实产品资源闭环，但慢响应/故障注入、completion receipt、跨浏览器reload后的UNKNOWN恢复、APISIX或签名安装仍未覆盖，不能把本次资源闭环扩大解释为IAM-UI-01–08整体通过。

固定`448400628734d4c708d7859492fba1cf1b663284`在原Verification工作流增加独立`console`作业，使用受支持的Node 22.22.2、固定npm 11.6.4执行干净`npm ci`、完整`npm run check`，并要求源码与259个嵌入文件无生成差异；后端原串行门禁及资源预算未变。[Verification 37644376405](https://github.com/xiak/matrix/actions/runs/37644376405)首轮中`authority-replacement`和`authority-replacement-qualification`因GitHub runner连续五次获取失败而在零runner、零步骤状态结束，其余实际执行作业（包括`console`）均成功；整轮终态后仅通过官方failed-jobs入口重跑这两项及依赖汇总。attempt 2已核对精确SHA、16项全部completed/success，两个替换作业均取得runner并真实通过，最终`authority-process`成功。该证据接受受支持Node运行时上的独立控制台构建/测试门禁，不替代上述真实IAM浏览器、故障恢复、APISIX或签名发布缺口。

### 当前 UX owner 快照集成

2026-10-11，当前 IAM 分支选择性采用 UX/UI owner 的固定代码`76a0dcfb7912061977e3805c87d881bfdd35a0dc`，经本分支既有产品运行时与控制台源码合并后形成`0b7823265c3ec0da64976210bd47019ed43b8b0a`。采用范围仅为本 FEAT 与`app/ui/paas/**`的产品目录、实例详情、终止流程和生成资产；没有导入 UX 分支的后端、API、SQL、安装状态或 checkpoint，也没有把本分支的 UI 工作反向写入 UX/UI 工作区。
- 2026-10-12 继续选择性采用 UX/UI owner 的固定修复`be5f383ba517de90dcba71a6f884f34d8f4290f6`，只合入资源阶段与 Operation 阶段的合法配对、负向契约及相应控制台源码；嵌入资产由本分支自身源码重新生成，没有直接搬运 UX/UI 分支的生成物或工作区状态。
- 2026-10-12 继续 `ADAPT` UX/UI owner 的固定修复`01f5241ee2d4b604a13c7fae05b2e301c9b15d9b`：安装目录只以`service-installations`作为必需读取，`offerings`、`regions`与`quota-entitlements`各自失败关闭为缺少辅助显示信息而不阻塞稳定资源ID和精确详情入口；详情仍须独立读取真实实例，不能复用目录摘要。固定源中的旧服务角色Action测试数据同时替换为当前契约命名。没有导入其已被本分支后继替换的终止轮询、Operation阶段解释或生成资产；嵌入资产只从本分支最终源码重新生成。
- 2026-10-13 继续 `ADAPT` UX/UI owner 的固定`b28ef9c565e4e382302a67b62ceb4a6c1d6e2475`。其父`e14dec6351b759327cffc22105a0e1276b77ab8e`的`app/ui/paas/_frontend/src`与本分支固定`44b4ac334c0486feb32cf325b992f03b03723a60`逐字一致；只采用既有 auth application/domain/renderer/repository、消息、Wizard和重生成嵌入资产，不导入对方后端、API、SQL、FEAT或checkpoint。Root-only LIVE User创建冻结当前Account、调用Session、完整输入和requestId，显式`permissionBoundary:null`，严格核对创建响应后精确重读；不确定结果只能由同一Session重放原请求，换Session/repository清除秘密。首次通知地址严格接受`FIRST_ADDRESS`与`expectedResourceVersion=0`，不再沿用缺少purpose/version的旧wire；`REPLACEMENT`仍要求其正版本，二者不能互换。
- 2026-10-13 继续 `ADAPT` UX/UI owner 的固定`1fa26c88469ae6f77960e381ca852fe1e7c029a7`；其父即已采用的`b28ef9c565e4e382302a67b62ceb4a6c1d6e2475`。只采用六个既有auth domain/repository/renderer/application源码与由该源码生成的319项嵌入资产，逐路径核对固定对象一致；不导入对方后端、API、SQL、FEAT或checkpoint。TOTP首次绑定只接受服务端`INITIAL_ENROLLMENT`，重新绑定只接受`REPLACEMENT`；错误或缺失purpose整体拒绝，不能把首次绑定误判为非法响应，也不能放宽替换语义。
- 2026-10-14 继续 `ADAPT` UX/UI owner 的固定`11151a06aa920438ae9d9f55252ec203a1f491d8`，其父`ca08dcc4fac9c85e29b89524f103a1e0d2a882fd`与本分支父`2566c22d7ab03e7bcbfd4ef8891af3427033018d`在所选17个auth源码、测试和消息路径上逐项相同；只采用这些路径及其完整生成资产树，不导入对方后端、API、SQL、FEAT、adoption或checkpoint。集成固定`d02c43c31861ba5639da12a416f654a9da9c92a4`的`frontend/src`树为`06cb3f1ddfabbd5a7bd1517bd7a791a6bace09d2`、当时采用的嵌入资产树为`41d4fc1eb54f5ec4cc908bfcd30dadb60bb16605`，均与UX固定对象精确相同；GitHub固定对象共17个所选源码条目和299个有变化的生成资产条目，该嵌入资产树实际为319个文件。LIVE交互明确区分`REMOVED`与从未绑定，换绑/移除操作以原Session、原意图和请求开始阶段围栏迟到响应；移除后的同一USER仅能凭当前密码与已验证地址重新开始`INITIAL_ENROLLMENT`，不会恢复旧因子或旧恢复码，也不会把强制绑定误作普通换绑。
- 上述集成已在本分支使用Node 22.22.2通过四个相关测试文件387项、typecheck和架构检查，并从仓库根目录通过`GOMAXPROCS=2 go test -count=1 -p 2 ./app/ui/paas/...`与`go vet -p 2 ./app/ui/paas/...`；UX固定源另有70个文件1439项、lint、228组主题检查、生产构建及319项嵌入等价证据。两者都不替代换绑/移除/重新绑定的真实浏览器、SMTP、Audit和签名发布门禁。`d02c43c`的独立Verification真实发现嵌入资产漂移；修复固定`06a51099d9e99325b171d2b5692dbfc56a952cf8`从同一`frontend/src`树在干净Node 22.22.2构建后只重新生成完整319文件边界，产生1个99%相似度chunk重命名和234个引用文件更新，新资产树为`b738209ec6e7c53e84fa1e330c3ac1e3f0ef02b1`；没有前端源码、API、SQL或后端改动，本地嵌入等价与Go UI test/vet通过。包含该修复、后继个人安全浏览器门禁及CI预检编排的固定`ad83baa59a599d5b24675b4990c21590e27984eb`之[Verification 38551998246](https://github.com/xiak/matrix/actions/runs/38551998246)已核实精确SHA，Go、console、node、PostgreSQL HA、十二项authority lane及最终汇总共18项全部`completed/success`；默认CI仍不运行显式opt-in浏览器fixture。
- 本分支增加一条缓存命中回归：若安装目录请求已经提交，而后续导航使原prepare失去当前revision，目录结果仍可进入缓存，但下一次进入安装目录必须启动尚未成功加载的三个辅助请求，不能因必需目录已命中而永久遗漏。本片定向4文件274条、完整63文件1189条及3条导出归一化用例通过；typecheck、lint、architecture、228组主题对比、47页生产导出、259个embedded文件等价和Go UI test/vet通过。完整Vitest仍报告若干既有测试未等待React `act`的警告，已交UX/UI owner清理，不能把本结果记为“无警告门禁”。只具备installation目录与精确详情权限、明确缺少三个辅助目录权限的真实PostgreSQL浏览器路径仍须在集成后独立实跑。
- 当前托管产品运行时契约固定到 IAM 产品实现来源 `4dea30e79cfd6693df149ea40eaa876c113814eb`，包含 `postgresql-18`、`mysql-8.4`、`elasticsearch-8.19` 与 `rabbitmq-4.1` 四个正式 offering；其准确版本分别为 PostgreSQL 18、MySQL 8.4 LTS、Elasticsearch 8.19.23 与 RabbitMQ 4.1.8。控制台与隔离 MOCK 必须用正式产品名称、版本、规格和产品类型说明同一信息架构，不得标为示例、占位或即将上线；LIVE 目录仍只渲染产品服务实际返回的项，不能用 MOCK 补齐。实例严格读取要求 `resourceVersion` 与 `operation.kind=PROVISION|TERMINATE`，资源阶段和操作阶段按两套状态机显式配对：PROVISION 的 `PENDING / PROVISIONING / READY / FAILED / ROLLBACK_FAILED` 分别对应操作 `PENDING / PROVISIONING / READY / FAILED / FAILED`；TERMINATE 的 `TERMINATION_PENDING / TERMINATING / TERMINATION_FAILED / TERMINATED` 分别对应操作 `PENDING / PROVISIONING / FAILED / READY`。因此 `TERMINATED + TERMINATE/READY` 是终止操作成功完成的合法形状，不得误判为协议错误；任何缺失、未知或其他矛盾组合整体失败关闭。
- 实例终止消费产品侧 `POST /managed-services/v1/service-installations/{installationId}/termination`，浏览器只发送当前 bearer 与冻结的 `Idempotency-Key`，不发送 Account、资源版本或请求体。允许从 `READY | ROLLBACK_FAILED | TERMINATION_FAILED` 发起；内容区先核对准确实例、产品、区域、观察到的资源版本和幂等请求，并要求输入实例 ID，永远不使用 Dialog。`TERMINATION_PENDING | TERMINATING` 只表示平台已接受并异步清理，不能显示为删除完成或提前归还配额；`TERMINATED` 后产品会物理删除容器、网络、持久化数据和托管凭据，并从权威目录移除实例、归还配额。网络或协议未知结果冻结原实例与幂等键，只允许以该公开键查询准确的 `INSTALLATION_TERMINATE` 完成结果；恢复读取不重发终止、不由回执补造当前实例状态，查无结果也不解锁新的写入意图。401、403、404、409 与无效输入局部失败且不改写意图。轮询 404 只有在同一个正在终止的实例上才解释为需要重读权威目录，不能因另一实例正在终止而吞掉普通创建／读取错误。
- UNKNOWN恢复只保存经过严格解码的非秘密原意图并绑定当前Account和有效身份；同源浏览器可保留该意图，不同浏览器来源只能显式导入完整摘要，再以原公开`Idempotency-Key`读取结果，禁止重新提交写请求。固定`964d7c85d2e9249541996d22b9b2d9b9189922ab`替换未接受的早期后端候选并实现服务端能力：`GET /managed-services/v1/command-results/{commandType}`只接受`QUOTA_ACTIVATE`、实例创建/终止和服务Role绑定/解绑五类命令，结果限最近七天、最多100项，且只返回原公开`idempotencyKey`、命令类型、服务端不透明输入承诺、`IN_PROGRESS|SUCCEEDED|FAILED`、非秘密目标、可选Operation/Binding及完成时间。公开幂等键独立于按动作域确定性派生的IAM私有request ID；浏览器只按原始键关联，绝不复制私有派生算法或把私有ID当作原始键。直接前驱中的服务Role命令没有保存可证明的原始键，因此默认不出现在查询中；只有同一当前主体、动作、目标和原始键在当前授权下精确重放，且前驱document/digest完全匹配，才可在不改写旧事实、摘要或终态的条件下关联该键。查无结果不表示可用新意图重发。Account和当前USER/ROLE身份都由当前IAM凭据推导；USER不能读取同Account另一USER的结果，ROLE只能以同一Role和原始主体谱系读取前三类命令，服务Role变更仍只允许原USER。Role历史由当前PaaS服务凭据调用IAM私有入口并逐项核对安装归属、用途、binding与不可变事实；不得以caller selector、平台身份、通用命令名或404推断原命令未提交。该接口不是授权permit，也不是通用回执框架；页面消费和真实跨来源门禁由下述切片验收。

- 完整Profile仍为IAM85/Audit39/PaaS7、`contractRevision=35`；本次是首版发布前对同一未接受形状的替换，不再增加schema/revision。早期候选五进程运行暴露了“把IAM私有派生ID误标成公开幂等键”的语义缺陷，不能继续作为UNKNOWN恢复验收。固定`964d7c85d2e9249541996d22b9b2d9b9189922ab`已在本任务专属PostgreSQL 18通过93.555秒完整IAM HTTP纵向门禁和55.529秒Role门禁；包含该修复的基线`c108dff3069c90bfd0c49eb868276d8d617face8`之[Verification 38406821134](https://github.com/xiak/matrix/actions/runs/38406821134)已核实18项全部成功。`355815f3d992edaf4f677374d7407554bd96ec7f`补齐页面和真实跨浏览器门禁，但其[Verification 38504465450](https://github.com/xiak/matrix/actions/runs/38504465450)最终为cancelled：16项业务作业成功，`authority-recovery-window`在测试未产生PASS/FAIL前被外部取消，依赖汇总正确失败；不得登记为精确SHA整轮通过。后继`91af2972fb16d6727845fc06c9485f8ea62ca80c`的[Verification 38511351736](https://github.com/xiak/matrix/actions/runs/38511351736)已核实18项全部成功；同Profile签名A/B、APISIX后端消费者和离线生命周期也已由下述固定门禁验收，但页面只完成签名入口增量路径，不能提前登记整个FEAT发布通过。

该终止修复在本分支通过完整前端门禁：typecheck、lint、架构、228组多主题对比度、63个测试文件共1188项测试、3项归一化、47页生产构建、45项规范化和259文件嵌入一致性全部成功；`GOMAXPROCS=2`下`go test -count=1 -p 2 ./app/ui/paas/...`与`go vet -p 2 ./app/ui/paas/...`也通过。本机Node 23.11.1超出项目声明的受支持范围，只作为组合回归。精确提交`a06de4c8b82ddc1ed43221bc5745bb60850d85d8`的独立`console`、`go`、`node-process`和`installation-postgres-ha`作业成功，但同一[Verification 38158014907](https://github.com/xiak/matrix/actions/runs/38158014907)中的`authority-managed-products`与`authority-runtime`失败，汇总作业随之失败并使整轮终态为cancelled；因此不能把局部成功写成精确SHA独立CI验收。后继测试证据提交仍需以自身完整独立CI收口。

同一精确源码的[Verification 38107642768](https://github.com/xiak/matrix/actions/runs/38107642768) attempt 1没有通过：`authority-runtime`的“保留数据与真实authority进程”步骤以exit 1失败，依赖汇总随之失败，其余15项成功；匿名日志只提供退出码，不能推断业务原因。本任务随后在独立、限额PG18上以相同选择器完整复跑该lane，restricted DSN、IAM82→83保留数据、独立IAM/Audit/PaaS进程、容量归因及调度、明文检查和TOTP备份进程均通过，package为411.519秒；这份本地结果不回填attempt 1。整轮终态后只通过GitHub官方failed-jobs入口重跑失败lane和汇总，attempt 2的`authority-runtime`两段均真实执行并通过，最终17项全部`completed/success`。该独立CI接受受支持Node上的console构建和当前后端组合门禁，仍不替代下述LIVE浏览器路径。

同一精确源码已组装并验签当前`83/37/3+r31` A/B，在本任务独立离线Docker引擎完成效果型生命周期和引擎重启后的只读复验。该运行的唯一事实与边界由[FEAT-005当前UX快照发布消费者门禁](../FEAT-005-offline-platform-lifecycle.md#current-ux-snapshot-release-consumer-gate)维护；这里只确认嵌入控制台是实际签名发布内容，不把安装通过写成页面业务通过。

该快照集成轮次没有取得受支持的受控浏览器驱动通道，fixture在产生完成标记前停止并清理，未把静态页面观察冒充验收。后继`0d9d0b12`已用受控浏览器完成下述真实产品资源路径；该后继证据只关闭精确资源闭环，不回填此前中止的运行，也不替代其余页面、故障和恢复场景。

### LIVE Account、Root 与 User 浏览器闭环

固定UX/UI对象`b28ef9c565e4e382302a67b62ceb4a6c1d6e2475`应用后，本分支聚焦运行User创建、HTTP解析、renderer与Wizard四个测试文件共280项通过；typecheck、lint、architecture和228组主题对比通过。该本地预检使用Node 23.11.1，不在声明的正式Node范围，因此不替代后继精确SHA的独立`console`门禁；固定源报告的完整68文件1299项、59页/57段导出及319项嵌入等价也只作为donor审查输入，不能替代本分支验收。

本分支新增显式opt-in `TestIAMIdentityConsoleBrowser`，沿既有authorityprocess owner启动独立PostgreSQL 18、真实受限IAM/Audit/PaaS、dispatchers与嵌入UI，只省略已被重型门禁接受的托管产品worker和四产品provisioning。测试仅通过API预种另一个Account内的同名User；目标`browser-live-account`、不可转让Root `browser.live.root`和普通User `browser.live.user`必须由浏览器页面创建。测试用同源loopback只转发真实API，不注入credential、Account selector或授权结果，不是APISIX。

2026-10-13，全新专属PG18数据库上的真实浏览器从平台`admin`进入租户目录，页面开通`browser-live-account`并显示ACTIVE与Root；Root初始凭据真实到达强制改密页，改密因浏览器安全边界由同一真实IAM HTTP接口完成后，以正式密码进入当前Account。Root随后通过三步LIVE向导显式选择无权限边界，创建零策略、零组、零AccessKey的`browser.live.user`；用户目录显示待改密，子账号以`browser.live.user@browser-live-account`真实到达强制改密页，改密同样由真实IAM HTTP接口完成后通过UI重登。账号菜单显示准确Account、USER和主体ID，零授权用户读取控制面被真实403拒绝。

完成标记后，门禁独立拒绝Root/User旧密码和无realm同名登录，验证另一个Account同名User只能以其自身realm登录且主体ID不同；读取目标Account、Root/User、无附件/无边界、Root不可列平台Account目录和PaaS Application拒绝，并等待`iam.user.created`进入目标租户Audit链后完成链验证。fixture通过215.79秒，package通过219.306秒。该证据接受IAM-UI-01/02中上述精确路径，但不把浏览器最终改密提交、资源授权、APISIX或签名发布写成已验收；TOTP、通知地址和多会话撤销由下述独立后继切片验收。

### LIVE 本人安全与会话浏览器闭环

UX/UI固定`1fa26c88469ae6f77960e381ca852fe1e7c029a7`在当前集成树上的四个相关测试文件共318项通过；其严格解析`INITIAL_ENROLLMENT`与`REPLACEMENT`，前者允许首个TOTP认证器以`expectedResourceVersion=0`开始，后者要求已有正版本，错误purpose失败关闭。本分支的真实浏览器门禁沿用已完成改密的`browser.live.user@browser-live-account`，通过真实IAM HTTP注册并验证`browser.live.user@matrix.test`，开始和确认TOTP绑定，逐次显示10个恢复码并明确确认后清除，再分别完成两次密码+TOTP登录。会话页显示两个准确的`PASSWORD_TOTP`会话；第二个会话执行“结束其他登录会话”后，页面报告撤销1个并保留当前会话，第一个浏览器窗口在下一次受保护请求立即回到登录页，第二个窗口继续读取本人安全设置且显示通知地址`VERIFIED`、认证器`BOUND`修订2。

显式opt-in `TestIAMPersonalSecurityConsoleBrowser`使用全新专属PostgreSQL 18数据库、真实受限IAM/Audit/PaaS、dispatchers和嵌入UI；fixture通过216.41秒，package race通过220.238秒。浏览器完成标记后，门禁直接读取权威状态，核对通知地址修订1、唯一已绑定TOTP认证器修订2、一个仍有效和一个已撤销的`PASSWORD_TOTP`会话、准确请求前缀及安全Audit事实；同时继续拒绝无realm同名登录、另一个Account身份混用、零授权User读取平台Account目录或PaaS Application，并验证目标租户Audit链。首次运行到TOTP登录前暴露测试fixture在同一`pgx.Conn`仍有活动Rows时查询时钟的错误；修复为先收集并关闭Rows再生成验证码，重新从空数据库全程通过，没有改变生产事务或契约。

测试通过受保护的本机握手读取IAM数据库时钟并用同一标准TOTP算法生成一次性验证码，只证明真实challenge、重放边界、会话和Audit契约，不是SMTP投递，也不是外部手机认证器验收。其余慢响应或故障矩阵、APISIX入口及签名离线安装后的浏览器路径仍未由本切片覆盖；跨浏览器UNKNOWN由下述独立切片证明，已验签包包含嵌入控制台仍不能替代页面效果门禁。

2026-10-14，扩展后的同一显式opt-in门禁在全新专属PostgreSQL 18数据库上通过：fixture为1296.36秒，race package为1299.901秒。浏览器A完成通知地址验证、首次TOTP绑定及第一次MFA登录；不同`localhost`来源的浏览器B完成第二次MFA登录，并通过“结束其他会话”原子保留当前会话、结束另一个会话，产生唯一`iam.session.others-revoked`事实。B随后用当前密码和原因子完成用途限定证明，换绑到新因子并重新登录；再主动移除该因子，验证密码登录只恢复当前身份、不复活旧因子或恢复码，最后用已验证通知地址和当前密码重新绑定第三个因子并完成第四次MFA登录。

门禁最终核对通知地址修订1、TOTP状态修订5、三代因子中一项ACTIVE/两项REVOKED、三批恢复码中一批有效/两批撤销、唯一当前`PASSWORD_TOTP`会话且没有有效纯密码会话，以及contact/bound/replaced/removed/session-others-revoked事实的准确数量和完整租户Audit链。测试遵守服务端共享的五次/十分钟TOTP尝试预算，在真实窗口到期后继续，没有改数据库时钟、预算行或业务状态；观察器只跟踪尚未过期的登录challenge，并按因子代次复用对应测试码，不能把重试误记成后续因子。该证据接受普通换绑、主动移除和移除后的受限重新绑定，不替代真实SMTP、外部认证器、受保护Root/平台身份丢失全部因子后的目的限定恢复与强制重新绑定，或当前签名APISIX页面门禁。

固定`49bbada391e6e11c9de0c94bed97ab9be9a48128`继续扩展同一显式opt-in门禁：第四次MFA登录后，浏览器从本人安全页发起`RECOVERY_CODES_REGENERATE`，用当前密码与尚未消费的新鲜TOTP完成两分钟用途限定证明，生成新的十条一次性恢复码，明确确认保存并清除页面材料。全新专属PostgreSQL 18上的fixture为1298.24秒，race package为1301.752秒；浏览器标记后门禁等待共享五次/十分钟预算按数据库真实时钟自然重开，再执行独立MFA登录和权威后验，没有重置预算行、修改时钟或放宽生产限速。

最终状态为四批恢复码中一批有效、三批撤销；恰好一条重新生成记录、一个已消费的用途证明、一条安全通知及一条`iam.recovery-codes.regenerated` outbox/Audit事实，requestId保持`ui-recovery-codes-regenerate-`前缀。验证器仍是修订5且唯一当前会话为`PASSWORD_TOTP`，没有隐式授权或跨realm身份混用，租户Audit链完整。该证据只接受已登录普通User的恢复码重新生成，不接受使用恢复码完成自助登录恢复、账号强制MFA、真实SMTP/外部认证器、受保护身份全部因子丢失恢复或签名APISIX页面组合。

固定`3e9324389`在同一既有测试owner增加封闭的`FORCED_ENROLLMENT`选择器；空值仍运行原本人安全生命周期，非法值在业务准备前失败。全新专属PostgreSQL 18上，Root只创建零策略、零组、零AccessKey的普通User；另一个专用操作员只通过准确Account资源上的`iam.security-settings.read/update`自定义策略完成真实TOTP step-up和完整安全设置版本替换，把`requiredForUsers`从false推进到true。规则更新结束操作员Session并撤销目标User原纯密码Session；浏览器随后以目标User登录，只获得受限`ENROLLMENT`挑战，不先创建普通登录Session。

页面在父挑战绝对期限内完成`FIRST_ADDRESS`验证、初次TOTP绑定、十条一次性恢复码确认清除、强制重新认证及正常密码+TOTP登录。真实运行暴露前端曾把挑战范围内、受父挑战截短的联系人验证期限误要求为精确十分钟；后端已正确提交`PENDING`。修复仅让challenge-scoped `FIRST_ADDRESS`接受大于零且不超过十分钟的期限，普通`FIRST_ADDRESS`与`REPLACEMENT`仍严格十分钟，并覆盖开始、确认、零期限和越界拒绝。相关HTTP、登录渲染及Session provider共313项通过，typecheck、lint、两次确定性生产导出和322项嵌入等价检查通过。

同一内嵌控制台的真实浏览器fixture/package分别通过67.43/69.570秒。完成标记后，门禁核对联系人修订1、唯一ACTIVE因子修订2、一批十条未消费恢复码、一个已消费的受限ENROLLMENT挑战、一个已消费的普通LOGIN/TOTP挑战、唯一当前`PASSWORD_TOTP`会话、零当前或旧安全设置版本的纯密码会话，以及各一条页面联系人验证和因子绑定事实；旧密码、无realm同名登录、跨Account同名混用、PaaS资源读取和隐式Policy来源继续拒绝，目标租户Audit链完整。准备阶段的首次密码替换仍由真实IAM API完成，未冒充本轮浏览器最终改密；短期代码交接只证明本机受保护测试握手，不是SMTP或外部手机认证器验收。

固定`5ef1c4decb4eb036b7863399e199a983e105a69e`在同一显式opt-in owner增加封闭的`RECOVERY`选择器。准备阶段只经公开IAM API建立已完成首次改密、已验证通知地址、一个ACTIVE TOTP因子和一批十条一次性恢复码的普通User；浏览器以密码进入LOGIN/TOTP挑战后明确选择“无法使用当前身份验证器”，提交一条已保存恢复码，绑定新的TOTP因子，逐次展示并确认保存十条新恢复码，再以密码和新因子完成强制重新认证。页面最终显示“身份验证器已绑定”及新因子重新登录说明，不再落入共享重新认证页的“密码已更新”错误文案；正常确认和完成结果查询恢复两条路径都显式保留`FACTOR`原因。

全新专属PostgreSQL 18上的fixture/package分别通过144.83/148.381秒。完成标记后，权威后验核对密码义务未改变、TOTP状态为`BOUND`修订4、两代因子恰好一项ACTIVE且原因子REVOKED；两批恢复码恰好旧批次撤销并仅消费一条、新批次ACTIVE且十条均未消费；唯一活动Session为新因子的`PASSWORD_TOTP`修订4，零活动纯密码Session。恢复记录恰好一条且为`COMPLETED`，来源LOGIN/TOTP挑战和受限RECOVERY/ENROLLMENT挑战均已按用途消费，两类安全通知、`recovery-started`与`recovered`事实及完整Account Audit链准确；无realm同名、跨Account同名、隐式授权和PaaS访问继续拒绝。旧Session撤销和开始/确认响应丢失仍由既有双IAM进程门禁拥有，本轮不复制后端矩阵。

同一固定源码通过完整前端门禁：81个Vitest文件2123项、9项静态导出脚本测试、typecheck、lint、architecture及234组light/mixed/dark对比度全部通过；未设置和显式`0`两种production preview的322个文件逐字一致，嵌入控制台与生成物完全匹配。该本地证据和真实浏览器实跑不替代精确SHA独立CI、当前签名APISIX组合、真实SMTP/外部认证器或受保护Root/平台身份全部因子丢失恢复。

固定`9bb412e10eeec1878ea3365b30c2d1f1f18947b1`在同一显式opt-in owner增加封闭的`RECOVERY_REQUIRED`选择器，并把强制MFA准备复用为一条最小权限边界：Root只创建专用安全操作员、发布仅含`iam.security-settings.read/update`且资源精确指向当前Account的策略并关联，不获得这两项暗权；操作员经已验证通知地址、真实TOTP登录和用途限定step-up把完整设置推进到版本2及`requiredForUsers=true`。目标普通User已先持有一个ACTIVE因子和十条恢复码；公开IAM接口消费第一条恢复码后进入修订3的`RECOVERY_REQUIRED`，测试刻意丢弃该次一次性provisioning和requestId。新浏览器只凭密码得到`LOGIN/RECOVER`，直接消费第二条旧恢复码创建新的恢复流程，使前一流程和其pending因子被明确取代；页面随后绑定第二个replacement因子、逐条交付并确认十条新恢复码，再以密码和新TOTP正常登录。没有新增恢复发现API、测试注入、Root暗权、生产调试入口或API/SQL/Profile变更。

全新专属PostgreSQL 18上的fixture/package分别通过616.98/619.218秒；后置独立登录等待服务端共享五次/十分钟TOTP预算按真实数据库时钟自然重开，没有重置预算行、修改时钟或放宽生产限速。完成标记后，权威后验核对Account设置仍为版本2且强制MFA开启，普通User回到`BOUND`修订5；三代因子中恰好第二replacement为ACTIVE，原因子和第一次丢失恢复的pending因子均REVOKED。首个恢复记录为`SUPERSEDED`并准确指向页面完成的第二记录，第二记录为`COMPLETED`；旧批次十条码恰好消费两条后撤销，新批次十条均未消费且ACTIVE。唯一活动Session为设置版本2、新因子修订5的`PASSWORD_TOTP`，没有活动纯密码Session；两个`recovery-started`、一个`recovered`通知/事实、相应用途挑战、零隐式授权、跨realm隔离和完整Account Audit链全部准确。默认包门禁及全仓库`go test -count=1 ./...`随后通过。精确源码的[Verification 40114978232](https://github.com/xiak/matrix/actions/runs/40114978232)最终为`Success`：Go、Console、Node进程、PostgreSQL HA四项首层门禁和十四项authority分片全部完成且无失败；该独立CI与本地真实浏览器证据分别拥有构建回归和页面/权威后验，互不替代。

### 真实产品资源闭环

产品目录当前正式接入 PostgreSQL 18、MySQL 8.4 LTS、Elasticsearch 8.19.23 与 RabbitMQ 4.1.8；它们不是示例或占位数据。控制台只消费 LIVE 产品目录返回的真实 offering 和实例，不用隔离 MOCK 补齐；各产品的签名镜像、真实协议读写、凭据文件边界、生命周期销毁与配额归还证据由 [FEAT-IAM-008](FEAT-IAM-008-product-enforcement.md) 和 [FEAT-IAM-011](FEAT-IAM-011-acceptance.md) 所有。本 FEAT 验证同一套正式对象可被发现、创建、精确重读、授权和终止，且前端不写死单一数据库服务或产品数量。

普通 User 必须通过当前 Policy/Group/Role 之一取得该精确资源的读取许可并真正读取实例；目录行只提供定位摘要，进入详情后必须通过 `GET /managed-services/v1/service-installations/{installationId}` 对该实例重新鉴权。精确读取成功前不得显示旧快照中的 endpoint、阶段、状态或管理入口；拒绝、未找到和不可用只在详情数据区失败，并只能原位重试同一实例。撤销来源后，下一次相同业务请求必须拒绝，而实例、数据和租户归属保持不变。Allow/Deny 决定均需由同一 User、动作和真实资源 ID 关联到不可变 IAM Audit 记录，PaaS created/ready 事实进入同一租户链并通过验证。

固定`0d9d0b12e9f95e9a2110697021d591916552da9a`在全新PostgreSQL 18控制数据库上以显式浏览器入口运行`TestIAMConsoleBrowser`，package通过368.546秒，fixture为366.41秒。管理员从控制台创建真实`localpostgres`实例`iam-browser-pg-bbea9b402e4f`，实际受限Linux worker将其调谐至RUNNING/READY；浏览器读取到真实endpoint`127.0.0.1:39399`，后端在该实例完成PostgreSQL 18探测及`preserved`行写入读取，并核对固定完整镜像。普通成员仅经Group策略获得目录与精确实例读取，在第二个窗口撤销Group成员关系后，不重新登录或整页刷新便再次点击同一实例；稳定标题保留，精确GET返回无权限，旧endpoint、状态和操作入口均未泄露。两个窗口warning/error均为0；后端同时核对Allow与后继Deny决定、唯一`managedservice.service-installation.ready`事实及完整租户Audit链。结束后只按本轮标签删除控制数据库和测试资源，既有4317预览未被操作。该证据接受IAM-AC-08，不扩大为APISIX、签名安装、跨浏览器UNKNOWN恢复或整个FEAT验收。

2026-10-12 的后继门禁把浏览器与后端改为两阶段握手：浏览器先完成真实READY观察，后端才核对不可变镜像、受保护凭据和实际SQL读写，并以不可覆盖的单次标记放行页面终止；浏览器确认终止后，后端再验收权威TERMINATED结果。全新独立PG18控制库上的fixture通过641.51秒，package通过645.007秒。LIVE产品目录实际显示 PostgreSQL 18、MySQL 8.4 LTS、Elasticsearch 8.19.23 和 RabbitMQ 4.1.8 四项正式产品；本轮从页面创建并效果验证 PostgreSQL 18 `iam-browser-pg-d86afec72faa`，真实endpoint为`127.0.0.1:38380`。后端完成SQL写入读取之前，浏览器不能获得终止放行标记。

同一轮由Group组合目录级定位许可与该实例精确读取许可；普通成员在offering、region和quota辅助上下文均不可读时仍能看到被授权的实例列表和详情，证明辅助失败局部降级而非依赖广域产品权限。管理员移除成员后，原成员会话再次读取同一实例即被拒绝，页面保留稳定标题但不泄露endpoint、状态或操作入口。随后管理员在LIVE页面输入准确实例ID确认终止；页面接受`TERMINATED + TERMINATE/READY`的合法完成形状，显示已终止且不再展示endpoint，没有协议解析错误。后端独立验证容器、网络、数据、托管凭据和endpoint均已删除，配额归还，终止Operation完成，IAM/PaaS outbox投递、Allow→Deny决定及租户Audit链完整。该运行使用测试专属loopback代理，不是APISIX或签名安装浏览器验收；未覆盖跨浏览器UNKNOWN恢复，也不把一个真实PostgreSQL页面流程冒充四种产品各自的浏览器效果门禁，其他三种产品的真实协议与销毁由其既有产品验收owner维护。

固定`62b9705202a6b0b91fe93e5a9cf73d28349b3930`是上述Account/Root/User、本人安全/会话和真实资源切片的组合实现点；其[Verification 38367748687](https://github.com/xiak/matrix/actions/runs/38367748687) attempt 1已按精确SHA核对为18/18个job成功，165个实际步骤成功、168个矩阵非适用步骤按设计跳过，受支持Node运行时的`console`、真实四产品`authority-managed-products`和最终`authority-process`汇总均成功。默认CI仍不启用需要人工浏览器观察的显式opt-in fixture，因此独立CI与真实页面效果证据不能互相替代。跨浏览器UNKNOWN由下述后继闭合；APISIX入口、当前完整Profile签名离线安装后的浏览器路径及其余故障矩阵仍是未验收边界。

`0b7823265`已把`installations`作为实例页唯一必需集合独立读取，offering、region、quota分别作为失败可降级的辅助上下文；任一辅助读取返回403、空结果或不可用时，实例目录和稳定标题仍可使用。进入详情后仍必须通过精确实例GET重新鉴权，目录摘要不能泄露 endpoint、操作状态或管理入口；不得通过授予广域目录权限掩盖身份缺权。

### LIVE 跨浏览器不确定结果恢复

当前分支只从UX/UI owner固定`3876516a902fd020d1ab1cd4be8f339f9a9034b1`采用九个既有application/domain/renderer/repository源码与测试文件；固定源父提交与本分支对应九个blob逐项相同，没有覆盖双方独立修改，也没有导入对方文档或验收状态。服务Role页面不再写死模板版本：它只接受稳定模板ID、ACTIVE状态、产品/purpose/workload及bind/unbind语义完全匹配的当前头，并在原意图中冻结服务端返回的正安全整数版本和摘要。导入器拒绝错误模板、非法版本/摘要、额外秘密字段或另一个身份；UNKNOWN恢复只调用结果GET，不调用bind/unbind写接口。

受支持Node 24.19上的六个相关测试文件282/282通过，typecheck、全量lint、architecture及228组主题对比度通过；59页生产导出、57项路径规范化和319项Go嵌入文件由本分支重建，并与固定UX对象逐文件一致。`app/ui/paas` Go test/vet及嵌入等价检查通过。本地默认Node 23不在项目engine范围，已停止其停滞进程且不把结果计作证据。后继`91af2972`的独立`console`作业已在受支持Node 22上通过69个文件、1391项测试、architecture及228组主题对比度；默认CI明确跳过显式opt-in浏览器fixture，故该结果仍不替代本节的真实跨来源页面证据。

显式opt-in `TestIAMManagedServiceCommandRecoveryConsoleBrowser`使用全新限额PostgreSQL 18、受限IAM/Audit/PaaS、dispatcher、真实托管PostgreSQL 18 worker和嵌入控制台。固定`4c8b25d4c91ba8841b8e2bbdf99f83ef20a74562`在同一既有测试owner内增加封闭选择器，仅接受配额激活、实例创建、实例终止、服务Role绑定和服务Role解绑五类现有命令；空值保持原绑定场景，非法值在启动业务流程前失败。后继固定`2ab6eaa489a72fa3b70211fe2524f0a53d6a6584`移除配额/实例命令不需要的ServiceRoleAdministrator过度授权，仅绑定/解绑拥有该权限；响应丢失后代理记录整个`/api/managed-services/`写面而不只记录选中路径，恢复阶段任何额外写都会失败。固定`2566c22d7ab03e7bcbfd4ef8891af3427033018d`再把该观察前移到夹具容量准入之前；即使额外写因容量耗尽返回503且未到后端，也会计为违规，并由独立行为测试锁住。各场景只匹配准确方法及资源路径，代理在后端2xx已生成后先提交成功响应头和半段正文再关闭连接；页面必须进入UNKNOWN且不提供写重试。浏览器B使用同端口但不同`localhost`来源，登录同一身份前没有A的localStorage，只能导入非秘密摘要并按原键读取结果。后端在完成标记后统一断言恰好一次变更、A/B Host不同、B至少一次成功GET、恢复阶段零托管服务写、公开幂等键一致，并从权威配额、Operation、绑定或撤销事实读取原输入承诺逐值核对结果，不能由浏览器复制私有摘要算法。准确目标或Operation、IAM/PaaS outbox、不可变USER Audit事实及完整租户链仍须全部匹配。实例创建还必须等待真实PostgreSQL 18达到RUNNING/READY，配额激活按浏览器实际提交的规格核对权威额度，不把测试fixture默认值当成UI契约。

固定`2ab6eaa4`的全新数据库实跑关闭配额激活和实例创建：fixture分别通过191.10秒、80.63秒（race package分别194.615秒、84.139秒）；两次均为无服务Role管理员权限的A写入一次、响应半断进入UNKNOWN、B跨来源只读取回精确结果，并完成权威输入承诺、outbox、Audit及链验证。当前源码`ad83baa59`上的服务Role BIND复跑、实例终止分别以252.51秒、82.91秒通过（race package分别256.003秒、86.697秒）。首次UNBIND运行在浏览器启动前以27.84秒正确失败：准备绑定夹具仍期待旧`201`，而当前OpenAPI、HTTP handler及既有handler测试均明确要求`200`；固定`4642acb62`只把该夹具改为当前契约，未改生产API或语义，随后UNBIND fixture以64.81秒、race package以68.300秒通过。后三次同样证明A仅一次写、B跨来源只读、恢复阶段零写、原公开键、权威输入承诺、准确Operation或binding、IAM/PaaS outbox、不可变USER Audit事实和完整租户链。由此五类封闭命令均有真实浏览器恢复证据；它们仍不替代APISIX、签名安装、四产品写路径或401/403/409/503真实网络矩阵。

现有`ControlPlaneProvider`测试已经逐类证明五种命令在干净浏览器中只用原非秘密意图读取结果、所有写入口均未调用，并覆盖403、404、409、503、非法协议、空结果及目标、binding、命令类型不匹配继续保持UNKNOWN；401只清除当前USER会话，迟到的旧Session结果不能污染新身份。该测试同时证明已确认的`IN_PROGRESS|FAILED`不会伪装成传输未知。这些是当前错误状态机与身份隔离的必要证据，但没有真实网络、APISIX、服务端授权或签名安装，因此不新增第二套前端错误处理，也不把它替代仍待执行的真实浏览器/签名入口矩阵。

首轮在任何响应头到达前直接关闭连接时，Chromium网络栈透明重发了相同幂等POST；服务端安全返回同一结果，但该注入不能区分传输层重发与应用层重放，故不作为验收。修正后的“响应头与部分正文已到达后断流”才证明应用UNKNOWN→只读恢复，且仍保留服务端幂等性作为传输故障的独立防线。本切片不证明APISIX路由、签名安装后的页面、另一设备的凭据迁移或跨主体恢复。

### 历史 IAM85 完整 Profile 的签名消费者边界

固定生产源码`60cfc01292405cd9afd2108c3db769011d70f1fa`已经组装并验签同源Release A `matrix-v0.1.0-iam.r35.1-60cfc0129240`与B `matrix-v0.1.0-iam.r35.2-60cfc0129240`，二者均为IAM85/Audit39/PaaS7、`contractRevision=35`，且包含当前嵌入控制台和四个正式托管产品。在本任务独立、断网、限额Docker 27.5.1引擎中，效果门禁以985.02秒通过APISIX USER/AccessKey、真实SMTP/TOTP、安全通知、四产品provider、服务Role默认拒绝→显式授权→绑定/撤销、完整Audit、应用、备份、升级/回滚/恢复；只重启该任务引擎后的76.58秒只读门禁再次通过。唯一运行事实由[FEAT-005当前IAM85消费者门禁](../FEAT-005-offline-platform-lifecycle.md#current-iam85-four-product-release-consumer-gate)拥有。

签名生产位保持`60cfc012`不变；后继`c624eda7`、`e51ae7d`、`8121ca6`和`91af2972`仅修正现有安装验收owner对既有activation、显式服务Role权限、完整Audit分页和RoleSession撤权顺序的错误假设。它们不把签名安装通过解释为页面业务通过。`91af2972`的[Verification 38511351736](https://github.com/xiak/matrix/actions/runs/38511351736)已由测试owner独立核实18项全部成功；`console`在受支持Node上通过69个文件、1391项测试、architecture及228组对比度检查。默认工作流明确跳过opt-in跨浏览器及签名生命周期fixture，故该CI不替代页面效果证据。

### 当前签名 APISIX 浏览器增量证据

**IAM87当前签名AccessKey页面组合（2026-10-25）。** 当前签名owner固定`a45f6abf8ec7d532dd56ff707d8989eb2dc6d441`，Release A为`matrix-v0.1.0-iam.r37.37-a45f6abf8ec7`。任务私有HTTP执行代理只把浏览器请求送入该安装的APISIX，不注入身份、Account、Secret或授权结果。浏览器进入准确User详情，在页面创建且只创建一枚AccessKey，提交代理所在私有网桥的精确`172.20.0.1/32`来源限制，确认并关闭只显示一次的Secret，再从同一Key详情执行停用并观察`DISABLED`。登录口令和Secret只在受限进程内存中短暂存在，没有进入marker、截图、Git、普通日志或最终文档。

后验依次证明签名新nonce请求允许、页面停用后的新nonce拒绝，且恢复后的同一Key保持退役；完整门禁还保留现有401/403/409签名边界、页面CREATE/SET_STATUS资源版本和唯一Audit事实。效果生命周期2250.65秒与重启后99.26秒复验由[FEAT-005当前IAM87消费者门禁](../FEAT-005-offline-platform-lifecycle.md#current-iam87-foreground-session-and-recovery-gap-release-consumer-gate)拥有。本片接受当前签名组合的AccessKey创建、一次性材料、精确来源、程序访问、停用及恢复后不复活，不冒充网络限制编辑、页面删除、响应丢失恢复、外部网络客户端或手机认证验收。

2026-10-14，在上述`60cfc012`同源Release的保留安装上，只为本次浏览器观察增加任务私有、loopback绑定的HTTP反向代理，把浏览器请求原样送入该安装的APISIX；代理不注入凭据、Account、租户selector或授权结果，不是产品组成部分。浏览器以真实普通User从签名入口登录；该User的首次强制改密最终提交仍由同一签名入口公开IAM API完成，旧密码随后返回401，新密码重新登录且`mustChangePassword=false`。因此本轮接受“签名入口登录和改密后的会话可用”，不接受“最终改密按钮已经由纯浏览器完成”。

登录后的控制台从权威LIVE接口显示四个正式产品及其准确版本：Elasticsearch 8.19.23、MySQL 8.4、PostgreSQL 18与RabbitMQ 4.1.8；逐个进入产品页均能读取稳定产品ID、版本、激活/可用配额及实例计数，页面明确不以MOCK补齐。RabbitMQ配额页读取真实配额，实例页显示原命令只读恢复入口及五类命令、七天/100项、查无结果不代表未提交等边界；本轮没有实际制造UNKNOWN或完成签名入口下的写入恢复，故不回填IAM-UI-07剩余矩阵。

同一签名入口直接访问角色SSO、用户SSO与跨账号协作路由，均显示明确“尚未接入后端”的禁用状态，没有可提交表单；这关闭IAM-UI-08中这三个既有直达路由的假能力风险，不扩大为企业微信、外部IdP、Passkey/WebAuthn、跨账号授权或角色链已经交付。观察期间签名安装外层引擎的启动时间和重启计数保持不变，内部12个进程持续健康；后继`d02c43c`已补入TOTP换绑/移除的LIVE代码，但当前签名生产位`60cfc012`并不包含该后继，本增量仍不替代IAM-UI-01–07剩余写路径、错误矩阵和TOTP新路径的真实签名浏览器验收。

2026-10-15，当前固定源码`c38a0093235bf3521c4ef32492d814d36f071a7e`组装同源签名Release A `matrix-v0.1.0-iam.r35.3-c38a0093235b`与B `matrix-v0.1.0-iam.r35.4-c38a0093235b`，均为IAM85/Audit39/PaaS7、`contractRevision=35`。本节页面增量只使用A；随后同一A/B已在另一套从零、断网、限额引擎完成效果门禁及引擎冷重启后的只读复验，唯一安装事实由[FEAT-005当前IAM85消费者门禁](../FEAT-005-offline-platform-lifecycle.md#current-iam85-four-product-release-consumer-gate)维护。该安装结果不把B升级解释为浏览器升级恢复证据。页面引擎限制2 CPU、6 GiB和1024 PIDs，平台入口只经任务私有loopback relay暴露APISIX与Docker API，平台控制网络本身仍无外部网关；relay不改写HTTP、身份或授权字段。

原Account Root通过公开IAM API创建`organization-default`内普通User，完成首次改密并只附加`PaaSDeveloper`、`ServiceRoleAdministrator`和`AuditReader`三项系统策略。浏览器以明确realm登录该User，在同一签名APISIX入口依次创建RabbitMQ 4.1.8、MySQL 8.4、Elasticsearch 8.19.23和PostgreSQL 18开发规格实例；四个资源均由真实worker达到READY并在页面显示真实endpoint，随后逐个通过公开终止契约达到TERMINATED，最终无本轮托管产品容器、网络或卷残留。MySQL使用受保护文件中的服务账号完成`CURRENT_USER()/DATABASE()`查询，Elasticsearch使用受保护口令取得绿色单节点集群健康，PostgreSQL使用受保护文件中的服务账号读取当前用户、数据库和`server_version_num=180004`；RabbitMQ本轮只重新证明页面创建、worker健康、READY与终止，其协议读写继续由当前四产品运行门禁拥有，不能从另外三个协议探测外推。

RabbitMQ详情页从IAM读取准确ACTIVE模板`managedservice.installation-reader@v2`及内容摘要。浏览器完成审阅页与绑定前后状态观察；最终BIND/UNBIND写入使用该浏览器身份对应的同一User bearer和相同APISIX公开产品契约，不携带Account、Role或服务主体selector。页面随后分别读取到同一workload binding/服务关联Role的ACTIVE状态与撤销后的待授权状态。本轮因此接受签名入口的后端权限、模板冻结、绑定生命周期和页面只读投影，不把非浏览器最终提交记作纯页面写入门禁。

四次创建、READY和终止各产生4条准确租户事实，服务Role绑定与撤销各产生1条IAM事实；目标分别是四个真实实例ID和同一binding ID。使用同一User后续附加的`AuditReader`从APISIX查询这些事实，并验证`organization-default`租户链从sequence 1到307共307条记录为`VERIFIED`且`complete=true`。产品实例终止后再次核对本轮托管产品容器、网络和卷均为空，没有通过Docker清理伪造产品终态。

浏览器日志保留一次发生在本轮产品写入前的旧资产`ChunkLoadError`：同一loopback origin此前加载旧控制台后切换到当前签名构建，旧文档引用的Next chunk已不存在；重新进入页面后上述四产品流程没有新增warning/error。UX/UI owner已在固定`7defb8fa5972540d56450c9cf776e99a61fd1d13`提供现有错误边界内的受控恢复；本分支只采用九个固定源码文件，不导入对方生成物、FEAT状态或checkpoint。实现仅识别真实`ChunkLoadError`和同源、无查询/片段的`/_next/static/chunks/*.js`，先明确提示内存Session、未保存表单与一次性材料可能丢失，再要求显式确认；每个Document至多请求一次刷新，不自动重载、不重放业务写入，普通渲染/API错误只允许局部reset。

在受支持Node 24.19上，新增恢复组件25项测试及architecture通过；随后typecheck、lint、228组样式对比度、59页生产导出和57项路径规范化通过，322项Go嵌入文件在本分支连续两次从源码构建后逐文件一致，`app/ui/paas` Go test/vet通过。九个源码blob与固定UX对象逐项一致；嵌入产物按采用规则由本分支生成。该证据接受客户端识别、告知、单次刷新和不重放不变量，但尚未把旧签名页面保留到新签名UI并真实点击恢复，因此不能把本轮描述为“签名控制台升级无错误”，也不能由用户手工刷新掩盖剩余运行门禁。

同一当前Profile签名Release A与APISIX入口的后继浏览器增量使用任务私有SMTP/Maildir接收真实八位验证码：普通User先验证安全通知地址，再从页面获取仅一次显示的TOTP种子，以仓库既有`pquerna/otp`认证器封装生成当前动态码完成绑定。页面随后只显示一次十条恢复码并明确撤销旧Session；确认保存后原会话结束，使用原密码进入MFA challenge并以新动态码成功重新登录，用户设置显示通知地址已验证、因子已绑定。种子、验证码、恢复码和密码均未进入文档、Git或普通运行日志。该证据关闭当前签名入口的首次SMTP→TOTP→MFA重登组合，不替代外部物理认证器、受保护Root/平台身份丢失全部因子后的目的限定恢复与强制重新绑定、恢复码消费/再生或AccessKey完整浏览器门禁。

同一任务自有合成Account随后由Root在浏览器创建最长三十分钟的Role、只信任该Account一个普通User，并为Role附加仅允许`managedservice.service-installation.read`的自定义Policy及同一权限边界；另一个只允许该精确Role执行`iam.role.assume`的自定义Policy通过Group授给该User。该User经密码与TOTP登录后只发现一个可承担Role，审阅页冻结Role版本、来源User、Account和时长，提交后账号菜单准确显示临时Role与来源身份；IAM管理面只保留Role会话入口，Audit读取返回403。托管服务整页同样返回403，因为规格、区域和配额是独立资源动作；客户端没有把单一实例读动作偷换成完整产品页权限。

从Audit页全局账号菜单退出Role时，服务端Role凭据撤销和来源User重新验证成功，下一次导航能恢复原User及其Group权限；但原Audit文档在两者之间观察到无有效凭据，短暂保留旧Role标题并显示会话失效错误。该组合因此接受发现、审阅、承担、来源显示和逐请求拒绝，不接受“返回身份当前页已闭合”。修复必须只在`exitRole`成功且来源验证完成后以USER凭据重新读取当前路由或进入Role会话页；退出不确定或来源验证失败仍停在既有恢复状态，不得自动整页刷新、登出或重放业务写入。

同一签名APISIX安装随后以该普通User的有效会话在`127.0.0.1`来源提交PostgreSQL 18 `pg-medium`配额激活。测试专属反向代理在后端已经返回`201`后只发送半段正文并断开连接，页面进入UNKNOWN、冻结原公开幂等键和完整非秘密输入、禁用再次提交。另一个没有原来源浏览器存储的`localhost`来源重新通过密码和TOTP认证，导入页面给出的非秘密摘要后只调用`GET /managed-services/v1/command-results/QUOTA_ACTIVATE`，准确恢复为SUCCEEDED并得到同一`quota-…`资源和服务端输入承诺。代理观察到一次丢失的`201`与一次跨来源恢复读取；APISIX访问日志同时只有一次`POST /api/managed-services/v1/quota-entitlements`和一次来自不同Host的结果GET。跨来源登录自身产生的IAM认证请求不属于托管服务命令重放。A再按原键检查也准确得到同一成功回执，但它的既有页面仍显示“尚未激活服务配额”并重新启用原表单；B的新读取已显示准确额度。恢复成功必须再以当前身份读取权威配额列表或明确保持局部读取失败，不能用回执补造投影，也不能保留错误的旧投影。该证据关闭签名入口的配额激活UNKNOWN结果恢复，不接受其原窗口资源投影，不外推为另外四类命令、401/403/409/503矩阵或跨主体恢复。

针对上述Role当前页与配额旧投影两个真实缺口，本分支从UX/UI owner固定`a661779a5a00aa731544e86fc571ad5f4dcf8e68`只选择性采用六个既有Provider/Renderer源码及测试；其父提交的六个blob与本分支采用前逐项相同，没有覆盖双方独立修改，也没有导入对方生成资产、FEAT或checkpoint。Role退出现在让全局BLOCKED面持续到来源`/auth/me`验证完成，随后按非秘密Role/User session身份重挂业务数据区与工作区；失败或不确定仍停在恢复面。配额激活回执恢复为SUCCEEDED后单独失效并重读权威额度，命令仍保持完成；额度读取失败只关闭旧列表并允许读取重试，绝不重放激活或由回执推算额度。受支持Node 24.19在本分支通过定向3文件179项及完整71文件1484项、typecheck、lint、架构、228组主题对比度和3项路径规范化测试；两次生产构建均导出59页、规范化57路径，第二次核对322个Go嵌入文件逐项一致，`app/ui/paas` Go test/vet通过。该结果接受源码、组件与确定性构建，不替代后继固定SHA的独立CI或上述两条签名APISIX浏览器复验。

固定`5effc802fa8116d14420188d9075d6fe3ab1ceaa`的[Verification 38675270368](https://github.com/xiak/matrix/actions/runs/38675270368)已按精确SHA核实18项job全部`completed/success`，包括`console`、`authority-managed-products`和最终依赖汇总。相同IAM85/Audit39/PaaS7、`contractRevision=35`下，从直接父`68dd868fd49486613d6a194eba9c60428fa41d65`组装的签名Release A完成空白安装，再保留升级到该固定源的签名Release B；浏览器在B中完成上述Role退出重挂。配额路径由测试专属代理在后端返回`201`后截断正文，页面冻结原意图并禁止再次提交；只读恢复得到SUCCEEDED后，原窗口独立读取并显示真实PostgreSQL 18 `pg-medium`额度。代理最终计数为一次目标写入、一次命令结果GET、零次结果丢失后的写入，回执没有补造资源投影。该运行关闭两项既有签名复验缺口，但来源USER的Audit权威读取同时发现前端严格解析器遗漏后端已有可选`authorityEvidenceDigest`，因此Audit页面和整个IAM-UI-01–08仍不得标为完成。

该Audit缺口由UX/UI owner固定`dc6410238f40d1a91bdb236fa030a584d4703b0f`的七个源码/测试/消息文件选择性采用：Event严格解析器只接受合法可选摘要，缺失字段的历史记录保持可读，null、非法摘要和未知别名继续失败关闭；详情把它显示为只读“授权证据摘要”，并明确说明不是当前授权许可。首次固定`b08789f8a1cd10049611fd609e45baf03f6d4299`误用本机Node 24/npm 10生成嵌入资产，其独立CI `38682648008`准确因嵌入漂移失败，不计为验收。后继`6484281f8ed9f4be15b71b5f95bf716c50982f1a`使用CI同版Node 22.22.2/npm 11.6.4从完整源码重建322项资产，独立`check:embedded`及完整type/lint/architecture/228组对比度、71文件1507项组件测试、3项路径规范化、UI Go test/vet全部通过；嵌入清单摘要为`fc9d064d463e7222eca938abb5b8d84939f842c4864c0390fd6eb871b48a5119`。

同一IAM85/Audit39/PaaS7、`contractRevision=35`签名安装随后保留升级到`6484281f`的Release D并通过安装校验，所有平台容器健康。测试专属离线恢复夹具只负责为失去内存Session的合成Root重新取得凭据：调用现有purpose限定IAM恢复事务，再通过公开登录及强制改密HTTP完成正式会话，没有直接DML、没有放宽角色，也不作为发布包恢复入口证据。该Root通过公开IAM API新建普通User并附加内置`AuditReader`，当前outbox把`iam.policy-attachment.created`成功事实投递进真实PostgreSQL 18租户链；浏览器刷新后既能读取旧无摘要记录，也能在新事实详情看到合法摘要及“不是当前授权许可”的提示。恢复密码、会话和摘要未进入Git/普通日志；一次性恢复容器、卷及临时旧密码已删除。该结果只关闭Audit字段的真实签名浏览器缺口，仍不替代上表其余IAM-UI-01–08门禁。

同一Release D的任务私有响应丢失代理随后只截断准确的托管服务命令响应，不改写请求、身份、Account或授权。Root在`127.0.0.1`来源从页面安装PostgreSQL 18实例`iam-r35-strict-pg`；后端已返回`202`后代理提交响应头和半段正文并断开，页面进入UNKNOWN且冻结原公开幂等键。已预先登录同一Root、但没有原来源浏览器存储的`localhost`来源导入完整非秘密摘要，只调用`GET /managed-services/v1/command-results/INSTALLATION_CREATE`并得到同一成功回执；实例随后由权威目录独立显示为READY。代理精确记录一次目标POST、一次跨Host恢复GET、零次丢失后写入，恢复页没有把回执补造为资源投影。该证据关闭签名入口的实例创建UNKNOWN，不外推为终止、错误矩阵或跨主体恢复。

为验证服务Role纯页面最终提交，合成Root先通过公开IAM附件接口取得显式`system.service-role-administrator`，旧授权代际Session随即返回401，两个来源都重新以正式密码登录；没有直接写库或平台身份旁路。`iam-r35-recovery-pg`详情页先读取准确`managedservice.installation-reader@v2`、内容摘要及待授权状态，再由`127.0.0.1`页面审阅并点击确认BIND。后端`200`成功回包被截断后，`localhost`页面导入非秘密摘要并只读得到同一binding `wrb-aa7ccda9930f28c6edd38b794889bbc9aee82186e17d2c9f92a9e7585962e456`；权威详情随后显示账号关系有效和当前实例已绑定。同一页面再审阅并点击确认UNBIND，第二次`200`回包截断后由另一来源按原公开键只读得到同一终态binding，详情显示实例不再绑定而账号关系保持独立。两次代理观测都精确为`attempts=1`、`recoveryReads=1`、`postLossWrites=0`、`postLossManagedServiceWrites=0`和`postLossMutationWrites=0`，且mutation Host为`127.0.0.1`、recovery Host为`localhost`。密码、Bearer及私有IAM request ID均未进入页面摘要或文档。该证据关闭签名入口的BIND/UNBIND UNKNOWN与纯页面最终点击，不证明已发行服务Session、历史长连接立即终止或实例终止。

同一Release D随后完成签名APISIX真实错误矩阵。授权代际变化后的旧Session实际返回401；普通User和受限Role读取未授权Audit/托管服务资源实际返回403，页面不猜测跨账号对象。Root在实例安装页使用已存在的`iam-r35-strict-pg`和新的公开幂等键提交，后端及APISIX均返回409；页面保留原输入，明确要求重新读取后表达新意图，权威目录仍只有原两个实例。随后只停止本任务安装内准确的IAM容器、保持PaaS API与APISIX运行，以新实例ID提交安装；PaaS因当前授权权威不可用返回503，页面冻结原输入与幂等键、禁用再次提交，只允许读取原命令结果。IAM恢复健康后该读取返回查无原键，页面仍保持UNKNOWN并明确禁止据此重发；另一个干净来源重读权威目录仍只有原两个实例。APISIX访问日志分别只有一次目标`POST 409`和一次目标`POST 503`，没有第三个实例、成功Operation或资源投影；精确IAM/PaaS API容器恢复为原ID、healthy且重启计数未增加。额外停止PaaS API得到的网关502同样保持UNKNOWN，但它不是503证据也不替代上述权威失联门禁。本轮只操作该任务签名环境，没有重启外层引擎、共享服务或远端机器。

同一签名安装还完成旧文档到当前文档的失败关闭恢复。测试专属同源relay先提供签名Release B中来源`5effc802fa8116d14420188d9075d6fe3ab1ceaa`的静态控制台，API始终经当前Release D的APISIX；只停止本任务IAM权威后，旧文档以实例`iam-r35-old-doc-503`提交一次安装，APISIX于06:49:23Z返回503，页面冻结公开幂等键并进入UNKNOWN。IAM恢复后，relay在同一`127.0.0.1:62104`来源切换为签名Release D中来源`6484281f8ed9f4be15b71b5f95bf716c50982f1a`的控制台；新文档重新认证后自动识别原非秘密意图，只调用一次`GET /api/managed-services/v1/command-results/INSTALLATION_CREATE`。该读取返回近期记录中无原键，页面仍显示UNKNOWN、明确禁止据此重新提交；独立干净来源的权威目录仍恰好只有原两个READY实例。APISIX在整个来源窗口只记录一次目标安装POST、一次结果GET和两次权威目录GET；文档切换后的唯一POST是IAM登录，没有托管服务或权限写入。该组合接受跨签名文档的序列化、原键识别和零重放失败关闭，不声称旧文档调用过旧后端，也不把NOT_FOUND解释为命令未到达或已证明“已提交成功回执跨文档恢复”。

同一Release D随后以合成Root重新登录签名APISIX，只执行IAM-UI-01–06与Deferred组织治理的读取路径。页面依次从真实接口读取当前Root/Account概览、普通User详情和直接附件、空Group目录、八项Policy目录及`AuditReader`默认版本/冻结声明/原始JSON、空Role目录、用户AccessKey目录入口、四个有效登录Session、本人通知/TOTP状态、两个平台Account及其目标生命周期能力。系统归属`organization-default`准确禁用停用与Root恢复，普通`ui-r35-tenant`显示可用动作但没有点击；缺少显式AccessKey和security-settings动作分别得到真实403并显示权限不足。组织治理预览明确标记`IAM-EXT-08` Deferred、没有后端或可提交动作。07:00Z后的APISIX窗口共59个请求，除一次公开登录POST外管理写入为零；所有平台进程持续healthy，UI镜像标签固定来源`6484281f8ed9f4be15b71b5f95bf716c50982f1a`。该门禁证明LIVE只读投影、服务端能力和最小权限拒绝，不替代上表仍列出的创建、修改、撤销、停复用、恢复或不确定结果最终提交。

### 离线 TOTP 二维码交付材料

2026-10-15，继续`ADAPT` UX/UI owner固定`859a82a4d88ca76a9a2b6e7f49fafb283554ff21`，其父`dc6410238f40d1a91bdb236fa030a584d4703b0f`；本分支在所选16个前端源码、依赖、消息和许可证路径上与父提交无差异，只采用这些路径及由它们重新生成的完整嵌入资产，不导入对方后端、API、SQL、FEAT或checkpoint。前端源码树`3137cf1e8754fc947692d97591a13f2c68eabf2b`、嵌入资产树`80ed6abe6809c99d9392e34c1f0f09858f74fae9`均与固定对象逐字一致。

统一的认证器材料组件只在本地使用零远端依赖的`qrcode-generator@2.0.4`渲染服务端返回的准确`otpauth://totp` URI；首次绑定、换绑和恢复页继续由原流程拥有挑战、一次性种子、意图、期限和提交。组件拒绝HOTP、重复或冲突参数、URI密钥与响应种子不一致、歧义路径以及超过1024 UTF-8字节的材料；无法安全渲染时保留准确手工密钥和明确提示，不调用外部二维码服务、不持久化种子，也不把二维码显示冒充绑定成功。MIT许可证随静态产物交付，测试用`jsqr`不进入运行时依赖。

本分支使用隔离子进程中的Node 22.22.2/npm 11.6.4完成67项聚焦测试、类型检查、lint、架构、234组样式对比度、3项静态归一化、59页面构建、57条分段规范化和324个嵌入文件一致性；Go UI测试与vet也通过。全量Vitest实际结果为1516/1517：唯一失败是未由本切片修改的`AccountAccessRenderer`既有5秒超时；同一精确测试独立重跑以3.80秒通过，只说明未稳定复现，不能把全量执行回填为成功。依赖审计仍报告既有9项high和1项critical，本片没有自动改写依赖树。该证据只关闭本地离线二维码呈现与严格材料解析，不替代真实手机/外部认证器扫描、当前Profile签名APISIX页面、受保护Root/平台身份丢失全部因子后的目的限定恢复与强制重新绑定，或整个IAM-UI-06验收。

固定`89505567643ed1c8e71d80277d5a3527d7987605`的独立[Verification 38707342304](https://github.com/xiak/matrix/actions/runs/38707342304)准确在Linux完成59页生产构建后，因已提交的Windows嵌入资产与CI产物不一致而失败；Vitest尚未执行，不能把该CI失败误记为上述本地既有超时。隔离Linux复现证明缺失的`NEXT_PUBLIC_MATRIX_UX_PREVIEW`与显式`0`取得同一Build ID却产生不同编译字节、一个chunk替换及234个引用文件变化。随后只选择性采用UX/UI owner固定`8a14592223dbfa943ce9d653db34778f381d1790`的六个既有构建配置、检查脚本和测试路径，不导入其业务源码、后端、API、SQL、FEAT、adoption、checkpoint或生成资产；嵌入资产仍由本分支最终源码重新生成。配置现在把未设置、`0`及其他非启用值统一编译为`0`，门禁分别执行未设置与显式`0`两次真实production export并逐字节比较，漂移诊断明确区分缺失、新增和内容变化。Node 22.22.2/npm 11.6.4下新增8项边界测试、类型、lint、架构、234组样式、两次59页/57路径构建、324项跨模式及嵌入等价和Go UI test/vet均通过；最终前端树`268739c3eb5ce7480e11d3ae22642fda3ff28383`、业务源码树`3137cf1e8754fc947692d97591a13f2c68eabf2b`、资产树`9ab18fca2d5f84afcd61f19645a25e7642214363`与固定对象一致。该本地结果修复可重复构建根因，但不能在后继固定SHA独立CI完成前回填为CI成功，也不扩大二维码的物理认证器或签名页面验收范围。

固定`6484281f8ed9f4be15b71b5f95bf716c50982f1a`的同一Release D随后补齐配额回执与资源读取的独立失败边界。测试专属relay先正常透传权威配额目录的两条真实记录，再由同一Root带入既有成功`QUOTA_ACTIVATE`的非秘密摘要；服务端命令结果GET返回唯一匹配成功回执、目标配额和输入摘要。relay仅对其紧随的`GET /api/managed-services/v1/quota-entitlements`注入一次503，页面仍展示准确成功回执，但资源区域转为“控制面未能加载”、不保留旧额度、不显示空额度结论也不补MOCK。随后点击现有“重试”只重新读取额度目录并恢复同两条权威记录；成功回执、目标和输入摘要均未变化。最终观测值为一次命令结果GET、三次配额目录GET（初始成功、精确故障与显式重试成功）、一次精确故障；该来源唯一API写是公开登录，托管服务写为零。数据库仍为两条PostgreSQL配额、购买总数3、使用总数2，IAM、PaaS API、Audit、APISIX与UI持续healthy。该门禁只接受当前主体、当前签名文档下已提交成功回执后的授权资源重读失败及GET-only重试，不扩大为跨主体或跨签名文档成功回执恢复。

同一Release D的另一个普通Root会话随后从账号菜单点击“退出登录”。APISIX只收到一次`POST /api/iam/v1/auth/logout`并返回200，页面清除当前身份后回到登录入口；数据库中该07:21:56Z签发的准确Session由ACTIVE/版本1转为REVOKED/版本2，撤销时间为07:32:19Z，其他当前会话没有被顺带撤销。IAM、PaaS API、Audit、APISIX与UI仍持续healthy。该门禁接受普通当前会话退出，不替代刷新丢失、自然到期或权威不可用时的页面恢复。

### Account 生命周期不确定结果恢复源码

2026-10-15，继续`ADAPT` UX/UI owner固定`ba2f7cb1e6bba16d5acf6eb93ebb224a2e868c13`，其父`33acaf49378332de98d78ad2c8e31f655368dfd1`；本分支采用十三个既有auth application/domain/renderer/repository、测试与消息路径。父提交在这些已存在路径上的blob与采用前逐项相同，三个新增路径此前不存在；另单独采用父提交对既有`ManagedServiceCommandNotice.test.tsx`的终止结果恢复回归。没有导入UX分支的生成资产、FEAT、adoption或checkpoint；完整嵌入资产由本分支最终源码重新生成，并与固定UX对象的324个文件逐字一致。

三类账号生命周期原意图只携带当前actor Account/Principal、目标Account、封闭operation、公开`commandRequestId`、预期resourceVersion及状态变更的目标状态；初始密码、Bearer、私有IAM request ID和当前能力不进入本地恢复状态。确定拒绝清理该意图；网络或不可确定回包冻结它并禁止第二次写。相同actor可在同源或导入完整非秘密摘要后调用准确completion GET；响应必须逐字段匹配actor、目标、operation、原请求和前后修订才显示为已确认。完成回执不投影为当前Account或capability，只使旧详情失效，后续资源状态必须独立读取。错误actor、额外/缺失字段、畸形版本、404、403、401和503均不得推断原写未发生或成功。

在本分支受支持Node 22.22.2/npm 11.6.4下，四个聚焦文件355项和完整73文件1595项全部通过；typecheck、完整lint、architecture、234组样式对比度、两次59页/57路径production export及324项跨模式/Go嵌入等价均通过，`app/ui/paas` Go test/vet也通过。十三个所选源码blob与`ba2f7cb1`、终止测试blob与`33acaf49`逐项一致。该结果接受源码、组件及可重复交付物，不替代本分支固定SHA独立CI、当前IAM86/Audit39/PaaS7+r36签名APISIX下三类账号生命周期的真实页面半断/跨来源恢复，也不替代实例终止的签名UNKNOWN运行。

### Account 生命周期跨浏览器真实门禁

2026-10-16，本任务在三个独立PostgreSQL 18数据库分别启动隔离的IAM、Audit、PaaS、dispatcher和真实控制台，以`127.0.0.1`与`localhost`形成两个不共享浏览器存储的来源。测试代理只在后端成功提交后截断开通Account、停用Account和原Root凭据恢复三类响应；来源A页面均进入UNKNOWN、冻结唯一公开命令标识并导出不含密码、Bearer或私有request ID的摘要，来源B重新认证同一`admin` USER后仅调用精确completion GET。收紧后的三项fixture分别以67.20秒、222.06秒和132.50秒通过；代理逐项记录结果丢失后的每一次有界读取，并要求总数恰好为一、方法为`GET`、Host为另一浏览器来源、URI精确绑定原operation/requestId/expectedResourceVersion且后端返回200，同时证明恰好一次生命周期写和结果丢失后零次账号生命周期写入。错误Host、错误URI、失败后再成功或重复GET都不能满足该门禁。

后端在同一门禁中逐字段核对不可变完成记录的actor Account/Principal、目标Account、operation、原请求及前后修订，并独立读取权威Account状态和installation Audit链。开通结果的原Root初始凭据只能进入强制改密；停用结果把版本推进到2、拒绝新登录并撤销既有Root Session；凭据恢复结果保留相同原Root principal，旧密码和旧Session均拒绝，新临时凭据只能进入强制改密，且没有新增`PLATFORM_OPERATOR`。因此本地真实进程、浏览器半断、第二来源重新认证和零写重放已完成；它仍是loopback测试代理而不是当前Profile签名APISIX安装，签名复验和实例终止UNKNOWN继续保留为发布缺口。

同日，当前IAM86/Audit39/PaaS7、`contractRevision=36`签名安装经任务私有代理完成Account停用的同组合复验。来源A以真实`admin`会话在页面审阅并确认停用`phase1-tenant-alpha`；APISIX后端返回200后代理截断回包，页面保留原资源投影并进入UNKNOWN，冻结公开命令`ui-account-status-83058517b056130779953b51dc6c5b2d`及预期版本1。来源B使用不共享浏览器存储的`localhost`重新认证同一USER，导入不含密码、Bearer或私有request ID的摘要，只调用一次精确completion GET；页面确认完成版本2和`DISABLED`，没有把回执补造为当前资源投影。代理观测为`attempts=1`、`responseLost=true`、后端状态200、`recoveryReads=1`、`postLossWrites=0`，mutation Host为`127.0.0.1`、recovery Host为`localhost`，恢复URI准确绑定原operation、requestId和版本。独立权威读取确认Account为`DISABLED`/版本2，installation Audit中恰有一条`iam.account.disabled`成功事实，目标为该Account、actor为`principal-admin`，整条installation chain为`VERIFIED`且`complete=true`。门禁结束后使用新的明确意图恢复为`ACTIVE`/版本3，并核对唯一`iam.account.enabled`成功事实；该受控收尾不是原UNKNOWN写入的重放。此证据只关闭当前签名组合的`ACCOUNT_SET_STATUS`响应丢失路径，Account开通、原Root凭据恢复及实例终止仍各自保留。

同一签名组合随后完成Account开通的同边界复验。来源A第一次提交因已有会话失效在任何效果前得到401，权威Account不存在；重新认证后以新的公开命令开通`ui-r36-account-create-gate`，APISIX后端返回201后代理截断回包，页面只显示原操作结果未知并冻结公开命令、目标Account与预期版本0。来源B在不共享浏览器存储的`localhost`重新认证同一`admin` USER，导入不含密码、Bearer或私有request ID的摘要并只调用一次精确completion GET；页面确认完成版本1、状态`ACTIVE`、原Root principal及关联事件，同时明确完成回执不代表当前投影且不能恢复初始密码。代理最终观测为两次POST尝试（效果前401和唯一成功201）、`responseLost=true`、`recoveryReads=1`、恢复GET后端200、`postLossWrites=0`，mutation与recovery Host分别为`127.0.0.1`和`localhost`。独立数据库权威读取确认Account与原Root均为`ACTIVE`、Account版本1、原Root类型为USER；原命令不可变完成记录恰好一条。installation Audit中恰有一条`iam.account.created`成功事实，来源IAM、actor为`principal-admin`、目标为该ACCOUNT且事件ID与完成记录一致；从序号1到当前25逐条重算previous hash和record hash，连续性与哈希失败均为0，chain head与末条记录一致。此证据只关闭当前签名组合的`ACCOUNT_CREATE`响应丢失路径；原Root凭据恢复的服务端组合由下一段拥有，其纯页面最终提交、实例终止UNKNOWN及其余非Deferred写路径继续保留。

同日，同一签名运行时经APISIX补齐原Root凭据恢复的服务端组合门禁。测试专属代理只截断`phase1-tenant-beta`版本4的唯一恢复POST：后端200提交后客户端得到UNKNOWN，随后使用另一Host且同一当前有权`admin`身份只读取一次原`requestId`、`ACCOUNT_ROOT_CREDENTIALS_RECOVER`与预期版本4绑定的completion；代理观测`attempts=1`、`responseLost=true`、`recoveryReads=1`、`postLossWrites=0`。完成记录返回版本5、状态`ACTIVE`、原Root `principal-3dd3f1fff83a133fcc8035b534f9200e`及事件`event-3c3e637c11359ef1a8a2cff7d1c0d5e5`，没有重发写请求。独立数据库权威读取证明Account保持`ACTIVE`、原Root关系和登录名不变，凭据代次仅从6推进到7、Root资源版本从5推进到6、`must_change_password=true`、有效Session为0且平台角色绑定为0；新临时凭据只能建立该Account/Root的强制改密Session，普通受保护API返回403，随后已登出。原命令完成记录、outbox和installation Audit各恰好一条，outbox一次投递后为`DELIVERED`；Audit事实来源IAM、actor为`principal-admin`、目标为原USER并携带准确目标Account，27条installation chain逐条重算的序号、previous hash和record hash失败均为0，chain head与末条一致。该证据证明签名APISIX服务端、UNKNOWN恢复和安全效果，不冒充尚未执行的纯页面密码提交与UNKNOWN视觉验收。

2026-10-24，固定`80ca44282225e119377c31909dbbc8b4e7a3f769`又在独立空PostgreSQL 18.6数据库和真实嵌入控制台完成上述原Root凭据恢复的纯页面门禁。来源A从`browser-lifecycle-account`详情输入一次新临时凭据并只提交一次；成功回包被测试代理截断后，页面明确进入UNKNOWN、冻结公开命令`ui-account-recovery-4884abf7e7a9bac3953c1aba8ba19a16`和预期版本1，并只导出不含密码或Bearer的恢复摘要。来源B使用不共享存储的`localhost`重新认证同一`admin` USER，导入该摘要并只查询一次原完成事实；页面显示版本2、状态`ACTIVE`、同一Root `principal-9cb22053978624862b7450433cb65d13`及关联事件，随后独立详情回读同一Account、登录名、Root和状态。fixture/package分别以133.43/136.984秒通过，并证明恰好一次生命周期写、一次completion GET、结果丢失后零写；旧密码和旧Session拒绝，新临时凭据只能进入强制改密身份，没有新增平台操作者授权，唯一完成记录、outbox、Audit事实及完整租户链全部匹配。门禁使用固定PostgreSQL镜像、无挂载的一次性受限容器，结束后任务标签无残留。该证据关闭纯页面最终提交和UNKNOWN视觉验收，但不扩大签名运行时、其他账号生命周期命令或手机/外部恢复能力。

同一签名运行时随后对页面创建的`iam-r36-terminate-test`补齐终止服务端组合门禁。目标在写入前是RabbitMQ 4.1.8、`READY`且可经当前`offline.alpha.primary`授权读取；测试代理仅接受带唯一公开幂等键的终止POST，PaaS返回202后截断回包，客户端得到UNKNOWN。门禁只读等待原Operation完成，再以另一Host调用一次`INSTALLATION_TERMINATE`命令结果目录；结果唯一匹配原幂等键、目标实例和`TERMINATE` Operation，状态`SUCCEEDED`。代理观测`attempts=1`、`responseLost=true`、`recoveryReads=1`、`postLossWrites=0`，没有用第二次终止写入猜测结果。权威状态为实例`TERMINATED`/版本6、Operation `operation-c4994c70357258a614f0d293896cd7ac`/`READY`且实际尝试一次；配额恢复为购买1、预留0、消费0。按租户和实例派生的Compose项目下已无容器、网络、卷，受保护项目目录、数据及凭据文件也已删除。`termination-requested`与`terminated`两条outbox均一次投递为`DELIVERED`；租户Audit对应为同一Operation、原USER actor和准确SERVICE_INSTALLATION目标，结果分别`ACCEPTED`与`SUCCEEDED`。`tenant:phase1-tenant-alpha`当前1060条记录逐条重算的序号、previous hash和record hash失败均为0，chain head与末条一致。该证据关闭当前签名组合的终止服务端UNKNOWN及物理收尾边界，不冒充尚未执行的纯页面最终点击和UNKNOWN视觉验收。

2026-10-24，固定`72dc37c714825ccfe5f38464ff66f398a13e45b9`复用既有`TestIAMManagedServiceCommandRecoveryConsoleBrowser`，在独立空PostgreSQL 18.6数据库、真实受限IAM/Audit/PaaS进程、真实托管产品worker和嵌入控制台完成`INSTALLATION_TERMINATE`纯页面门禁。页面先独立读取运行中的`iam-command-recovery-pg-2a05523436c3`版本3，审阅明确列出容器、网络、持久化数据、托管凭据和配额影响，输入准确实例ID后只提交一次；成功响应被测试代理截断，页面显示UNKNOWN并冻结`ui-installation-termination-fdd9360c411d1c66e955ab864d6483ee`，只导出不含凭据的原意图。另一`localhost`来源重新认证同一普通USER，导入摘要后显式只读检查同一命令结果，得到`SUCCEEDED`、准确实例和`operation-738d1ebea4f3c94fca874c522cdb4b3b`；独立详情回读为`TERMINATED`版本6、无端点和同一终止Operation。fixture/package分别以141.74/145.271秒通过，证明恰好一次终止写、结果丢失后零写、不同Host恢复、权威输入承诺、唯一请求Audit事实及完整租户链匹配。第一次运行因Docker VM尚未满足既有Elasticsearch worker readiness前置而在页面启动前失败；建立并回读`vm.max_map_count=1048576`后才以全新数据库重跑，前次不计验收。一次性数据库、worker容器和worker卷结束后均无任务标签残留。该证据关闭纯页面最终点击和UNKNOWN视觉验收；物理清理、配额归还及终止完成Audit仍由前段签名运行时证据拥有，不能从本轮页面门禁重复推导。

同日，当前签名页面由`organization-default`原Root `admin`打开“新建自定义策略”，在JSON编辑模式提交唯一名称`UIRuntimeInstallationReader`和一条只允许`managedservice.service-installation.read`、资源为本权限域全部`SERVICE_INSTALLATION`的TENANT策略。页面审阅明确提示创建不会自动关联用户、组或角色；最终页面成功返回策略`policy-8fbae02d16c01c6e0d4d6e6331306e210c5f65b90589ed30263aa0bc3879374b`，详情独立读取首个默认版本`version-6d87fa2d4092adb29c500b25a0687a60a593c47a0ffa59bae87b3df9f1a8005f`、相同内容摘要、契约v2以及`managedservice`修订7的冻结产品声明。权威库同时证明策略为CUSTOMER/TENANT/ACTIVE版本1、有效附件为0，`iam.policy.created` outbox一次投递且租户Audit sequence 376为IAM来源、原USER actor、准确POLICY目标和SUCCEEDED。验收后使用另一个公开API会话按版本1退役该未引用测试策略并注销该会话；最终策略为RETIRED版本2、有效附件仍为0，`iam.policy.deleted`也一次投递并写入同一租户链。退役是测试资源收尾，不冒充页面删除；本片接受纯页面创建、审阅、详情投影及“创建不授予权限”，不接受附件授权、版本切换、边界、语法/并发错误或UNKNOWN恢复。

随后同一签名页面从权威空目录进入两步用户组向导，创建`ui-runtime-readers`。审阅页明确本次只创建空组，不添加成员或策略；完成页与独立详情读取返回稳定ID `group-2c2965bd9e9af25e729081d6f36795d20da8e77198759691684ea138be2577c6`、描述`runtime-gate`、零成员和零直接附件，并说明Group不能登录、承担Role或拥有资源。权威库证明版本1、授权代次1、有效Membership和附件均为0，`iam.group.created` outbox一次投递，租户Audit sequence 384为IAM来源、原USER actor、准确GROUP目标和SUCCEEDED。验收后另一个公开API会话按版本1软删除该空组并注销会话；删除结果版本2、移除Membership为0、撤销附件为0，`iam.group.deleted`也一次投递并写入同一租户链。收尾不冒充页面删除；本片接受纯页面空组创建和详情投影，不接受Membership、附件、修改/删除页面、权限效果或UNKNOWN恢复。

策略版本后继继续使用零附件测试策略`policy-b2a4e0c61e15651f6c8f39ace067e76ec006ddac3a6966c48f91f8abf00a4d1d`。页面以ALLOW读取版本为默认起点，审阅并发布第二个不可变版本`version-cebec66533433d99c8881cb2475e2814cfb3784f53f2ee24426f45bd714808f9-2`，声明改为对同一`managedservice.service-installation.read`和本权限域全部`SERVICE_INSTALLATION`显式DENY；完成页明确发布本身不切换默认、不关联身份也不改变授权。页面进入默认切换审阅后没有执行最终点击；另一个公开API会话在再次核对有效附件为0后按策略版本2切换，结果策略版本3、默认版本指向新摘要。浏览器返回目录后重新读取详情，准确显示新默认ID、DENY声明、契约v2及同一`managedservice`修订7冻结来源。创建、版本发布、默认切换三项outbox均一次投递，对应租户Audit sequence 394、399、404均为IAM来源和SUCCEEDED。测试策略随后经公开API按版本3退役为版本4，附件仍为0，删除事实也一次投递。该结果接受纯页面不可变版本发布和切换后的权威投影；默认切换的纯页面最终提交、被引用策略的授权效果、退休版本、版本上限/冲突及UNKNOWN恢复仍未验收。

同一签名页面随后创建第二个空用户组`ui-runtime-editors`，详情返回稳定ID `group-144637ff6282d1aa0b4a86898a4e4533e333133f4b3e36a9b29875e862c5420a`；页面编辑把名称与描述更新为`ui-runtime-reviewers`和`after-update`，返回同一ID。权威库证明更新后资源版本2、授权代次仍为1、有效Membership和附件均为0；`iam.group.created`与`iam.group.updated`各一次投递，对应租户Audit sequence 426和430均为IAM来源及SUCCEEDED。验收后另一个公开API会话按版本2软删除并注销，最终资源版本3、移除Membership与撤销附件均为0，`iam.group.deleted`一次投递且Audit sequence 434成功。本片接受纯页面Group元数据更新、稳定身份及无授权副作用；公开API收尾不冒充页面删除，Membership、附件、并发冲突及UNKNOWN恢复仍未验收。

策略编辑器还以名称`UIRuntimeInvalidPolicy`审阅仅含`{"languageVersion":"1"}`的文档。页面明确拒绝缺少非空statement的内容，并同时提示当前只支持语言版本1和TENANT范围；随后权威库中同名Policy与PolicyVersion计数均为0。该结果只接受这一项客户端语义失败和无持久化副作用，不外推为服务端语法攻击、其他错误类别或完整策略错误矩阵。

同一已认证页面把该草稿修正为有效TENANT文档，并以新名称`UIRuntimeMetadataPolicy`进入最终审阅；提交时原Session已自然过期，APISIX准确记录唯一`POST /api/iam/v1/policies`返回401，页面回到登录入口。权威库中同名Policy与PolicyVersion仍为0，IAM outbox和Audit也没有任何包含该名称的记录。该证据接受策略最终创建遇到过期Session时失败关闭且无部分效果，不把一次自然窗口外推为改密、附件、Role或其他敏感写入的完整过期矩阵。

重新认证后，页面创建第三个零成员、零附件用户组`ui-runtime-delete-gate`，稳定ID为`group-f1753c5017b98dbedce6b6245c50c071c4800171dfce4af72fe9b7d691a895b6`。详情的“更多操作→删除”确认框第二条准确说明服务端会返回解除Membership和撤销直接附件的权威数量，但第一条仍错误显示“此操作只删除模拟记录”；英文默认文案同样声称`mock record`。因此没有输入确认名称，也没有执行最终删除；关闭对话框后权威库仍为ACTIVE版本1、授权代次1、有效Membership和附件均为0，只有一次已投递的`iam.group.created`。错误默认文案由现有`zh-CN.json`、`en.json`的`deleteHint`及`AccessWorkspaceUi`删除确认owner持有；必须在该owner删除MOCK语义并保留真实影响说明后，再对同一路径执行页面最终删除、返回计数、outbox/Audit及目录消失门禁。当前发现是明确发布阻塞，不得以服务端API删除或第二条正确提示覆盖。

UX/UI owner后继固定`029a6ec3b9061efe46c30bfd496ece4135390926`只修改现有Group renderer、交互测试和中英文消息五个路径。本分支固定`94cabe999378b7fdae9b5074546aab156e1d7553`选择性采用这些源码后，在当前独立运行时重新打开上述精确Group的删除确认框并输入`ui-runtime-delete-gate`；确认按钮准确启用，页面明确说明这是实际IAM删除、对象会从有效目录移除、审计记录保留、删除不可恢复、服务端返回解除Membership/撤销直接附件数量，且不会删除User、Policy或租户资源。该核对关闭了错误MOCK文案阻塞，但尚未点击最终删除；因此Group仍为ACTIVE版本1，最终返回计数、唯一outbox/Audit事实和目录消失仍是未完成门禁，不能把对话框截图冒充删除成功。

### LIVE Group Membership 原命令恢复源码

2026-10-17，本分支选择性`ADAPT` UX/UI owner固定`c8981dd160474710868bf84712f2b7792f283973`，其公开Membership契约来源固定为`ffb305f859338cd8954f1476374b0d7d61c774b9`。十个既有或新增消费路径与UX固定对象逐个blob一致；综合工作区测试以三方增量保留本分支后继断言。没有导入donor后端、FEAT状态、checkpoint或生成资产。创建/移除命令在发出前冻结当前Account、actor、Group、User、request ID，以及移除时的准确Membership ID与版本；UNKNOWN只允许操作者显式等价重试原命令，当前关系读取、后继401/403/409或404均不能证明原写未提交。恢复材料只含非秘密命令身份，不缓存permit；存储失败阻止新写，重新认证、换owner及迟到响应继续失败关闭。

受支持Node 22.22.2/npm 11.6.4下，三个聚焦文件共283项测试、typecheck、architecture、234组主题对比度及九个变更TypeScript路径的零警告lint通过。测试覆盖无Group读取权限时只呈现已知locator和原命令恢复、remount不自动重放、401保留原意图并使当前Session过期、成功回执不因独立刷新失败而丢失，以及相同request ID的显式等价重试。后继User恢复片已与本片共同重建并验证消费分支完整嵌入资产；独立CI及真实Membership添加/移除恢复已由[组合门禁](#user-与-group-恢复真实浏览器验收)接受，不能把本段源码检查单独当作运行证据，也不外推到直接User/Role附件。

### 精确目标读取与目录故障隔离

2026-10-16，本分支继续`ADAPT` UX/UI owner固定`45251050879e23d23bb3fc7982ab8f7718bfbca9`、后继`ddd1a7760e2560e2ad2b2ea5fbe9ddffb27d6761`及纯测试后继`14811b6118f39ca30d012d9fb54e1997cb1f4e3f`、`1090fcafabc14b541c70a41968d485cde5c347e7`。只采用二十个既有auth/control-plane源码、测试和消息路径；最终二十个工作树blob与最后一个固定对象逐项一致。没有导入对方FEAT、adoption、checkpoint或生成资产；完整嵌入资产仍从本分支最终源码重建。

已知User详情现在由稳定User ID独立读取，不要求目标仍出现在当前目录页，也不把目录可见性当作存在性或授权。目标User的AccessKey读取继续核对准确Account、Root/普通User边界与目标ID，但不要求调用方同时具备User列表权限；当前普通User可以在没有目录权限时进入自己的凭据入口。服务授权保留独立导航和模板/关系读取，不再依赖普通Role目录是否可见。以上变化没有新增后端契约、客户端授权判断或调用方Account selector。

直接策略附件的计数、筛选和空态现在明确只表示直接来源；空直接附件不得抹掉已知Group来源或冒充有效权限结论。控制台登录和编程访问开关在权威读取不可用时显示“不可用”，不能伪装成已关闭。可选User、Account和各策略来源读取各自失败关闭：失败区域清除旧行和提示性命令快照，仅暴露该读取的重试；旧callback、并发中的过期精确读取和另一来源的重试均不能恢复已失效数据或重放业务写。当前身份读取仍是强制边界，当前Session得到401仍使整个会话失效；Analyzer、报告和命令结果继续由各自owner读取。

`14811b61`只把服务模板加载/搜索/筛选/详情/分页及密码重置回执恢复拆为独立交互用例；`1090fcaf`再把完整User向导的校验、草稿导航和最终创建，以及账号规则UNKNOWN的路由保锁与因子替换保护分到独立用例。原fixture规模、输入、断言和单用例五秒预算均未放宽，生产源码没有变化。该切片只修正IAM-UI-02/03/05/06的读取组合与失败隔离，不替代当前签名APISIX的Account开通、原Root恢复、RabbitMQ终止UNKNOWN或其余写路径验收。

UX/UI owner后继固定`6083f30008a6d57e1073b506f14e3c0fb42ee830`只提交其分支生成资产和FEAT证据；其完整前端源码tree与`1090fcaf`相同。本分支没有复制该分支专属build identity，而是从上述二十个最终源码blob重建324个嵌入文件。聚焦的目录/详情/服务授权及新增向导/UNKNOWN用例、typecheck、完整lint、architecture、234组对比度、生产导出/嵌入一致性、Go UI test/vet均已通过。

该候选尚未通过完整前端门禁，不能标为发布可用。UX/UI owner在独占单worker、原五秒预算下的默认fork运行于`AccessWorkspace`出现一个未改业务用例5715ms超时；相同固定归档的threads对照出现另外两个未改业务用例6338ms和5048ms超时。随后本分支在Node22.22.2/npm11.6.4、配置内`maxWorkers=1`和默认fork下独立运行，又在`AccountAccessRenderer`的188项中得到185项通过、三个不同未改业务用例分别5763ms、5362ms和5037ms超时，发现失败后主动停止。三个运行的失败集合不相同，且两个pool均不能稳定通过；因此没有把它解释成新增功能回归或某个执行器的已证实问题，也没有提高超时、删除断言、缩小fixture或改生产代码。测试执行/异步稳定性须由既有测试owner查明并使全部当前文件在冻结预算下通过；聚焦成功、生成稳定或旧提交全绿均不能替代该门禁。

上述选择性采用及本分支重建固定为`2c60db2dabff618cc7841a7cefc3b253b13bc618`；其[Verification 38865790823](https://github.com/xiak/matrix/actions/runs/38865790823)已按精确SHA核实十九项作业全部`completed/success`，包括受支持Node上的`console`、独立`authority-capacity`及最终汇总。`console`实际运行73/73个Vitest文件、1636/1636项测试和8/8项Node测试并通过，仍输出33条既有React `act`警告，不能写成零警告门禁。该次通过只证明这一次Linux运行得到成功终态，不能覆盖前述相同源码在隔离运行中已观察到的多处五秒边缘超时，也不能把后继尚未固定的测试owner调整倒推为本候选已经稳定。因此该CI接受本提交的后端、生成物和一次完整控制台回归证据，但完整前端稳定性及签名浏览器剩余写路径继续保持未验收。

`94cabe9`的独立[Verification 38889687143](https://github.com/xiak/matrix/actions/runs/38889687143)在Vitest前准确失败：从UX/UI分支固定`06198d737851eea032c2a15750a83fa3c5a721f7`取得的生成物携带该分支完整`src`树的build identity，而本分支有五个未采用的测试文件差异，导致三项manifest及292个内容文件与本分支重新导出不一致。这不是Group业务源码失败，也不是Windows/Linux生成差异；生成资产不能跨分支直接复制。本分支随后只从最终源码在受支持的Node 22.22.2/npm 11.6.4 Linux环境重新生成295个嵌入文件，固定为`d7f182be308b63bfa7867b0bfdc16577faae16f2`。

`d7f182b`的[Verification 38892035119](https://github.com/xiak/matrix/actions/runs/38892035119)已按精确SHA核实十九项作业全部`completed/success`。`console`实际通过73/73个Vitest文件、1640/1640项测试和8/8项Node测试，未设置与显式`0`两次生产导出的324个文件逐字一致，提交的嵌入资产与导出一致；仍有33条既有React `act`警告。该结果接受当前Group删除文案源码、生成资产和一次完整Linux控制台回归，不覆盖此前Windows完整套件的五秒边缘超时，不代表页面已执行最终删除；同一CI明确跳过七项需要专属Postfix的真实邮件子测试，也不能登记真实SMTP已验收。

### Policy 元数据与整策略退役

当前后继选择性采用UX/UI owner固定`a0ade1100d1a009d57bcdb519b796093efa7293c`的十三个既有auth源码、测试和消息路径；十二个路径与固定child逐字一致，`AccountAccessRenderer.test.tsx`三方保留本分支既有交互拆分和登录fixture。入口只约束CUSTOMER/TENANT/ACTIVE及当前Account的适用性，Root和委派主体均调用公开`PATCH/DELETE /v1/policies/{policyId}`并由服务端PDP判定。改名审阅冻结旧/新名称、原resourceVersion和requestId，响应必须保留稳定Policy/defaultVersion/contentDigest；整策略退役须准确输入原名称，由后端拒绝仍有引用的目标，不自动解绑、不删除不可变历史，也没有恢复入口。成功后独立重新读取Policy目录与详情，读取未完成时旧详情不能启用后继写操作。

目的限定的`policyMutation`拥有跨路由工作流，`policyMutationRecoveryStorage`隔离真实localStorage/Web Locks副作用；没有第二套通用回执框架。持久记录只保存同Account、同actor的原命令元数据，禁止凭据、Session、正文或proof；每个主体只有一个槽，Web Lock不排队且持有至请求结束，协调或存储不可用即关闭。UNKNOWN只能显式等值重试原命令；重登使用当前有效bearer，旧Session/repository的迟到响应不得清除原记录。后续401/403/409和非法响应均不能把原UNKNOWN改判为确定失败/成功，当前Policy读取也不是完成证明。显式放弃仅删除匹配的本地待核对记录，必须说明服务端效果可能已经发生。

本分支四个聚焦文件411项、typecheck、变更owner lint和architecture已通过；该聚焦预检使用本机Node23.11.1，不替代受支持Node的独立CI。独立Linux Node22.22.2/npm11.6.4在2 CPU/4 GiB/PIDs512限额内通过234组对比度、8项构建边界测试和两次59页生产导出，未设置/显式0模式及提交嵌入资产的324个文件逐字一致；UI-only Go test/vet通过，web包1.648秒。全部生成物来自消费分支最终源码，donor生成物和文档状态未导入。

固定源码`a12093895ca7461c15f50b8ca0ff5ddbe01e7803`编译的候选UI只替换当前r36签名安装中的静态UI容器，十个既有后端容器的ID、启动时间和重启计数未变。真实页面创建`UIRuntimePolicyA120`后将其改名为`UIRuntimePolicyA120Renamed`，再用精确原名称确认整策略退役；权威数据库显示同一Policy从resourceVersion 1推进至2、3并最终为`RETIRED`，唯一不可变版本、默认版本和内容摘要保持，活动附件始终为零，活动目录回到八项系统Policy。创建、改名、退役三条IAM outbox均为`DELIVERED`，对应`iam.policy.created`、`iam.policy.updated`、`iam.policy.deleted`事实分别进入租户Audit序列477、480、485；页面随后把当前租户序列1–488校验为完整且到达链尾。该证据接受正常改名/退役页面效果及审计关联，不接受尚未实跑的双标签竞争、关闭持锁标签、跨刷新/重登原意图恢复，也不把候选UI容器解释为新的完整签名release。

固定`f529279db3911e4c104d14d00f2c186dde306e0a`在既有`authorityprocess` owner增加显式opt-in的Policy mutation恢复门禁，不改变生产API、数据库或发布Profile。两个各自从空库开始的专属PostgreSQL 18运行均使用真实受限IAM/Audit/PaaS、双dispatcher与嵌入控制台：标签页A分别提交显示名修改和整策略退役；代理在后端2xx后提交响应头和半段正文并保持连接，使页面进入UNKNOWN且Web Lock持续持有。已单独登录同源标签页B尝试恢复时只得到“当前浏览器仍有请求在处理”，代理确认没有排队或额外写；关闭A后，B显式重放原method、path、Host、requestId、resourceVersion和body完全相同的命令。每次运行的代理最终都只观察初始请求和一次等值重放，初始提交已产生的Policy状态没有第二次推进；UPDATE保持稳定ID、默认版本、内容摘要和唯一不可变PolicyVersion，RETIRE使活动目录准确回到八项系统Policy并保留同一不可变版本。两次运行各自恰有一条outbox事实、一条准确actor/scope/target的成功Audit记录及完整租户链。UPDATE fixture/race package分别通过179.86/183.424秒，RETIRE分别通过209.35/212.884秒；聚焦回归、完整无数据库包、vet和diff检查随后通过。[Verification 38936057920](https://github.com/xiak/matrix/actions/runs/38936057920)已通过GitHub API核实精确SHA，19个job全部`completed/success`。该证据接受Policy UPDATE/RETIRE的真实响应丢失恢复，不替代默认CI明确跳过的opt-in浏览器场景之外的发布门禁。

### Policy默认版本的页面结果恢复

沿既有Policy mutation浏览器fixture增加`SET_DEFAULT`场景，不新建套件。测试对象为同Account的零附件CUSTOMER Policy，且没有User/Role权限边界引用；两个已经发布的不可变版本分别为同一业务读取的ALLOW与DENY。页面从版本表审阅当前/目标版本、摘要和预期Policy修订，最终选择目标版本；创建这些测试版本不授予任何主体权限。

响应丢失按[005的版本事务合同](FEAT-IAM-005-policy-versions-and-boundaries.md#版本发布事务)验收，不冒充附件的只读完成查询：首个POST真实提交后丢回包，页面冻结UNKNOWN及原意图；只允许操作者显式重试完全相同的method/path/Host/requestId/version/body一次。两个POST必须对应一个Policy修订变化和一条成功outbox/Audit，原结果修订仍当前时才能确认；当前状态GET或冲突都不证明原意图完成。页面确认后独立重读版本目录，目标为当前默认，两个版本的内容/编译声明及零授权引用保持。后继修订后的历史结果恢复没有新接口，本片不扩张为不可变completion GET或通用receipt框架；原数据/Audit后验与页面观察必须同时通过，才登记该路径验收。

既有ResponseLoss观察器覆盖集合根`/api/iam/v1/policies`的创建、目标冒号动作和其他Policy写，排除相邻`policies-archive`、登录及GET/HEAD/OPTIONS。原单个Policy路径会漏计`:set-default-version`的等值重试，消费回归准确得到`post_loss_writes=0 want=1`后修正；十二个入口race3.733秒、默认authorityprocess/architecture race3.954/2.583秒及vet通过。主门禁仍要求一次丢包后写、两次逐字等值账本、准确path/Host及原预算，不以降低断言掩盖接线错误。此前只到审阅且未提交的运行不计验收，固定历史由Git保留。

2026-10-22，UX/UI owner在本分支固定生产源码`b2ae60f17ce8e4d7e8e33dcb7b6be4b3db3fa97f`、嵌入`matrix-a6f26f9b65bd7e6b26c1`上，使用全新专属PostgreSQL18、受限IAM/Audit/PaaS进程及内置浏览器完成该旅程。页面先打开v2确认DENY，再审阅资源修订2、当前v1、目标v2及摘要；首次确认提交后丢回包进入UNKNOWN，只点击一次原请求重试。完成后独立切换到当前默认版本，再重开版本目录，确认v2当前默认、v1仍保留且两份摘要不变。主线复核UX固定证据`1ae9ead6427b39880d0d252af65aa4e5999901b8`与原执行终态：`TestIAMPolicyMutationRecoveryConsoleBrowser`实际PASS188.14秒，race包191.687秒、exit0；不是另一次缺少数据库配置的默认跳过。

原fixture同时验证两次POST的method/path/Host/body及原requestId等值，只有首次响应被截断，`RecoveryReads=0`、`PostLossWrites=1`；Policy仅修订2→3及默认指针v1→v2，两个不可变版本的内容、编译和归属保持，附件及User/Role权限边界引用均为零。同租户/action/request恰有一个准确目标、原USER actor及decision关联的outbox/Audit成功事实，完整租户链VERIFIED且Complete。测试结束且外部数据库客户端归零后，UX精确清理该次专属容器与网络，主线只读确认均不存在，没有操作其他历史拒删资源。此证据只接受零引用CUSTOMER Policy的默认版本切换和本场景恢复，不接受版本创建/退休的其余组合、并发冲突、带附件Policy、签名APISIX组合或整份IAM矩阵；没有导入donor生成资产或checkpoint。

2026-10-25固定`a15623010460e507489ab041e8ddd6b387cc4e27`沿用同一`TestIAMPolicyMutationRecoveryConsoleBrowser`，只增加封闭的`USER_BOUNDARY`消费者选择；空值仍保留原零引用路径，非法消费者或非`SET_DEFAULT`组合在业务准备前失败。全新任务专属PostgreSQL 18、真实受限IAM/Audit/PaaS和嵌入控制台先建立普通USER、独立`PaaSDeveloper`正向附件及CUSTOMER权限边界；v1只允许精确Application，v2对同一目标显式DENY。切换前同一User Session读取目标为200、另一Application为403，证明边界只是许可上限而非正向授权。管理员在页面审阅当前v1与目标v2后提交一次；真实事务成功而首个响应丢失时页面准确进入UNKNOWN，只显式点击一次“按原请求重试”，随后版本目录显示v2为当前默认且两份不可变版本保持。

该真实浏览器根测试73.00秒、package75.237秒通过；后验继续要求两次POST的method/path/Host/body/requestId逐字等值、Policy资源修订2→3且默认指针v1→v2、唯一`iam.policy.default-version-set` outbox/Audit事实和完整租户链。同一普通User Session没有重新登录、重新附加策略或重设边界，下一次目标Application请求立即为403；`CurrentIdentity.permissionBoundary`指向同一Policy的新v2与摘要，USER、Session、正向附件和边界关系快照逐字不变。原Allow决定及其正向策略/边界v1证据保持原字节，新Deny决定准确绑定v2；目标总计恰好一个Allow和一个Deny。相同源码的`go test -count=1 ./...`通过；IAM owner另行只读复核确认没有放宽生产契约或复制测试owner。

本片只接受CUSTOMER Policy作为普通USER权限边界时的默认版本切换、响应丢失精确恢复及下一请求效果，不外推为Role权限边界、RoleSession失效、直接/Group/Role附件引用Policy、版本创建/退休、五版本容量、并发冲突或当前签名APISIX组合。浏览器不解释策略内容、不把边界当正向授权、不因UNKNOWN读取投影猜测成功，也没有用新requestId、重新登录或重建关系掩盖实时语义。

### Policy版本冲突与完整页面生命周期

固定生产源码`5255a6ed188e49436ca00a8042358af596804f97`修正发布新版本时确定性409的状态所有权：父详情不再卸载发布器或用整页loading遮蔽原上下文，编辑器逐字保留原JSON草稿并返回编辑阶段；同时通过现有详情与版本目录owner重新读取`PolicyAccess`和版本集合，在两个权威快照达到同一新修订前禁止再次审阅或提交。页面不自动重试、不换requestId，也不从当前目录推断原写成功。新增组件门禁证明冲突后草稿不丢、刷新期间不能二次发送、权威修订从4变5后只能由操作者重新审阅且使用新requestId；本地聚焦304项、完整81文件2124项、typecheck、变更lint、architecture、234组主题对比度、九项Node导出边界、两次322文件production export与嵌入资产逐字一致均通过。该证据接受409交互与可重复交付物，不冒充真实并发冲突的浏览器提交。

测试owner固定`6ae11ab43468e0de5a27fb20bb3df67bce3ffc07`在一套全新PostgreSQL 18数据库、真实受限IAM/Audit/PaaS、双dispatcher和嵌入控制台上执行完整页面生命周期。初始CUSTOMER/TENANT v1只允许普通USER通过一条直接附件读取精确Application；同一管理员页面从默认声明克隆后只把`ALLOW`改为`DENY`，审阅并发布不可变v2。完成提示和两行目录均证明发布没有隐式切换默认，同一普通USER Session下一业务请求仍为200且decision继续绑定v1。页面随后从v2行的操作菜单显式设为默认，Policy修订2→3；不重新登录、不重建User或附件，同一Session下一请求立即为403，新的Deny证据绑定v2，原Allow决定及其正文/proof保持原字节。

最后页面只退休旧的非默认v1，Policy修订3→4；管理目录准确只剩当前默认v2且没有恢复动作，退休v1的普通精确读取按既有防枚举边界返回403。数据库仍保留v1全部document、canonical、digest和compilation，只把`retired_at`从NULL推进一次；活动/退休版本各1，当前v2精确读取仍为200。整个旅程恰有三次业务决定（两次Allow、一次Deny），`iam.policy-version.created`、`iam.policy.default-version-set`、`iam.policy-version.deleted`各有一个不同`ui-policy-version-*`请求、一个POLICY目标outbox和一个准确Audit事实，租户链`VERIFIED`且完整。首次运行捕获到新测试错误地期待404；现有SQL、真库回归、FEAT合同及IAM owner复核均确认退休/不存在管理目标统一隐藏为403，修正测试断言后以fixture69.40秒、package71.740秒通过。专属临时容器按准确名称和任务标签清理，既有4317 MOCK继续返回200。

同一测试owner后继固定`a48255c2c57b91d9755c1c3ad13d347499e6f330`用`CONFLICT`模式在另一套全新PostgreSQL 18及相同真实进程边界上制造可控竞争。浏览器从revision 1进入只改`ALLOW`→`DENY`的审阅阶段后不发送命令；独立受控写者先以不同正文发布非默认v2并把Policy推进到revision 2、默认仍为v1。浏览器随后确认旧审阅，页面只发送一次原revision/requestId并得到409；此时数据库只有v1/v2且没有旧UI请求对应的版本、POLICY生命周期outbox或Audit事实。页面返回编辑阶段并逐字保留DENY草稿，先后重新读取`PolicyAccess`详情和版本目录；两者未同时对齐revision 2、default v1时审阅入口保持关闭。

权威双投影对齐后，操作者明确重新审阅同一草稿，页面使用新`ui-policy-version-*` requestId与revision 2发送一次并得到201，生成不可变非默认v3、Policy revision 3且默认仍为v1。探针证明页面总计只有两次POST，顺序为409/201，两个requestId不同而canonical文档相同，没有自动重发；数据库最终恰有v1/v2/v3、零默认切换或退休，受控写者与新UI命令各有一个唯一`iam.policy-version.created`目标事实，租户Audit链`VERIFIED`。初次运行只暴露验收SQL把同requestId的授权决定outbox和业务outbox一起计数；收窄为准确action与POLICY目标后，fixture94.69秒、package97.064秒通过，生产UI/后端无需修改。专属容器经名称、任务标签和worktree标签复核后删除，4317 MOCK仍可用。该准确SHA的[Verification 40128613010](https://github.com/xiak/matrix/actions/runs/40128613010)已由GitHub官方API核实为`completed/success`且十九项job全部成功。

容量交互固定`a508bfa7bf6530069c69ee49488f176170e74a35`与`2678cc3078b54e112e60966339cc6bb313ccfac1`。目录直接显示“当前可管理版本：5 / 5”，发布入口保持原位置但禁用，并解释只可退休非默认版本、历史内容与Audit证据仍保留；成功切换默认、退休或发布后，客户端不再用写响应临时拼接权限。目录和父级分别重新读取版本目录与`PolicyAccess`，只有Policy ID、Account、revision和defaultVersion四项完全一致时才允许下一次写，防止目录先到而旧权限快照仍在时提前放行。完整305项组件测试、typecheck、生产双构建及322个嵌入文件逐字一致均通过。

测试owner固定`9b04835bb8cc252366d57f09b74132743fca6432`在全新PostgreSQL 18、真实受限IAM/Audit/PaaS与嵌入页面上先构造一个默认版本加四个非默认版本。页面在5/5时显示容量解释且没有隐藏提交；Root从准确行审阅并退休一个非默认版本后，目标只写`retired_at`与唯一`iam.policy-version.deleted`事实，不伪造只属于非Root委派路径的`policy_version_retirements`边界账本。目录先刷新仍不能开放发布，直到同revision的`PolicyAccess`也返回后才显示4/5并启用入口。操作者从仍未变化的默认声明克隆，只把`ALLOW`改为`DENY`，显式审阅后发布一个唯一非默认版本；最终total=6、active=5、retired=1、default切换事实为0，退休版本未复活，五个创建事实和一个退休事实的requestId均唯一，租户Audit链`VERIFIED`。fixture117.11秒、package119.442秒通过；任务专属容器按名称与双标签复核后删除，4317 MOCK保持可用。该准确SHA的[Verification 40131286149](https://github.com/xiak/matrix/actions/runs/40131286149)已核实为`completed/success`且十九项job全部成功。

固定生产与测试源码`8d9947253315a7505d06174ff00107084bfe2af6`把Policy版本原命令恢复纳入既有Account+actor本地槽位，而不持久化bearer、Session、授权证明或决定。发布冻结准确canonical文档，切换/退休冻结准确version ID；新凭证Session只能接管同Account、同actor、同Policy、同operation、同requestId、同预期修订和完整输入。当前投影、普通409或目录缺项都不能证明原命令结果，只有操作者显式“按原请求重试”才发送一次逐字相同请求；重新读取当前能力只决定是否允许重放，不把页面可见性当作授权。

同一`authorityprocess` owner分别以`PUBLISH_RESPONSE_LOSS`和`RETIRE_RESPONSE_LOSS`在两套全新PostgreSQL 18数据库、真实受限IAM/Audit/PaaS、双dispatcher与嵌入控制台上执行页面门禁。代理在后端成功提交后截断首个响应，页面显示UNKNOWN；reload清除内存bearer后，以同一actor的新bearer重新登录仍恢复原意图。发布场景显式等值重放后活动目录由1/5变2/5，新增DENY v2保持非默认，原ALLOW v1与默认指针不变；退休场景显式等值重放后活动目录由2/5变1/5，目标DENY v2按防枚举边界从活动目录消失且精确GET为403，原ALLOW v1仍为默认，数据库保留目标不可变历史。两个探针都证明method/path/Host/body/requestId恰好两次逐字相同，只有一个权威状态转移、一个决定绑定的outbox/Audit事实和完整`VERIFIED`租户链；fixture/package分别为132.73/136.309秒与79.88/83.476秒。两只任务专属数据库容器经名称和双标签核对后删除，4317隔离MOCK未中断。

固定`1be335c0ce43391184c2d3938a3399b6181bd80f`沿用同一`TestIAMPolicyVersionLifecycleConsoleBrowser`，增加封闭的`ROLE_DEFAULT_SWITCH`入口，并修正嵌入控制台此前拒绝Application精确工作区深链接的路由根因。静态入口现在只允许`/console/applications/`携带一个非空`resource`视图参数；空值、重复值和跨路由携带都继续400。该参数只选择客户端工作区，PaaS单资源API仍校验资源ID并在每次请求独立鉴权，页面不能由深链接推断存在性或权限。

全新PostgreSQL 18与真实受限IAM/Audit/PaaS先建立CUSTOMER Policy v1精确ALLOW、非默认v2 DENY、直接Role附件、`PaaSViewer`权限边界及只允许一个来源User承担的Trust；来源User对目标Application始终403。成员从精确Application深链接登录，沿真实SPA进入IAM角色会话并只承担一次，再经产品与服务进入无权列出的Application目录、沿浏览历史返回同一精确资源后得到200。独立管理员页面从版本行审阅并把v2设为默认；成员下一次受保护请求只发出一次旧Role bearer并得到401，控制台立即围栏该凭据进入BLOCKED。只有显式“验证并返回用户模式”成功读取原User身份后才恢复来源身份，随后同一精确Application为403；被拒绝的Role bearer没有后台重试或再次使用。

后验同时证明独立兄弟RoleSession也在下一次IAM身份和PaaS请求得到401；把默认版本切回v1不会复活浏览器或兄弟旧凭据，同一签发requestId只返回`EQUAL_REPLAY`且不再发凭据，只有新requestId得到不同且可用的新RoleSession。两个旧会话在数据库中仍未到期且未显式撤销，因此结论不依赖expiry或revoke。Role、Trust、直接附件、权限边界、浏览器与兄弟发行证明、按浏览器精确`sessionId`绑定的切换前Allow决定及其Policy/Role证据和Audit事实均逐字不变；两次默认切换分别保留页面`ui-policy-version-*`与ABA恢复请求的唯一准确Audit事实，租户链完整。收紧证据后的真实浏览器fixture/package分别151.32/153.718秒通过；聚焦Role浏览器状态机、UI Go包、`go vet`与diff检查同步通过，专属容器按名称和任务标签清理，4317隔离MOCK未中断。

固定`419981e9be5c78e70154ea73ce6f345036831438`在同一测试owner增加封闭的`GROUP_DEFAULT_SWITCH`入口。全新PostgreSQL 18上的Policy P只关联Group G，成员U没有直接附件；P v1精确允许源Application A及承担Role R，非默认v2对两项均明确DENY。R的Policy Q、Trust与`PaaSViewer`边界独立且全程不变。成员页面先用原User bearer读取A为200，再承担R并用真实Role bearer读取角色Application B为200；管理员页面只把P的v2设为默认。旧RoleSession下一次精确业务读取得到401并进入BLOCKED，页面不再复用该bearer；显式`/auth/me`恢复同一UserSession后，A按v2得到403。

权威后验把User与Role切换前Allow决定分别绑定到准确GROUP/ROLE附件和版本摘要，并在切换后以精确decision ID逐字核对原声明、Policy/Role证据及Audit fact未改写；Group、成员关系、两类附件、Role、Trust、边界、两条旧发行及其授权证明均保持。把P恢复v1后，同一UserSession重新读取A为200，两个未到期且未撤销的旧RoleSession仍为401；相同签发requestId只返回`EQUAL_REPLAY`且不返回凭据，新requestId才产生不同且可用的新RoleSession。两次默认切换各只有一个准确事实和Audit记录，租户链完整。真实浏览器fixture/package分别225.35/227.311秒通过；聚焦状态机、完整`authorityprocess`包、全仓Go测试、架构测试、`go vet`与diff检查通过，IAM工程师两轮独立只读复核最终`no blocker`，专属容器清理且4317隔离MOCK保持200。

本片接受直接USER附件消费者下的纯页面版本发布、显式默认切换、下一请求效果、旧版本退休、发布并发409恢复、Root五版本容量恢复、发布/退休响应丢失后的跨新bearer原命令等值重放，以及直接ROLE附件和GROUP附件引用Policy默认版本切换导致的旧RoleSession即时围栏与ABA不复活；不扩大为User/Role权限边界其他组合、RoleSession其他失效组合、非Root委派容量或当前签名APISIX组合。PolicyVersion没有通用只读completion API；响应丢失只能冻结并等值重放原命令，若权威修订随后前进仍须保持UNKNOWN，不能从当前目录推断原命令成败或换requestId自动补写。活动管理目录上限为五个版本，只有退休非默认版本才能释放槽位；当前没有退休历史的页面查询或恢复入口。默认CI不设置显式opt-in环境；实际页面与权威后验只能由上述独立运行拥有。

### User资料与状态原结果恢复源码

2026-10-17，本分支从已固定UX/UI源码`343622a11d0ce4c65c763de0e717505e0b8dae9a`（父`c8981dd160474710868bf84712f2b7792f283973`）选择性`ADAPT`十五个frontend路径，不导入donor文档、生成资产或验收状态。显示名更新与启停在发送前持久化原Account、actor、User、operation、request ID、expected resource version及非秘密目标值；UNKNOWN只允许以当前有效Session读取准确`UserManagementCompletion`，不得重新POST、自动换request ID或用当前User状态猜测原结果。完成回执与独立当前详情读取分离，404/403/409/503不释放原意图，401只失效准确旧Session；Account、actor、User、repository和Session换主均围栏迟到响应。存储不可读写或后端未提供completion client时，页面在网络写入前降为只读。无消费者的旧泛型`update-user`分支及Preview死路径同步删除，隔离MOCK继续使用其原工作区命令。

消费分支以三方增量保留本分支renderer测试，并与前述Membership切片共同在Node22.22.2/npm11.6.4下通过五个聚焦文件、772项测试、typecheck、architecture、234组主题对比度和二十个变更TypeScript路径的零警告lint。随后完整门禁通过77个Vitest文件、1954项测试及8项Node导出边界测试；两次59页production export在未设置与显式`0`预览模式下得到324个逐字一致文件，本分支重建的嵌入资产与最终导出完全一致，Go UI test/vet通过。UX固定源的1967项结果属于其完整分支；本分支保留既有三方测试owner且不继承donor测试计数。该选择性集成、生产构建和嵌入交付已由固定`741dceb`的独立CI接受；真实User写入与Membership响应丢失恢复由下一节的独立浏览器门禁拥有，二者都不能单独冒充签名IAM浏览器组合。

### User 与 Group 恢复真实浏览器验收

固定产品源码`741dceb6f0092fbc33706842862980816fe72d15`已通过[Verification 39012317180](https://github.com/xiak/matrix/actions/runs/39012317180)：十九项作业全部`completed/success`，其中`console`在Node 22.22.2/npm 11.6.4下通过77个Vitest文件、1954项测试、8项Node边界、234组对比度及两次324文件逐字一致的production export/嵌入核对。该固定源随后组装IAM87/Audit39/PaaS7+r37同源签名A/B并完成完整离线生命周期与重启后复验；本节的后继只增加现有`authorityprocess`真实浏览器门禁，不改变产品代码、API、SQL或发布Profile。

四个场景分别从全新数据库启动受限runtime登录、真实IAM/Audit/PaaS、双dispatcher和嵌入控制台。`USER_UPDATE`和`USER_SET_STATUS`都只允许第一个目标POST到达后端；代理在2xx提交后丢弃响应，页面保持UNKNOWN。刷新同源页面和重新认证不会被计作目标命令重放，浏览器只调用一次绑定原operation/requestId/expected resourceVersion的completion GET。显示名场景的原完成结果保持版本3，后继另一次资料修改不会改写它；停用场景在下一受保护请求拒绝旧Session，随后以新意图恢复User也不复活该Session。收紧后的代理以整个User写集合而非目标User路径统计丢包后写入，完成读取、登录和相邻非User路径不误报，任何User的更新、启停或删除都计为违规。两条最新fixture/package分别为154.76/157.054秒和129.70/132.145秒；每条原request在同租户、同action范围的outbox和已查询Audit记录中恰有一个事实，不只是目标筛选后看似唯一，租户链完整；该固定证据不证明跨action唯一性或未读取分页中的数量。

`GROUP_MEMBERSHIP CREATE`和`REMOVE`同样在第一个POST成功后丢弃响应，但Membership没有completion读接口；页面冻结原Group/User/Membership/version/requestId并只允许操作者显式等值重放一次。代理逐字核对两个请求的method、path、Host、body及原requestId完全相同，拒绝自动重试、当前目录推断或改变目标。CREATE最终只有一个活动Membership且下一次PaaS读取从403变为200；REMOVE只推进同一Membership至移除状态且下一次PaaS读取从200变为403。两条最新fixture/package分别为140.24/142.661秒和150.75/153.032秒；数据库按精确Account/Group/User始终只有一行，每条request在同租户、同action范围的outbox和已查询Audit记录中恰有一个事实，业务效果和租户链准确；不将该范围扩大为跨action或未读分页的唯一性。

这组证据接受IAM-UI-03的User资料/状态和Membership响应丢失恢复，不把本地真实进程入口冒充新的签名安装运行，也不扩展为Group删除或其他写路径已经验收。UX观察到UNKNOWN页的重复警告、“取消”易被误读以及移除成员页仍写“继续添加”等非阻断文案缺口，继续由UX/UI owner处理；服务端安全结论不依赖这些文案。

当前Policy、User、Membership与Policy附件的既有浏览器门禁统一读取所选action的全部Audit分页后统计原request，并在变量/错误中明确`action_request`范围；不把requestId改造成跨action的全局幂等契约。该测试后继不倒推改变以上固定运行的取证范围；浏览器原请求账本、权威状态、租户链及独立页面观察仍分别必需。

同一测试owner的`TestIAMPolicyAttachmentRecoveryConsoleBrowser`覆盖Group策略附件命令。CREATE在独立空白数据库通过真实页面：对含普通User的Group关联系统`PaaSViewer`，代理在唯一POST提交后丢弃响应；UNKNOWN页面只GET一次原request的不可变完成结果，之后整个附件集合没有写入。最终只有一条准确Account/Group/Policy附件和一条原命令完成记录，普通成员下一次PaaS读取从403变为200；唯一outbox/Audit事实与完整租户链匹配。fixture/race package分别为172.10/175.626秒。

REVOKE使用固定`77923f7839633002eb2a6c732c35fec6bea19436`的同一owner，先把新增模式接入既有30分钟浏览器观察窗，不改变生产HTTP五秒期限、密码成本或原断言。在任务专属原生Linux、2CPU/2GiB进程限额及独立2CPU/2GiB/PIDs256 PostgreSQL 18中，从空白数据库启动全部真实进程。浏览器只撤销一次原附件，响应丢失后只查询一次原request `37bc573c-d58d-470e-9f1c-d87f6615e853`，没有第二次POST；完成后同一附件终态版本2、唯一完成记录、成员下一次PaaS读取403、全request唯一outbox/Audit及完整租户链均通过。fixture/race package为1379.77/1380.839秒，包含等待浏览器确认的时间，不作为响应性能。此前Windows进程经跨机数据库转发的尝试在PaaS installation verify的原五秒HTTP期限前失败、尚未打开浏览器；不计入通过，也未延长期限来掩盖它。

当前生产`9621bb6e66b1076576649d3f6b224725a60d6848`与测试`26deca2ae9df57cf2913a4868bca47f9332dd7c4`已于2026-10-19在独立PostgreSQL18.4和受限原生Linux进程上重新完成GROUP/REVOKE页面门禁，403.43秒通过。浏览器只撤销测试Group的唯一`PaaSViewer`附件，在真实提交后丢失回包，UNKNOWN保留原意图；一次原结果查询展示不可变回执，准确request为`d64f31f6-686f-45c4-b451-dd73a076ec94`、operation为REVOKE、结果版本2并带完成时间。操作者明确完成后才独立读取同一Group，直接附件为0，Group和成员仍在。整条路径只有一次原提交、一次原回执GET、零丢包后写入；成员下一次PaaS请求403，唯一完成/outbox/Audit及完整租户链通过。回执明确不代表当前授权或Audit投递状态；这些后验由真实服务另外证明。该运行关闭当前GROUP撤销的可见回执与完成导航缺口，未回填旧UI或CREATE的可见回执证据；耗时含页面观察，不作为产品延迟。该一次性数据库在客户端归零后删除。

原`TestIAMPolicyAttachmentRecoveryConsoleBrowser`用仅测试配置`MATRIX_IAM_POLICY_ATTACHMENT_RECOVERY_TARGET`选择`GROUP`（默认）、`USER`或`ROLE`，仍使用同一个CREATE/REVOKE和响应丢失owner，不另造流程或套件。USER用真实普通登录会话检查下一次PaaS请求；ROLE只信任一个真实来源User，其User正向策略仅允许承担该精确Role，Role boundary限定为PaaSViewer。Role策略附件变化使原RoleSession的发行授权快照失效：CREATE和REVOKE之后，旧凭据在身份与PaaS入口都必须401，不能分别期待旧凭据200或403。原非敏感发行记录保持；只有来源User显式重新承担同一Role后，新RoleSession才分别得到业务200或403，重新承担也不能复活旧凭据。命令前后来源User均不得继承角色业务权限。三类目标共用精确Account/target/policy/version/request、唯一完成/outbox/Audit、一次原回执读取和零丢包后写入断言。这里的重新承担是fixture独立后验，不冒充浏览器已执行角色切换。

上述Role后验修正只改测试，不放宽生产会话资格。既有`TestIAMRoleAndManagementReferencesPostgres/role_authorization/role-attachment`沿真实HTTP writer补验：撤销后旧RoleSession关闭，新承担的无业务授权RoleSession仍能读取自身身份但业务决定为Deny；重新关联后，这条无授权阶段发行的凭据也关闭，只有再明确承担才取得新的Allow。旧发行、历史proof及schema等值重放断言保持。2026-10-19独立PostgreSQL18.4（1 CPU/768 MiB/PIDs192）、受限Linux Go进程（2 CPU/2 GiB/Tasks128）实跑该子例2.96秒、父门禁23.56秒、race包24.646秒通过；本地authorityprocess/architecture race分别3.978/1.813秒，相关vet通过。这是后端真实资格与测试修正证据，不是ROLE附件页面最终提交或完整浏览器门禁通过。

同一当前生产/测试固定源的USER/REVOKE已在另一空白数据库完成页面与权威后验，578.23秒通过。测试普通User只撤销一条直接`PaaSViewer`附件；UNKNOWN冻结原request `ui-user-revocation-2ad1716892937a9aea04282018aa421f`，只读查询一次后保留原目标、策略、附件、REVOKE、结果关系版本2及完成时间。明确“完成并重新读取”后User仍正常、直接附件为0，未修改登录安全、凭据或权限边界。后端证明原附件只推进一次、原User会话下一次PaaS读取403、唯一完成/outbox/Audit和完整链准确，且零丢包后写入。测试结束确认零客户端后删除该一次性数据库。该结果接受直接User附件撤销，不代替其CREATE或ROLE页面路径。

2026-10-24在固定`76b166b2d816be546c46cf2c9dc8203cdb36d344`（生产与测试代码沿用`6efc6c8fe`）复用同一`TestIAMPolicyAttachmentRecoveryConsoleBrowser`，分别从两套空白PostgreSQL 18.6数据库完成USER/CREATE与ROLE/CREATE；精确镜像均为`postgres@sha256:fc973eb97c9fd04bfa1840e0f510719a584ccb3be8debfe6a4144637a9dfe8cf`，各限1 CPU、768 MiB及PIDs 192，无挂载。两次页面均只提交一次`PaaSViewer`关联，在后端HTTP 200回包被截断后显示UNKNOWN，只GET一次原request不可变回执、零丢包后写入，并在操作者明确完成后回到权威详情。USER使用request `ui-user-attachment-6f12c3ecf5747189612171724ea424d7`得到唯一附件`attachment-be73d89b4bf6c180266752f17e0b0750d3a2353d596b6ec3abd533dc80b62a80`、关系版本1，下一次普通User PaaS读取由403变200；测试/包为109.88/113.533秒。ROLE使用request `role-attachment-25fdc8dae7f6af5f9656fcef0d6f701b`得到唯一附件`attachment-4067e7bc597ce02451da57c69d7ef35326ddac820f9c5ddcef397ea3ed625578`、关系版本1；原无授权RoleSession在IAM身份和PaaS入口均401，原发行记录未改写，只有来源User显式重新承担后新Session取得PaaS 200，旧Session未复活且来源User继续403；测试/包为93.74/97.278秒。两次都各有唯一完成/outbox/Audit事实和VERIFIED完整租户链；结束后页面、测试进程及两只`--rm`容器关闭，任务标签复查无残留。该证据关闭附件恢复目标/操作矩阵，不外推到策略版本、边界或Role资料等其他写路径。

### Group删除真实页面与完成回执

当前生产源码`9621bb6e66b1076576649d3f6b224725a60d6848`、测试固定`26deca2ae9df57cf2913a4868bca47f9332dd7c4`的既有`TestIAMGroupDeletionConsoleBrowser`已在2026-10-19完成真实页面和权威后验。独立PostgreSQL18.4限1 CPU/768 MiB/PIDs192，原生Linux进程组限2 CPU/2 GiB/Tasks256，Go1.26.3、GOMAXPROCS2、构建`-p 2`；未改变产品权限、SQL、期限或页面源码。

UX/UI owner从LIVE详情确认测试组`Browser deletion operators`恰有一个普通成员和一条`PaaSViewer`附件，审阅真实级联影响、输入准确名称并只提交一次。页面保留的不可变完成回执明确显示原request `4b6b253a-57dd-4327-8fbf-2990e6f48cd0`、结果版本2、解除Membership 1、撤销直接附件1及删除时间；只有点击“完成并返回用户组列表”才独立读取目录，随后稳定显示零组。没有用API替代页面提交，也没有从空目录补造原结果。

IAM后验先核对同一request和Group的2/1/1状态，再结束原fixture。完整门禁通过699.49秒：两个关系只推进一次且终态时间与Group一致，原User仍ACTIVE、原成员Session的身份读取仍200，而下一次PaaS请求由200变403；系统Policy仍ACTIVE。原命令恰有一个决定绑定的删除outbox/Audit事实，完整租户链验证通过。耗时包含浏览器观察，不作为产品延迟指标。结束后子进程退出、数据库客户端归零，才删除该一次性合成数据库；保留的专属PG用于下一份独立数据库，不声称全部资源已清理。

这关闭当前Group删除的可见权威回执、明确完成导航及1+1级联缺口，不扩大为附件UNKNOWN、直接User/Role附件或签名APISIX页面验收。不得在展示回执时再次删除或把级联范围扩大到User、Policy及业务资源。

### 完成回执与重新登录说明集成

本分支从UX/UI固定`dbe5add33d8ef1cac663f2186e965f8fff041671`及其封闭修正`323d7417ae230cf20d83d3903429b2492c0efb7f`选择性采用十八个既有frontend源码、测试和消息路径，不带入donor生成物、文档状态或后端变更。十六个消费blob与最终donor相同，两个renderer测试保留本分支既有差异。UNKNOWN只显示一条准确警告；“稍后查询/处理”不暗示取消已提交命令；Membership添加和移除使用各自选择说明。Group/Role附件审阅绑定真实目标、Policy/附件修订和原request，原结果恢复成功后保留不可变完成回执，操作者明确完成后才返回详情；回执不冒充当前授权或Audit投递证明。

Group删除沿用原严格结果校验，并在对话框卸载后保留独立回执页：实际Group稳定ID/name、原命令request ID、结果修订、解除Membership/撤销附件数量及删除时间均取自本次命令与经验证的响应。只有明确“完成并返回用户组列表”才触发普通受保护导航及独立目录读取，不从空目录补造结果。Account安全设置的正常apply成功仍只清理准确调用Session的本地上下文，并向登录页传递非秘密原request说明；只读历史完成查询不退出后来建立的有效Session，真实401仍只失效准确当前认证所有者。没有扩展邮箱登录/MFA、手机能力、通用恢复框架、API/SQL或发布Profile。

旧消费源码`28f2da7e15c4720c262cae241f3425ada200ca9e`的[Verification 39193669814](https://github.com/xiak/matrix/actions/runs/39193669814) attempt 1失败不回填；后继会话测试修正及独立CI的准确结论归011。该源的独立Group浏览器复验只到最终确认、没有提交，随后停止专属进程；新REVOKE回执复验未启动，两者均不计通过。不能继承donor全量结论或把旧741页面的效果验收视为新UI已验收；同Profile签名release也仍保留独立发布门禁。

后继选择性`ADAPT`固定`b99849623eb673dcfc6167e8a33978e70802a617`的八个现有源码、测试和消息增量，不导入其生成物或验收状态。直接User附件命令及完成查询绑定当前repository、已认证view和Session；旧所有者的成功、401、检查结果及finally均不得清除新所有者的UNKNOWN意图、结束其pending或让其退出。Role客户端在发送前和接收后验证同一所有者，替换身份时重新建立页面工作区；权限仍由服务端判断。User附件恢复回执补齐原operation/request ID、完成时间、目标User、Policy、附件及结果版本，必须显式完成后才返回；回执不证明当前授权。

消费前置`101dc339f9ad368f293f95a3834b5613e5a6d669`曾通过本地77个Vitest文件/1961项测试、8项Node边界、类型/lint/架构/234组对比度、双模式导出和Go UI检查；固定源码审查仍发现USER直接附件在新repository身份尚未验证时可发请求。该事实是前端请求围栏缺口，不是已证明的后端越权。为避免继续消耗已拒绝候选的重门禁，主任务主动取消其[Verification 39199323432](https://github.com/xiak/matrix/actions/runs/39199323432) attempt 1；准确终态为`completed/cancelled`，15项成功、3项取消、汇总因取消失败，不能登记为整轮通过或新增后端断言失败。

后继从固定`82954bcefe2abcad4d3f1d9c2189e0d5e6408a66`及测试专用`64311a0b14e9bb2fd5f9fe9ef21b412e89fe505c`选择性采用三个既有源码/测试路径；两个生产blob与donor逐字一致，既有消费分支renderer差异保留。`ownsVerifiedUserPolicyChange`统一要求当前repository/view owner及该组合已验证的身份，在begin附件、begin撤销、submit和UNKNOWN inspect的存储/网络副作用之前失败关闭；只禁用关系区域控件，不冻结整页。原UNKNOWN意图、显式只读核查和已确认回执保持；原成功/401/finally的迟到响应围栏不变。共享本地记忆函数仍只检查原owner/request，不能误称它本身新增了身份核验。

本分支先仅加入两项pending-identity回归，未修改生产源码时两项均以错误enabled状态失败；接入修复后相同两项通过。User/Role两个相关文件随后267项通过（78.96秒），测试专用后继再补不依赖生产按钮disabled的Context探针；补强后的四项聚焦全部通过（7.59秒），覆盖新repository身份pending而目标User读取已完成时禁止开始关系命令及读取原UNKNOWN结果，核验后显式正常提交/只读恢复继续可用。使用Node22.22.2/npm11.6.4、单Vitest worker和2GiB堆，通过typecheck、三个变更路径ESLint、architecture、234组对比度与8项Node边界。两个构建worker的59页/57分段路径导出在未设置与显式0模式下得到324个逐字相同文件，并由本分支重建匹配的嵌入产物；Go UI/architecture race、UI vet及Linux amd64 UI构建也通过。未重跑无关后端真库矩阵，也未把donor的247项结果或本地组件检查当作后继精确SHA的独立CI、User/Role真实浏览器操作或新签名组合验收。

消费源码固定为`9621bb6e66b1076576649d3f6b224725a60d6848`，保持IAM87/Audit39/PaaS7+r37；准确[Verification 39203431655](https://github.com/xiak/matrix/actions/runs/39203431655) attempt 1已核实`completed/success`。console实际通过77个文件1965项Vitest测试和8项Node测试，类型/lint/架构/234组对比度、CI三个worker的双模式导出及324项embedded逐字匹配均通过；仍有33条既有React act警告。完整独立门禁由011拥有；这关闭本候选的组件、构建与CI缺口，不自动关闭真实页面或新签名组合。

### 首次登录强制改密

固定`6298e7532`在既有`authorityprocess` owner增加显式opt-in的首次登录改密浏览器门禁，不改变生产API、SQL或发布Profile。全新专属PostgreSQL 18以1.5 CPU、1 GiB、PIDs 256运行真实受限IAM/Audit/PaaS、双dispatcher与嵌入控制台；测试先为普通User签发另一条受限Session，随后浏览器以`username@account-id`和初始密码登录，从纯页面提交当前初始密码、新密码及确认值并进入所请求的IAM概览。数据库证明User和credential generation各只推进一次至版本2，`must_change_password=false`；另一条受限Session终态为REVOKED版本2且仍保留旧credential generation，浏览器调用Session是唯一ACTIVE会话并在同一事务提升至新generation。旧密码真实登录返回401且不泄露输入，新密码重新登录后`CurrentIdentity`仍为原Account/User且不再要求改密；唯一`ui-password-*`成功事实以本人USER为actor/target进入完整租户Audit链。fixture/race package分别通过76.68/80.216秒。结束前数据库外部客户端为0，按任务标签只删除本轮容器、网络和卷，未动共享或其他任务资源。

该证据接受普通User首次登录强制改密的纯页面最终提交及会话代次边界；它不外推为日常主动改密的“保留当前/全部下线”选择、TOTP强制绑定、改密响应丢失恢复、其他敏感写入的过期Session矩阵或签名release组合验收。

固定`18c115fe5007e36b7369e74f1c5c065952c0df32`选择性采用UX/UI owner固定`db4ce3f51febf30975ca616bbff221e30a11f031`中Group删除的五个源码、测试和消息路径，由本分支最终源码重新生成324项嵌入资产；没有导入donor生成物、FEAT、checkpoint或账号安全设置WIP。删除客户端只接受与当前Account、Group、名称、下一resourceVersion、非负级联计数及合法删除时间完全匹配的权威回执；busy/draft guard卸载后才进行普通受保护导航，目录独立重读，403/409/503、非法回执和跨Session/repository迟到结果均不得导航或显示成功。[Verification 38984154633](https://github.com/xiak/matrix/actions/runs/38984154633)已由测试owner按精确SHA核实19个job全部`completed/success`：受支持Node22.22.2/npm11.6.4实际通过75个Vitest文件、1703项测试和8项Node边界测试，234组对比度、两次59页/57路径生产导出及324项嵌入逐字一致；其中ConsoleNavigation的20项包含准确删除回执、导航和负向竞争用例。该CI默认跳过8个opt-in真实浏览器根，因此只接受Group组件/生成物和首次改密fixture的编译回归，不能替代Group最终页面删除或上述首次改密的本地真实浏览器证据；7个需要专属Postfix的邮件子测试也按既定边界跳过。

### 普通用户日常改密

本分支继续`ADAPT` UX/UI owner固定`3079bf6749f68857ad6fab048311fba0cf468a99`的九个既有认证源码、测试和中英文消息路径；九个消费blob与固定对象逐项一致，没有导入其FEAT、生成资产或尚未固定的Account安全设置。普通User从本人安全设置进入改密，只提交当前密码、新密码和明确的`revokeOtherSessions`；日常默认撤销其他会话但允许显式关闭，首次登录强制改密不显示该选项且始终强制撤销其他会话。当前Session只能由已经认证的同一bearer保留，页面不提供Account、User或Session selector，也不把改密成功变成新的认证事实。

请求pending时禁止重复写；401、409、422和非法回包不得显示成功或切换到首次登录流程。无法确认结果时立即清除密码字段并锁住同一Session的后续改密，repository替换和迟到响应不得解除；只有新的正常认证所有者才能清除该非敏感阻断状态。成功后仍在当前内容区展示结果，不写入浏览器存储、不退出当前Session、不导航；明示`false`只请求保留服务端判定仍有效的其他会话，不能复活已过期或已撤销会话。

当前消费者`5935fa5005529b2c4e1da943b98f49300430ba10`的SessionProvider、PasswordChangeForm、iamRepository和httpIamRepository四个生产blob均与UX/UI固定`14dccb1df71952fed5f6eb5581114a82c3da6ad1`一致，没有新的UI实现缺口或补丁。本分支独立运行现有SessionProvider、LoginRenderer和httpIamRepository三个测试文件，在Node22.22.2、单worker、2GiB堆下306项22.58秒通过，typecheck及四个生产路径ESLint通过；不继承另一分支的测试结果。

这些用例证明省略/true/false的准确wire、强制模式两层固定true、同一认证所有者的重复/UNKNOWN写阻断，以及更换Session/repository后丢弃迟到成功与401。HTTP成功只接受严格的changedAt与bootstrapFileRetirable，不接受伪Session或额外字段；提示不推断其他Session的撤销数量，不把bootstrapFileRetirable变成普通用户权限。精确独立CI与签名组合状态由011拥有；这里的组件和HTTP适配结果不替代真实改密页面提交或数据库后验。

既有`authorityprocess` owner提供同一个显式opt-in日常改密浏览器门禁。`MATRIX_IAM_DAILY_PASSWORD_REVOKE_OTHER_SESSIONS`省略或为`true`时检查默认退出其他会话，为`false`时要求页面显式取消该选项；其他值拒绝。两个模式各用独立空库，先准备同一普通User的两个有效generation-2 Session及一个已正常退出的Session，再由浏览器建立准确调用Session并提交下一密码，不另造套件或生产开关。

两种选择都必须证明User/credential generation只推进一次、调用Session保持ACTIVE并迁移到新代次、原退出Session的状态/版本/generation/退出时间完全不变且其bearer继续401。`true`要求两个有效旧Session各只撤销一次且下一请求401；`false`要求两者继续ACTIVE、各只推进一次至新代次，下一请求仍返回原Account/User。精确Session总数和调用者集合不允许多出会话，旧密码拒绝、新密码正常登录、唯一本人`ui-password-*`成功事实及完整租户Audit链保持。

UX/UI owner固定`8c19204f469a4d67c0a90d91753ca2c45f2ee322`记录的消费代码源`3afe96248`已在两个独立空库和真实IAM/Audit/PaaS进程上完成上述页面最终提交。两轮均使用固定PostgreSQL 18.6镜像`postgres@sha256:fc973eb97c9fd04bfa1840e0f510719a584ccb3be8debfe6a4144637a9dfe8cf`、GOMAXPROCS 2及1 GiB Go内存上限：默认`revokeOtherSessions=true`的测试/包分别为82.26/84.624秒，页面保持推荐选项并明确显示改密成功；`false`的测试/包分别为67.03/68.973秒，页面显式取消选项后明确显示改密成功。真实后验逐项证明User与credential generation只推进一次、调用Session保留并进入新代次、原退出Session不变、两个旧有效Session分别按选择撤销或保留、旧密码拒绝、新密码可登录、唯一成功事实进入完整租户Audit链。两只接受用任务容器均在精确ID、owner、purpose、task及空挂载核对后删除；这接受日常改密两种正常结果，不外推响应丢失恢复、签名release或其他页面路径。

### Account安全设置编辑

当前切片选择性`ADAPT` UX/UI owner固定`7ebc8700a5e23651047222e8e7f5f414b854342a`的九个既有Account安全设置源码、测试和中英文消息路径；其中八个路径以其父提交`3079bf6749f68857ad6fab048311fba0cf468a99`为本分支准确基线并逐字采用，`AccountAccessRenderer.test.tsx`只合入对应增量以保留本分支后继Policy和日常改密断言。没有导入donor FEAT、checkpoint、后端、API、SQL或生成资产；324项嵌入资产由消费分支最终源码重新生成。

页面编辑Account级强制MFA、密码长度/字符/历史/期限及到期动作、Session空闲期限和AccessKey来源CIDR，并以完整替换、当前Account resourceVersion和精确step-up意图提交。输入先进入只读审阅；当前密码与六位验证码只驻留于当前表单，Session或repository换主即清除。step-up签发、验证和最终应用各自区分明确拒绝、冲突、过期及结果未知；UNKNOWN只允许检查或以完全相同意图恢复，不能自动生成新requestId、沿用其他Session的证明或显示成功。dirty/busy guard在未提交草稿、审阅和在途阶段阻止误导航；读取失败不会把未知设置伪装成默认值。

本分支在Node22.22.2/npm11.6.4下通过相关七个文件535项测试、typecheck、全量lint、architecture、234组对比度、59页/57路径production export、未设置与`0`两种预览输入的324项逐字一致及Go UI test/vet；固定产品源码`741dceb6f0092fbc33706842862980816fe72d15`又通过完整前端、独立CI和同Profile签名A/B生命周期。该证据接受当前组件、状态机、嵌入生成物及发布组合构建；正常完整替换的真实浏览器效果由下段拥有，并发冲突及分阶段UNKNOWN仍由API/并发和组件门禁持有，不冒充额外浏览器旅程。

既有`authorityprocess` owner另有显式opt-in的Account安全设置浏览器门禁：在独立Account内创建只拥有精确读写与审计读取权限的普通User，先通过真实API验证通知地址并绑定TOTP，再由浏览器完成PASSWORD_TOTP登录、完整设置审阅、当前Session step-up和最终替换。门禁要求MFA、密码、Session和AccessKey CIDR恰好推进一个Account设置版本，全部旧Session在下一次受保护请求因旧设置代次失败关闭，重新MFA登录只能读取原完成回执，唯一成功事实携带原USER、Account目标及原授权决定并进入完整租户Audit链，同时生成绑定原事实与已验证联系人的单一通知任务。

该门禁已在全新PostgreSQL 18数据库和真实浏览器中通过：普通User使用当前密码与TOTP完成一次step-up，把完整设置替换为强制MFA、最小长度21、必须小写字母与数字、历史3、最长90天、`ADMIN_RESET`、空闲20分钟及`10.0.0.0/8`和`2001:db8::/32`两项CIDR。旧设置代次的既有Session在下一请求全部失败关闭；重新认证产生且仅产生一个版本2活动Session，页面再读版本2后才完成门禁。设置只推进一次，原完成结果、通知任务、授权决定、outbox、Audit事实和完整租户链准确；fixture/package分别通过213.10/215.358秒。该证据接受IAM-UI-06的正常完整替换路径，不外推为并发冲突或分阶段UNKNOWN浏览器旅程。当前固定候选`9621bb6e`的页面已明确四部分规则完整替换及原调用Session结束后的重新登录原因；历史回执不会退出后来登录的Session。这些文案与交互修正已在原owner完成，不再列为实现缺口，也不扩大上述真实浏览器证据。

固定测试提交`b958698db797595b81a4f819526627f4a823d907`的独立[Verification 39061146360](https://github.com/xiak/matrix/actions/runs/39061146360)有17项成功、`authority-runtime`及汇总失败：最终秘密扫描把合法`authorityEvidenceDigest`里随机出现的六位数字误判为TOTP泄露。后继固定`a79ca1454401e24427c0bbef667b4d43b2db1522`只在通过source/action/target契约验证的Audit事件中把该字段按既有`requestDigest`结构摘要处理；错误action、未证明JSON、完整摘要、畸形摘要和真实凭据继续失败。确定性正负用例、默认包回归、`go vet`及全新PG18五进程race门禁282.07秒已通过；其[Verification 39118086883](https://github.com/xiak/matrix/actions/runs/39118086883) attempt 1已按精确SHA核实十九项作业全部`completed/success`。这接受该固定测试源码的IAM-AC-09，不回填前次失败，也不覆盖默认CI跳过的浏览器或真实邮件路径。

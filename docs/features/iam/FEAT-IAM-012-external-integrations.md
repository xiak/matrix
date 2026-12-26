# FEAT-IAM-012：外部身份、通知与组织治理

- 状态：最小安全邮件通知S1已获用户授权；S1a封闭模板/SMTP传输及S1b私有配置/验证码材料已有固定提交独立CI。S1b首条邮箱验证、持久投递/重试及受限worker已固定推送`07aa50627318708ed4d3ac9ce481b1e5829669d6`，通过下述本地真实门禁；2026-09-20由GitHub API核实[Verification35504960145](https://github.com/xiak/matrix/actions/runs/35504960145)精确SHA，go、node-process、authority-storage、authority-runtime、authority-process五项全部completed/success。installation已接入私有通道输入、安装归属材料、受限通知进程、独立邮件出口及签名镜像；首条联系人验证、SMTP/Maildir实收、MFA安全通知和同profile生命周期累计进入`64/34/3+r11`签名组合，并由`ed2835db`完整独立CI确认。该首地址/渠道切片已验收；S1c地址替换的独立命令、目的限定StepUp、原子切换和双向告警已在`65/35/3+r12`完成生产实现，并通过contract/race、PG18空白安装、准确前序保留数据、独立多进程、双地址真实Postfix、真实浏览器以及签名同profile安装/升级/回滚/恢复与引擎重启门禁，因此S1c已验收。用户 OIDC 与 SAML 已通过隔离 Keycloak 联调，生产域名和身份源由安装方另行登记。其余外部身份、短信与组织治理按下表管理。
- Owner：IAM 负责身份源信任、映射与本地会话，以及 S1 的地址验证、目的限定通知意图/投递和重试；installation负责受保护SMTP及必要私有材料配置，UX/UI负责本人交互。其他外部来源与计费保持各自业务边界。
- S1a不等于完整S1或其他外部能力已实现；缺少前置时不提供假入口或伪成功。

## 需求、前置与验收

| ID | 完整需求 | 当前前置缺口 | 启用条件与真实验收 |
| --- | --- | --- | --- |
| IAM-EXT-01 | 用户 SAML SSO、既有用户映射、签名校验与退出 | 已验证 Keycloak 持久 NameID，正式证书需安装方登记 | 见下方用户身份联合。自动元数据轮换待验收 |
| IAM-EXT-02 | 用户 OIDC SSO、授权码与 PKCE、来源和账号映射 | 已验证 Keycloak 机密客户端，正式站点需独立注册 | 见下方用户身份联合。密钥轮换覆盖协议测试 |
| IAM-EXT-03 | 角色 SAML/OIDC SSO，外部声明→Role trust→STS，无长期本地密码 | EXT-01/02 与 Role/STS | 真实企业用户断言、多角色选择和短期会话，原始身份审计，错 claim 不得任意选角色 |
| IAM-EXT-04 | 微信/企业微信关联导入、范围、解除、登录保护 | 第三方企业主体、审核凭据、回调/消息通道 | 获准沙箱/企业账号；真实导入/撤销/断联、账号绑定证明与隐私最小化 |
| IAM-EXT-05 | Passkey/WebAuthn 登录与管理 | 正式可信 origin/RP ID 与真实设备 | 注册/认证/跨 origin 拒绝/删除、设备丢失恢复及浏览器硬件门禁；不以纯 mock 通过 |
| IAM-EXT-06 | 跨账号协作者和角色承担，外部主体确认与信任双边撤销 | 本轮先关闭跨账号信任 | 两个真实账号、受邀同意、错主体/外部 ID、任一侧撤销、原始身份和资源归属完整 |
| IAM-EXT-07 | NotificationContact、消息订阅、手机号/邮件验证与短信 MFA | S1 的首条邮箱验证、持久投递/重试、受保护安装通道、真实 SMTP/Maildir、MFA 安全通知及地址替换已经按本文件证据验收；通用消息订阅、手机号验证与短信 MFA 仍延期 | S1按下述真实门禁；未验证地址不绑定，联系人不能认证/授权，邮件不替代MFA因子 |
| IAM-EXT-08 | 跨账号组织树、SCP 类上限继承 | [企业归属和首租户本地目录](FEAT-IAM-003-account-identities.md#企业归属与本地目录)不产生跨账号继承权威 | 真实组织层次、上限交集/显式 Deny、成员移动与并发撤销、root 与服务例外封闭定义 |
| IAM-EXT-09 | LDAP 目录连接和 SCIM 用户、组同步 | 尚无受信外部目录、映射及离职回收约定 | 隔离目录验证来源绑定、同名冲突、重放、禁用和撤权。目录同步仍延期，联合登录不导入用户和组 |
| IAM-EXT-09 | 跨账号资源策略/ACL、匿名访问 | 没有声明支持的业务资源 owner | 至少一个真实产品声明协议，两侧许可、ACL 组合、匿名限制和列举隔离完整 |
| IAM-EXT-10 | 支付/账单/实名/账号关闭/销毁审批 | 本产品无商业计费和销毁编排 | 独立业务权威、可审计批准/延迟删除、资源保留和法律要求确认 |
| IAM-EXT-11 | 多地域策略分发、缓存水位与撤销 SLA | 无多故障域部署/复制机制 | 真实断网/延迟/分区/旧缓存攻击，撤销承诺和失败关闭；不能用本机缓存模拟宣称公有云规模 |
| IAM-EXT-12 | 自定义外部 MFA、风险地理/异常登录引擎 | 缺可信因子/风险数据来源 | 因子专用认证、重放/时效/失联策略、真实数据与申诉机制 |
| IAM-EXT-13 | 特殊 Agent/企业中心身份类型 | 产品语义和凭据生命周期未公开/未定义 | 独立确认主体来源、权限/凭据/删除语义，不能按外部 API 枚举臆造 |

## 用户身份联合

### 目标与权责

企业可让已开户的成员使用 Keycloak 单点登录，随时通过原有 IAM 用户组收回权限。租户主账号保留本地登录和恢复通道。平台安装账号、租户 Root、角色和服务身份不能映射为联合用户。托管服务的开通、隔离、保留和销毁由 [FEAT-010](../FEAT-010-product-foundation-shell.md) 负责。产品开通不会建立 IAM 信任，退订产品也不会级联删除 IAM 用户、组或历史记录。

- 安装方登记允许使用的身份源和回调地址。IAM 协议适配器校验外部证明，身份用例负责来源版本、绑定、会话签发和撤销事务。授权始终使用当前 Account 内的用户、组和策略。拒绝按邮箱、显示名、外部组或角色自动开户或赋权。
- 本租户使用本地凭据登录的 Root 才能读取配置并替换绑定。每个来源至多 100 对，启用至少一对。主体为 1～255 个非空格可打印 ASCII 字符，区分大小写。主体与用户在同一来源内均须唯一。只接纳本租户现有、启用、无需强制改密的普通用户。停用时可保留原有失效映射，便于清理。
- 会话签发时重新检查租户、用户、凭据、密码到期和本地 MFA 状态。需要本地 MFA 或已绑定 TOTP 的成员继续使用本地认证。外部断言不能替代该步骤。联合会话遵守本地闲置及绝对期限。设置变更以来源为单位失效，重新启用不会复活旧会话。

### 接入约定

1. 先备份并在副本验证 IAM 增量迁移。`000028_federation` 新增强制租户行隔离的来源、变更回执和登录关联表，扩展会话认证方式与资格校验。保留原账号、凭据和会话。回执保存操作者、意图摘要、版本、启用状态、数量和时间。会话签发和撤销复用 IAM 审计事务。
2. `MATRIX_BROWSER_ORIGIN` 指定精确的 HTTPS 站点。独立进程可省略 `MATRIX_IAM_FEDERATION_FILE`。离线安装和升级在安装根下创建 `secrets/federation/providers.json`，初始内容为 `[]`，仅 IAM 挂载该只读目录。未登记时本地登录保持可用。回滚到不支持联合的直接前序后不再挂载，再次升级保留原文件。安装方在同目录原子替换私有普通文件，Linux 权限 `0600`，最大 2 MiB。启用时 JSON 数组含 1～128 项，公共字段为 `accountId`、`providerId`、`displayName`、`protocol`、`issuer`、`clientId`。`providerId` 符合 `^[a-z][a-z0-9-]{0,62}$` 且保留 `start` 和 `logout`。`issuer` 固定为 `https://<host[:port]>/realms/<realm>`，同一 issuer 下客户端标识不可复用。安装账号不能登记。变更文件后须重启 IAM，协议、站点、issuer 或客户端变化时重新确认绑定。
3. 在 Keycloak 精确登记 `/api/iam/v1/auth/federation/{accountId}/{providerId}/callback` 和同级 `signed-out`，使用上述站点与租户专属客户端。`OIDC` 提供 `clientSecret`，私有 CA 可用 `tlsRoot` PEM。浏览器和 IAM 的令牌与验签请求都必须能访问同一 HTTPS issuer。回环地址位于不同网络空间时，运维方需提供只通向该实例的本地 TLS 透传，禁止透传代理终止或取消证书校验。`SAML` 提供 `idpCertificate` 的 Base64 DER、`signingCertificate` 和 `signingKey` 的 PEM。管理员从受信的身份源取得稳定主体，OIDC 使用 `sub`，SAML 使用持久 NameID。私钥、客户端密钥和上游令牌不进入配置 API 或浏览器身份。
4. `GET /v1/auth/federation` 返回自身租户的来源，`POST /v1/auth/federation/{providerId}` 要求 `requestId`、`expectedVersion`、`enabled` 和完整 `bindings`，每项包含 `subject` 和 `userId`。同意图重放不重复变更，过期版本或复用请求号改变意图均拒绝。来源读锁延续至签发事务结束，停用或重绑后拒绝旧版本的回调和会话。
5. 浏览器同源 POST 到 `/v1/auth/federation/start` 或 `/v1/auth/federation/logout`，使用原有受保护的 Cookie 传输。IAM 按固定注册信息生成跳转。单次挑战绑定用途、浏览器、租户、来源和版本，5 分钟有效，单进程最多 4096 个待完成挑战。仅精确的跨站 SAML POST 回调可进入专用校验路径，不带授权头或会话传输标志。重放、错配、超时或丢失挑战均不能签发会话。
6. OIDC 使用授权码、PKCE S256、state、nonce 和固定 JWKS 地址，核对签名、issuer、唯一 audience、azp 及时间。SAML 签名请求，校验响应签名、issuer、Destination、Recipient、Audience、InResponseTo、有效期和持久主体。联合会话的 `/v1/auth/me` 返回 `federation`，携带当前身份的 `/v1/auth/browser-session` 返回 `identity.federation`，均只包含协议与来源标识。退出先撤销本地会话，再到 Keycloak 做 OIDC 退出确认或 SAML 单点登出。外部退出未确认时提示用户。
7. 正常下线顺序为先用本地 Root 停用来源并确认会话失效，再移除客户端与登记，最后依托管产品保留策略退订。单独断开 IdP 网络不能替代撤权。当前支持由 MATRIX 发起登录和退出，未覆盖 IdP 主动推送退出、跨节点共享挑战、SAML 元数据自动换证、角色 SSO、LDAP 或 SCIM。回调应落到发起进程，重启后进行中的登录须重来。

### 隔离验收

- 在 188 的独立 PostgreSQL 18.4 实例使用 `ad5b35e2d` 的 IAM 和迁移器经真实接口建立两家企业和两个租户。升级并重复验证后，账号 3、主体 12、Root 3、凭据 9、组 2、成员关系 0、会话 13，七表内容摘要与前序一致。联合配置生效后再次对照十表，含 81 个会话、29 条联合登录关联、4 个来源和 20 条变更回执，内容摘要相同。生产安装和已有开发库未参与写入。
- `TestIAMEnterpriseDirectoryPostgres` 通过真实 PostgreSQL 的开户、绑定、重放、版本冲突、授权和撤销检查。真实 APISIX TLS 测试覆盖回调入口和常规浏览器请求边界。协议测试覆盖错误签名、错误来源、受众、时间、回调关联、OIDC 换钥及同一挑战并发消费。
- 在两套控制台和真实 Keycloak 上，以两个租户分别验收。未绑定主体、错租户、映射 Root、非 Root 配置、旧版本回调均被拒绝。两种协议都完成首次登录、免重复输入、浏览器会话恢复和双端登出。同一会话的受保护查询随加组与撤组返回 `403 → 200 → 403`，未出现其他租户记录。停用来源后两个已有登录失效，重新启用后仍失效，本地密码会话继续有效。退出后再次访问需在 Keycloak 输入凭据。界面和窄屏证据归 FEAT-010。

## S1：最小安全邮件通知

最小目标是为009的绑定、替换/移除、恢复、恢复码重发和账号安全配置变化提供真实安全邮件：本人建立经过验证的接收地址，IAM原安全事务保存准确投递意图，受限投递器使用已配置SMTP通道，保留受理、未知、失败和重试结果。不实现消息中心、任意模板/收件人API、短信MFA、营销订阅或管理员代改他人接收地址。

该能力是已批准的IAM增量，不新增身份服务。安全接收地址属于真实Account/USER的非认证联系状态，不是Principal、Role、登录realm或恢复凭据。日常本人管理必须使用当前LOGIN_SESSION和该操作所需的再次认证；已有MFA时不能以更弱方式换走原可信地址。首次强制MFA设置尚无Session时，只允许009已证明NEVER_BOUND/合法REMOVED且密码已验证的当前ENROLLMENT挑战建立第一条地址；must-change尚未完成、已存在可信地址、丢失因子、损坏/未知状态及恢复旧备份均不能借此更换地址。它是受限设置的一个子步骤，不发行普通Session，也不将challenge放宽为用户资料bearer。地址验证码只证明该地址的当前持有，不允许登录、重置密码、移除MFA、切换账号或授予权限。初次验证、修改后验证和原地址告警的状态/API、受保护身份约束及并发规则先在本owner冻结，不能把普通User资料修改权扩展为安全接收地址控制权。

IAM负责验证期限/共享尝试预算、验证码一次消费、地址修订、原安全事件与通知意图的原子关联、受限领取/完成及有界重试；SMTP适配器只负责实际传输与结果归一化。installation负责SMTP配置和凭据的私有文件、用途/安装绑定、校验、最小挂载与启动/恢复行为；不能把服务器/端口/凭据交给业务请求选择，不能让普通API或Audit worker取得通道凭据。私有格式由下述S1b纯契约拥有；本分支的角色、FILE消费者和独立worker不等于installation已交付部署入口。

地址验证邮件与安全告警邮件必须分开：前者可携带只用于原验证意图的秘密，后者不携带密码、种子、OTP、恢复码或可授予登录/恢复能力的链接。异步地址验证所需秘密必须有用途限定的受保护交付契约，不能明文放在普通JSON/outbox/support，也不能复用TOTP/AccessKey/离线恢复材料。下述独立包装契约不代替持久预算、当前身份及一次消费；这些前置未完成前不创建可用验证入口。

地址写入不是无限发信许可：验证发起须受当前USER/Account及目标地址的有界发送预算约束，另有共享验证码尝试/在途额度；更换地址、challenge、副本或重启不返还额度。邮件subject/body及验证用途由封闭模板生成，不接受任意正文、链接、header或SMTP目标，避免成为垃圾邮件/信头注入入口。邮箱所有权未知、是否已被别的主体使用不能通过公开错误枚举；确切语法范围、预算数值、TLS/通道配置、租约和私有投递材料将在可实跑切片中冻结，不以普通资料校验器或测试SMTP代替。

安全告警只从已提交的封闭安全事件产生，绑定原Account/USER、事件与可信接收地址修订，不从客户端body取得任意收件人或邮件内容。原意图重试不换地址、不再执行安全变更；地址变更对原/新地址的必要告警与历史投递处理需明确，不能以变更收件地址消除已经产生的安全告警。恢复旧数据库时，历史“已验证”地址也不是当前归属证明；可信接收状态须纳入009/安装恢复的关闭与重新开放条件。

009的S2c设置写入接入既有`SECURITY_SETTINGS_CHANGED`封闭模板：成功事务向原操作者的已验证NotificationContact保存一条安全通知，与原`iam.security-settings.updated` eventId、Account、USER、安装及地址修订绑定。通知ID复用该唯一事实ID，精确命令重放不另生成任务或改收件人；邮箱、SMTP及正文没有请求方selector。这里只覆盖已存在的本人可信联系关系，不虚构Account级收件人、管理员广播或订阅配置。设置/证明消费/完成/审计/通知必须全有或全无；历史通知的领取不重新要求操作者仍启用或仍有设置权限。原有受限worker、租约/fence、重试及渠道受理语义保持；此接入的真库和真实邮件证据分别归009/本节，不能把已有模板测试或新任务PENDING当成送达。

SMTP成功最多证明渠道受理，不能冒充最终送达或已读；无可靠回执时保持准确观察。连接/提交结果未知不直接写失败并无条件重复，按提供者可证明能力核对；没有幂等/查询能力时明确允许可识别重复，但不能声称恰好一次。失败有限重试并持久告警；临时投递故障不回滚已经完成的身份安全变更，缺少第一条真实通道则仍阻塞完整MFA发布。

验收沿现有IAM/API/PG/authorityprocess、安装及UX/UI owner：跨账号地址/验证意图拒绝、旧会话/旧地址修订不能确认、同验证码并发一次消费、错误返回后预算保留、地址变化与凭据/账号停用交错、原事件与投递意图失败原子性、受限角色与秘密不泄漏、受理后失联/重启/租约冲突及真实邮件接收。协议fixture只能证明SMTP协议行为，不能代替实际通道、已验证地址和收信证据。S1a专属Postfix只证明合成邮箱传输；S1b另以真实USER、HTTP及独立worker证明下述地址确认和安全邮件。两者都不是正式安装通道或个人邮箱交付，不复制私密邮箱凭据或自行使用个人邮箱。

本S1不重新开放其他延期能力，也不预分配schema/release revision。具体接口、来源采用记录及发布兼容在实现切片冻结；009拥有哪些安全事件必须通知，本文件拥有通知/地址验证机制，installation拥有配置与恢复交付。

### S1a：封闭邮件与SMTP传输

先在IAM原authority/data边界实现可独立验证的真实网络传输，不提前开放地址验证HTTP或因子绑定。新增SMTP adapter是该上下文此前不存在的邮件副作用边界，不增加消息中心、通用渠道接口或服务。私有文件/安装挂载、投递数据库身份、持久意图/重试及USER端到端通知仍归后续同一S1；本片不编辑installation的备份窗口或部署共享邮件服务。

收件地址首片只接受单个ASCII dot-atom邮箱与DNS域名，不接受显示名、地址列表、注释、引号local-part、地址literal、SMTPUTF8或CR/LF。保留local-part大小写，不悄悄改变用户地址；域名用规范小写。地址验证邮件仅携带本意图的8位ASCII验证码及明确期限，不能携带登录/恢复链接；这只是传输格式，未实现一次消费/验证预算前不生成可用验证码入口。安全告警只允许009列出的七种事件模板，无任意subject/body/header/附件/CC/BCC。邮件对象与通道配置默认格式化脱敏、普通JSON拒绝；发送时才显式编码，不把邮件正文作为错误或日志。

SMTP目标、发件地址与认证材料只来自受保护部署配置的后续消费者，不能来自业务请求；适配器构造时先验证完整配置。只支持验证服务器证书的STARTTLS或implicit TLS，最低TLS1.2、独立可信CA可选；不支持明文、跳过证书校验或TLS失败回退。AUTH PLAIN仅在实际已验证TLS后发送，须由服务器明确声明，不把内网/localhost自动当成可信例外。单次投递只有一个收件人、一条SMTP会话，最多30秒、连接建立5秒、服务器整个连接输入128KiB；TLS后的认证/信封/DATA回复每行最多512字节且完整CRLF。客户端同时最多2次且无本地等待队列；预算不是生产吞吐或通用互联网MTA承诺。

结果只描述本次SMTP观察：最终DATA终止后收到准确250为ACCEPTED，不代表DELIVERED/已读；明确4xx/5xx为REJECTED并保留非秘密三位码；完成DATA可能已发送而回包缺失/异常为UNKNOWN；效果前连接/协议/TLS故障及本地容量不足为UNAVAILABLE。正文写完不是成功，QUIT失败不推翻已经收到的250。适配器不自动重试，未知结果不能偷偷生成第二次投递。稳定Message-ID来自安装与持久通知ID，使用固定保留域后缀，不因SMTP目标或发件地址变化而换标识；它不是SMTP幂等保证，接收方仍可能重复投递。[RFC5321](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2.5)的受理语义和[RFC3207](https://www.rfc-editor.org/rfc/rfc3207.html)的STARTTLS规则作为协议依据，不能把一次成功连接当实际收信。

本片门禁在原IAM测试owner使用真实loopback TCP/TLS，覆盖证书/名称错误、缺STARTTLS/AUTH、认证及收件人拒绝、DATA终态失联/坏响应、250后失联、超时/取消/输入上限/并发容量、信头注入与秘密脱敏。它是协议行为证据；实际Postfix邮箱由同owner的独立opt-in门禁补充，两者都不证明持久重试或完整MFA。生产配置不绑定该测试供应商或邮箱。

2026-09-20本地门禁：Go1.26.3、GOMAXPROCS=2/GOMEMLIMIT=512MiB，SMTP实际TCP/TLS和域聚焦race/vet通过；最终测试强化实际DATA接收后取消及额外连接探测，三次连续race通过（包3.230s）。地址输入20秒/2 worker fuzz完成936289次、无失败；这不是吞吐承诺。相同生产代码的干净Git导出完成全仓默认race/architecture、vet、模块校验、120个API文件生成集合与SHA256完全一致及Linux amd64构建；默认外部环境SKIP不计PG/邮件交付验收。协议门禁曾实际暴露超长回复被截成`250`而误判受理，当前完整CRLF/有界回复门禁覆盖并拒绝该行为，不以扩大读取预算取得通过。

同日本任务新建独立、带唯一标签的Debian13/Postfix3.10.13服务，2CPU/768MiB/Pids128、独立网络、随机宿主端口且仅绑定127.0.0.1；不使用共享SMTP、真实私人邮箱或外部收件人。基础镜像固定`debian@sha256:d7e12182ce18b85b93007c1dedf31f2d29e01ccf3182cc4017c709b6259bc132`。实际`TestSecurityMailPostfixMailbox` race通过（用例3.22s/包5.560s）：验证服务器证书的STARTTLS及真实SASL认证后，验证码与安全告警均落入接收用户的真实Maildir，正文/收件人/模板目的吻合且无SMTP口令；错误口令535、外部转发5xx。主动重复同一安全通知确实产生两封具有相同Message-ID的邮件，证明不能把稳定ID当成SMTP恰好一次。门禁只接受本地Docker端点、精确完整容器ID、匹配标签、明确限额及loopback映射，仅读该容器的公钥证书/邮箱；未配置时SKIP不能称已验收。这是实际邮件传输/本地邮箱证据，不是联系人验证、MFA安全事件原子通知或最终用户已读证明。

最终相同源码再次干净导出，协议及真实邮箱连续两轮race通过（实收5.39s/6.57s，包15.906s），全部IAM/architecture的race与vet通过，回写前核对四个代码/测试文件SHA256与受验导出完全相同。邮件队列为空后仅删除本任务的临时容器与网络，未停止其他对象或重启Docker。本片未改数据库、公开API、发布profile或安装窗口，因此不重复执行无关的完整PG门禁，也不借此前PG证据宣称尚不存在的通知持久事务已验收。

固定`841ebe89aa55121ac4686dc469006ed10b47f0eb`的[Verification35496641320](https://github.com/xiak/matrix/actions/runs/35496641320)已在2026-09-20以GitHub API核实精确SHA；go、node-process、authority-storage、authority-runtime、authority-process全部completed/success。它证明该固定片保留已有数据库/进程回归，不将S1b尚未实现的联系人或通知事务列为已验收。

### S1b：本人邮箱验证与持久投递详细设计

本节拥有当前纵向切片；纯材料/私有codec已有固定验收，运行实现`07aa5062`的本地证据如下，其独立五项CI已通过，不继承其他分支或安装验收。先交付真实完整LOGIN_SESSION的本人首条邮箱验证和真实邮件投递；同一模型随后接入009的强制ENROLLMENT/STEP_UP与已有地址替换，不另建realm、联系人身份服务或通用消息中心。前置未完成的分支明确拒绝，不能把它们作为兼容的弱认证入口。

#### 当前权威与增量边界

| 当前固定实现 | 复用与必须改变之处 |
| --- | --- |
| `285706e3`的真实Session、credential generation、Account/USER/Session锁及TOTP custody | 主体只能从当前LOGIN_SESSION或后继明确允许的ENROLLMENT挑战推导；RoleSession、AccessKey、ServiceIdentity不可管理该联系状态。已有准备版拒绝因子行的保护不能被联系人接口绕过 |
| `reserve_password_attempt`、`consume_password_attempt` | 当前只有LOGIN/PASSWORD_CHANGE。新增本人邮箱操作必须有封闭目的并绑定实际意图，不伪装成PASSWORD_CHANGE；密码失败预算仍与登录/改密共用，不加独立可轮换猜测额度 |
| `841ebe89`的SecurityMail及SMTP观察 | 投递器只消费持久意图，不接收外部任意SecurityMail。原STARTTLS/证书/模板/结果边界保持；SMTP客户端不接管事务、重试或地址资格 |
| IAM原事务、不可变完成和Audit outbox | 联系人成功变化与相应事实、告警意图同事务；不复用Audit claim给投递器查任意事件或秘密。SMTP不可放在数据库事务/身份锁内 |

最小数据由原IAM PostgreSQL拥有，只有不同生命周期或权限边界才独立保存：每USER当前联系状态及只增修订；有绝对期限的一次验证意图；共享发送/输入尝试预算；不可变通知意图与受限投递尝试/租约。联系状态与意图以真实Account/USER复合外键绑定并强制RLS。API和邮件worker均不取得直接表DML；仅授对应目的函数，worker无用户密码、Session、TOTP、权限管理、bootstrap/recovery或Audit投递函数权限。

#### 本人验证路径

1. 读取只返回本人当前状态`NONE|VERIFIED`、联系修订，以及确实存在的本人待处理意图元数据。`NONE`只表示没有安全接收地址，不表示User不存在、无需MFA或可恢复身份；不从其他账号地址推断身份。地址可供本人确认，不能进入租户成员公共列表、Audit、日志或support。
2. 发起首条验证要求Account及USER可用、真实LOGIN_SESSION仍有效、当前凭据代际准确、must-change已完成、没有当前可信地址，并重新验证当前密码。首片不提供替换/删除已有地址的旁路。密码计算前提交原共享预算；密码正确后最终事务重新验证原Session/代际/联系修订和闭合用途，再建立验证码意图及投递任务。
3. 验证码为安全随机生成的8位ASCII十进制，固定10分钟，不取决于用户名/时钟；不存在可登录或可恢复的链接。一个USER至多一个有效待验证意图，新意图原子终止旧意图，发送和失败预算不随其清零。返回验证ID、明确期限及`PENDING`观察，不返回验证码或“已送达”。
4. 确认仅接受原意图ID、验证码、请求ID和原认证载体。Account/USER、发起Session、密码代际、联系修订、意图绝对期限及后继的factor/settings修订都在锁内重验；调用者不能以新body、URL或别的Session接管原意图。正确码的消费、联系修订推进、原不可变完成及成功事实同事务；同码并发最多一个变化。
5. 错码是必须提交预算的业务拒绝，不能用回滚异常返还次数。确认回包丢失时，本人可查询原意图的非秘密完成；查询不再次提交候选码、不重新判定为一次成功。不同请求意图或密码/地址代际变化不能复用旧完成授予新资格。新密码登录、重建challenge或切换副本不复活终止意图。

本分支HTTP由`api/iam/v1`原生成owner统一实现，固定交接后才供UI接线：`GET /v1/auth/notification-contact`、`POST /v1/auth/notification-contact/verifications`、`GET /v1/auth/notification-contact/verifications/{id}`、`POST /v1/auth/notification-contact/verifications/{id}:confirm`。不接受accountId/userId/SMTP服务器/发件人/任意模板selector。普通Session分支与后继ENROLLMENT分支严格互斥；首片只开放前者，不能预先接受一个尚无真实状态机的challenge凭据。读取原完成仍须证明本人，不是全局command查询。所有秘密请求走原严格解码、专用编码与`no-store`，不会放入URL或浏览器持久化。

后继已有地址替换必须证明当前密码及已绑定因子对应的目标限定STEP_UP；变更要求按操作前有效规则判断。旧地址在新地址实际确认前继续接收安全告警，新地址不能消除已创建的原地址通知。确认替换后旧/新地址各有封闭通知，原通知目的/收件修订保持。强制ENROLLMENT只允许已经证明NEVER_BOUND/合法REMOVED的首次地址子步骤，不允许丢失因子或旧备份借此换走既有地址。相关新模板/事实须与这条实际变更一起加入，不能用七种现有模板冒充地址替换；本设计不授权管理员代换、在线MFA恢复或邮件登录。

### S1c：已验证地址替换详细设计

本切片替换安全通知目的地址，不创建第二种联系人、邮箱登录身份或管理员代办路径。它沿用唯一`NotificationContact`当前投影、原验证意图、共享预算和通知worker；API不得把“当前无联系人”的首地址登记与“已有可信联系人”的替换自动分支，也不得让客户端通过省略字段选择较弱认证。首地址继续使用既有密码重认证入口，替换使用下述独立命令。

#### API与目的限定证明

`StepUpOperation`新增`NOTIFICATION_CONTACT_REPLACE`，并绑定唯一`NotificationContactReplacementIntent{expectedResourceVersion,email}`。该意图必须出现在StepUp请求、持久元数据及读取结果中，其他StepUp操作必须拒绝它；邮箱、版本或操作变化都属于另一意图。`expectedFactorRevision`继续绑定操作前真实TOTP修订。证明只能由当前非强制`PASSWORD_TOTP`登录Session启动并以当前密码及未消费TOTP完成，StepUp ID或已证明状态本身不是bearer。

替换入口固定为`POST /v1/auth/notification-contact/replacements`，请求仅含`stepUpId/expectedResourceVersion/email/requestId`；Account、USER、Session、当前地址及SMTP配置全部从当前权威推导。它在同一事务锁内重新认证原Session，核对当前联系人版本、因子修订及StepUp的完整替换意图，然后一次消费该证明并建立用途为`REPLACEMENT`的验证意图。当前联系人不在此事务改变。相同命令等值重放只返回原验证；同一StepUp、requestId或版本绑定不同邮箱必须冲突，不能签发第二个验证码。

替换确认继续使用原验证资源的`GET /v1/auth/notification-contact/verifications/{verificationId}`和`POST .../{verificationId}:confirm`，但验证投影显式返回`purpose=FIRST_ADDRESS|REPLACEMENT`及`expectedResourceVersion`；客户端不得根据联系人当前存在与否猜测用途。确认只接受原LOGIN_SESSION、验证码和新请求ID，不再次接受邮箱、StepUp或版本selector。查询只观察原命令及其非秘密完成，不更新期限、预算、当前地址或证明资格。

客户端安全状态同样属于这个封闭契约：`VERIFIED`可与`pendingVerificationId`同时出现，此时邮箱、验证时间和版本仍是旧的当前权威，不得根据pending ID猜测候选地址、新建替换或伪造取消。StepUp本人证明与后续建立邮箱验证意图是两个不同的提交阶段；后者失败不得倒退为密码/TOTP错误或再提交秘密。写请求的单个401也不证明会话已撤销：只读bearer探针成功才能把它分类为本人证明被拒绝，探针明确401才结束当前会话，探针不可用或结果不确定必须保留原证明未知并只查询原命令。一旦原确认响应或后续查询证明替换已完成，即使重读当前联系人失败也不得再确认；只能重读权威投影并在成功后清理客户端意图。

#### 锁、事务与状态变化

建立替换意图按现有稳定锁序锁定Account、USER、Session、TOTP因子、StepUp、当前联系人及该USER验证槽；确认按同一主体顺序锁定验证槽和当前联系人，再锁定原通知意图所需行。不得先锁联系人后升级到主体锁，也不得用事务外预查决定是否需要MFA。建立后的验证意图封存Account/USER、发起Session、credential generation、factor revision、当前contact revision、候选邮箱、绝对期限和原StepUp消费；任一权威事实变化都使确认失败关闭且不返还预算。

确认成功在一个IAM事务内完成且只能完成一次：消费验证码；把唯一当前联系人从版本`N`推进到`N+1`并切换为候选邮箱；记录单一`iam.notification-contact.replaced`成功事实；为原地址和新地址分别保存`CONTACT_REPLACED_OLD`、`CONTACT_REPLACED_NEW`封闭安全通知；完成原验证命令。Audit事实和普通响应不含两个邮箱、验证码或StepUp秘密。任一联系人写入、事实或通知意图失败必须使全部效果回滚；SMTP仍在提交后异步执行，临时投递失败不能回滚已经确认的替换。

当前联系人表继续只表示当前投影，但不能再用`resource_version=1`或拒绝一切UPDATE冒充不可变历史。生产角色仍无表DML；唯一替换函数通过受保护触发器验证准确的已消费验证、旧/新修订及同一事实，再执行受限UPDATE。原验证、通知收件人与修订、Audit事实及完成记录保留历史。不能物理改写旧通知收件人，也不能按新的当前地址重算或重新路由已经提交的通知。

#### 并发、恢复与失败语义

一个USER仍至多一个有效联系人验证意图；新替换意图可原子终止旧的未完成替换，但不返还发送/猜码预算，也不改变当前联系人。并发两个替换确认、替换与首地址确认、替换与另一安全事件、改密、退出、因子替换/移除、USER或Account停用时，至多一个状态变化成功；失败分支不得部分更新联系人、事实、通知或证明。候选邮箱与当前邮箱相同也不是成功重放，必须在建立意图前拒绝，避免用验证流程制造虚假变更事实。

确认前所有新安全事件继续绑定旧地址及其修订；确认事务之后的新事件绑定新地址及`N+1`修订。已经提交给旧地址的通知继续按原收件人投递。替换成功的两条告警各自固定收件人，不因后续再次替换而改写。旧地址收到的是“地址已被替换”，新地址收到的是“已成为安全通知地址”；两者均无登录、恢复或撤销链接。

受支持备份恢复不得让备份中PENDING替换继续确认，也不得让旧的StepUp重新消费；恢复门禁沿009现有恢复隔离终止这些临时资格。已完成替换恢复到更早数据库快照时，不能只靠当前数据库声明旧地址重新可信；须由安装恢复的可信安全状态水位决定关闭认证或重新建立联系状态。本片不声称抵抗本地root把数据库、密钥和所有封存状态一起回滚。

#### 版本与验收范围

这是未发布产品的下一前向schema，不维护所有开发快照。生产实现只保留空白安装和准确上一固定`64/34/3+r11`组合到新组合的保留数据门禁；更老开发schema通过已验证固定前驱先归并，不为每个历史数字保留运行兼容层。若新增IAM函数/约束和Audit动作，分别推进实际IAM/Audit schema及完整`contractRevision`，不能只改HTTP版本或继续声称`r11`。安装profile、签名A/B和真实UI由其原owner在固定实现后消费，不能继承本设计文字的验收状态。

最低门禁必须覆盖：首地址与替换接口互不降级；密码/TOTP/StepUp/Session/credential/factor/contact任一错配；同验证码及双替换并发；回包丢失后原命令查询；`VERIFIED+pendingVerificationId`的旧权威及禁止猜测；StepUp明确429、写401且bearer探针不可用、证明成功后发码503/429均不重提交本人证明；确认已完成但联系人重读失败只重读权威投影；旧/新地址真实SMTP实收；替换前后安全事件收件修订；已提交旧通知重试不改收件人；改密、退出、因子替换/移除、USER/Account停用交错；错误版本、跨Account/USER、RoleSession、AccessKey和ServiceIdentity拒绝；事实、联系人、双通知任一失败全回滚；重启、上一固定schema保留数据、备份恢复隔离、受限数据库角色、readiness及签名同profile生命周期。纯mock、只测邮件模板或只见任务入队都不能验收S1c。

009的S2c基础契约为首次ENROLLMENT增加两个独立严格请求：`StartChallengeNotificationContactVerificationRequest`只含email/requestId/challengeCredential，`ConfirmChallengeNotificationContactVerificationRequest`只含code/requestId/challengeCredential。它们不是原Session请求的可选旁路；普通请求继续拒绝challengeCredential，新请求拒绝password/credential/Session及身份、配置、通道selector。首期仅允许锁内证明NEVER_BOUND且原强制改密已完成的当前ENROLLMENT挑战；RECOVERY或未知历史不能取得这个能力。验证意图/共享预算/真实投递仍归本节，不新增联系人模型或通用邮件入口。该片只冻结数据/编码，未注册对应HTTP或数据库入口；既有运行时仍只支持完整LOGIN_SESSION本人验证。

#### 有界尝试与防滥用

发送预算与猜码预算分开，前者在建立意图前扣除，后者在比较前扣除；两者都跨副本持久化。首片采用数据库当前时钟锚定的固定窗口：同USER最多3次/10分钟、同Account最多100次/小时、同目标地址最多5次/小时、整安装最多1000次/小时；同USER验证码失败预算最多5次/10分钟且最多一个在途验证。允许窗口边界的有界突发，不声称滑动窗口或生产容量SLA。目的地址的预算键是私有用途摘要，不成为公开邮箱目录；同地址可属于多个USER，不能以全局唯一约束暴露他人关系。

本人的预算拒绝可以返回原Problem约定的有界重试提示，但不得返回“此邮箱已使用”、其他主体ID、目标地址的剩余额度或特定持有状态；公共错误不区分未知/他人邮箱。目标地址及安装预算不足不能先产生可用验证码或成功事实。过期/新意图/换Session不返还原USER窗口内的猜测额度。崩溃、数据库提交不确定、持久预算不可用均不能继续宽松验证；只有可证明事务已回滚的40001/40P01沿原重试规则处理。

预算行按主体/地址窗口有界保留，过期临时意图与秘密可清除，但清理不能删除当前窗口计数、不可变成功或原投递完成。具体函数/约束和定量门禁随持久实现冻结，不添加无消费者的通用限流服务，也不把进程内两条SMTP连接当共享预算。

#### 目的限定材料与安装交接

以下私有命名及单向隔离已由installation owner确认不与同快照consumer冲突；固定`8ccc6327`只实现纯契约/材料，下述S1b运行增量才实现消费者、专用角色和迁移，不替installation推进发布profile或revision：

| 材料/进程 | 最小契约与暴露范围 |
| --- | --- |
| `SecurityMailSMTPChannel` | `apiVersion/kind/purpose=IAM_SECURITY_MAIL_SUBMISSION/scope{installationId,bootstrapDigest}/host/port/tlsMode/username/password/from/可选trustedCaPem`；唯一私有codec，不接受URL、客户端路径、TLS关闭或跳过证书选项。仅邮件投递进程持有；IAM API、Audit/PaaS、verifier/support不持有 |
| `EmailVerificationKeyring` | `purpose=IAM_EMAIL_VERIFICATION_WRAPPING`、同封存scope、修订/activeKeyId及受限有序key集合；每key格式1、独立32字节随机材料及非秘密承诺。只供IAM与邮件投递进程保护原验证意图；不是TOTP/AccessKey/离线恢复材料或通用消息加密服务 |
| `matrix-iam-notification-dispatcher` | 独立受限数据库登录`matrix_iam_notification_worker_login`及role`matrix_iam_notification_worker`；只领取/完成已提交通知，单实例最多2个在途。不是用户或服务principal，不获取通用PDP/原Audit worker权限 |

IAM运行片的编辑边界已对齐：IAM拥有其API/Audit、原迁移library/`matrix-iam-migrate`、通知worker及对应真实测试；专用迁移FILE冻结为`MATRIX_MIGRATION_IAM_NOTIFICATION_DSN_FILE`，共享migrationprocess只增加第六个受保护IAM角色文件直接要求的精确形状/测试，不能变成任意FILE或权限入口。installation继续独占layout、localmachine、topology、release/releasebuild、FEAT-005及签名离线门禁。当前集成候选消费固定`7d002ea2ff7afafc961974123fb4e16f23945a23`的相关边界并冻结`61/31/3+r7`，不导入其PaaS6、host/node、profile或验收状态；只有本分支完成自身签名运行门禁后才能把该profile描述为通知可用。

验证码按独立AES-256-GCM/HKDF用途密封；上下文绑定封存安装/bootstrap、Account、USER、原验证ID、确切接收地址、联系修订、密码代际、原签发/到期及keyId/格式。通知私有持久行只存秘密的认证密文，不存明文或可离线遍历的短码无密钥摘要；生命周期比较时仍重验当前权威，能够解密不等于可以确认。普通JSON、原Audit outbox、Audit、错误和support不输出原码、密文或keyring。重试使用原已保存密文和同一意图，不生成新码、不延长有效期。受控恢复须终止备份中的未完成验证及未发送验证邮件；具备历史密钥不自动赋予恢复后重发资格。

独立部署材料不能各副本自行生成。缺文件/错安装/未知key/不一致承诺必须关闭相关路径，不能复用另一个purpose或自动重置联系状态。原BootstrapDigest与长度分界原语仍单一拥有；私有codec可复用严格解码/Secret/标准密码原语，不能把新材料伪装成TOTP以继承其scope、备份或恢复验收。保留旧key与在途引用的真实核对、轮换及恢复约束随实际消费者验证；本片不宣称自动退役/跨profile兼容。

#### 纯契约和验证码材料增量

`api/iam/v1/security_mail.go`拥有SMTP私有文件及`EmailVerificationBinding`的唯一格式1上下文；`email_verification_wrapping.go`隔离验证码包装材料，与TOTP、AccessKey和恢复authority不是同一种文件。新增文件分别保护跨进程安装输入与独立秘密用途，原contract测试仍拥有验证，不新增测试框架。ASCII邮箱语法从S1a authority移动到唯一纯契约owner，原authority/SMTP直接消费，不保留第二校验器或旧别名；SMTP行为和稳定Message-ID不变。

SMTP文件最多32768字节，口令最多1024字节，CA集合最多16384字节/8项；CA为无额外文字/header、LF编码且不重复的规范PEM证书，明确CA约束，不把宿主路径当信任内容。只提供`Encode/DecodeSecurityMailSMTPChannel`私有codec；普通JSON及格式化不能输出凭据。结构校验不是当前安装归属证明，后继消费者仍要与封存scope准确核对。

EmailVerificationKeyring最多8192字节、1至8个按keyId严格递增的格式1密钥，材料是规范无padding Base64URL的独立32字节值，修订在1至MaxInt64、active必须存在。`Encode/DecodeEmailVerificationKeyring`是唯一私有codec；`EmailVerificationKeyMaterialCommitment`只绑定独立用途/安装/bootstrap/keyId/格式/材料，`EmailVerificationKeysetDigest`另绑定整个有序集合和修订/active。集合扩大不能改变原key承诺；这两个摘要都不证明历史单调、引用安全、退役资格或备份恢复权。

原`CredentialIssuer`新增均匀拒绝采样的8位随机码生成；比较只接受相同的8位ASCII码，用常量时间比较。`EmailVerificationCipherContext`复用已有uint32BE字段分界原语，但使用独立HKDF-info/AAD域；真实安装/bootstrap、Account/USER、验证ID、邮箱的local-part大小写、generation/联系修订、UTC微秒签发与10分钟内到期、keyId/格式全部绑定。原authority中的密封/解封只接受该目的8字节明文、随机12字节nonce和24字节认证密文，错误不返回部分秘密；调用方key缓冲不被修改。纯密码学不消费验证码、不维护失败计数、不发Session，也不自动检查当前SQL资格。后继原子事务未完成前仍不开放验证入口或MFA启用。

2026-09-20纯材料增量的干净Git导出通过全仓默认`race`/architecture、`vet`、模块校验、122个API文件生成集合及SHA256完全一致、Linux amd64构建；Go1.26.3、GOMAXPROCS=2/GOMEMLIMIT=512MiB，六个代码/测试文件与受验导出逐一核对相同。原contract/domain门禁覆盖规范私有codec、用途/安装/原意图绑定、错密钥和移植密文、熵失败、长度/时间/CA边界、秘密格式化及普通JSON拒绝。两个私有codec各20秒/2 worker fuzz通过（keyring197481次、SMTP368684次）；不是性能承诺。固定`8ccc632796727261563c952a89e4dfd3ce947144`的[Verification35498547391](https://github.com/xiak/matrix/actions/runs/35498547391)已核实精确SHA及go、node-process、authority-storage、authority-runtime、authority-process五项completed/success。该固定片没有SQL或运行FILE变化，默认数据库/真实邮箱SKIP不计新验收，也不替下述工作中的持久事务取得独立验收。

#### 本分支持久运行实现与本地证据

当前固定候选使用IAM schema36、Audit schema20；PaaS仍为本分支原schema2，发布profile/revision未改。原密码尝试新增封闭`NOTIFICATION_CONTACT_VERIFY`目的及原Session/请求/地址承诺；reserve/consume七参数替换原五参数，不保留可混用目的的旧重载。失败预算提交先于密码计算或验证码解封，错误返回不返还额度。现有ServiceIdentity/lookup_service、七列Audit claim、Session查询/撤销及旧Audit canonical保持。

`000013_security_mail`是原IAM持久化owner内的独立邮件权限边界：可信联系状态、原验证意图、共享预算、不可变通知和逐次租约观察。延迟约束同时核对原意图、真实USER/Session、封存scope、两种封闭事实与相应邮件；完成或终态不能被重放修改。新增tenant事实为`iam.notification-contact.verification-started`与`iam.notification-contact.verified`，actor/target均为本人USER，不含邮箱、密码、验证码或包装材料。首片新增`CONTACT_VERIFIED`安全模板，不拿MFA恢复/绑定模板冒充联系人验证。原历史producer proof消费精确已提交事实，停用USER不让历史通知或事实失去投递资格。

独立`matrix-iam-notification-dispatcher`只持有专用数据库角色。实际数据库领取结果固定18列，worker只可执行read-keyset、claim和complete三个目的函数，无表DML、用户认证、Audit worker或恢复能力。API仅可调用对应本人事务，不可领取邮件；readiness核对实际函数形状、角色分离、授权、强制RLS和历史约束。每次领取前核对受保护keyring与当前封存注册集合，事务提交后才进行SMTP；实例两条有界循环、两条数据库连接，结果不确定保留原租约，不能内存重发。

IAM API与通知worker分别读取`MATRIX_IAM_EMAIL_VERIFICATION_KEYRING_FILE`；只有worker读取`MATRIX_IAM_SECURITY_MAIL_SMTP_CHANNEL_FILE`、`MATRIX_IAM_NOTIFICATION_DATABASE_DSN_FILE`，并使用非秘密`MATRIX_IAM_NOTIFICATION_WORKER_ID`及`MATRIX_IAM_NOTIFICATION_LISTEN_ADDRESS`。当前installation候选从操作员私有规范文件生成安装/bootstrap绑定的keyring和channel，独立生成通知角色DSN，只给worker挂载channel并让它单独加入`mail-egress`；普通journal只保存输入摘要。等值重放不再生材料，变体、跨安装和孤立channel失败关闭。IAM签名镜像只从固定Alpine基底复制系统CA bundle到`scratch`运行层，不带shell或包管理器。以上聚焦门禁通过仍不等于已形成验收通过的签名安装包。

本地门禁使用本任务独立PG18、真实Postfix及唯一数据库/容器/网络标识，Go限2/-p2，重型门禁串行race/-p1。实际已通过：

- API/IAM/Audit与共享migrationprocess的聚焦默认race；严格公开投递状态组合、秘密请求codec、私有FILE、用途/密文/当前scope、提交前不得发送及两并发上限。
- 全仓默认race/architecture、vet、模块校验、122个API文件重新生成的集合/SHA256一致及Linux amd64构建通过；默认外部环境SKIP不计真实数据库/SMTP验收。最后的测试增量另以对应API、IAM及Audit真实门禁复验。
- `TestIAMNotificationContactPostgres`完整97.67s：两个Account同名USER、跨意图/Session拒绝、同码并发一次消费、两副本/新意图/Session/重新构造authority不返还预算；真实45秒租约失联后UNKNOWN与30秒退避、旧fence拒绝、权限/schema损坏失败关闭；已提交事实的精确proof及变体拒绝。
- 最终客户端错误边界在另一空白PG18库复验88.73s：首地址验证的错误当前密码固定返回401 `iam.authentication.failed`，随后同一bearer跨另一authority读取原VERIFIED联系人仍成功，证明该401不能单独作为清除客户端Session的证据；错误验证码仍为422 `iam.verification.rejected`。本次真实Postfix子例明确SKIP，不替代下述签名安装实收证据。
- `computed_confirmation_rechecks_current_identity_and_intent`真实PG race 16.35s：预算已提交、候选码已正确比较后，由另一authority实际改密、停用USER、退出或建立新意图；原确认全部拒绝，联系人/成功事实/安全通知均无部分写入，已扣次数不返还。该受控交错是当前身份的最终事务边界证明，不以数据库直接修改身份模拟生命周期。
- 同一门禁内真实HTTP、独立受限通知可执行程序与认证STARTTLS Postfix实收10.25s；从Maildir实际取码后HTTP确认，USER停用后重启通知进程仍收到原安全邮件。通过`pg_stat_activity`核对真实worker登录，两次邮件均保存DATA250受理观察；IAM HTTP在该路径为真实handler的进程内HTTP服务器，不能描述成完整签名多服务部署。
- Audit全封闭动作目录/不可变记录PG race 9.15s、Audit HTTP及链并发1.53s通过；新联系动作只接受本人USER actor/target，错误主体类型、他人或带业务decision/operation均拒绝。原动作生成夹具已遵守新动作自身约束，不放宽生产校验。
- 原独立IAM/Audit/PaaS及dispatcher回归179.27s；固定IAM32真实旧executable→当前IAM36的apply两次/verify/等值bootstrap/重启24.35s，保留Session、不可变完成、原六字段receipt和canonical/proof；同快照backup helper、实际pg_dump/import及严格关闭20.70s。这些是具体源码/schema行为，不是任意历史版本、跨profile或签名升级准入。

上述保留数据门禁曾拒绝不同测试共用同名PostgreSQL登录却配置不同口令的夹具；已统一合成测试口令后复验，未改生产等值迁移不得旋转口令的约束。门禁结束确认PG无客户端、Postfix空队列后，已删除自有容器及空网络、五个无人引用的旧测试卷；后补交错/Audit的tmpfs PG也已删除，按其唯一标签查询容器/网络/卷均零残留。未重启共享服务或操作其他任务/远端。

009的MFA启用工作树已把准备版“有任何TOTP行就拒绝”的通知资格改为同一当前Session认证事实/因子修订规则；本人读写仍在Account/USER/credential/Session锁内重验状态和期限，地址验证码领取也检查原Session的当前MFA资格，不因今日User已绑定就补造会话认证事实。旧Session、用途受限挑战、未知或失配历史仍拒绝；已提交的安全通知继续按原历史投递，不要求原Session今天仍有效。没有新增邮件认证、恢复权限、已有地址替换、查询载体或SMTP权限。

当前源码`TestIAMTOTPEnrollmentPostgres`最终新PG18串行race包37.688s通过：真实密码+TOTP新Session读取原本人VERIFIED地址，旧会话及PASSWORD_CHANGE挑战不能读取；尝试替换已有地址冲突且原地址/修订不变。该读取回归在修正前实际返回503，证明准备版保护未接齐；没有通过删除认证检查放行。地址冲突后的原共享密码尝试预算不回填，后续认证遵守原在途抑制。相同最终SQL的原`TestIAMNotificationContactPostgres`86.58s（包90.146s）通过，包含真实45秒租约失联与30秒退避75.05s、两副本共享预算、验证码比较后的改密/停用/退出/新意图交错、跨账号同名与单次消费、schema/权限损坏失败关闭。全仓默认race/architecture、vet、模块/生成一致性和Linux构建通过。本轮未配置SMTP，两个真实邮件子例明确SKIP，不把存储回归冒充实收，也不回填旧固定提交或独立CI。MFA后继源码IAM37/Audit21及其具体形状/独立进程证据归009，发布profile未变且须由installation另验；当前切片不是已验收MFA发布。

上述本轮三个成功使用的专属PG fixture及一次创建失败留下的空网络均已核对精确ID、owner/task、网络成员和终态后清理；每个task标签的容器/网络/卷为零。PG没有遗留客户端，tmpfs合成数据随容器删除，未触碰共享引擎、安装卷或其他任务资源。

本片的签名installation联系人验证路径已有本地真实运行证据：固定源码`823a665e8d24b21c180134ab7893dc189d55599d`的`61/31/3+r7`签名A/B，在新的Docker 27.5.1经典镜像存储、外层`network=none`、2CPU/4GiB/Pids768环境中完成最终362.63秒全生命周期。真实APISIX请求发起首条地址验证，独立受限dispatcher通过仅其持有的SMTP通道向本任务Postfix提交；门禁只从真实Maildir取得8位验证码后确认地址，再观察`CONTACT_VERIFIED`安全通知，核对两条不同Message-ID、验证邮件的SMTP250持久观察、两封邮件的准确收发件人与通知引用，并证明第二封不含验证码、SMTP口令及已有受保护值。联系人验证后才写入独立保留夹具，并在失败升级自动回退、B升级、显式平台回滚、指定备份恢复中逐次重新读取和精确核对Account/USER、地址、状态、resourceVersion及验证时间；缺失或畸形状态失败关闭。只重启任务自有外层引擎后，再次读取同一联系人及其余保留状态的status/verify/support门禁16.88秒通过。fixture归档及经典镜像ID分别为`sha256:68960426f3d59e6a8732485cd13521b6618bc81b1abf46a6a057e1e4b6b29612`和`sha256:c4a3d9c41ba180cb8748865badc712c909ffb6f4e2b09a4efde7c6aed76bd028`，门禁结束已移除fixture容器与镜像。该证据只证明本地合成邮箱的渠道受理和实收，不声称公网最终送达、用户已读或任意SMTP供应商兼容。

同一归档在Docker 29.6.2 containerd image store呈现OCI manifest身份，而当前签名发布契约认证经典Docker加载后的portable config身份，因而在任何安装效果前以`IMAGE_VERIFICATION_FAILED`关闭。当前不放宽摘要比较，也不把Docker最低版本数字替代实际image-store兼容契约；本片的已验证运行时仍是Docker 27.5.1经典存储。后继`64/34/3+r11`签名恢复组合继续携带同一私有SMTP、联系人及安全通知边界；最终断言固定`ed2835db362de0a4a1ef3ca9145ee56801ae2436`的[Verification 37144670484](https://github.com/xiak/matrix/actions/runs/37144670484)已核实精确SHA，15项全部completed/success。因此首地址、实际本地SMTP渠道、受限worker及同profile生命周期切片按本节边界验收；Docker 29.6.2 OCI store仍保持效果前拒绝，不能将经典存储证据泛化为任意引擎兼容。

本片后端与签名本地渠道的最终独立CI已经完成；UI消费者仍须由010做真实浏览器验收。后继已有地址替换、运维聚合告警和更广外部渠道继续按上述需求逐片证明。当前不把联系人验证和安全通知描述为已交付消息中心或聚合告警；现有邮件证据也不声称已有地址替换、任意SMTP供应商兼容、用户已读或跨profile恢复。

009在线治理消费五个封闭通知：`RECOVERY_STARTED`、`AUTHENTICATOR_RECOVERED`、`RECOVERY_CODES_REGENERATED`、`SECURITY_SETTINGS_CHANGED`、`AUTHENTICATOR_REPLACED`。原安全事务绑定原已验证地址/联系修订与各自不可变IAM事实，worker只投递该历史通知，不重做原USER今天的认证。没有扩大18列claim、私有FILE、角色权限、收件人输入或模板协议；这些通知不持有验证码密文，也不能发放认证或恢复能力。dispatcher与模板必须同时识别准确kind，未知类型及夹带验证秘密仍失败关闭，不能以数据库入队或模板单测代替真正经过worker的投递。各自真实Maildir、worker停止/重启、停用USER后的历史投递及秘密排除证据由[009](./FEAT-IAM-009-security-governance.md)拥有，不继承为安装通道或完整S1验收。

#### 投递、重试与事实

原事务保存不可变通知ID、封闭kind、Account/USER、固定收件地址及修订、原安全事件/验证意图、内容版本和签发时间；安全告警来自已提交权威事实，不重新执行原用户当前权限。USER或Account后来停用不抹掉已完成安全变化的历史告警；验证邮件则必须同时满足当前原验证意图仍有效。两条规则不能混成“停用就删除所有通知”或“历史验证码仍可继续验证”。

领取使用原IAM数据库当前时间、有界批量和`FOR UPDATE SKIP LOCKED`；每次保存attemptId、单调fence、期限，再释放事务后执行SMTP。完成只接受持有的未过期lease及闭合结果，旧worker不能覆盖新尝试。进程崩溃后原lease过期记为UNKNOWN而不是未发送，原意图仍保持固定；接收者可能已经收信，不能强称仅一次。

状态区别是`PENDING/IN_FLIGHT/RETRY_WAIT/ACCEPTED/FAILED/EXPIRED`，并独立保留每次`ACCEPTED/REJECTED/UNKNOWN/UNAVAILABLE`观察、数值SMTP码和时间；不存服务器原错误文本。最终250才置ACCEPTED；明确5xx终止，4xx或效果前不可用有界重试；UNKNOWN必须显式记录可能重复，再按同一通知ID重试，不把它伪装成一次新通知。首片最多5次，间隔30秒、2分钟、5分钟、15分钟，验证邮件另受原10分钟期限约束；已接受不能被迟到失败覆写或再领取。没有最终送达/已读回执就不提供相应状态。

失败告警不得通过同一个已坏SMTP通道无限自发邮件。首片提供受限投递器的稳定失败类别/计数及原通知完成观察，安装运维可以据此识别通道异常；具体用户安全通知仍要真实邮件接收证明。若需要新的管理读取权限，应单独对齐最窄动作，不借租户管理员或平台身份默认读取所有人的联系地址和正文。

#### 本片验收

沿原contract/domain/usecase/PG18/authorityprocess及SMTP实收owner证明：两Account/同名USER的意图和地址互不接管；Session/密码/联系版本改变后确认拒绝且无部分写入；5次错误额度跨两副本/重启/新意图保留；并发同码只一次成功；原请求回包丢失仅查询已完成结果，换地址/密码/候选码不能被视作原成功。新目的不能消费LOGIN或PASSWORD_CHANGE的密码保留，也不能反向使用。

真库验证发送预算及租约/fence、恶意直接DML/越租户ID、跨安装/USER/意图/地址/期限密文互换、缺key/错key、成功事实与通知任务原子性；真实进程使用受限登录和受保护文件。实际Postfix完成验证码邮件到邮箱、取码经真实HTTP确认、已提交安全通知实收、4xx/5xx/失联/进程中断后的状态/重复语义。不得用测试直接改验证码摘要/联系人状态、mock邮箱确认或只读队列行替代该路径。UI由UX/UI owner在固定API后完成，不在本任务重写页面。

当前S1c后端实现新增`POST /v1/auth/notification-contact/replacements`、`NOTIFICATION_CONTACT_REPLACE`目的限定StepUp、`FIRST_ADDRESS|REPLACEMENT`验证来源、`iam.notification-contact.replaced`事实及原/新地址两条封闭通知。当前联系人只在新地址确认事务内从版本`N`推进到`N+1`；原地址在此之前保持权威，历史通知收件人不重写。真实PG门禁覆盖两副本并发确认只一次成功、旧Session/跨Account/错版本拒绝、事实或通知伪造回滚、完成等值查询及证明不可复用；公开响应和Audit均不含地址、验证码或证明秘密。

2026-10-04当前源码以Go race、`GOMAXPROCS=2`串行完成：全新PG18的`TestIAMNotificationContactPostgres`116.714秒；固定即时前序`530f6bf47a266b08a0ae2bbca5b1fd89798c646b`真实IAM64二进制和数据升级到IAM65的`TestIAMRetainedPredecessorProcessUpgrade`182.726秒；独立IAM/Audit/PaaS真实进程门禁304.922秒。前序门禁实际发现旧验证行在FORCE RLS下未能补充来源分类，修正后只将该版本已存在的首地址证据确定为`FIRST_ADDRESS`且不生成StepUp关系；原不可变字段、Session、恢复、策略分析、Audit及通知材料保持。Audit35真库、相关API/domain/usecase/HTTP/SMTP/发布profile聚焦race及OpenAPI确定性生成也通过。上述是本地实现证据，不替代待完成的独立CI、双地址真实SMTP收信、签名同profile生命周期或UI验收。

固定生产实现`2487b6586697d10089c31adaee37c4a4603055d4`的[Verification37161461635](https://github.com/xiak/matrix/actions/runs/37161461635)已由GitHub API核实精确SHA；go、node-process及13条authority分片共15项全部completed/success。`authority-recovery-window`实际跨越三个生产十分钟认证窗口并正常完成，不以改数据库时钟或缩短产品窗口取得通过。

后继固定门禁`20632441a0e014f175f3111d55a887db76027bc7`在本任务独立PG18及两个独立本地Maildir实跑`TestIAMNotificationContactPostgres`118.66秒。生产HTTP、目的限定StepUp和受限dispatcher先把首地址验证码及安全通知投递到`previous@matrix.test`，再把替换验证码投递到`current@matrix.test`；确认前旧地址仍为版本1权威联系人，确认后原子推进为新地址版本2。随后停用USER，已提交的`CONTACT_REPLACED_PREVIOUS`和`CONTACT_REPLACED_CURRENT`仍分别到达原、新邮箱；替换验证码与两条告警共三条通知均保存一次`DATA 250/ACCEPTED`，告警不含验证码，四条联系人事实逐项通过原历史proof及伪造拒绝。相同最终源码另以`GOMAXPROCS=2`完成全仓`go test -race -p 2 -count=1 ./...`和`go vet ./...`，默认外部夹具SKIP不冒充上述真实PG/SMTP证据。Postfix夹具固定Debian13基底、2CPU/768MiB/Pids128、独立任务标签及loopback随机端口；队列清空后只删除本任务容器、镜像和四个临时数据库，保留既有PG容器供后续门禁。该后端证据不声称公网最终送达、用户已读或任意SMTP供应商兼容，也不单独替代下述浏览器与签名生命周期证据。

2026-10-04由GitHub API核实固定`20632441a0e014f175f3111d55a887db76027bc7`的[Verification 37170446801](https://github.com/xiak/matrix/actions/runs/37170446801)精确SHA；Go、node-process、十二项串行authority门禁及最终authority-process汇总共15项全部completed/success。恢复码耗尽门禁保留生产参数并实际跨三个OTP时间窗运行22分43秒；意外SKIP检测、真实storage/runtime、容量、StepUp、因子替换/移除及恢复窗口均未以短测替代。该CI证明固定后继门禁保留全仓回归，但不能替代下述浏览器联合门禁或仍在执行的`65/35/3+r12`签名同profile生命周期。

同日，UX固定提交`d04726adf99b98d10bde6814c78532c24b7b79b9`在独立PG18、受限notification worker、真实IAM/Audit/PaaS/UI进程和不注入身份的同源代理中完成浏览器联合门禁；验收记录固定于`f379bfdf3e329a69c2cb6abe64d452884caa8b89`。命令`go test -race -p 1 ./test/authorityprocess -run '^TestIAMNotificationContactConsoleBrowser$' -count=1 -timeout 35m -v`通过，夹具341.42秒、包345.004秒。浏览器实际完成旧已验证地址、`PASSWORD_TOTP`会话、`NOTIFICATION_CONTACT_REPLACE`目的限定StepUp、只从目标Maildir取得验证码及联系人版本N到N+1的原子切换；测试随后核对旧/新地址历史告警、三次单次SMTP `250/ACCEPTED`、数据库权威联系人、唯一替换事实及完整Audit链。固定Postfix归档SHA-256为`ff014e8466236e0332aeccee3220c7c3865947f7e478419e38d2a0623d135d9c`，classic config为`sha256:088f89b0669093b39e7c9dc1245ccf48bd160b74e0ae24edc4be1ee627e1f440`，本次containerd runtime image为`sha256:e1fb26aaf0d252a36575654008fa7fffc0945772facb417cb56052b7dc789f81`；证书覆盖固定DNS及IPv4/IPv6 loopback，归档、运行镜像、容器标签/限额和loopback发布均失败关闭。临时PG/SMTP容器按精确ID清理，固定非秘密夹具保留。该证据接受S1c的控制台与真实进程联合路径，不替代仍在执行的签名同profile生命周期。

签名同profile生命周期最终由固定`0c2f3a73a85d0c74dca86a3e46f7e5bba8cd0eed`收口。任务自有、断网且限额的Docker引擎从同一固定源码生成并验证A/B，完整profile为`65/35/3+r12`；全新数据卷的真实门禁在422.20秒内完成A安装、账号/联系人/TOTP与MFA登录、地址替换通知、访问分析、两代应用、Audit链、备份、失败候选回退、B升级、显式回滚、指定备份恢复、容量与support，并在只重启该任务自有外层引擎后以26.58秒的只读状态/验证/support门禁确认联系人、因子、会话资格和历史没有复活或漂移。该门禁没有重启共享Docker、远端机器或业务工作负载；测试资源随后按所有权清理。

2026-10-04再次通过GitHub API核实固定`0c2f3a73a85d0c74dca86a3e46f7e5bba8cd0eed`的[Verification 37182217550](https://github.com/xiak/matrix/actions/runs/37182217550)精确SHA、completed/success及go、node-process与十三项authority门禁共15项全部成功。该固定提交只稳定原安装门禁的联系人保留断言，不另改生产API、SQL或profile；它与上述生产、PG/SMTP及浏览器固定对象共同接受S1c。此结论仍不声称公网最终送达、用户已读、任意SMTP供应商、完整通知订阅或整个IAM发布已经验收。

## 其他延期能力的架构预留

复用 Principal/ExternalIdentity、IdentityProvider、TrustPolicy、RoleSession 和统一策略语言。每个 provider 使用专门 adapter，输入断言在验证前不可信。保留接口责任和字段语义说明即可，不先生成无消费者的接口、空表、fake provider 或 UI 全套占位。

微信/企业微信、IdP 品牌和供应商 API 仅属于 adapter；自研产品不借外部品牌定义 Account/User/Role。延期能力进入实现时要在本 FEAT 拆出有独立验收的切片，补固定来源、release/profile 和运行环境约束后才由 Deferred 改为 Implementing。

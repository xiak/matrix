# 受管产品接入验证

本运行手册负责可执行检查与排错命令。接入顺序见[产品接入手册](../product-guide/managed-service-onboarding.md)，
通用接入契约由 [FEAT-007](../features/FEAT-007-control-plane-console.md#产品团队接入契约)维护。
托管 Git 与 OCI 的验收范围和证据见 [FEAT-015](../features/devops/FEAT-015-delivery.md#6-实施与证据)。

真实门禁需要 Linux/amd64 进程、同一主机上的 Docker Engine、Docker Compose 与 Go 1.26。
使用宿主机 Docker，不启动 DinD。执行前按安装运行手册完成
[托管服务主机参数检查](platform-installation.md#检查托管服务的主机参数)。
测试目录必须能被测试进程和 Docker Engine 以**同一绝对路径**访问，并具有 Linux 文件权限语义。
Windows 用户使用下文的 Docker Desktop 工具容器流程。

## 契约检查

从仓库根目录执行：

```sh
go test -count=1 ./api/adapter/managedservice/v1 ./test/managedserviceonboarding ./app/adapter/managedservice/locallogstash ./app/adapter/managedservice/localkibana ./app/adapter/managedservice/localelasticsearch ./app/adapter/managedservice/localmysql ./app/adapter/managedservice/localredis ./app/adapter/managedservice/localcontainer ./app/service/paas/internal/managedservice/usecase/reconcileinstallation ./test/architecture
```

这一步不启动产品。`TestProductRuntime` 的跳过提示是预期结果，不能把它当作真实验收。
文件权限和符号链接检查最终须在 Linux 上通过。

## 准备 ELK 与 Redis 固定制品

显式联网准备四种样例镜像，然后核对本地可用性：

```sh
go run ./test/managedserviceonboarding/cmd/prepare -pull
go run ./test/managedserviceonboarding/cmd/prepare
```

`-pull` 只用于准备阶段；不带它时工具不会下载。工具读取唯一的
[固定摘要清单](../../test/managedserviceonboarding/artifacts.json)，检查 Linux/amd64 镜像，输出非秘密的制品引用和本地身份。
离线环境由交付方先导入这些准确制品，再执行不带 `-pull` 的检查。
此检查不等于完整离线发布包验收。

## 真实运行验收

在原生 Linux Docker 主机上，从仓库根目录执行 ELK 与 Redis 验收。下面的临时目录属于当前验收，
程序只在其中创建独立运行目录，不接管既有产品实例。

```sh
export MATRIX_ONBOARDING_ROOT="$(mktemp -d /tmp/matrix-onboarding.XXXXXX)"
export MATRIX_ONBOARDING_REPORT="$MATRIX_ONBOARDING_ROOT/acceptance.json"
MATRIX_ONBOARDING_RUNTIME=1 go test -count=1 -timeout=40m -v ./test/managedserviceonboarding
cat "$MATRIX_ONBOARDING_REPORT"
```

判定必须同时满足：测试退出码为零，报告 `status` 为 `PASSED`，包含 ELK 与 Redis 四组共十八项运行检查。
Logstash、Elasticsearch 包含两个作用域的隔离、重启与独立删除；Kibana 包含准确依赖
通路、两个实例的凭据与共享数据，以及发行/撤销凭据时丢失响应后的重试。
Redis 包含密码与管理命令限制、实际读写和 TTL、AOF 确认落盘后的重启保留，
以及双作用域的私网/主机入口/数据/凭据隔离与独立删除。
报告写 `INCOMPLETE` 时，常见原因是仅运行了某个子测试；不能交付为完整样例验收。
`platformAndReleaseGates` 保持 `NOT_RUN`，不表示平台目录、IAM、浏览器或签名发布包已经验收。

门禁创建独立实例身份，验证结束后调用产品自己的 `Delete`，确认数据、凭据和运行资源删除。
门禁会先从当前源码编译并构建隔离入口的临时镜像，再交给实际产品适配器；产品
镜像仍须提前准备，适配器不会自行构建或下载。临时入口镜像按本次归属标签清理。
Kibana 的 Elasticsearch 依赖先被证明仍在，再由依赖自身的清理流程删除。
无法证明精确清理成功时，测试失败并保留本次运行目录，不全局清理 Docker。

## Gitea 与 Zot 独立协议验收

分别在 Linux/amd64 的工具环境内执行。`TMPDIR` 必须满足上面的同路径挂载要求。
按[发行清单](../../deploy/releasebuild/specs.go)预先导入所测产品的固定镜像，准备本次源码构建的
`matrix-product-endpoint` 镜像。将入口镜像的本地 ID 导出为 `MATRIX_PRODUCT_ENDPOINT_IMAGE_ID`。
以下变量都使用 Docker 本地镜像 ID，不能直接填写标签或仓库的清单摘要。

测试 Gitea 时导出 `MATRIX_GITEA_IMAGE_ID`，工具环境还需要 Git。

```sh
go test -timeout 10m -count=1 -v ./test/managedserviceonboarding -run '^TestGiteaRuntime$'
```

测试 Zot 时导出 `MATRIX_ZOT_IMAGE_ID`。

```sh
go test -timeout 10m -count=1 -v ./test/managedserviceonboarding -run '^TestZotRuntime$'
```

逐项核对指定测试的 `--- PASS`。未设置产品镜像变量会跳过对应测试，包级 `ok` 不足以证明通过。
两项都直接调用各自的真实适配器，不依赖 DevOps，也不计入 ELK 与 Redis 报告。

## Docker Desktop 上执行

这条流程在 PowerShell 中准备工具容器，工具容器使用宿主机的 Docker socket。
需先启用 Docker Desktop 的主机网络功能；工具容器没有独立 Docker daemon。
所有命令都从仓库根目录执行，每一步成功后再继续。

先完成前面的契约检查和制品准备。工具镜像与 Go 工具链另行准备：

```powershell
$dockerToolImage = 'docker@sha256:f56779b4e86550493153cc8642c9c8e40b5d934e43cb5b4ea463aea5245c5c01'
$goToolImage = 'golang@sha256:91eda9776261207ea25fd06b5b7fed8d397dd2c0a283e77f2ab6e91bfa71079d'
docker pull $dockerToolImage
docker pull $goToolImage
```

为本次验证选择独立名称，创建带归属标签的数据卷，读取它在 Docker Engine 中的真实位置。
工具容器必须将这个卷挂载到相同路径，产品的绑定挂载才能找到配置和数据。

```powershell
$taskName = 'matrix-onboarding-' + (Get-Date -Format 'yyyyMMddHHmmss')
$taskVolume = $taskName + '-data'
$taskOperator = $taskName + '-operator'
docker volume create --label "com.xiak.matrix.onboarding=$taskName" $taskVolume
$taskVolumeRoot = docker volume inspect $taskVolume --format '{{.Mountpoint}}'
docker run --rm --mount "type=volume,source=$taskVolume,target=$taskVolumeRoot" --entrypoint sh $goToolImage -c "mkdir -p '$taskVolumeRoot/toolchain' '$taskVolumeRoot/runs'; cp -a /usr/local/go/. '$taskVolumeRoot/toolchain/'"
docker run -d --name $taskOperator --label "com.xiak.matrix.onboarding=$taskName" --network host --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock --mount "type=volume,source=$taskVolume,target=$taskVolumeRoot" --mount "type=bind,source=$($PWD.Path),target=/workspace,readonly" --env "GOMODCACHE=$taskVolumeRoot/modcache" --env "GOCACHE=$taskVolumeRoot/gocache" --env "PATH=$taskVolumeRoot/toolchain/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" --env CGO_ENABLED=0 --workdir /workspace --entrypoint sh $dockerToolImage -c 'exec sleep infinity'
```

工具链和模块缓存写入专用卷，仓库只读挂载。确认工具容器里的契约检查也通过，再执行真实门禁：

```powershell
docker exec $taskOperator go test -count=1 ./api/adapter/managedservice/v1 ./test/managedserviceonboarding ./app/adapter/managedservice/locallogstash ./app/adapter/managedservice/localkibana ./app/adapter/managedservice/localelasticsearch ./app/adapter/managedservice/localmysql ./app/adapter/managedservice/localredis ./app/adapter/managedservice/localcontainer ./app/service/paas/internal/managedservice/usecase/reconcileinstallation ./test/architecture
docker exec $taskOperator go run ./test/managedserviceonboarding/cmd/prepare
docker exec --env MATRIX_ONBOARDING_RUNTIME=1 --env "MATRIX_ONBOARDING_ROOT=$taskVolumeRoot/runs" --env "MATRIX_ONBOARDING_REPORT=$taskVolumeRoot/acceptance.json" $taskOperator go test -count=1 -timeout=40m -v ./test/managedserviceonboarding
New-Item -ItemType Directory -Force .cache/product-onboarding | Out-Null
docker cp "${taskOperator}:$taskVolumeRoot/acceptance.json" .cache/product-onboarding/runtime-evidence.json
```

保存报告后，先确认门禁通过且产品清理无错误，再回收本次工具容器和缓存卷。
核对标签不符时停止，不删除别人的对象：

```powershell
$operatorOwner = docker inspect $taskOperator --format '{{index .Config.Labels "com.xiak.matrix.onboarding"}}'
$volumeOwner = docker volume inspect $taskVolume --format '{{index .Labels "com.xiak.matrix.onboarding"}}'
if ($operatorOwner -ne $taskName -or $volumeOwner -ne $taskName) { throw '资源归属不匹配，停止回收' }
docker rm -f $taskOperator
docker volume rm $taskVolume
```

## 失败时如何处理

| 现象 | 处理顺序 |
| --- | --- |
| `TestProductRuntime` 为 `SKIP` | 确认显式设置运行开关；只跑普通单测没有执行产品安装 |
| 镜像缺失或架构不符 | 重新执行准备工具；网络中断后可以再次显式使用 `-pull`，保留准确摘要，不换成浮动 tag |
| Elasticsearch 主机参数不满足 | 在 Docker Engine 所在主机检查参数；在普通工具容器里改参数不能代替修改实际主机 |
| 绑定挂载找不到文件 | 核对测试进程与 Docker Engine 的路径；Windows 盘符目录不能冒充 Linux 引擎路径 |
| Kibana 就绪但本机入口不可用 | 核对该实例自己的固定入口是否健康；Kibana 只连私网，禁止临时把整个产品接入共享网络 |
| Kibana HTTP 为 200，但状态仍非 `available` | 等待真实产品就绪；样例检查状态内容，HTTP 成功本身不构成可用证明 |
| Kibana 删除失败，依赖不可用 | 先恢复同一 Elasticsearch，保留 Kibana 的凭据和意图文件，再用原请求重试撤销；不手工删除目录 |
| 配置漂移被拒绝 | 保留旧实例；审阅制品、配置和依赖修订的变化。不要删除绑定记录强行重放 |
| 子测试失败或报告为 `INCOMPLETE` | 根据明确失败项修复，再跑完整门禁；不修改报告结论 |
| Docker 报 `all predefined address pools have been fully subnetted` | 用 `docker network ls` 核对已有网络；由维护者确认归属后回收停用测试安装的容器和网络，保留数据，再重跑门禁。不要用全局 prune，也不要删除其他租户的网络 |
| 精确清理失败 | 保留本次运行目录，核对准确实例身份、所有权及运行对象，再通过 owning provider 处理；不运行全局 prune 或删除业务卷 |

提交问题时附上代码提交、制品引用、失败子测试名称与非秘密报告。
原生配置、事件数据和原生日志可能含有敏感内容，不作为默认交付附件。

## CI 复核

[开发流水线](../../.github/workflows/development.yml)按 PR 变更选择契约和单元测试。
合入 `main` 后，[集成流水线](../../.github/workflows/verification.yml)复核受影响的包。
准备交付时，在目标 `main` 提交上手动运行[重型验收](../../.github/workflows/heavy-acceptance.yml)。
其中的 `managed-product-contract` 使用宿主机 Docker 验证真实产品并保存非秘密报告。
本机报告和 CI 报告都应对应交付源码；平台正式上架还需完成 owning FEAT 的 P1/P2。

使用[离线安装验收](../../.github/workflows/offline-release.yml)验证独立签名安装时，
选择 `profile=dynamic`，关闭 `prepare_release`，留空 `accepted_run_id`。
每次只选一个 `service_id`。`gitea` 与 `zot` 分别验收各自的生命周期。
## 托管交付复验

`DEVOPS` 默认使用外部 Gitea。验证[托管交付](../features/devops/FEAT-015-delivery.md#61-组合交付边界)时，在同一工作流选择 `profile=dynamic`、`service_id=DEVOPS`，启用 `compose_delivery`，关闭 `prepare_release`，留空 `accepted_run_id`。工作流在断网的临时安装内准备独立签名包、受保护分支、私网中继和受信运行节点。

[组合验收脚本](../../.github/scripts/accept-devops-delivery.sh)按[主干授权契约](../features/FEAT-011-mainline-oci-publication.md#implemented-delivery-profile)和[托管目标契约](../features/FEAT-012-paas-continuous-delivery.md#implemented-delivery-profile)准备私有目录 `$node`。签名包中的代理 `$delivery/mainline` 在控制台创建项目之前启动。此时只有平台侧连接配置 `environment.json` 和节点凭据，尚无 `pool.json`、`request.json` 和应用拉取授权。

```sh
"$delivery/mainline" serve "$node" 2>"$delivery/watcher-log" &
```

核对下列验收证据。订单回滚由浏览器确认，代理通过应用托管 API 执行。共享池场景要求 Linux/amd64、可用的 `/dev/kvm` 和匹配的内核及驱动。工作流在断网前准备 QEMU、BusyBox 和 cpio。脚本从已核验的安装包制作执行器模板，在 MR 验证和主干构建期间分别强制关闭正在执行任务的整台虚机，另行验证发布代理停止和重启。核对两次外租户证书拒绝、同一任务改由其他授权主机执行及各业务制品仅一次清单写入。

| 验收报告 | 核对内容 |
| --- | --- |
| `create-pipeline/report.json` | `execution.consoleRequests` 显示应用和部署由浏览器创建，登记执行器后完成流水线配置。代理生成 `pool.json` 和 `request.json`。`execution.consoleStage` 为 `paused` |
| `resume-executor/report.json` | `execution.consoleStage` 为 `ready` |
| `rollback-deployment/report.json` | `execution.consoleStage` 为 `rolled-back`，`execution.rollbackRequests` 为 2。核对同一回滚意图仅生成一条记录 |
| `pool-members/report.json` | `execution.consoleStage` 为 `joined`，浏览器完成运费、包装和税费三个仓库的授权和流水线创建 |
| `pool-stop/report.json`、`pool-resume/report.json`、`pool-reduce/report.json`、`pool-expand/report.json` | 核对 `execution.poolPolicy` 中的池身份、版本、节点、暂停标志、常驻数量、回收等待时间和并行度 |
| `workspace-machines.txt`、`builds-machines.txt` | 各有三台活跃虚机。按槽位、内核启动 ID 和实例 UUID 对照关机记录。MR 另有运行 ID，主干按派发摘要核对接管 |
| `pool-idle/report.json` | 三个槽位离线、一台就绪，只有一台带实例标识 |
| `pool-zero/report.json` | `execution.poolPolicy` 省略零值 `minNodes`。核对工作流随后报告四个槽位全部为 `COLD`，无运行中的虚机和遗留写盘 |
| `freight.json`、`packing.json`、`tax.json` | 分别核对运行标识、主干提交、制品目标和清单摘要 |

按 `phases.tsv` 定位失败阶段。`devops-hosted-retirement` 阶段通过应用托管接口停止运费、包装和税费的临时部署，确认已停止且容器已移除。若未通过，先检查部署状态、容量占用与未完成操作。重装后查看 `dynamic-reattach/report.json` 中的 `execution.ledgerStage`、`receipts`、`versions` 和 `ledgerVerified`。只保留验收证据，禁止上传节点私有目录、凭据及原始请求。

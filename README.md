# truebot — agent 沙盒

truebot 为 [dsh-superagent](https://github.com/nishuzumi/ds-superbox) 等客户端提供 gVisor 容器、出站授权、网关密钥注入和端口认领。用户在 DSH 的 dsh-truebot 插件中管理 VM，控制面提供 HTTP API。

使用 `docker compose up -d --build` 启动 Truebot 控制面、网关和端口认领服务。宿主机准备及 Superagent 全栈安装见 [安装部署指南](https://github.com/nishuzumi/ds-superbox/blob/HEAD/docs/DEPLOYMENT.md)，控制台功能与使用见 [功能与使用文档](https://github.com/nishuzumi/ds-superbox/blob/HEAD/docs/FEATURES.md)。

## 运行架构

| 组件 | 职责 |
|---|---|
| `sa-control:1` | TypeScript 控制面，默认监听 `127.0.0.1:3200`。通过 Docker socket 管理容器、镜像模版和命令执行，通过 `sa-netd` 同步网关。 |
| `sa-gateway:mihomo` | mihomo TUN 执行出站规则。`sa-dns` 按 box 授权解析域名，`sa-routes` 转发具名路由，`sa-inject` 为获准的 HTTPS 请求注入密钥，`sa-forward` 转发已认领的端口。 |
| `sa-api.service` | 宿主机上的 systemd 服务，监听 `172.31.0.1:3428`。box 经网关的 `control` 路由认领端口，网关确认来源身份。示例策略把转发端口 `3100–3199` 绑定到宿主机回环地址。 |
| `box-*` | 使用 runsc，连到 `sa-net`。默认无出站授权。DNS 和具名路由分别经 `172.30.0.1:53` 和 `172.30.0.1:3427` 提供。 |

## 策略与凭据

[policy.example.json](policy.example.json) 以 `sa-repo:0` 为基础镜像，宿主机挂载白名单为空，按实例配置路由、域名和授权组。基础镜像由部署环境提供。普通 box 的 `/home/ubuntu` 由 Docker 命名卷持久化。创建时设置 `ephemeral: true` 可跳过该卷。runsc 容器根文件系统的运行时写入会在停机后丢失。

未启用密钥注入的 TCP 域名规则通过网关中继连接。中继先过滤非公网 IPv4 地址，再用通过检查的地址建立连接。需要访问内网地址时，使用显式 IP 和端口授权。

控制面凭据通过 Bearer 头传入。主令牌具有管理权限。`POST /v1/keys` 可创建 `admin` 或 `boxes` scope 的 key，权限与 box 所有权由 `control/src/keyscope.ts` 检查。`boxes` key 用于 box 生命周期及受限授权。规则、密钥、命令执行、文件访问和模版写入使用管理权限。

管理端通过 `PUT /v1/secrets/:name` 写入密钥，再用 `/v1/rules` 将密钥引用绑定到路由或域名规则。box 进程无需持有上游密钥。HTTPS 注入审计可用 `tools/inject-audit.py`（默认读 `${TRUEBOT_DATA_DIR:-/var/lib/truebot}/state/gateway-egress/inject-audit.jsonl`，也支持 `--log` 覆盖）查询。

### Repo 环境变量与 LLM 网关

管理端通过 `POST /v1/boxes` 的 `repo` 字段或 `PUT /v1/boxes/:name/repo` 为 box 绑定 `owner/name`。`GET /v1/repo-envs` 查看环境变量，`PUT` 和 `DELETE /v1/repo-envs/:owner/:repo/:key` 修改条目。敏感值只返回遮蔽预览。运行中的 box 通过用户环境文件接收更新，后续 exec、job 和终端读取当前值，显式环境变量优先。已经启动的进程仍保有原先的环境。

`/v1/llm-gateway` 管理模型上游和 Repo Key。读取接口返回 `{ gatewayBaseUrl, upstreams, keys }`。同步的 `model-*` 上游可单独更新 `label`、`models`、`defaultModel` 和 `pathPrefix`。客户端向返回的 `/llm/<upstreamId>` 端点发送 Repo Key，可使用 `Authorization: Bearer`、`x-api-key` 或 `x-goog-api-key`。网关校验来源 box 的仓库、上游、有效期和模型授权。签发响应只显示一次完整 Key。Key 注册表只保存哈希和前缀。若管理员显式启用 Repo Env 自动注入，敏感 Repo Env 存储、对应的脱敏索引和 box 环境文件会保存该值。

网关先校验 `/llm/…` 的 Repo Key，再遮蔽敏感且长度至少为 6 的仓库环境变量，最后注入授权的上游密钥。遮蔽格式为 `[REDACTED:ENV_<KEY>]`，64 位十六进制 EVM 私钥同时匹配带及不带 `0x` 的大小写变体。受保护 box 的普通 HTTP/HTTPS 请求受 4 MiB 正文检查上限约束；单层 `Content-Encoding: gzip` 会在限额内解压并剥离编码头后检查，不支持的压缩编码、多层压缩或无法检查的正文会被拒绝（`415`）。

受保护 box 的 Git HTTPS 推送会检查命令行和解压后的 PACK 对象，包括可从当前 pack 重建的 delta。命中敏感值返回 `403`，安全的 pack 以原字节转发。不可检查的 pack 返回 `415`。单对象限制为 16 MiB，总解压和 delta 重建预算为 32 MiB。使用 `git push --no-thin` 发送自包含 pack，避免依赖远端基对象。

宿主机 Hub 可用 operator token 调用 `POST /v1/repo-envs/redact`。提交 `{ text, repo? }`，文本上限 256 KiB，省略 `repo` 时匹配全部仓库。返回 `{ text, redacted, keys }`，可用于发往 GitHub、Telegram 或其他 IM 之前的遮蔽。

## 镜像模版

1. 使用 `POST /v1/template-builders` 从 `sa-repo:0`、`sa-repo-docker:0` 或策略允许的 `sa-tpl-*` 镜像创建构建 box。
2. 按需授予包源规则组 `pkg-npm`、`pkg-python`、`pkg-rust`、`pkg-go`、`pkg-apt` 或 `pkg-docker`。这些组由控制面补齐，box 需要显式授权。`pkg-docker` 开放 Docker Hub 和 GHCR 的镜像拉取域名。
3. 用 `POST /v1/templates` 将构建成果固化成 `sa-tpl-*` 镜像。`PUT /v1/templates/:ref/allow` 可设置模版的默认授权。

## 沙盒内运行 Docker

`sa-repo-docker:0` 由 `dswork-mono` 的 `deploy/Dockerfile.sandbox-docker` 构建。镜像安装且列入 `policy.images` 后，控制面将其显示为内置模板。`dindRuntime` 默认使用 `runsc-dind`，该别名须在 Docker 中和 `runsc` 指向同一个 gVisor 二进制。按需授予 `pkg-docker` 才能访问指定的 Docker Hub 和 GHCR 域名。

`pkg-docker` 的默认规则同时包含 Docker Hub 的 Cloudflare 和 CloudFront 镜像下载域名。控制面启动时会升级与旧默认值完全一致的 `rules.json` 规则，自定义规则保持原样。

联网 Docker box 由控制面在 `SA-BOX-ANTISPOOF` 激活后启动。桥接过滤预先阻断未知端口，并将已识别端口限制到 Docker 分配的源 MAC 和 IPv4。参见 [控制面 Docker 支持](control/README.md#docker-inside-gvisor)。

## 构建与运行

- `netd/` 和 `inject/` 提供 Rust 组件。`gateway-image/` 在构建时下载并校验 Mihomo。`Dockerfile.control` 在 Buildx 构建机的架构上运行 Rust 编译器，跨架构时使用目标架构的 GCC，并校验六个 ELF 产物的目标架构。发布流程保留 QEMU，供目标架构的镜像运行层执行安装命令。
- GitHub Actions 在推送 `v*` tag 时自动向 GHCR 发布 `linux/amd64` 和 `linux/arm64` 的 `truebot-gateway`、`truebot-control` 镜像。控制面启动时可通过 `TRUEBOT_GATEWAY_IMAGE`、`TRUEBOT_BASE_IMAGE`、`TRUEBOT_DOCKER_IMAGE` 将宿主机已拉取的镜像分别标记为 `sa-gateway:mihomo`、`sa-repo:0`、`sa-repo-docker:0`。
- `sa-netd ensure` 根据 Docker 镜像 ID 及挂载的网关二进制内容判断是否需要重建网关。原地更新二进制或重建同名镜像后，下次同步会应用更新。
- 宿主机通过 `systemctl status sa-api` 查看端口认领服务，使用 `sudo systemctl restart sa-api` 重载该服务。
- 控制面 API 见 [control/README.md](control/README.md)。`cd control && npm ci && npm test && npm exec -- tsc --noEmit` 运行单测与类型检查。

通过策略的 `protectedBoxes` 字符串数组或逗号分隔的 `TRUEBOT_PROTECTED_BOXES` 设置禁止绑定仓库的沙盒。控制面启动时合并两处名单，默认名单为空。

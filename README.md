# truebot — agent 沙盒

**中文** | [English](README.en.md)

[![MIT License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Release](https://img.shields.io/github/v/tag/nishuzumi/truebot?label=release)](https://github.com/nishuzumi/truebot/releases)
[![GHCR truebot-control](https://img.shields.io/badge/GHCR-truebot--control-2496ED)](https://github.com/nishuzumi/truebot/pkgs/container/truebot-control)
[![GHCR truebot-gateway](https://img.shields.io/badge/GHCR-truebot--gateway-2496ED)](https://github.com/nishuzumi/truebot/pkgs/container/truebot-gateway)

- **`nishuzumi/truebot`（本仓）**提供底层 gVisor 沙盒控制面 `sa-control` 与零信任出口网关 `sa-gateway`，支持容器生命周期、按 box 授权、HTTPS 密钥注入和端口认领。
- **[`nishuzumi/ds-superbox`](https://github.com/nishuzumi/ds-superbox)** 提供上层 Superagent Hub 和 DSH 面板，包含 npm 包 `ds-superbox` 与 `truebot` 插件。全栈部署见 [安装部署指南](https://github.com/nishuzumi/ds-superbox/blob/main/docs/DEPLOYMENT.md)。

## 宿主机前置条件

- 使用 Linux x86_64 或 arm64、rootful Docker Engine 和 Docker Compose v2 或更新版本。确保 `/dev/net/tun` 可用。
- 安装 gVisor 并在 Docker 注册 `runsc`。参见 [install-gvisor.sh](https://github.com/nishuzumi/ds-superbox/blob/main/deploy/install-gvisor.sh)，用 `docker info --format '{{json .Runtimes}}'` 确认已注册。
- 为 box 网络、网关外侧桥和 Mihomo fake-IP 分别保留 `172.30.0.0/24`、`172.31.0.0/24` 和 `198.18.0.0/16`，避免与宿主机、Docker 或 VPN 路由冲突。
- 在 Docker 宿主机拉取 `ghcr.io/nishuzumi/ds-superbox-sandbox` 并标记为默认底座 `sa-repo:0`。

```sh
docker pull ghcr.io/nishuzumi/ds-superbox-sandbox:latest
docker tag ghcr.io/nishuzumi/ds-superbox-sandbox:latest sa-repo:0
```

## 不配 ds-superbox 单独试用 truebot

在仓库根目录执行。示例使用 `curl` 和 `jq`，向公共 HTTPS 回显服务发送固定演示值。

```sh
docker compose up -d --build --wait
token=$(docker compose exec -T sa-control sh -c 'cat "$TRUEBOT_DATA_DIR/token"')
api() {
  path=$1
  shift
  curl -fsS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    "$@" "http://127.0.0.1:3200/v1/$path"
}

api health | jq -e '.ok and .gateway.ready'
api boxes -X POST -d '{"name":"quickstart-demo","image":"sa-repo:0","network":"allowlist","ephemeral":true}'
api secrets/quickstart-demo -X PUT -d '{"value":"public-demo-value"}'
api rules/domains/quickstart-demo -X PUT -d \
  '{"hosts":["httpbingo.org"],"ports":[443],"inject":{"header":"X-Truebot-Demo","secret":"quickstart-demo"}}'
api boxes/quickstart-demo/allow -X PUT -d '{"allow":["quickstart-demo"]}'
api boxes/quickstart-demo/exec -X POST -d \
  '{"cmd":["curl","-fsS","--max-time","15","https://httpbingo.org/headers"]}' |
  jq -e '.exitCode == 0 and (.stdout | fromjson | .headers | with_entries(.key |= ascii_downcase) | .["x-truebot-demo"] == ["public-demo-value"])'
```

最后一行应输出 `true`，表示上游收到了网关注入的演示值。公共回显服务只用于验证演示值，生产规则应将密钥绑定到你信任的上游。

```sh
api boxes/quickstart-demo -X DELETE
api rules/domains/quickstart-demo -X DELETE
api secrets/quickstart-demo -X DELETE
unset token
```

Compose 端口认领服务排障使用 `docker compose ps sa-api` 和 `docker compose logs sa-api`。控制面启动问题可用 `docker compose logs sa-control` 查看。

### 宿主机 systemd 托管

自行在宿主机安装 `sa-api.service` 时，用 `systemctl status sa-api` 和 `journalctl -u sa-api` 排障，以 `sudo systemctl restart sa-api` 重启。仅启用一个监听 `172.31.0.1:3428` 的端口认领服务实例。

## 运行架构

| 组件 | 职责 |
|---|---|
| `sa-control:1` | TypeScript 控制面，默认监听 `127.0.0.1:3200`。通过 Docker socket 管理容器、镜像模版和命令执行，通过 `sa-netd` 同步网关。 |
| `sa-gateway:mihomo` | mihomo TUN 执行出站规则。`sa-dns` 按 box 授权解析域名，`sa-routes` 转发具名路由，`sa-inject` 为获准的 HTTPS 请求注入密钥，`sa-forward` 转发已认领的端口。 |
| `sa-api` | Compose 端口认领服务，监听 `172.31.0.1:3428`。box 经网关的 `control` 路由认领端口，网关确认来源身份。示例策略把转发端口 `3100–3199` 绑定到宿主机回环地址。 |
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

`sa-repo-docker:0` 使用 [ds-superbox 的 Docker 沙盒 Dockerfile](https://github.com/nishuzumi/ds-superbox/blob/main/deploy/Dockerfile.sandbox-docker) 构建。镜像安装且列入 `policy.images` 后，控制面将其显示为内置模板。`dindRuntime` 默认使用 `runsc-dind`，该别名须在 Docker 中和 `runsc` 指向同一个 gVisor 二进制。按需授予 `pkg-docker` 才能访问指定的 Docker Hub 和 GHCR 域名。

`pkg-docker` 的默认规则同时包含 Docker Hub 的 Cloudflare 和 CloudFront 镜像下载域名。控制面启动时会升级与旧默认值完全一致的 `rules.json` 规则，自定义规则保持原样。

联网 Docker box 由控制面在 `SA-BOX-ANTISPOOF` 激活后启动。桥接过滤预先阻断未知端口，并将已识别端口限制到 Docker 分配的源 MAC 和 IPv4。参见 [控制面 Docker 支持](control/README.md#docker-inside-gvisor)。

## 构建与运行

- `netd/` 和 `inject/` 提供 Rust 组件。`gateway-image/` 在构建时下载并校验 Mihomo。`Dockerfile.control` 在 Buildx 构建机的架构上运行 Rust 编译器，跨架构时使用目标架构的 GCC，并校验六个 ELF 产物的目标架构。发布流程保留 QEMU，供目标架构的镜像运行层执行安装命令。
- GitHub Actions 在推送 `v*` tag 时自动向 GHCR 发布 `linux/amd64` 和 `linux/arm64` 的 `truebot-gateway`、`truebot-control` 镜像。控制面启动时可通过 `TRUEBOT_GATEWAY_IMAGE`、`TRUEBOT_BASE_IMAGE`、`TRUEBOT_DOCKER_IMAGE` 将宿主机已拉取的镜像分别标记为 `sa-gateway:mihomo`、`sa-repo:0`、`sa-repo-docker:0`。
- `sa-netd ensure` 根据 Docker 镜像 ID 及挂载的网关二进制内容判断是否需要重建网关。原地更新二进制或重建同名镜像后，下次同步会应用更新。
- 控制面 API 见 [control/README.md](control/README.md)。开发检查和贡献流程见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全边界与漏洞披露见 [SECURITY.md](SECURITY.md)，版本记录见 [CHANGELOG.md](CHANGELOG.md)。

通过策略的 `protectedBoxes` 字符串数组或逗号分隔的 `TRUEBOT_PROTECTED_BOXES` 设置禁止绑定仓库的沙盒。控制面启动时合并两处名单，默认名单为空。

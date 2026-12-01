# truebot — sandbox infrastructure for agents

[中文](README.md) | **English**

[![MIT License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Release](https://img.shields.io/github/v/tag/nishuzumi/truebot?label=release)](https://github.com/nishuzumi/truebot/releases)
[![GHCR truebot-control](https://img.shields.io/badge/GHCR-truebot--control-2496ED)](https://github.com/nishuzumi/truebot/pkgs/container/truebot-control)
[![GHCR truebot-gateway](https://img.shields.io/badge/GHCR-truebot--gateway-2496ED)](https://github.com/nishuzumi/truebot/pkgs/container/truebot-gateway)

- **`nishuzumi/truebot` (this repository)** provides `sa-control`, the gVisor sandbox control plane, and `sa-gateway`, the zero-trust egress gateway. Use its HTTP API to manage boxes, grant egress, inject upstream credentials and claim ports.
- **[`nishuzumi/ds-superbox`](https://github.com/nishuzumi/ds-superbox)** provides Superagent Hub and the DSH panel, including the `ds-superbox` npm package and the `truebot` plugin. See its [deployment guide](https://github.com/nishuzumi/ds-superbox/blob/main/docs/DEPLOYMENT.md) for the full stack.

## Host requirements

- Linux on x86_64 or arm64, rootful Docker Engine, Docker Compose v2 or newer, and `/dev/net/tun`.
- gVisor registered with Docker as `runsc`. See [install-gvisor.sh](https://github.com/nishuzumi/ds-superbox/blob/main/deploy/install-gvisor.sh) and verify the registration with `docker info --format '{{json .Runtimes}}'`.
- Reserve `172.30.0.0/24` for boxes, `172.31.0.0/24` for the outer bridge and `198.18.0.0/16` for Mihomo fake IPs. Check for overlap with host, Docker and VPN routes.
- Pull the base sandbox image on the Docker host and tag it as `sa-repo:0`.

```sh
docker pull ghcr.io/nishuzumi/ds-superbox-sandbox:latest
docker tag ghcr.io/nishuzumi/ds-superbox-sandbox:latest sa-repo:0
```

## Standalone quickstart

Run from the repository root with `curl` and `jq` installed. The example sends a fixed demo value to a public HTTPS echo service.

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

The final check prints `true` when the upstream receives the header injected by the gateway. Use only the demo value with the public echo service. Bind real credentials to upstreams you trust.

```sh
api boxes/quickstart-demo -X DELETE
api rules/domains/quickstart-demo -X DELETE
api secrets/quickstart-demo -X DELETE
unset token
```

For Compose port-claim diagnostics, use `docker compose ps sa-api` and `docker compose logs sa-api`. Use `docker compose logs sa-control` to diagnose control plane startup.

### Host-managed systemd service

If you install `sa-api.service` directly on the host, use `systemctl status sa-api` and `journalctl -u sa-api` for diagnostics and `sudo systemctl restart sa-api` to restart it. Run only one port-claim service on `172.31.0.1:3428`.

## Architecture

| Component | Role |
|---|---|
| `sa-control` | Loopback HTTP API at `127.0.0.1:3200` for box lifecycle, templates, commands, files and gateway policy. |
| `sa-gateway` | Mihomo TUN and Rust services for per-box DNS and outbound policy, HTTPS credential injection and port forwarding. |
| `sa-api` | Port claims on `172.31.0.1:3428`, reached by boxes through the gateway's authenticated `control` route. |
| `box-*` | gVisor containers with explicit egress grants and optional persistent home volumes. |

Release tags publish public `ghcr.io/nishuzumi/truebot-control` and `ghcr.io/nishuzumi/truebot-gateway` images for `linux/amd64` and `linux/arm64`.

See the [control plane API](control/README.md), [example policy](policy.example.json), [security policy](SECURITY.md), [contribution guide](CONTRIBUTING.md) and [changelog](CHANGELOG.md).

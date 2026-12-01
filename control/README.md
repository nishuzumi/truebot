# sa-control — the provisioner's control plane

One container: TypeScript, no runtime dependencies, no build step (Node 23.6+ runs `.ts` by stripping the types).

```
        host                      container: sa-control (--network host, docker.sock)
  ┌────────────────┐              ┌──────────────────────────────────────────────┐
  │ docker daemon  │◀──── socket ─│ server.ts   API :3200, box lifecycle         │
  │ iptables (root)│◀── netns ────│   │ spawns                                   │
  │ sa-net, br-sa  │              │   ▼                                          │
  └────────────────┘              │ sa-netd     network, gateway container,      │
        ▲                         │             host rules, mihomo config        │
        │                         └──────────────────────────────────────────────┘
  sa-gateway (separate container): mihomo TUN, sa-dns, sa-routes, sa-inject, sa-forward
  sa-api (Compose service, 172.31.0.1:3428): port claims via the gateway's control route
```

## What lives where

| Piece | Language | Where it runs | Why there |
|---|---|---|---|
| `server.ts` | TypeScript | this container | Box lifecycle, rules, secrets, templates, exec and files |
| `sa-netd` | Rust | this container, as a child process | owns the network: one program decides |
| `sa-routes`, `sa-inject`, `sa-forward`, `sa-dns` | Rust | **inside the gateway** | the packet path; mounted into the gateway from `${TRUEBOT_DATA_DIR:-/var/lib/truebot}/bin` |
| `sa-api` | Rust | Compose service on the host network | port claims via the gateway's `control` route |

The control plane never computes a network rule — it writes what the boxes may use and asks `sa-netd` to make the
gateway agree, then reloads mihomo (by payload; mihomo refuses a config path outside its home) and closes the open
connections the new rules no longer allow.

Grant `web-docs` explicitly to a box or in a custom template's `allow` list to enable public IPv4 web access over TCP ports 80 and 443. The gateway resolves and checks wildcard destinations before dialing the validated address. The grant excludes loopback, private ranges, and the box subnet. Explicit destination and credential injection rules still apply independently.

For clients that use an explicit HTTP proxy, set `HTTP_PROXY` and `HTTPS_PROXY` to `http://<policy.network.gateway>:7890`. The proxy applies the same per-box grants as transparent traffic.

## Docker inside gVisor

Build `sa-repo-docker:0` with the [ds-superbox sandbox Dockerfile](https://github.com/nishuzumi/ds-superbox/blob/main/deploy/Dockerfile.sandbox-docker). Add it to `policy.images` if it is absent. `GET /v1/templates` lists the built-in Docker template when the image is installed and allowed. Derived templates preserve `provisioner.docker=1` and the Docker init entrypoint.

Register `runsc-dind` in `/etc/docker/daemon.json` using the same `runsc` binary path as the standard `runsc` registration and the gVisor options for nested Docker. Set `dindRuntime` to that alias through `PATCH /v1/policy` or, when generating a new policy, `TRUEBOT_DIND_RUNTIME`. With `runtime: "runsc"`, the default is `runsc-dind`. The init starts the inner daemon and then runs the box command as UID/GID `1000:1000`. Exec, jobs, terminal and repo environment sync explicitly use that identity. Grant `pkg-docker` to allow HTTPS access to the Docker Hub and GHCR endpoints.

Compose mounts Docker's namespace directory read-only. `sa-netd ensure` installs the `SA-BOX-ANTISPOOF` nftables bridge ingress chain atomically. Unknown ports stay blocked, and mapped ports can send only IPv4 and ARP with their Docker-assigned addresses. `antiSpoof` reports whether filtering is active and how many box ports are covered. Networked Docker boxes require this filter before starting. The control plane handles Docker box autostart so each start goes through the same checks.

## Files

- `src/server.ts` — the HTTP API (`/v1/*`), template/box lifecycle, WebSocket terminal upgrade, and policy synchronization
- `src/spec.ts` — request validation against policy, `ephemeral` volume handling, `autostart` restart policy, and Docker create config
- `src/policy.ts` — the policy: types, checks, and effective (static + runtime) rules
- `src/keyscope.ts` — `admin` vs `boxes` API key scope enforcement and box creator ownership checks
- `src/templates.ts` — gVisor-aware custom image templates (`sa-tpl-*`), template builders, default `allow` rules, and opt-in `pkg-*` package registry groups
- `src/docker.ts` — the Docker Engine API over unix socket (including gVisor upper-layer tar export and transient start retries)
- `src/gateway.ts` — `sa-netd ensure`, reloading the running gateway, `closeDisallowed()`, and parsing gateway logs
- `src/egress.ts` — recent route, injection audit, and TCP events for `GET /v1/egress`
- `src/boxexec.ts` — exec (`cwd`/`env`/`timeout`), background jobs, and files (`stat`/`list`/`range`/`If-Match`)
- `src/ws.ts` — RFC 6455 WebSocket server bridging interactive PTY sessions to Docker exec streams
- `src/events.ts` — Docker box lifecycle watcher for automatic network sync and preview cleanup
- `src/ports.ts` — releasing port claims when a box is deleted
- `src/util.ts` — errors, strict integers, and atomic JSON file store

## Recent VM egress

`GET /v1/egress` adds `summary` and `events` alongside `denies`, `usage`, and `boxes`. Filter the new fields by exact `box` name, `action=all|allow|deny`, `kind=all|route|inject|domain`, exact normalized `target`, half-open `[from, to)` timestamps, time-slice window params (`windowFrom`, `windowTo`, `slices`), or case-insensitive `q` across the target, host, rule, box, method, and reason. `limit` defaults to 200 and is capped at 500 events, newest first.

The summary counts all matching retained events, returns up to 200 target groups (each annotated with `rootDomain`) ordered by count then recency, and includes `buckets` when `slices` or `windowFrom`/`windowTo` is requested. HTTP target groups omit the query string. Event targets retain the query with sensitive values redacted. Route events show the route name and upstream path.

Gateway history retains up to 1,000 events and backfills from up to 2,000 log lines within the past 24 hours at startup. Injection events come from the last 256 KiB and up to 500 lines of the current audit file. Mihomo injection connections are represented by their HTTP audit records.

## Box ports, VNC and web previews

These routes require the operator token or an `admin` key.

| Route | Behavior |
|---|---|
| `GET /v1/boxes/:name/ports` | Returns `{ box, ports, vncAvailable }`. Entries contain `port`, `bind`, `loopbackOnly` and `kind`. Ports 5900–5909 are classified as VNC. |
| `GET /v1/boxes/:name/vnc?port=5900&viewOnly=1` | Upgrades to a binary VNC WebSocket. View-only is the default and filters RFB keyboard, pointer and clipboard messages on the server. Set `viewOnly=0` for interactive access. View-only supports RFB 3.3, 3.7 and 3.8 with None or VNC Authentication. |
| `GET /v1/previews` and `GET /v1/boxes/:name/previews` | List active previews with `maxPreviews` and `cloudflaredAvailable`. |
| `POST /v1/boxes/:name/previews` with `{ "port": 3000 }` | Starts or reuses a preview and returns `{ preview, openUrl }`. `openUrl` is a single-use link redeemable for 60 seconds. |
| `POST /v1/previews/:id/links` | Returns `{ url, expiresAt }`. Omit `ttlSeconds` or pass `null` for a link valid for the life of the preview (`expiresAt: null`). A numeric TTL is clamped to 60–604,800 seconds and returns a Unix timestamp in milliseconds. |
| `DELETE /v1/previews/:id` | Stops the tunnel and revokes its links and sessions. Returns `{ deleted: true, id }`. |

The control plane allows up to 10 concurrent previews by default. `PREVIEW_MAX` sets a cap between 1 and 50. Previews stay open until explicitly stopped, their box stops, or the control plane shuts down. Set `PREVIEW_IDLE_TIMEOUT_MS` to a positive value to opt into idle reclamation. Redeeming a link grants a browser session for the life of the preview.

Pass `confirm: true` when minting a link to serve a crawler-safe interstitial page that auto-submits a same-origin `POST` form in real browsers (guarded by a per-response CSP nonce and `document.prerendering`, with a manual fallback button) before creating a browser session. This requirement stays with the token even if the URL loses its `confirm=1` query parameter. The page sends `Referrer-Policy: no-referrer`.
Pass `reusable: true` to allow the same link to start multiple independent browser sessions.

The Compose control image installs `cloudflared` at `/usr/local/bin/cloudflared`. The new gateway image and `sa-forward` binary must both be in use for the internal relay on the gateway's outer IPv4 address, port 3429. The relay reads the existing `control-key` from `secrets.json`. Docker does not publish port 3429 on the host.

## Deployment

From the repository root, follow the [Compose setup](../README.md).

## Capabilities, and why each one

`--network host --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add DAC_OVERRIDE --cap-add CHOWN`, plus
`/var/run/docker.sock`.

- host network + `NET_ADMIN` — `sa-netd` writes the host's `SA-BOX` chain and its bare route to the box network
- `NET_RAW` — iptables needs it for some matches
- `DAC_OVERRIDE` — read the token and the state the provisioner's own user owns
- `CHOWN` — give the injection CA's key and the secrets back to the user the gateway's unprivileged parts run as

A container holding the Docker socket is root on the host already; the list says which capabilities are load-bearing,
not that there is a boundary.

## Verifying a change

```sh
npm test && npm run check   # node --test src/*.test.ts && tsc --noEmit
```

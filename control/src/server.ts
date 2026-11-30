// The provisioner's control plane.
//
// It runs in a container with the Docker socket mounted and the host's network namespace, so it can do exactly what the
// Node program did before it — create boxes, read the gateway's log, write policy — while the *network itself* stays in
// sa-netd's hands. Every change that matters ends in `sync()`: write what the boxes may use, ask sa-netd to make the
// gateway agree, reload it if the file it reads actually moved. A box that was just created has no rule yet, so it
// starts closed and opens when that sync lands.
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync, chownSync, chmodSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { cpus, freemem, loadavg, totalmem } from 'node:os'
import { join } from 'node:path'
import type { Duplex } from 'node:stream'
import {
  commitContainer, containerLogs, createContainer, execInFull, exportGvisorUpperTar, inspect, inspectExecExit, inspectImage,
  dockerRuntimeRegistered,
  listBoxContainers, putContainerArchive, removeContainer, removeImage, removeVolume, resizeExec,
  startContainerWithRetry as retryStartContainer, startExecPty, stopContainer, updateContainer,
  type ContainerInspect, type ImageInspect,
} from './docker.ts'
import { GATEWAY_CONTAINER, ensureNetwork, gatewayRunning, parseDeny, reloadGateway, type Deny, type EnsureResult } from './gateway.ts'
import { egressView, GatewayEgressHistory, parseGatewayLine, readInjectAudit, type ParsedGatewayEgress } from './egress.ts'
import { RULE_TYPES, checkPolicy, effectivePolicy, knownNames, readPolicy, type Policy, type RuntimeRules, type RuleType } from './policy.ts'
import {
  allocateIp, boxAllow, containerName, createConfig, homeVolumeName, normalizeGrants, normalizeOverride, parseAutostartBody,
  DOCKER_IMAGE, dockerRuntime, isDockerImage,
  readTrust, resolveAutostart, validate, validateRule, visibleBoxMounts, wantedRestartPolicy, withBuiltInDockerImage, withLocal,
  type AutostartMap, type Box, type BoxSpec, type Grant, type Override,
} from './spec.ts'
import {
  BUILDER_CLEANUP_SCRIPT, BUILDER_WIPE_TMP_SCRIPT, PKG_BUILD_GH_GROUP_NAME, PKG_BUILD_GROUP_NAME, TEMPLATE_IMAGE,
  buildCommitConfig, createBuilderConfig, ensurePackageRegistryRules, ensurePkgBuildRules, mergeTemplateImages, parseBuilderSpec,
  parseCommitTemplateBody, parseTemplateAllowBody, validateDeleteTemplateRef, type TemplateEntry,
} from './templates.ts'
import { HttpError, SpecError, int, readJson, writeJson } from './util.ts'
import { releaseClaims } from './ports.ts'
import { SCOPES, forbiddenGrants, ownRoots, ownerRefusal, refusal, type Caller, type Owners, type Scope } from './keyscope.ts'
import { watchBoxEvents } from './events.ts'
import { cleanupBox, execBox, jobOutput, killJob, listJobs, listFiles, parseExec, readRange, startJob, statFile, waitJob, writeFile } from './boxexec.ts'
import { attachTerminalBridge, clampDim, rejectUpgrade } from './ws.ts'
import { dialBoxPort, listBoxListeningPorts, type BoxPort } from './dial.ts'
import { PreviewManager } from './previews.ts'
import { attachVncBridge } from './vnc.ts'
import { REPO_ENV_SETUP, RepoEnvs, validateRepo } from './repo-envs.ts'
import { LlmGateway } from './llm-gateway.ts'

const policyFile = process.env.PROVISIONER_POLICY ?? join(process.cwd(), 'policy.json')
const base: Policy = readPolicy(policyFile)
// The gateway looks names up through these servers. Without a setting, the host's own upstream servers are used: the
// 127.0.0.53 stub cannot be reached from inside the gateway container.
base.gateway = { ...base.gateway, upstreamDns: base.gateway?.upstreamDns ?? hostDns() }
checkPolicy(base)

function hostDns(): string[] {
  for (const file of ['/run/systemd/resolve/resolv.conf', '/etc/resolv.conf']) {
    try {
      const found = [...readFileSync(file, 'utf8').matchAll(/^nameserver\s+(\d+\.\d+\.\d+\.\d+)\s*$/gm)].map(match => match[1]).filter(ip => !ip.startsWith('127.'))
      if (found.length) return found.slice(0, 3)
    } catch {
      /* try the next */
    }
  }
  return ['223.5.5.5', '1.1.1.1']
}

const token = (process.env.PROVISIONER_TOKEN ?? readFileSync(base.tokenFile, 'utf8')).trim()
if (token.length < 32) throw new Error('the provisioner token must be at least 32 characters')
mkdirSync(base.stateDir, { recursive: true, mode: 0o700 })

const rulesFile = join(base.stateDir, 'rules.json')
const allowFile = join(base.stateDir, 'allow.json')
const overrideFile = join(base.stateDir, 'override.json')
const secretsFile = join(base.stateDir, 'secrets.json')
const previews = new PreviewManager({ secretsFile })
const boxesFile = join(base.stateDir, 'boxes.json')
const repoEnvs = new RepoEnvs(base.stateDir)
const llmGateway = new LlmGateway(base.stateDir, repoEnvs, () => currentPolicy(), ownForGateway)
const protectedBoxes = new Set([
  ...(base.protectedBoxes ?? []).map(name => name.trim().toLowerCase()).filter(Boolean),
  ...(process.env.TRUEBOT_PROTECTED_BOXES ?? '').split(',').map(name => name.trim().toLowerCase()).filter(Boolean),
])
const protectedRepoBox = (name: string): boolean => protectedBoxes.has(name.toLowerCase())
/** The policy sa-netd reads: the configured one, the rules added at runtime, and every box's private rules. */
const effectiveFile = join(base.stateDir, 'policy.json')
const resolvFile = join(base.stateDir, 'resolv.conf')
const egressFile = join(base.stateDir, 'gateway-egress', 'egress.json')
const injectAuditFile = join(base.stateDir, 'gateway-egress', 'inject-audit.jsonl')
const portsFile = join(base.stateDir, 'box-ports.json')
/** Which API key created each box (keyscope.ts ownerRefusal). Only the control plane reads it. */
const ownersFile = join(base.stateDir, 'owners.json')
/** Runtime overrides for per-box autostart. Only the control plane reads and writes it. */
const autostartFile = join(base.stateDir, 'autostart.json')
/** Saved custom environment templates (`sa-tpl-<name>:<tag>`). Mode 0600, owned by sa-control. */
const templatesFile = join(base.stateDir, 'templates.json')
let staticImages = withBuiltInDockerImage(base)

const log = (message: string): void => console.log(`${new Date().toISOString()} ${message}`)
const startContainerWithRetry = (id: string, label: string): Promise<unknown> => retryStartContainer(id, label, log)

/**
 * Ensures every saved `sa-tpl-*` image in `templates.json` that still exists in local Docker is merged into `base.images`,
 * so Worker VMs and chained builders using `sa-tpl-*` pass `validate()` across `sa-control` restarts.
 */
async function syncTemplateImagesIntoPolicy(): Promise<void> {
  const saved = readJson<TemplateEntry[]>(templatesFile, [])
  const verified: string[] = []
  for (const entry of saved) {
    if (!entry || !TEMPLATE_IMAGE.test(entry.image)) continue
    const exists = await inspectImage(entry.image).then(() => true).catch(error => {
      if (/->\s*404\b/.test((error as Error)?.message ?? '')) return false
      return true
    })
    if (exists) verified.push(entry.image)
  }
  base.images = mergeTemplateImages(staticImages, verified)
}

interface SecretsFile {
  [name: string]: { value: string; updatedAt: string }
}
type AllowMap = Record<string, Grant[]>
type OverrideMap = Record<string, Override>

/** The configured policy plus the rules added through the API; read on every use, so a new rule applies without a restart. */
const currentPolicy = (): Policy => effectivePolicy(base, readJson<RuntimeRules>(rulesFile, {}))

const secrets = (): SecretsFile => readJson<SecretsFile>(secretsFile, {})

/**
 * The uid:gid the gateway's unprivileged components run as, from the policy's `user`.
 *
 * This process is root, because iptables in the host's network namespace is a root operation. sa-inject and the route
 * server run as `policy.user` inside the gateway container, so the files they read — the injection CA's key and the
 * secrets — are given to that user, exactly as they were when the provisioner ran as it.
 */
function gatewayOwner(): { uid: number; gid: number } | undefined {
  if (process.getuid?.() !== 0) return undefined
  const match = /^(\d+):(\d+)$/.exec(base.user ?? '')
  return match ? { uid: Number(match[1]), gid: Number(match[2]) } : undefined
}

function ownForGateway(paths: string[]): void {
  const owner = gatewayOwner()
  if (!owner) return
  const { uid, gid } = owner
  for (const path of paths) {
    try {
      chownSync(path, uid, gid)
    } catch {
      /* not created yet: the next sync finds it */
    }
  }
}

const caFiles = (): string[] => ['ca.key', 'bundle.pem', 'ca.pub.crt', 'ca.crt'].map(file => join(base.stateDir, 'inject-ca', file))

// ---------------------------------------------------------------- boxes

async function inspectBoxes(): Promise<{ raw: ContainerInspect; box: Box }[]> {
  const entries = await listBoxContainers()
  const inspected = await Promise.all(entries.map(entry => inspect(entry.Id)))
  const autostartOverrides = readJson<AutostartMap>(autostartFile, {})
  return inspected.map(raw => ({ raw, box: info(raw, autostartOverrides) }))
}

async function list(): Promise<Box[]> {
  return (await inspectBoxes()).map(item => item.box)
}

/** One box in the API response shape. Rights are stored separately from the container. */
function info(raw: ContainerInspect, autostartOverrides: AutostartMap = readJson<AutostartMap>(autostartFile, {})): Box {
  const name = raw.Config.Labels['provisioner.name']
  const allow = readJson<AllowMap>(allowFile, {})[name]
  const grants: Grant[] = allow ?? (raw.Config.Labels['provisioner.allow'] ?? '').split(',').filter(Boolean).map(grant => ({ name: grant }))
  const override = readJson<OverrideMap>(overrideFile, {})[name] ?? { local: { domains: [], destinations: [] }, deny: [] }
  const ip = raw.Config.Labels['provisioner.ip'] || null
  const isBuilder = raw.Config.Labels['provisioner.builder'] === '1'
  const ports = Object.entries(raw.HostConfig.PortBindings ?? {}).flatMap(([container, bindings]) =>
    bindings.map(binding => ({ host: Number(binding.HostPort), container: Number(container.split('/')[0]) })),
  )
  const box = { name, grants, local: override.local, deny: override.deny }
  return {
    name,
    repo: repoEnvs.repo(name),
    image: raw.Config.Image,
    ...(!isBuilder && raw.Config.Labels['provisioner.docker'] === '1' ? { docker: true } : {}),
    state: raw.State.Status,
    exitCode: raw.State.ExitCode,
    startedAt: raw.State.StartedAt,
    autostart: resolveAutostart(name, raw.Config.Labels, autostartOverrides),
    network: raw.HostConfig.NetworkMode === 'none' ? 'none' : 'allowlist',
    ip,
    grants,
    local: override.local,
    deny: override.deny,
    resources: { memoryMB: Math.round(raw.HostConfig.Memory / 1048576), cpus: raw.HostConfig.NanoCpus / 1e9, pids: raw.HostConfig.PidsLimit ?? 0 },
    mounts: visibleBoxMounts(raw.Mounts),
    allow: boxAllow(currentPolicy(), box),
    ports,
    ...(isBuilder ? { builder: true, baseImage: raw.Config.Labels['provisioner.base_image'] || raw.Config.Image } : {}),
    ...(raw.Config.Labels?.['provisioner.ephemeral'] === '1' ? { ephemeral: true, createdAt: (raw as ContainerInspect & { Created?: string }).Created } : {}),
  }
}

async function get(name: string): Promise<Box> {
  const found = (await list()).find(box => box.name === name)
  if (!found) throw new HttpError(404, `no box named ${name}`)
  return found
}

async function requireDindRuntime(runtime: string): Promise<void> {
  if (!/^runsc[\w.-]*$/.test(runtime) || !await dockerRuntimeRegistered(runtime)) {
    throw new SpecError(`Docker boxes require ${runtime || 'runsc-dind'} registered in /etc/docker/daemon.json with the same gVisor binary as runsc`)
  }
}

async function requireDindNetwork(ip?: string): Promise<void> {
  await sync()
  const protection = gatewayState.antiSpoof
  if (!gatewayState.ready || !protection?.active || (ip && !protection.protectedIps.includes(ip))) {
    throw new HttpError(503, 'Docker box network requires active bridge anti-spoofing and a read-only /var/run/docker/netns mount')
  }
}

async function startDind(id: string, name: string, ip?: string | null): Promise<void> {
  if (ip) await requireDindNetwork()
  await startContainerWithRetry(id, name)
  if (!ip) return
  try {
    await requireDindNetwork(ip)
  } catch (error) {
    await stopContainer(id, 0)
    throw error
  }
}

let creating = Promise.resolve()
function serializeCreate<T>(createBox: () => Promise<T>): Promise<T> {
  const result = creating.then(createBox)
  creating = result.then(() => undefined, () => undefined)
  return result
}

async function create(body: unknown, caller: Caller = { kind: 'token' }): Promise<Box> {
  const boxes = await list()
  const scoped = caller.kind === 'key' && caller.scope === 'boxes'
  if (scoped) refuseGrants((body as { allow?: unknown } | null)?.allow)
  // A boxes key mounts only from its own roots: rwRoots hold files a box manager must not read (other boxes' tokens).
  // Writable mounts only below <keyRwRoot>/<this box's name>: never another box's home or runtime.
  const own = scoped ? ownRoots(base.keyRwRoots ?? [], (body as { name?: unknown } | null)?.name, path => { try { return realpathSync(path) } catch { return null } }) : []
  const rootsPolicy = scoped ? { ...currentPolicy(), rwRoots: own, roRoots: base.keyRoRoots ?? [] } : currentPolicy()
  const spec: BoxSpec = validate(body, rootsPolicy, new Set(boxes.flatMap(box => box.ports.map(port => port.host))))
  if (spec.repo && (scoped || protectedRepoBox(spec.name))) throw new HttpError(403, 'repo binding is not allowed for this box')
  if (boxes.some(box => box.name === spec.name)) throw new HttpError(409, `box ${spec.name} already exists`)
  const ip = spec.network === 'allowlist' ? allocateIp(currentPolicy(), new Set(boxes.map(box => box.ip).filter((value): value is string => Boolean(value)))) : undefined
  const policy = currentPolicy()
  const image = await inspectImage(spec.image).catch(error => {
    if (/->\s*404\b/.test((error as Error).message)) throw new SpecError(`image is not installed: ${spec.image}`)
    throw error
  })
  spec.docker = isDockerImage(spec.image, image.Config?.Labels)
  if (spec.docker) await requireDindRuntime(dockerRuntime(policy))
  // Until the next sync the gateway has no rule for the new address, so the box can reach nothing: it starts closed.
  // Docker's own resolver (127.0.0.11) does not work under gVisor, so an allowlist box gets a resolv.conf naming the
  // gateway, whose resolver answers only the names some rule lists.
  if (ip) writeFileSync(resolvFile, `nameserver ${currentPolicy().network.gateway}\n`, { mode: 0o644 })
  let id: string | undefined
  try {
    const config = createConfig(spec, policy, ip, ip ? resolvFile : undefined, readTrust(base.stateDir)) as { HostConfig?: Record<string, unknown> }
    // docker-init as PID 1 reaps orphans. Without it a killed job's grandchildren stay as zombies under the image's own
    // PID 1 (often `sleep infinity`, which never waits) and use up the box's pids limit.
    config.HostConfig = { ...config.HostConfig, Init: true }
    id = await createContainer(containerName(spec.name), config)
    if (spec.repo) repoEnvs.bind(spec.name, spec.repo)
    // Recorded as soon as the container exists, so a box whose start fails can still be deleted by the key that made it.
    if (caller.kind === 'key') writeJson(ownersFile, { ...readJson<Owners>(ownersFile, {}), [spec.name]: caller.name }, 0o600)
    const prevAuto = readJson<AutostartMap>(autostartFile, {})
    if (spec.name in prevAuto) {
      const { [spec.name]: _stale, ...restAuto } = prevAuto
      writeJson(autostartFile, restAuto, 0o600)
    }
    if (spec.docker) await startDind(id, spec.name, ip)
    else await startContainerWithRetry(id, spec.name)
  } catch (error) {
    if (id) await remove(spec.name, id).catch(cleanup => log(`cleanup of ${spec.name} failed: ${(cleanup as Error).message}`))
    throw error
  }
  if (!spec.docker || !ip) await sync().catch(error => log(`sync failed: ${(error as Error).message}`))
  if (spec.repo) await syncRepoEnv(spec.name)
  log(`created ${spec.name} (${spec.image}, ${spec.network}${ip ? ` ${ip}` : ''}, allow ${spec.allow.join(',') || '-'})`)
  return get(spec.name)
}

/** Kill a running box's jobs (whole process groups) and drop their records; never fails the caller. */
const reapJobs = (name: string, mode: 'kill' | 'forget'): Promise<void> =>
  cleanupBox(containerName(name), mode).catch(error => log(`jobs cleanup of ${name} (${mode}): ${(error as Error).message}`))

async function stop(name: string): Promise<Box> {
  const box = await get(name)
  if (box.state === 'running') await reapJobs(name, 'kill')
  await stopContainer(containerName(name), 30)
  await previews.stopForBox(name)
  log(`stopped ${name}`)
  return get(name)
}

async function start(name: string): Promise<Box> {
  await get(name)
  const raw = await inspect(containerName(name))
  let synced = false
  if (raw.Config.Labels['provisioner.docker'] === '1' && raw.Config.Labels['provisioner.builder'] !== '1') {
    await requireDindRuntime(raw.HostConfig.Runtime ?? '')
    const ip = raw.Config.Labels['provisioner.ip']
    if (raw.HostConfig.NetworkMode !== 'none' && !ip) throw new HttpError(503, 'Docker box is missing its assigned bridge IP')
    await startDind(raw.Id, name, ip)
    synced = Boolean(ip)
  } else {
    await startContainerWithRetry(raw.Id, name)
  }
  // A started box has a new veth on the box bridge: the sync isolates that port from the other boxes. Without it the box
  // can reach every other box until something else syncs.
  if (!synced) await sync().catch(error => log(`sync failed: ${(error as Error).message}`))
  if (repoEnvs.managed(name)) await syncRepoEnv(name)
  // Records a previous run left (a box stopped outside this API) describe processes that are gone.
  await reapJobs(name, 'forget')
  log(`started ${name}`)
  return get(name)
}

async function remove(name: string, createdId?: string): Promise<{ deleted: string }> {
  if (!createdId && (await get(name)).state === 'running') await reapJobs(name, 'kill')
  const id = createdId ?? containerName(name)
  await stopContainer(id, createdId ? 0 : 30).catch(() => undefined)
  await removeContainer(id)
  if (repoEnvs.managed(name)) repoEnvs.forget(name)
  await previews.stopForBox(name)
  await removeVolume(homeVolumeName(name)).catch(() => undefined)
  const { [name]: _gone, ...keep } = readJson<AllowMap>(allowFile, {})
  writeJson(allowFile, keep, 0o600)
  const { [name]: _old, ...keepOverride } = readJson<OverrideMap>(overrideFile, {})
  const { [name]: _owner, ...keepOwners } = readJson<Owners>(ownersFile, {})
  const { [name]: _auto, ...keepAutostart } = readJson<AutostartMap>(autostartFile, {})
  writeJson(ownersFile, keepOwners, 0o600)
  writeJson(overrideFile, keepOverride, 0o600)
  writeJson(autostartFile, keepAutostart, 0o600)
  // A deleted box can no longer give its host ports back through sa-api, so they are released here; the sync below then
  // drops their forwards. A failure is logged, not thrown: the box is already gone and the rest of the cleanup must run.
  try {
    const released = releaseClaims(portsFile, name)
    if (released.length) {
      ownForGateway([portsFile])
      log(`released ${released.length} port claim(s) of ${name}: ${released.map(claim => `${claim.container}->${claim.host}`).join(', ')}`)
    }
  } catch (error) {
    log(`port claims of ${name} not released: ${(error as Error).message}`)
  }
  await sync().catch(error => log(`sync failed: ${(error as Error).message}`))
  log(`deleted ${name}`)
  return { deleted: name }
}

const pendingRepoEnv = new Map<string, Promise<void>>()

function syncRepoEnv(name: string): Promise<void> {
  const next = (pendingRepoEnv.get(name) ?? Promise.resolve()).catch(() => undefined).then(async () => {
    if (protectedRepoBox(name)) throw new HttpError(403, 'protected box')
    const container = containerName(name)
    const raw = await inspect(container)
    const repo = repoEnvs.repo(name)
    if (repo && raw.Config.Labels['provisioner.ip']) await requireRepoGateway(repo)
    const result = await execInFull(container, ['/bin/sh', '-c', REPO_ENV_SETUP], repoEnvs.shell(repo, raw.Config.Env ?? []))
    if (result.exitCode !== 0) throw new HttpError(503, 'failed to synchronize repo environment')
  }).finally(() => {
    if (pendingRepoEnv.get(name) === next) pendingRepoEnv.delete(name)
  })
  pendingRepoEnv.set(name, next)
  return next
}

async function requireRepoGateway(repo: string): Promise<void> {
  if (!repoEnvs.entries(repo).some(entry => entry.sensitive && entry.value.length >= 6)) return
  await applying
  if (!gatewayState.ready) throw new HttpError(503, 'repo egress policy has not been applied')
}

async function syncRepoBoxes(repo: string) {
  const target = repo.toLowerCase()
  const boxes = (await list()).filter(box => box.repo?.toLowerCase() === target && box.state === 'running' && !protectedRepoBox(box.name))
  const results = await Promise.allSettled(boxes.map(box => syncRepoEnv(box.name)))
  return {
    syncedBoxes: boxes.filter((_, index) => results[index].status === 'fulfilled').map(box => box.name),
    failedBoxes: boxes.filter((_, index) => results[index].status === 'rejected').map(box => box.name),
  }
}

async function boxRepoEnv(name: string, explicit: readonly string[] = []): Promise<string[]> {
  if (protectedRepoBox(name)) return []
  const repo = repoEnvs.repo(name)
  if (!repo) return []
  const raw = await inspect(containerName(name))
  if (raw.Config.Labels['provisioner.ip']) await requireRepoGateway(repo)
  return repoEnvs.env(repoEnvs.repo(name), [...(raw.Config.Env ?? []), ...explicit])
}

/** A `boxes` key gives only SCOPED_GRANTS; anything else is refused before it is looked at. */
function refuseGrants(list: unknown): void {
  const bad = forbiddenGrants(list)
  if (bad.length) throw new HttpError(403, `this key may grant only models, control and github-push, not: ${bad.join(', ')}`)
}

async function setAllow(name: string, body: { allow?: unknown } | undefined, caller: Caller = { kind: 'token' }): Promise<Box> {
  if (caller.kind === 'key' && caller.scope === 'boxes') refuseGrants(body?.allow)
  const box = await get(name)
  if (box.network === 'none') throw new SpecError('a box with network "none" cannot allow anything; recreate it with network "allowlist"')
  const grants = normalizeGrants(body?.allow, currentPolicy())
  writeJson(allowFile, { ...readJson<AllowMap>(allowFile, {}), [name]: grants }, 0o600)
  await sync()
  log(`allow of ${name} set to ${grants.map(grant => grant.name + (grant.expiresAt ? ' until ' + grant.expiresAt : '')).join(', ') || '-'}`)
  return get(name)
}

async function setOverride(name: string, body: unknown): Promise<Box> {
  const box = await get(name)
  if (box.network === 'none') throw new SpecError('a box with network "none" cannot have rules; recreate it with network "allowlist"')
  const next = normalizeOverride(body, currentPolicy())
  writeJson(overrideFile, { ...readJson<OverrideMap>(overrideFile, {}), [name]: next }, 0o600)
  await sync()
  log(`override of ${name}: ${next.local.domains.length} domain, ${next.local.destinations.length} destination, deny ${next.deny.join(',') || '-'}`)
  return get(name)
}

async function setAutostart(name: string, body: unknown): Promise<Box> {
  const autostart = parseAutostartBody(body)
  const box = await get(name)
  writeJson(autostartFile, { ...readJson<AutostartMap>(autostartFile, {}), [name]: autostart }, 0o600)
  await updateContainer(containerName(name), { RestartPolicy: { Name: wantedRestartPolicy(autostart && !box.docker) } }).catch(error =>
    log(`update RestartPolicy of ${name}: ${(error as Error).message}`),
  )
  log(`autostart of ${name} set to ${autostart}`)
  return get(name)
}

// ---------------------------------------------------------------- templates & builders

async function listTemplates(): Promise<{ templates: TemplateEntry[] }> {
  const policy = currentPolicy()
  const known = knownNames(policy)
  const templates: TemplateEntry[] = []
  if (policy.images.includes('sa-repo:0')) {
    const repoInspect = await inspectImage('sa-repo:0').catch(() => null)
    templates.push({
      image: 'sa-repo:0',
      name: 'sa-repo',
      tag: '0',
      baseImage: 'ubuntu:24.04',
      description: '官方标准底座：Ubuntu 24.04 + Node 24 + Git',
      ...(typeof repoInspect?.Size === 'number' ? { sizeBytes: repoInspect.Size } : {}),
      createdAt: '',
      builtin: true,
      allow: [],
    })
  }
  if (policy.images.includes(DOCKER_IMAGE)) {
    const dockerImage = await inspectImage(DOCKER_IMAGE).catch(error => {
      if (/->\s*404\b/.test((error as Error).message)) return null
      throw error
    })
    if (dockerImage) templates.push({
      image: DOCKER_IMAGE, name: 'sa-repo-docker', tag: '0', baseImage: 'sa-repo:0',
      description: '官方 Docker 沙盒底座：内置 Docker 28 / Compose / Buildx',
      sizeBytes: dockerImage.Size, createdAt: dockerImage.Created ?? '', builtin: true, docker: true, allow: [],
    })
  }
  const saved = [...readJson<TemplateEntry[]>(templatesFile, [])].sort((a, b) =>
    String(b.createdAt).localeCompare(String(a.createdAt)),
  )
  for (const item of saved) {
    if (!item || !TEMPLATE_IMAGE.test(item.image)) continue
    let imgInfo: ImageInspect | null = null
    let missing = false
    try {
      imgInfo = await inspectImage(item.image)
    } catch (error) {
      if (/->\s*404\b/.test((error as Error)?.message ?? '')) missing = true
    }
    if (missing) continue
    templates.push({
      image: item.image,
      name: item.name,
      tag: item.tag,
      baseImage: item.baseImage,
      description: item.description ?? '',
      ...(isDockerImage(item.image, imgInfo?.Config?.Labels) ? { docker: true } : {}),
      ...(typeof item.dockerfile === 'string' && item.dockerfile.trim().length > 0 ? { dockerfile: item.dockerfile } : {}),
      ...(typeof imgInfo?.Size === 'number'
        ? { sizeBytes: imgInfo.Size }
        : typeof item.sizeBytes === 'number'
          ? { sizeBytes: item.sizeBytes }
          : {}),
      createdAt: item.createdAt,
      builtin: false,
      allow: Array.isArray(item.allow) ? item.allow.filter(rule => typeof rule === 'string' && known.has(rule)) : [],
    })
  }
  return { templates }
}

async function createTemplateBuilder(body: unknown, caller: Caller = { kind: 'token' }): Promise<Box> {
  await syncTemplateImagesIntoPolicy()
  const boxes = await list()
  const spec = parseBuilderSpec(body, currentPolicy())
  if (boxes.some(box => box.name === spec.name)) throw new HttpError(409, `box ${spec.name} already exists`)

  const currentRules = readJson<RuntimeRules>(rulesFile, {})
  const { changed, nextRules } = ensurePkgBuildRules(base, currentRules)
  if (changed) {
    checkPolicy(effectivePolicy(base, nextRules))
    writeJson(rulesFile, nextRules, 0o600)
    log('auto-provisioned pkg-build rule group for template builders')
  }

  const allowGroup = spec.githubAuth ? PKG_BUILD_GH_GROUP_NAME : PKG_BUILD_GROUP_NAME
  const ip = allocateIp(currentPolicy(), new Set(boxes.map(box => box.ip).filter((value): value is string => Boolean(value))))
  writeFileSync(resolvFile, `nameserver ${currentPolicy().network.gateway}\n`, { mode: 0o644 })
  let id: string | undefined
  try {
    const config = createBuilderConfig(spec, currentPolicy(), ip, resolvFile, readTrust(base.stateDir))
    id = await createContainer(containerName(spec.name), config)
    writeJson(allowFile, { ...readJson<AllowMap>(allowFile, {}), [spec.name]: [{ name: allowGroup }] }, 0o600)
    if (caller.kind === 'key') writeJson(ownersFile, { ...readJson<Owners>(ownersFile, {}), [spec.name]: caller.name }, 0o600)
    const prevAuto = readJson<AutostartMap>(autostartFile, {})
    if (spec.name in prevAuto) {
      const { [spec.name]: _stale, ...restAuto } = prevAuto
      writeJson(autostartFile, restAuto, 0o600)
    }
    await startContainerWithRetry(id, spec.name)
  } catch (error) {
    if (id) await remove(spec.name, id).catch(cleanup => log(`cleanup of ${spec.name} failed: ${(cleanup as Error).message}`))
    throw error
  }
  await sync().catch(error => log(`sync failed: ${(error as Error).message}`))
  log(`created template builder ${spec.name} (base ${spec.baseImage}, ip ${ip}, allow ${allowGroup})`)
  return get(spec.name)
}

async function commitTemplate(body: unknown): Promise<{ template: TemplateEntry }> {
  const input = parseCommitTemplateBody(body, currentPolicy())
  const found = (await inspectBoxes()).find(item => item.box.name === input.box)
  if (!found) throw new HttpError(404, `no box named ${input.box}`)
  if (found.raw.Config.Labels['provisioner.builder'] !== '1') {
    throw new SpecError(`box ${input.box} is not a template builder container`)
  }
  const container = containerName(input.box)
  const baseImage = found.raw.Config.Labels['provisioner.base_image'] || found.raw.Config.Image || 'sa-repo:0'
  const baseInspect = await inspectImage(baseImage)
  const layerTar = join(base.stateDir, `tpl-layer-${input.box}-${process.pid}-${Date.now()}.tar`)

  try {
    let exportedUpper = false
    if (found.raw.State.Running) {
      await reapJobs(input.box, 'kill')
      if (input.cleanup) {
        await execInFull(container, ['/bin/sh', '-c', BUILDER_CLEANUP_SCRIPT]).catch(error =>
          log(`builder cleanup on ${input.box}: ${(error as Error).message}`),
        )
      }
      // Unconditionally wipe /tmp/* (including /tmp/repo source snapshots and dotfiles) even when cleanup=false so zero
      // bytes of business repo code can enter a committed template image, while preserving /tmp itself (1777 root:root).
      await execInFull(container, ['/bin/sh', '-c', BUILDER_WIPE_TMP_SCRIPT]).catch(error =>
        log(`builder /tmp wipe on ${input.box}: ${(error as Error).message}`),
      )
      // gVisor (--overlay2=root:self) keeps rootfs writes in an ephemeral .gvisor.filestore that vanishes on stop.
      // Export upper-layer changes (also strictly excluding /tmp and /tmp/*) to a temporary tar before stopping.
      const exported = await exportGvisorUpperTar(container, layerTar)
      if (exported.exitCode !== 0) {
        throw new Error(`failed to export builder upper layer (${exported.exitCode}): ${exported.stderr.trim()}`)
      }
      exportedUpper = true
    }
    await stopContainer(container, 5).catch(() => undefined)
    if (exportedUpper && existsSync(layerTar)) {
      await putContainerArchive(container, layerTar, '/')
    }

    const commitConfig = buildCommitConfig(baseImage, baseInspect.Config ?? {})
    await commitContainer(container, input.repo, input.tag, commitConfig)
  } finally {
    rmSync(layerTar, { force: true })
  }
  const committedInspect = await inspectImage(input.image)

  const entry: TemplateEntry = {
    image: input.image,
    name: input.name,
    tag: input.tag,
    baseImage,
    description: input.description,
    ...(input.dockerfile !== undefined ? { dockerfile: input.dockerfile } : {}),
    ...(typeof committedInspect.Size === 'number' ? { sizeBytes: committedInspect.Size } : {}),
    ...(isDockerImage(input.image, committedInspect.Config?.Labels) ? { docker: true } : {}),
    createdAt: new Date().toISOString(),
    builtin: false,
    ...(input.allow?.length ? { allow: input.allow } : {}),
  }

  const existing = readJson<TemplateEntry[]>(templatesFile, []).filter(item => item?.image !== entry.image)
  writeJson(templatesFile, [entry, ...existing], 0o600)
  if (!base.images.includes(entry.image)) {
    base.images = [...base.images, entry.image]
  }
  log(`committed template ${entry.image} from ${input.box} (base ${baseImage}, size ${entry.sizeBytes ?? 0})`)

  if (input.destroyBox) {
    await remove(input.box)
  }
  return { template: { ...entry, allow: input.allow ?? [] } }
}

function setTemplateAllow(rawRef: string, body: unknown): { template: TemplateEntry } {
  const ref = validateDeleteTemplateRef(rawRef)
  const allow = parseTemplateAllowBody(body, currentPolicy())
  const saved = readJson<TemplateEntry[]>(templatesFile, [])
  const index = saved.findIndex(item => item?.image === ref)
  const entry = saved[index]
  if (!entry) throw new HttpError(404, `no template named ${ref}`)
  const template = { ...entry, allow }
  saved[index] = template
  writeJson(templatesFile, saved, 0o600)
  return { template }
}

async function deleteTemplate(rawRef: string): Promise<{ deleted: string }> {
  const ref = validateDeleteTemplateRef(rawRef)
  const boxes = await inspectBoxes()
  const usingBoxes = boxes.filter(item => item.raw.Config.Image === ref).map(item => item.box.name)
  if (usingBoxes.length) {
    throw new HttpError(409, `template ${ref} is still used by container(s): ${usingBoxes.join(', ')}; delete them first`)
  }
  try {
    await removeImage(ref)
  } catch (error) {
    const msg = (error as Error)?.message ?? String(error)
    if (/->\s*409\b/.test(msg)) {
      throw new HttpError(409, `template ${ref} is still in use by an existing container; delete it first`)
    }
    if (!/->\s*404\b/.test(msg)) throw error
  }
  const kept = readJson<TemplateEntry[]>(templatesFile, []).filter(item => item?.image !== ref)
  writeJson(templatesFile, kept, 0o600)
  base.images = base.images.filter(img => img !== ref)
  log(`deleted template ${ref}`)
  return { deleted: ref }
}

// ---------------------------------------------------------------- ports

async function findListeningPort(box: Box, port: number, kind: BoxPort['kind']): Promise<BoxPort> {
  if (box.state !== 'running') throw new HttpError(409, `box ${box.name} is ${box.state}, not running`)
  const ports = await listBoxListeningPorts(containerName(box.name))
  const found = ports.find(candidate => candidate.port === port && candidate.kind === kind)
  if (!found) throw new HttpError(404, `no ${kind} service listening on port ${port}`)
  return found
}

/** box name -> { box port -> host port }.  Mirrors the Rust `PortMap` type. */
type PortMap = Record<string, Record<string, number>>

/**
 * Returns all port claims, enriched with the box's IP.
 * Reads box-ports.json directly; no dependency on sa-api being up.
 */
async function listPorts(): Promise<unknown> {
  const rawMap = readJson<PortMap>(portsFile, {})
  const boxes = await list().catch(() => [])
  const byName = new Map(boxes.map(box => [box.name, box.ip]))

  const claims = Object.entries(rawMap).map(([boxName, portMap]) => ({
    box: boxName,
    ip: byName.get(boxName) ?? null,
    ports: Object.entries(portMap).map(([containerPort, hostPort]) => ({
      container: Number(containerPort),
      host: hostPort,
    })),
  }))
  return { claims }
}

// ---------------------------------------------------------------- policy editing

/** Fields the operator may change through PATCH /v1/policy. Everything else (network, listen, stateDir, user, …) is
 *  locked at startup and cannot be changed without a restart. */
interface PolicyPatch {
  images?: unknown
  dindRuntime?: unknown
  rwRoots?: unknown
  roRoots?: unknown
  hostPorts?: unknown
  limits?: unknown
  upstreamDns?: unknown
}

const PATCHABLE = ['images', 'dindRuntime', 'rwRoots', 'roRoots', 'keyRwRoots', 'keyRoRoots', 'hostPorts', 'limits', 'upstreamDns']
/** Where a field PATCH refuses is changed instead, so the answer says what to do rather than only what not to. */
const ELSEWHERE: Record<string, string> = {
  routes: 'routes are added with PUT /v1/rules/routes/<name> (路由用 PUT /v1/rules/routes/<名>), their key with PUT /v1/secrets/<name>',
  destinations: 'destinations are added with PUT /v1/rules/destinations/<name>',
  domains: 'domain rules are added with PUT /v1/rules/domains/<name>',
  groups: 'groups are added with PUT /v1/rules/groups/<name>',
}

async function patchPolicy(body: unknown): Promise<Policy> {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('the body must be a JSON object')
  // A field this endpoint does not change is refused, not ignored: answering 200 to {"routes": …} would tell the caller
  // a route was added when nothing was.
  const unknown = Object.keys(body).filter(key => !PATCHABLE.includes(key))
  if (unknown.length) {
    const hints = unknown.map(key => ELSEWHERE[key]).filter(Boolean)
    throw new SpecError(`PATCH /v1/policy cannot change ${unknown.join(', ')}; it changes only ${PATCHABLE.join(', ')}${hints.length ? '. ' + hints.join('; ') : ''}`)
  }
  const patch = body as PolicyPatch

  // Read the current file on disk (not the in-memory `base`, which is frozen at startup).
  const current = JSON.parse(readFileSync(policyFile, 'utf8')) as Policy

  // Build the candidate. Only the listed keys may be replaced.
  const next: Policy = { ...current }
  if ('dindRuntime' in patch) {
    if (patch.dindRuntime === null) delete next.dindRuntime
    else if (typeof patch.dindRuntime === 'string' && /^runsc[\w.-]*$/.test(patch.dindRuntime)) next.dindRuntime = patch.dindRuntime
    else throw new SpecError('dindRuntime must name a runsc runtime or be null')
  }

  if ('images' in (patch as object)) {
    if (!Array.isArray(patch.images) || patch.images.some(x => typeof x !== 'string'))
      throw new SpecError('images must be an array of strings')
    next.images = (patch.images as string[]).filter(img => !TEMPLATE_IMAGE.test(img))
    if (next.images.length === 1 && next.images[0] === 'sa-repo:0') next.imagesExplicit = true
    else delete next.imagesExplicit
  } else {
    next.images = withBuiltInDockerImage(next)
  }
  if ('rwRoots' in (patch as object)) {
    if (!Array.isArray(patch.rwRoots) || patch.rwRoots.some(x => typeof x !== 'string'))
      throw new SpecError('rwRoots must be an array of strings')
    next.rwRoots = patch.rwRoots as string[]
  }
  if ('roRoots' in (patch as object)) {
    if (!Array.isArray(patch.roRoots) || patch.roRoots.some(x => typeof x !== 'string'))
      throw new SpecError('roRoots must be an array of strings')
    next.roRoots = patch.roRoots as string[]
  }
  for (const field of ['keyRwRoots', 'keyRoRoots'] as const) {
    if (field in (patch as object)) {
      const value = (patch as Record<string, unknown>)[field]
      if (!Array.isArray(value) || value.some(x => typeof x !== 'string' || !x.startsWith('/'))) throw new SpecError(`${field} must be an array of absolute paths`)
      next[field] = value as string[]
    }
  }
  if ('hostPorts' in (patch as object)) {
    const hp = patch.hostPorts
    if (!Array.isArray(hp) || hp.length !== 2 || hp.some(x => typeof x !== 'number' || !Number.isInteger(x) || x < 1 || x > 65535) || (hp[0] as number) > (hp[1] as number))
      throw new SpecError('hostPorts must be [first, last] integers 1-65535 with first <= last')
    next.hostPorts = hp as [number, number]
  }
  if ('limits' in (patch as object)) {
    const l = patch.limits as Record<string, unknown>
    if (typeof l !== 'object' || l === null) throw new SpecError('limits must be an object')
    const merged = { ...current.limits }
    const fields = ['memoryMB', 'pids', 'cpus', 'defaultMemoryMB', 'defaultPids', 'defaultCpus'] as const
    for (const k of fields) {
      if (k in l) {
        const v = l[k]
        if (typeof v !== 'number' || v <= 0) throw new SpecError(`limits.${k} must be a positive number`)
        merged[k] = v as number
      }
    }
    if (merged.defaultMemoryMB > merged.memoryMB) throw new SpecError('limits.defaultMemoryMB must not exceed limits.memoryMB')
    if (merged.defaultPids > merged.pids) throw new SpecError('limits.defaultPids must not exceed limits.pids')
    if (merged.defaultCpus > merged.cpus) throw new SpecError('limits.defaultCpus must not exceed limits.cpus')
    next.limits = merged
  }
  if ('upstreamDns' in (patch as object)) {
    const dns = patch.upstreamDns
    if (dns !== undefined && (!Array.isArray(dns) || !dns.length || dns.some(s => !/^\d+\.\d+\.\d+\.\d+$/.test(String(s)))))
      throw new SpecError('upstreamDns must be a list of IPv4 addresses')
    next.gateway = { ...next.gateway, upstreamDns: dns as string[] }
  }

  // Validate before touching any file.
  checkPolicy(next)

  // Back up the old file then write the new one.
  const backup = policyFile + '.patch-bak'
  writeFileSync(backup, JSON.stringify(current, null, 2), { mode: 0o600 })
  try {
    writeFileSync(policyFile, JSON.stringify(next, null, 2), { mode: 0o600 })
  } catch (err) {
    try { writeFileSync(policyFile, JSON.stringify(current, null, 2), { mode: 0o600 }) } catch { /* best effort */ }
    throw err
  }

  // Reflect the safe-to-reload fields into the live `base` object.
  const prevStaticImages = staticImages
  staticImages = [...next.images]
  await syncTemplateImagesIntoPolicy()
  base.rwRoots = next.rwRoots
  base.roRoots = next.roRoots
  base.keyRwRoots = next.keyRwRoots
  base.keyRoRoots = next.keyRoRoots
  base.hostPorts = next.hostPorts
  base.limits = next.limits
  base.dindRuntime = next.dindRuntime
  base.gateway = { ...base.gateway, upstreamDns: next.gateway.upstreamDns }

  try {
    await sync()
  } catch (err) {
    // Rollback the file and the in-memory object.
    writeFileSync(policyFile, JSON.stringify(current, null, 2), { mode: 0o600 })
    staticImages = prevStaticImages
    await syncTemplateImagesIntoPolicy()
    base.rwRoots = current.rwRoots
    base.roRoots = current.roRoots
    base.keyRwRoots = current.keyRwRoots
    base.keyRoRoots = current.keyRoRoots
    base.hostPorts = current.hostPorts
    base.limits = current.limits
  base.dindRuntime = current.dindRuntime
    base.gateway = { ...base.gateway, upstreamDns: current.gateway.upstreamDns }
    throw err
  }

  log('policy.json updated via PATCH /v1/policy')
  return next
}

// ---------------------------------------------------------------- rules and secrets

const builtin = (type: RuleType): Set<string> => new Set(Object.keys(base[type] ?? {}))

async function putRule(type: string, name: string, body: unknown): Promise<unknown> {
  if (!RULE_TYPES.includes(type as RuleType)) throw new HttpError(404, 'rule type must be routes, destinations, domains or groups')
  if (!/^[a-z0-9][a-z0-9-]{0,30}$/.test(name)) throw new SpecError('rule name must match [a-z0-9][a-z0-9-]{0,30}')
  // A route from policy.json may be overridden (effectivePolicy lets runtime rules win); deleting the override restores it.
  if (type !== 'routes' && builtin(type as RuleType).has(name)) throw new HttpError(409, `${name} is defined in policy.json and cannot be changed here`)
  const taken = RULE_TYPES.filter(other => other !== type && (currentPolicy()[other] as Record<string, unknown> | undefined)?.[name])
  if (taken.length) throw new HttpError(409, `${name} is already used by a ${taken[0].replace(/s$/, '')} rule`)
  const rule = validateRule(type as RuleType, body, currentPolicy())
  const rules = readJson<RuntimeRules>(rulesFile, {})
  const next: RuntimeRules = { ...rules, [type]: { ...(rules[type as RuleType] as Record<string, unknown>), [name]: rule } } as RuntimeRules
  checkPolicy(effectivePolicy(base, next))
  writeJson(rulesFile, next, 0o600)
  await sync()
  log(`rule ${type}/${name} saved`)
  return { type, name, ...rule }
}

async function deleteRule(type: string, name: string): Promise<unknown> {
  if (!RULE_TYPES.includes(type as RuleType)) throw new HttpError(404, 'rule type must be routes, destinations, domains or groups')
  const rules = readJson<RuntimeRules>(rulesFile, {})
  const table = (rules[type as RuleType] ?? {}) as Record<string, unknown>
  if (builtin(type as RuleType).has(name) && !table[name]) throw new HttpError(409, `${name} is defined in policy.json and cannot be removed here`)
  if (!table[name]) throw new HttpError(404, `no ${type.replace(/s$/, '')} named ${name}`)
  if (builtin(type as RuleType).has(name)) {
    // Only an override of a built-in rule: removing it puts the policy.json version back, so nothing loses access.
    const { [name]: _override, ...left } = table
    writeJson(rulesFile, { ...rules, [type]: left }, 0o600)
    await sync()
    log(`rule ${type}/${name} reset to policy.json`)
    return { deleted: name, restored: true }
  }
  // A grant may name this rule directly and a group may contain it; either keeps it in use.
  const boxes = await list()
  const denied = boxes.filter(box => box.deny.includes(name)).map(box => box.name)
  if (denied.length) throw new HttpError(409, `still in the deny list of: ${denied.join(', ')}. Remove it there first.`)
  const users = boxes.filter(box => box.grants.some(grant => grant.name === name)).map(box => box.name)
  if (users.length) throw new HttpError(409, `still granted to: ${users.join(', ')}. Revoke it for those containers first.`)
  const groups = Object.entries(currentPolicy().groups ?? {}).filter(([, group]) => group.rules.includes(name)).map(([group]) => group)
  if (type !== 'groups' && groups.length) throw new HttpError(409, `still part of group: ${groups.join(', ')}. Remove it from the group first.`)
  const templates = readJson<TemplateEntry[]>(templatesFile, [])
    .filter(tpl => TEMPLATE_IMAGE.test(tpl?.image ?? '') && Array.isArray(tpl.allow) && tpl.allow.includes(name))
    .map(tpl => tpl.image)
  if (templates.length) throw new HttpError(409, `still in the default allow list of template(s): ${templates.join(', ')}. Remove it there first.`)
  const { [name]: _gone, ...rest } = table
  writeJson(rulesFile, { ...rules, [type]: rest }, 0o600)
  await sync()
  log(`rule ${type}/${name} deleted`)
  return { deleted: name }
}

const secretList = (): unknown[] =>
  Object.entries(secrets()).map(([name, entry]) => ({
    name,
    updatedAt: entry.updatedAt,
    length: entry.value.length,
    routes: Object.entries(currentPolicy().routes ?? {}).filter(([, route]) => route.secret === name).map(([route]) => route),
    domains: Object.entries(currentPolicy().domains ?? {}).filter(([, rule]) => rule.inject?.secret === name).map(([rule]) => rule),
  }))

function putSecret(name: string, body: { value?: unknown } | undefined): unknown {
  if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(name)) throw new SpecError('secret name must match [a-z0-9][a-z0-9-]{0,40}')
  if (typeof body?.value !== 'string' || !body.value || body.value.length > 8192 || /[\r\n]/.test(body.value)) throw new SpecError('value must be a single line of 1..8192 characters')
  const all = secrets()
  all[name] = { value: body.value, updatedAt: new Date().toISOString() }
  // Owned by the gateway's user before the rename: otherwise, for the moment between rename and chown, sa-routes cannot
  // read the file and every injected route answers 502.
  writeJson(secretsFile, all, 0o600, gatewayOwner())
  ownForGateway([secretsFile])
  log(`secret ${name} set`)
  return (secretList() as { name: string }[]).find(item => item.name === name)
}

function deleteSecret(name: string): { deleted: string } {
  const all = secrets()
  if (!all[name]) throw new HttpError(404, `no secret named ${name}`)
  const users = (secretList() as { name: string; routes: string[]; domains: string[] }[]).find(item => item.name === name)
  const used = [...(users?.routes ?? []), ...(users?.domains ?? [])]
  if (used.length) throw new HttpError(409, `still used by: ${used.join(', ')}. Remove those rules first.`)
  delete all[name]
  writeJson(secretsFile, all, 0o600, gatewayOwner())
  // writeJson replaces the file, so the new one is root's again: hand it back, or sa-routes and sa-inject (the policy's
  // user) cannot read any secret and every injected route answers 502.
  ownForGateway([secretsFile])
  log(`secret ${name} deleted`)
  return { deleted: name }
}

// ---------------------------------------------------------------- sync

let applying: Promise<void> = Promise.resolve()
let nextExpiry = Number.POSITIVE_INFINITY
const gatewayState = { ready: false, lastApplied: null as string | null, lastError: null as string | null, closed: 0,
  antiSpoof: undefined as EnsureResult['antiSpoof'] }
let lastGatewayStartedAt: string | undefined

/**
 * Rebuilds what the boxes may use and makes the gateway agree. Serialized, so two changes cannot interleave: the boxes'
 * file is written first, then sa-netd reads it together with the policy and the claims, and the gateway is reloaded only
 * when the configuration it reads actually changed.
 */
function sync(): Promise<void> {
  applying = applying.catch(() => undefined).then(async () => {
    const boxes = (await list()).filter(box => box.ip)
    llmGateway.writeRedactionIndex(boxes)
    const withLocalPolicy = withLocal(currentPolicy(), boxes.map(box => ({ name: box.name, local: box.local })))
    const records = boxes.map(box => ({ name: box.name, ip: box.ip, allow: boxAllow(withLocalPolicy, box), ...(box.repo ? { repo: box.repo } : {}) }))
    // 0644, not 0600: the gateway's sa-dns reads this file as root in a container that drops DAC_OVERRIDE, so it
    // must be world-readable. It holds only box names, addresses and rule names, never a secret.
    writeJson(boxesFile, records, 0o644)
    writeJson(effectiveFile, withLocalPolicy, 0o644)
    nextExpiry = Math.min(Number.POSITIVE_INFINITY, ...boxes.flatMap(box => box.grants.map(grant => (grant.expiresAt ? Date.parse(grant.expiresAt) : Number.POSITIVE_INFINITY))))
    try {
      const result = await ensureNetwork(effectiveFile, base.stateDir)
      // A gateway that was just created reads its configuration on start; only a running one needs telling.
      // reloadGateway answers how many open connections the new rules no longer allow and were closed.
      if (result.files.configChanged && !result.gateway.replaced) gatewayState.closed += await reloadGateway()
      // The CA, secrets, and egress audit directory are accessed inside the gateway by a non-root user; give them to
      // that user. The boxes' file is read by the host-side port API, which runs as that user too.
      ownForGateway([...caFiles(), secretsFile, boxesFile, join(base.stateDir, 'gateway-egress')])
      // writeJson's mode only applies when the file is created; an existing file keeps its old mode. sa-dns reads these
      // three as root in a container that drops DAC_OVERRIDE, so make them readable every time, not just on first write.
      // Best effort: a file already handed to the gateway user cannot be chmod-ed without FOWNER (EPERM). That is fine
      // once it is 0644, and must not mark an applied sync as failed.
      for (const file of [boxesFile, effectiveFile, rulesFile]) {
        try { chmodSync(file, 0o644) } catch (error) { log(`chmod ${file}: ${(error as Error).message}`) }
      }
      const gateway = await gatewayRunning()
      if (!gateway.running || (result.gateway.startedAt && gateway.startedAt !== result.gateway.startedAt)) {
        throw new Error('gateway restarted during synchronization')
      }
      lastGatewayStartedAt = gateway.startedAt
      Object.assign(gatewayState, { ready: true, lastApplied: new Date().toISOString(), lastError: null, antiSpoof: result.antiSpoof })
    } catch (error) {
      // The files are written; a gateway that starts later reads them. Until then nothing leaves (the boxes' only route
      // is the gateway).
      Object.assign(gatewayState, { ready: false, lastError: (error as Error).message })
      log(`gateway not updated: ${(error as Error).message}`)
    }
  })
  return applying
}

// ---------------------------------------------------------------- gateway egress

const netDenies: (Deny & { box: string | null; count: number; status: number })[] = []
const gatewayEgress = new GatewayEgressHistory()
const legacyLogStart = Math.floor(Date.now() / 1000)
let logSince = legacyLogStart - 86400
let backfilling = true

async function readGatewayLog(): Promise<void> {
  const now = Math.floor(Date.now() / 1000)
  const text = await containerLogs(GATEWAY_CONTAINER, backfilling ? 2000 : 500, logSince, now).catch(() => null)
  if (text === null) return
  logSince = now
  backfilling = false
  if (!text) return
  const boxes = await list().catch(() => [])
  const byIp = new Map<string, string>()
  for (const box of boxes) if (box.ip) byIp.set(box.ip, box.name)
  const batch: ParsedGatewayEgress[] = []
  for (const line of text.split('\n')) {
    const parsed = parseGatewayLine(line, byIp)
    if (parsed) batch.push(parsed)
    const hit = parseDeny(line)
    if (!hit || Date.parse(hit.at) < legacyLogStart * 1000) continue
    const last = netDenies[0]
    if (last && last.source === hit.source && last.target === hit.target) {
      last.count += 1
      last.at = hit.at
      continue
    }
    netDenies.unshift({ ...hit, box: byIp.get(hit.source) ?? null, count: 1, status: 403 })
  }
  gatewayEgress.addBatch(batch)
  netDenies.length = Math.min(netDenies.length, 100)
}

// ---------------------------------------------------------------- the API

function view(): unknown {
  const policy = currentPolicy()
  const withSource = (type: RuleType): Record<string, unknown> =>
    Object.fromEntries(Object.entries((policy[type] ?? {}) as Record<string, unknown>).map(([name, rule]) => [
      name,
      { ...(rule as object), builtin: builtin(type).has(name), overridden: builtin(type).has(name) && Boolean((readJson<RuntimeRules>(rulesFile, {})[type] as Record<string, unknown> | undefined)?.[name]) },
    ]))
  return {
    runtime: policy.runtime,
    dindRuntime: policy.dindRuntime ?? (policy.runtime === 'runsc' ? 'runsc-dind' : undefined),
    images: policy.images,
    limits: policy.limits,
    hostPorts: policy.hostPorts,
    rwRoots: policy.rwRoots,
    roRoots: policy.roRoots,
    keyRwRoots: policy.keyRwRoots ?? [],
    keyRoRoots: policy.keyRoRoots ?? [],
    routes: withSource('routes'),
    destinations: withSource('destinations'),
    domains: withSource('domains'),
    groups: withSource('groups'),
    gateway: { host: policy.gateway.host, port: policy.gateway.port, upstreamDns: policy.gateway.upstreamDns, container: GATEWAY_CONTAINER, inject: existsSync(join(base.stateDir, 'inject-ca', 'ca.crt')), trust: existsSync(join(base.stateDir, 'inject-ca', 'bundle.pem')), ...gatewayState },
    host: { cpus: cpus().length, memoryMB: Math.round(totalmem() / 1048576), freeMB: Math.round(freemem() / 1048576), load: Number(loadavg()[0].toFixed(2)) },
  }
}

// ---------------------------------------------------------------- API keys

/** A key is stored as its SHA-256: the file is enough to check a caller, not enough to be a caller. */
interface KeyRecord {
  hash: string
  createdAt: string
  lastUsedAt?: string
  /** What the key may do (keyscope.ts). Absent on keys made before scopes existed: those are admin. */
  scope?: Scope
}
type KeyMap = Record<string, KeyRecord>

const keysFile = join(base.stateDir, 'keys.json')
const KEY_NAME = /^[a-z0-9][a-z0-9-]{0,40}$/
const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')
const readKeys = (): KeyMap => readJson<KeyMap>(keysFile, {})

/** What the operator sees: the secret is shown once at creation and never again, so this is the audit trail instead. */
const keyList = (): unknown[] =>
  Object.entries(readKeys())
    .map(([name, record]) => ({ name, scope: record.scope ?? 'admin', createdAt: record.createdAt, lastUsedAt: record.lastUsedAt ?? null }))
    .sort((a, b) => a.name.localeCompare(b.name))

function createKey(body: unknown): { name: string; key: string } {
  const name = String((body as { name?: unknown } | undefined)?.name ?? '').trim().toLowerCase()
  if (!KEY_NAME.test(name)) throw new SpecError('name must match [a-z0-9][a-z0-9-]{0,40}')
  const scope = (body as { scope?: unknown } | undefined)?.scope ?? 'admin'
  if (!SCOPES.includes(scope as Scope)) throw new SpecError(`scope must be one of ${SCOPES.join(', ')}`)
  const map = readKeys()
  if (map[name]) throw new HttpError(409, `a key named ${name} already exists; delete it first to rotate it`)
  const secret = `tb_${randomBytes(24).toString('base64url')}`
  map[name] = { hash: sha256(secret), createdAt: new Date().toISOString(), scope: scope as Scope }
  writeJson(keysFile, map, 0o600)
  log(`api key ${name} created (${scope})`)
  return { name, key: secret, scope } as { name: string; key: string }
}

function deleteKey(name: string): { deleted: string } {
  const map = readKeys()
  if (!map[name]) throw new HttpError(404, `no key named ${name}`)
  delete map[name]
  writeJson(keysFile, map, 0o600)
  log(`api key ${name} deleted`)
  return { deleted: name }
}

/** When a key was last used, written at most once a minute: this is state, not a request log. */
const touched = new Map<string, number>()

function touchKey(name: string): void {
  const now = Date.now()
  if (now - (touched.get(name) ?? 0) < 60_000) return
  touched.set(name, now)
  const map = readKeys()
  if (!map[name]) return
  map[name] = { ...map[name], lastUsedAt: new Date(now).toISOString() }
  writeJson(keysFile, map, 0o600)
}

/**
 * Who sent this request: the policy's own token (the operator's credential, and what the panel logs in with, kept so a
 * lost key file cannot lock anyone out) or a stored key. Null means neither, and the answer is 401.
 */
function authorized(header: string | undefined): Caller | null {
  const given = (header ?? '').replace(/^Bearer /i, '').trim()
  if (!given) return null
  const candidate = Buffer.from(given)
  const wanted = Buffer.from(token)
  if (candidate.length === wanted.length && timingSafeEqual(candidate, wanted)) return { kind: 'token' }
  const hash = sha256(given)
  for (const [name, record] of Object.entries(readKeys())) {
    const stored = Buffer.from(record.hash)
    if (stored.length === hash.length && timingSafeEqual(stored, Buffer.from(hash))) {
      touchKey(name)
      return { kind: 'key', name, scope: record.scope ?? 'admin' }
    }
  }
  return null
}

async function readBody(req: IncomingMessage, limit = 65536): Promise<unknown> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    size += (chunk as Buffer).length
    if (size > limit) throw new SpecError('body too large')
    chunks.push(chunk as Buffer)
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}
}

/**
 * Why the request path, exactly as it was sent, is refused; null when it is fine.
 *
 * Routing works on `new URL()`'s pathname, and the URL parser rewrites paths: `a/jobs/..` becomes `a/`, `\` becomes `/`,
 * tabs vanish, `%2e%2e` counts as `..`. A path that would be rewritten could land on a route the caller never named
 * (DELETE /v1/boxes/x/jobs/.. deleted box x), so it is refused before anything parses it: no `.` or `..` segment, plain
 * or percent-encoded, no empty segment (one trailing slash is allowed), no backslash, `#`, control character or encoded
 * slash. The query string is data and is not looked at here.
 */
function rawPathProblem(raw: string): string | null {
  if (!raw.startsWith('/')) return 'the request path must start with /'
  const query = raw.indexOf('?')
  const path = query === -1 ? raw : raw.slice(0, query)
  if (path === '/') return null
  if (/[\\#\x00-\x20\x7f]/.test(path)) return 'the request path contains a forbidden character'
  const segments = path.slice(1).split('/')
  if (segments.length > 1 && segments[segments.length - 1] === '') segments.pop()
  for (const segment of segments) {
    if (segment === '') return 'the request path has an empty segment'
    let decoded: string
    try {
      decoded = decodeURIComponent(segment)
    } catch {
      return 'the request path has a bad percent-encoding'
    }
    if (decoded === '.' || decoded === '..') return 'the request path has a . or .. segment'
    if (/[/\\\x00-\x1f\x7f]/.test(decoded)) return 'the request path has an encoded slash or control character'
  }
  return null
}

const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
  const send = (status: number, value: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  try {
    const raw = req.url ?? '/'
    const problem = rawPathProblem(raw)
    if (problem) return send(400, { error: problem })
    const url = new URL(raw, 'http://x')
    // Belt and braces: whatever the parser would still rewrite is refused too, so routing sees the path that was sent.
    const sentPath = raw.split('?')[0]
    if (url.pathname !== sentPath) return send(400, { error: 'the request path is not in canonical form' })
    const caller = authorized(req.headers.authorization)
    if (!caller) {
      send(401, { error: 'unauthorized' })
      return
    }
    const parts = url.pathname.split('/').filter(Boolean)
    if (parts[0] !== 'v1') {
      send(404, { error: 'not found' })
      return
    }
    const refused = refusal(caller, req.method ?? 'GET', parts) ?? ownerRefusal(caller, req.method ?? 'GET', parts, readJson<Owners>(ownersFile, {}))
    if (refused) return send(403, { error: refused })
    const [, kind, name, action, sub, subAction] = parts
    if (kind === 'health' && req.method === 'GET') return send(200, { ok: true, ...(view() as object) })
    if (kind === 'policy' && !name) {
      if (req.method === 'GET') return send(200, view())
      if (req.method === 'PATCH') return send(200, await patchPolicy(await readBody(req)))
      return send(405, { error: 'method not allowed' })
    }
    if (kind === 'keys') {
      if (!name) {
        if (req.method === 'GET') return send(200, keyList())
        if (req.method === 'POST') return send(201, createKey(await readBody(req)))
        return send(405, { error: 'method not allowed' })
      }
      if (action) return send(404, { error: 'not found' })
      if (req.method === 'DELETE') return send(200, deleteKey(name))
      return send(405, { error: 'method not allowed' })
    }
    if (kind === 'repo-envs') {
      if (name === 'redact' && parts.length === 3 && req.method === 'POST') {
        if (caller.kind !== 'token') return send(403, { error: 'only the operator token can redact repo environments' })
        res.setHeader('cache-control', 'no-store')
        let body: unknown
        try {
          body = await readBody(req, 6 * 256 * 1024 + 1024)
        } catch (error) {
          if (error instanceof SyntaxError) return send(400, { error: 'invalid JSON body' })
          throw error
        }
        return send(200, repoEnvs.redact(body))
      }
      if (!name && req.method === 'GET') {
        const repo = url.searchParams.get('repo')
        return send(200, repoEnvs.list(repo === null ? undefined : validateRepo(repo)))
      }
      if (name && action && sub && !subAction && req.method === 'PUT') {
        const repo = validateRepo(`${name}/${action}`)
        const entry = repoEnvs.put(repo, sub, await readBody(req))
        await sync()
        return send(200, { entry, ...await syncRepoBoxes(repo) })
      }
      if (name && action && sub && !subAction && req.method === 'DELETE') {
        const repo = validateRepo(`${name}/${action}`)
        repoEnvs.delete(repo, sub)
        await sync()
        return send(200, { ok: true, ...await syncRepoBoxes(repo) })
      }
      return send(404, { error: 'not found' })
    }
    if (kind === 'llm-gateway') {
      if (!name && req.method === 'GET') return send(200, llmGateway.view())
      if (name === 'upstreams' && action && !sub) {
        if (req.method === 'PUT') return send(200, await llmGateway.putUpstream(action, await readBody(req), (name, route) => putRule('routes', name, route), putSecret))
        if (req.method === 'DELETE') return send(200, await llmGateway.deleteUpstream(action, name => deleteRule('routes', name)))
      }
      if (name === 'keys' && !sub) {
        if (!action && req.method === 'POST') {
          const result = llmGateway.createKey(await readBody(req))
          res.setHeader('cache-control', 'no-store')
          if (result.injected) await sync()
          const boxes = result.injected ? await syncRepoBoxes(result.key.repo) : { syncedBoxes: [], failedBoxes: [] }
          return send(201, { ...result, ...boxes })
        }
        if (action && req.method === 'PATCH') return send(200, llmGateway.patchKey(action, await readBody(req)))
        if (action && req.method === 'DELETE') return send(200, llmGateway.deleteKey(action))
      }
      return send(404, { error: 'not found' })
    }
    if (kind === 'egress' && req.method === 'GET') {
      // Refusals come from two places: the route server (written to its file) and mihomo (read from its log).
      const routed = readJson<{ denies: Deny[]; usage: Record<string, unknown> }>(egressFile, { denies: [], usage: {} })
      const denies = [...routed.denies, ...netDenies].sort((a, b) => String(b.at).localeCompare(String(a.at))).slice(0, 100)
      const [boxes, audit] = await Promise.all([
        list(),
        readInjectAudit(injectAuditFile).catch(error => {
          log(`inject audit: ${(error as Error).message}`)
          return []
        }),
      ])
      return send(200, {
        denies,
        usage: routed.usage ?? {},
        boxes: boxes.map(({ name, network, ip, allow }) => ({ name, network, ip, allow })),
        ...egressView([...gatewayEgress.values(), ...audit], url.searchParams),
      })
    }
    if (kind === 'ports' && !name && req.method === 'GET') return send(200, await listPorts())
    if (kind === 'previews' && !sub) {
      if (!name && req.method === 'GET') return send(200, previews.list())
      if (name && action === 'links' && req.method === 'POST') {
        const body = await readBody(req) as { ttlSeconds?: number | null; confirm?: boolean; reusable?: boolean } | null
        res.setHeader('cache-control', 'no-store')
        return send(201, previews.mintLink(name, body?.ttlSeconds, body ?? undefined))
      }
      if (name && !action && req.method === 'DELETE') {
        await previews.stop(name)
        return send(200, { deleted: true, id: name })
      }
      return send(404, { error: 'not found' })
    }
    if (kind === 'rules') {
      if (name && action && req.method === 'PUT') return send(200, await putRule(name, action, await readBody(req)))
      if (name && action && req.method === 'DELETE') return send(200, await deleteRule(name, action))
      return send(404, { error: 'use PUT or DELETE /v1/rules/<routes|destinations|domains>/<name>' })
    }
    if (kind === 'secrets') {
      if (!name) {
        if (req.method === 'GET') return send(200, secretList())
        return send(405, { error: 'method not allowed' })
      }
      if (req.method === 'PUT') return send(200, putSecret(name, (await readBody(req)) as { value?: unknown }))
      if (req.method === 'DELETE') return send(200, deleteSecret(name))
      return send(405, { error: 'method not allowed' })
    }
    if (kind === 'templates') {
      if (!name) {
        if (req.method === 'GET') return send(200, await listTemplates())
        if (req.method === 'POST') return send(201, await commitTemplate(await readBody(req)))
        return send(405, { error: 'method not allowed' })
      }
      if (action === 'allow' && !sub && req.method === 'PUT') {
        return send(200, setTemplateAllow(decodeURIComponent(name), await readBody(req)))
      }
      if (action) return send(404, { error: 'not found' })
      if (req.method === 'DELETE') return send(200, await deleteTemplate(decodeURIComponent(name)))
      return send(405, { error: 'method not allowed' })
    }
    if (kind === 'template-builders') {
      if (!name) {
        if (req.method === 'POST') {
          const body = await readBody(req)
          return send(201, await serializeCreate(() => createTemplateBuilder(body, caller)))
        }
        return send(405, { error: 'method not allowed' })
      }
      return send(404, { error: 'not found' })
    }
    if (kind !== 'boxes') return send(404, { error: 'not found' })
    if (!name) {
      if (req.method === 'GET') return send(200, await list())
      if (req.method === 'POST') {
        const body = await readBody(req)
        return send(201, await serializeCreate(() => create(body, caller)))
      }
      return send(405, { error: 'method not allowed' })
    }
    if (!/^[a-z0-9][a-z0-9-]{1,30}$/.test(name)) return send(400, { error: 'bad name' })
    if (!action && req.method === 'GET') return send(200, await get(name))
    if (!action && req.method === 'DELETE') return send(200, await remove(name))
    if (action === 'repo' && !sub && req.method === 'PUT') {
      if (protectedRepoBox(name)) return send(403, { error: 'protected box' })
      const input = await readBody(req) as { repo?: unknown } | null
      const repo = input?.repo === null ? null : validateRepo(input?.repo)
      const box = await get(name)
      if (box.builder) return send(403, { error: 'template builder cannot bind a repo' })
      repoEnvs.bind(name, repo)
      await sync()
      if (box.state === 'running') await syncRepoEnv(name)
      return send(200, await get(name))
    }
    if (action === 'allow' && req.method === 'PUT') return send(200, await setAllow(name, (await readBody(req)) as { allow?: unknown }, caller))
    if (action === 'override' && req.method === 'PUT') return send(200, await setOverride(name, await readBody(req)))
    if (action === 'autostart') {
      if (req.method === 'PUT') return send(200, await setAutostart(name, await readBody(req)))
      return send(405, { error: 'method not allowed' })
    }
    if (action === 'stop' && req.method === 'POST') return send(200, await stop(name))
    if (action === 'start' && req.method === 'POST') return send(200, await start(name))
    if (action === 'logs' && req.method === 'GET') {
      await get(name)
      const tail = Math.min(Math.max(Number(url.searchParams.get('tail') ?? 200) || 200, 1), 2000)
      return send(200, { logs: await containerLogs(containerName(name), tail) })
    }
    if (action === 'ports' && !sub && req.method === 'GET') {
      const box = await get(name)
      const ports = box.state === 'running' ? await listBoxListeningPorts(containerName(name)) : []
      return send(200, { box: name, ports, vncAvailable: ports.some(port => port.kind === 'vnc') })
    }
    if (action === 'previews' && !sub) {
      const box = await get(name)
      if (req.method === 'GET') return send(200, previews.list(name))
      if (req.method === 'POST') {
        const body = await readBody(req) as { port?: unknown } | null
        const port = int(body?.port, 'port', 1, 65535)
        const service = await findListeningPort(box, port, 'http')
        const result = await previews.createOrReuse({
          box: name, container: containerName(name), boxIp: box.ip ?? '', port, loopbackOnly: !box.ip || service.loopbackOnly,
        })
        res.setHeader('cache-control', 'no-store')
        return send(201, result)
      }
      return send(405, { error: 'method not allowed' })
    }
    if (action === 'terminal' || action === 'vnc') return send(400, { error: 'websocket upgrade required' })
    // exec, jobs and files run inside the box: it has to be running.
    const running = async (): Promise<string> => {
      const box = await get(name)
      if (box.state !== 'running') throw new HttpError(409, `box ${name} is ${box.state}, not running`)
      return containerName(name)
    }
    if (action === 'exec' && req.method === 'POST') {
      const container = await running()
      const request = parseExec(await readBody(req))
      request.env = [...await boxRepoEnv(name, request.env), ...(request.env ?? [])]
      // A caller that hangs up does not leave a timed command behind.
      const gone = new AbortController()
      res.on('close', () => { if (!res.writableEnded) gone.abort() })
      const result = await execBox(container, request, gone.signal)
      // stdout is a Buffer; convert to string for JSON response (exec callers always want text)
      return send(200, { stdout: result.stdout.toString('utf8'), stderr: result.stderr, exitCode: result.exitCode, ...(result.timedOut ? { timedOut: true } : {}) })
    }
    if (action === 'jobs') {
      const container = await running()
      if (!sub) {
        if (req.method === 'POST') return send(201, await startJob(container, await readBody(req), explicit => boxRepoEnv(name, explicit)))
        if (req.method === 'GET') return send(200, await listJobs(container))
        return send(405, { error: 'method not allowed' })
      }
      if (!subAction && req.method === 'DELETE') return send(200, await killJob(container, sub, await readBody(req), url.searchParams))
      if (subAction === 'output' && req.method === 'GET') return send(200, await jobOutput(container, sub, url.searchParams))
      if (subAction === 'wait' && req.method === 'GET') return send(200, await waitJob(container, sub, url.searchParams))
      return send(404, { error: 'not found' })
    }
    if (action === 'files') {
      const filePath = url.searchParams.get('path')
      if (!filePath) throw new SpecError('path query parameter is required')
      if (filePath.includes('\0')) throw new SpecError('path must not contain NUL')
      const container = await running()
      const flag = (key: string): boolean => url.searchParams.get(key) === '1' || url.searchParams.get(key) === 'true'
      if (req.method === 'GET') {
        if (flag('stat') || flag('lstat')) return send(200, await statFile(container, filePath, flag('lstat')))
        if (flag('list')) return send(200, await listFiles(container, filePath))
        let bytes: Buffer
        if (url.searchParams.has('from') || url.searchParams.has('length')) {
          bytes = await readRange(container, filePath, url.searchParams)
        } else {
          // Read file via `cat` — works in gVisor containers. stdout is a raw Buffer; send it as-is.
          const result = await execInFull(container, ['cat', '--', filePath])
          if (result.exitCode !== 0) throw new HttpError(404, result.stderr.trim() || `file not found: ${filePath}`)
          bytes = result.stdout
        }
        res.writeHead(200, { 'content-type': 'application/octet-stream' })
        res.end(bytes)   // Buffer — no UTF-8 re-encoding
        return
      }
      if (req.method === 'PUT') {
        // Read raw body as Buffer — never convert to string so binary data is preserved.  10 MB limit.
        const rawChunks: Buffer[] = []
        let rawSize = 0
        for await (const chunk of req) {
          rawSize += (chunk as Buffer).length
          if (rawSize > 10 * 1024 * 1024) throw new SpecError('file body too large (max 10 MB)')
          rawChunks.push(chunk as Buffer)
        }
        const content = Buffer.concat(rawChunks)  // stays Buffer, not string
        // Parent directories are created; If-Match / If-None-Match: * are checked in the box before anything is written.
        // `written` is what is on disk afterwards (wc -c), `version` what stat now returns for the file.
        return send(200, await writeFile(container, filePath, content, req.headers['if-match'], req.headers['if-none-match']))
      }
      return send(405, { error: 'method not allowed' })
    }
    send(404, { error: 'not found' })
  } catch (error) {
    const known = error instanceof SpecError || error instanceof SyntaxError
    const status = known ? 400 : error instanceof HttpError ? error.status : 500
    // An unhandled failure is worth a line in the log: the answer only carries one sentence.
    log(`${req.method} ${req.url} -> ${status}: ${(error as Error)?.stack ?? String(error)}`)
    send(status, { error: (error as Error)?.message ?? String(error) })
  }
})

server.on('upgrade', (req: IncomingMessage, clientSocket: Duplex, clientHead: Buffer) => {
  let preClosed = false
  const disconnected = new AbortController()
  const markClosed = (): void => {
    preClosed = true
    disconnected.abort()
  }
  const onPreError = (): void => {
    markClosed()
    clientSocket.destroy()
  }
  clientSocket.on('close', markClosed)
  clientSocket.on('end', markClosed)
  clientSocket.on('error', onPreError)
  if ('setNoDelay' in clientSocket && typeof (clientSocket as { setNoDelay?: (v: boolean) => void }).setNoDelay === 'function') {
    ;(clientSocket as { setNoDelay: (v: boolean) => void }).setNoDelay(true)
  }

  void (async () => {
    try {
      const raw = req.url ?? ''
      const problem = rawPathProblem(raw)
      if (problem) return rejectUpgrade(clientSocket, 400, problem)
      const url = new URL(raw, 'http://x')
      const sentPath = raw.split('?')[0]
      if (url.pathname !== sentPath) return rejectUpgrade(clientSocket, 400, 'the request path is not in canonical form')
      if (req.method !== 'GET') return rejectUpgrade(clientSocket, 405, 'method not allowed')

      const parts = url.pathname.split('/').filter(Boolean)
      if (parts.length !== 4 || parts[0] !== 'v1' || parts[1] !== 'boxes' || (parts[3] !== 'terminal' && parts[3] !== 'vnc')) {
        return rejectUpgrade(clientSocket, 404, 'not found')
      }
      const name = parts[2]
      if (!/^[a-z0-9][a-z0-9-]{1,30}$/.test(name)) {
        return rejectUpgrade(clientSocket, 400, 'bad name')
      }

      const caller = authorized(req.headers.authorization)
      if (!caller) return rejectUpgrade(clientSocket, 401, 'unauthorized')
      const method = parts[3] === 'vnc' ? 'GET' : 'POST'
      const refused = refusal(caller, method, parts) ?? ownerRefusal(caller, method, parts, readJson<Owners>(ownersFile, {}))
      if (refused) return rejectUpgrade(clientSocket, 403, refused)

      const upgradeHeader = String(req.headers.upgrade ?? '')
      const isWs = upgradeHeader.split(',').some(item => item.trim().toLowerCase() === 'websocket')
      const wsKeyHeader = req.headers['sec-websocket-key']
      const wsKey = typeof wsKeyHeader === 'string' ? wsKeyHeader.trim() : ''
      if (!isWs || !wsKey) return rejectUpgrade(clientSocket, 400, 'missing websocket upgrade headers')

      const box = await get(name)
      if (box.state !== 'running') throw new HttpError(409, `box ${name} is ${box.state}, not running`)

      if (parts[3] === 'vnc') {
        clientSocket.pause()
        if (req.headers['sec-websocket-version'] !== '13' || !/^[A-Za-z0-9+/]{22}==$/.test(wsKey) || Buffer.from(wsKey, 'base64').length !== 16) {
          return rejectUpgrade(clientSocket, 400, 'invalid WebSocket handshake')
        }
        const rawPort = url.searchParams.get('port') ?? '5900'
        const port = int(/^\d+$/.test(rawPort) ? Number(rawPort) : undefined, 'port', 5900, 5909)
        const viewOnly = url.searchParams.get('viewOnly')
        if (viewOnly !== null && viewOnly !== '0' && viewOnly !== '1') throw new SpecError('viewOnly must be 0 or 1')
        const service = await findListeningPort(box, port, 'vnc')
        const tcpSocket = await dialBoxPort({
          container: containerName(name), boxIp: box.ip ?? '', port, loopbackOnly: !box.ip || service.loopbackOnly,
          secretsFile, signal: disconnected.signal,
        })
        clientSocket.off('close', markClosed).off('end', markClosed).off('error', onPreError)
        const wsProtocol = req.headers['sec-websocket-protocol']
        attachVncBridge({ clientSocket, clientHead, wsKey, wsProtocol, tcpSocket, viewOnly: viewOnly !== '0' })
        return
      }

      const cols = clampDim(url.searchParams.get('cols'), 80, 10, 500)
      const rows = clampDim(url.searchParams.get('rows'), 24, 2, 200)
      const session = await startExecPty(containerName(name), cols, rows, await boxRepoEnv(name))

      clientSocket.off('close', markClosed)
      clientSocket.off('end', markClosed)
      clientSocket.off('error', onPreError)

      if (preClosed || clientSocket.destroyed || !clientSocket.writable) {
        session.drainInitial()
        try {
          session.socket.write(Buffer.from([0x03, 0x15, 0x04]))
          session.socket.end()
        } catch {
          /* ignore */
        }
        session.socket.destroy()
        return
      }

      attachTerminalBridge({
        clientSocket,
        clientHead,
        wsKey,
        cols,
        rows,
        dockerSock: session.socket,
        drainInitial: session.drainInitial,
        onResize: (w, h) => { void resizeExec(session.execId, w, h).catch(() => undefined) },
        inspectExit: () => inspectExecExit(session.execId),
      })
    } catch (error) {
      const known = error instanceof SpecError || error instanceof SyntaxError
      const status = known ? 400 : error instanceof HttpError ? error.status : 500
      log(`WS ${req.method} ${req.url} -> ${status}: ${(error as Error)?.stack ?? String(error)}`)
      rejectUpgrade(clientSocket, status, (error as Error)?.message ?? String(error))
    }
  })()
})

// ---------------------------------------------------------------- start

await syncTemplateImagesIntoPolicy()
const packageRegistryRules = ensurePackageRegistryRules(base, readJson<RuntimeRules>(rulesFile, {}))
if (packageRegistryRules.changed) {
  checkPolicy(effectivePolicy(base, packageRegistryRules.nextRules))
  writeJson(rulesFile, packageRegistryRules.nextRules, 0o600)
}
await sync()
await readGatewayLog()
// A temporary grant ends by itself: at its expiry the boxes' file is rebuilt and the grant is gone from it (within 5s).
setInterval(() => {
  if (Date.now() >= nextExpiry) {
    nextExpiry = Number.POSITIVE_INFINITY
    sync().catch(error => log(`expiry sync failed: ${(error as Error).message}`))
  }
}, 5000).unref()
let watching = false
setInterval(() => {
  if (watching) return
  watching = true
  Promise.all([
    gatewayRunning().then(async ({ running, startedAt }) => {
      if (running && startedAt === lastGatewayStartedAt && gatewayState.ready) return
      const lastError = running ? 'gateway network needs synchronization' : 'gateway container is not running'
      if (gatewayState.ready) log(lastError)
      Object.assign(gatewayState, { ready: false, lastError })
      await sync()
    }),
    readGatewayLog(),
  ])
    .catch(error => log(`gateway watch: ${(error as Error).message}`))
    .finally(() => {
      watching = false
    })
}, 5000).unref()
// Docker starts boxes and the gateway outside this API. A start creates a new bridge port, so reconcile on each
// start and after the event stream reconnects.
let eventSync: NodeJS.Timeout | null = null
const syncSoon = (why: string): void => {
  if (eventSync) return
  eventSync = setTimeout(() => {
    eventSync = null
    sync().catch(error => log(`sync after ${why} failed: ${(error as Error).message}`))
  }, 300)
}
const boxWatcher = watchBoxEvents(event => {
  if (event.action === 'start') {
    if (event.name === GATEWAY_CONTAINER) {
      Object.assign(gatewayState, { ready: false, lastError: 'gateway restarted' })
      syncSoon('gateway start')
    } else if (event.box && !protectedRepoBox(event.box) && repoEnvs.managed(event.box)) {
      const name = event.box
      void sync().then(() => syncRepoEnv(name)).catch(() => log(`repo environment sync failed for ${name}`))
    } else syncSoon(`docker start of ${event.name}`)
  } else if (event.box) void previews.stopForBox(event.box)
}, () => {
  syncSoon('docker events (re)connected')
  const active = previews.list().previews
  if (!active.length) return
  void list().then(async boxes => {
    for (const preview of active) {
      const box = boxes.find(box => box.name === preview.box)
      if (!box || box.state !== 'running' || Date.parse(box.startedAt) > preview.createdAt) {
        await previews.stop(preview.id).catch(() => undefined)
      }
    }
  }).catch(error => log(`preview reconciliation: ${(error as Error).message}`))
}, log)
for (const { raw, box } of await inspectBoxes()) {
  const wanted = wantedRestartPolicy(box.autostart && !box.docker)
  const current = raw.HostConfig.RestartPolicy?.Name || 'no'
  if (current !== wanted) {
    await updateContainer(containerName(box.name), { RestartPolicy: { Name: wanted } }).catch(error =>
      log(`reconcile RestartPolicy of ${box.name}: ${(error as Error).message}`),
    )
  }
  if (box.autostart && box.state !== 'running') await start(box.name).catch(error => log(`autostart ${box.name} failed: ${(error as Error).message}`))
  if (box.state === 'running' && !protectedRepoBox(box.name) && repoEnvs.managed(box.name)) {
    await syncRepoEnv(box.name).catch(() => log(`repo environment sync failed for ${box.name}`))
  }
}
for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  process.on(signal, () => {
    boxWatcher.stop()
    server.close()
    void previews.stopAll().finally(() => process.exit(0))
  })
}
server.listen(base.listen.port, base.listen.host, () => log(`provisioner listening on ${base.listen.host}:${base.listen.port}`))

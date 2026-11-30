// What a caller may ask for, checked against the policy, and what a box is created with.
//
// Every rule here comes from the policy; nothing a caller sends can widen a limit, add a capability or pick a runtime.
// The docker container description is built here too, because it is the other half of the same promise: a validated
// spec can only become one shape of container.
import { realpathSync, statSync } from 'node:fs'
import { isIPv4 } from 'node:net'
import { sep } from 'node:path'
import { DEFAULT_PORTS, HOST, RULE_NAME, type Domain, type Destination, type Group, type Inject, type Policy, type Route, type RuleType, isSecretName, knownNames, publicWebError } from './policy.ts'
import { SpecError, int } from './util.ts'
import { validateRepo } from './repo-envs.ts'

export const NAME = /^[a-z0-9][a-z0-9-]{1,30}$/
const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/
const SAFE_PATH = /^\/[A-Za-z0-9_./-]*$/
const KNOWN = new Set(['name', 'image', 'mounts', 'env', 'ports', 'memoryMB', 'pids', 'cpus', 'network', 'allow', 'cmd', 'autostart', 'ephemeral', 'repo'])

/** The certificate bundle a box uses as its system trust store when the gateway injects secrets. */
export const TRUST_BUNDLE = '/etc/ssl/certs/ca-certificates.crt'
export const TRUST_CERT = '/usr/local/share/ca-certificates/sa-gateway.crt'

export interface Grant {
  name: string
  expiresAt?: string
}

export interface LocalRules {
  domains: Domain[]
  destinations: Destination[]
}

/** What a box may use; the state files win over the labels the container carries. */
export interface BoxRights {
  grants: Grant[]
  local: LocalRules
  deny: string[]
}

export interface Mount {
  src: string
  dst: string
  readonly: boolean
}

export interface BoxSpec {
  name: string
  repo?: string
  image: string
  docker?: boolean
  mounts: Mount[]
  env: Record<string, string>
  ports: { host: number; container: number }[]
  memoryMB: number
  pids: number
  cpus: number
  network: 'none' | 'allowlist'
  allow: string[]
  cmd: string[]
  autostart: boolean
  ephemeral?: boolean
}

/** A box as returned by the API. */
export interface Box extends BoxRights {
  name: string
  repo?: string | null
  image: string
  docker?: boolean
  state: string
  exitCode: number
  startedAt: string
  autostart: boolean
  network: 'none' | 'allowlist'
  ip: string | null
  /** The rule names this box may use right now, groups expanded and private rules included. */
  allow: string[]
  resources: { memoryMB: number; cpus: number; pids: number }
  mounts: { src: string; dst: string; readonly: boolean }[]
  ports: { host: number; container: number }[]
  builder?: boolean
  ephemeral?: true
  createdAt?: string
  baseImage?: string
}

const under = (root: string, path: string): boolean => path === root || path.startsWith(root.endsWith(sep) ? root : root + sep)

function real(path: string): string {
  try {
    return realpathSync(path)
  } catch {
    throw new SpecError(`path does not exist: ${path}`)
  }
}

/**
 * Adds the private rules of `boxes` to the policy under names no shared rule can have ("@box/d1": RULE_NAME forbids "@"),
 * so the rest of the code treats them like any other rule.
 */
export function withLocal(policy: Policy, boxes: { name: string; local?: LocalRules }[]): Policy {
  const domains = { ...policy.domains }
  const destinations = { ...policy.destinations }
  for (const box of boxes) {
    for (const [index, rule] of (box.local?.domains ?? []).entries()) domains[`@${box.name}/d${index + 1}`] = rule
    for (const [index, rule] of (box.local?.destinations ?? []).entries()) destinations[`@${box.name}/t${index + 1}`] = rule
  }
  return { ...policy, domains, destinations }
}

/**
 * The single rules a list of grants names right now: groups expanded (a group cannot hold a group), expired grants
 * dropped, and names the policy does not define ignored.
 */
export function expandAllow(policy: Policy, grants: Grant[] = [], now = Date.now()): string[] {
  const out = new Set<string>()
  for (const grant of grants) {
    if (grant.expiresAt && Date.parse(grant.expiresAt) <= now) continue
    const group = policy.groups?.[grant.name]
    if (group) {
      for (const rule of group.rules) if (!policy.groups?.[rule]) out.add(rule)
    } else out.add(grant.name)
  }
  return [...out].filter(name => Boolean(policy.routes?.[name] || policy.destinations?.[name] || policy.domains?.[name]))
}

/**
 * The names `box` may use right now: its grants plus its private rules, minus its denied names. A denied name wins over
 * every grant, so one box can opt out of a rule a shared group gives to the others.
 */
export function boxAllow(policy: Policy, box: { name: string; grants?: Grant[]; local?: LocalRules; deny?: string[] }, now = Date.now()): string[] {
  const full = withLocal(policy, [box])
  const own = [...Object.keys(full.domains ?? {}), ...Object.keys(full.destinations ?? {})].filter(name => name.startsWith(`@${box.name}/`))
  const blocked = new Set(expandAllow(full, (box.deny ?? []).map(name => ({ name })), now))
  return expandAllow(full, [...(box.grants ?? []), ...own.map(name => ({ name }))], now).filter(name => !blocked.has(name))
}

const MAX_GRANT_MS = 30 * 86_400_000

/** Normalizes the grants submitted for a box. Each item is a name or {name, minutes}. Replaces the whole list. */
export function normalizeGrants(list: unknown, policy: Policy, now = Date.now()): Grant[] {
  if (!Array.isArray(list) || list.length > 32) throw new SpecError('allow must be a list of at most 32 entries')
  const known = knownNames(policy)
  const byName = new Map<string, Grant>()
  for (const item of list) {
    const grant = (typeof item === 'string' ? { name: item } : item) as { name?: unknown; minutes?: unknown; expiresAt?: unknown }
    if (!grant || typeof grant.name !== 'string' || !known.has(grant.name)) {
      throw new SpecError('allow must list names of rules or groups: ' + ([...known].join(', ') || '(none defined)'))
    }
    let expiresAt: string | undefined
    if (grant.minutes !== undefined) {
      const minutes = int(grant.minutes, 'minutes', 1, MAX_GRANT_MS / 60_000)
      expiresAt = new Date(now + minutes * 60_000).toISOString()
    } else if (grant.expiresAt !== undefined) {
      const at = Date.parse(String(grant.expiresAt))
      if (!Number.isFinite(at) || at <= now || at > now + MAX_GRANT_MS) throw new SpecError('expiresAt must be in the future and within 30 days')
      expiresAt = new Date(at).toISOString()
    }
    // A permanent grant wins over a temporary one for the same name; two temporary ones keep the later end.
    const old = byName.get(grant.name)
    if (!old) {
      byName.set(grant.name, { name: grant.name, ...(expiresAt ? { expiresAt } : {}) })
      continue
    }
    if (!old.expiresAt) continue
    byName.set(grant.name, { name: grant.name, ...(expiresAt && expiresAt > old.expiresAt ? { expiresAt } : { expiresAt: old.expiresAt }) })
  }
  return [...byName.values()]
}

/** A box's private rules and its denied names; each box has at most one of these. */
export interface Override {
  local: LocalRules
  deny: string[]
}

/** Runtime overrides for per-box autostart (`<stateDir>/autostart.json`). */
export type AutostartMap = Record<string, boolean>

export const wantedRestartPolicy = (autostart: boolean): 'unless-stopped' | 'no' =>
  autostart ? 'unless-stopped' : 'no'

export const resolveAutostart = (
  name: string,
  labels: Record<string, string> | undefined,
  overrides: AutostartMap,
): boolean => overrides[name] ?? (labels?.['provisioner.autostart'] === 'true')

/** Validates the body of `PUT /v1/boxes/:name/autostart`: `{ autostart: boolean }`. */
export function parseAutostartBody(body: unknown): boolean {
  if (!body || typeof body !== 'object' || Array.isArray(body) || typeof (body as { autostart?: unknown }).autostart !== 'boolean') {
    throw new SpecError('autostart must be a boolean')
  }
  return (body as { autostart: boolean }).autostart
}

/** Normalizes the per-box override; it replaces the whole override of the box. */
export function normalizeOverride(body: unknown, policy: Policy): Override {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('the override must be an object')
  const input = body as Record<string, unknown>
  for (const key of Object.keys(input)) if (key !== 'local' && key !== 'deny') throw new SpecError(`unknown field "${key}"`)
  const local = (input.local ?? {}) as Record<string, unknown>
  if (typeof local !== 'object' || Array.isArray(local)) throw new SpecError('local must be an object')
  for (const key of Object.keys(local)) if (key !== 'domains' && key !== 'destinations') throw new SpecError(`unknown field "local.${key}"`)
  const domains = (local.domains ?? []) as unknown[]
  const destinations = (local.destinations ?? []) as unknown[]
  const deny = (input.deny ?? []) as unknown[]
  for (const [list, label] of [[domains, 'local.domains'], [destinations, 'local.destinations'], [deny, 'deny']] as const) {
    if (!Array.isArray(list) || list.length > 16) throw new SpecError(`${label} must be a list of at most 16 entries`)
  }
  const known = knownNames(policy)
  for (const name of deny) {
    if (typeof name !== 'string' || !known.has(name)) throw new SpecError('deny must list names of rules or groups: ' + ([...known].join(', ') || '(none defined)'))
  }
  return {
    local: {
      domains: domains.map(rule => validateRule('domains', rule, policy)) as Domain[],
      destinations: destinations.map(rule => validateRule('destinations', rule, policy)) as Destination[],
    },
    deny: [...new Set(deny as string[])],
  }
}

/** A domain rule may add a header with a stored secret to the requests the box sends; over https that needs decryption. */
export function validateInject(body: unknown, hosts: string[] = []): Inject {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('inject must be an object')
  const inject = body as Record<string, unknown>
  for (const key of Object.keys(inject)) if (!['header', 'prefix', 'secret', 'plain'].includes(key)) throw new SpecError(`unknown field "inject.${key}"`)
  if (!/^[a-z][a-z0-9-]{0,40}$/i.test(String(inject.header ?? ''))) throw new SpecError('inject.header must be a header name such as authorization')
  if (inject.prefix !== undefined && (typeof inject.prefix !== 'string' || inject.prefix.length > 40 || /[\r\n]/.test(inject.prefix))) throw new SpecError('inject.prefix must be a short single-line string')
  if (!isSecretName(inject.secret)) throw new SpecError('inject.secret must be the name of a stored secret')
  if (inject.plain !== undefined && typeof inject.plain !== 'boolean') throw new SpecError('inject.plain must be true or false')
  if (hosts.some(host => host.startsWith('*.') && host.split('.').length < 3)) throw new SpecError('a wildcard host with an injected secret must have at least two labels after the star')
  return { header: String(inject.header).toLowerCase(), ...(inject.prefix ? { prefix: String(inject.prefix) } : {}), secret: inject.secret as string, ...(inject.plain ? { plain: true } : {}) }
}

/** Normalizes a rule submitted through the API. Throws SpecError on anything the policy does not allow. */
export function validateRule(type: RuleType, body: unknown, policy: Policy): Route | Destination | Domain | Group {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('the rule must be an object')
  const input = body as Record<string, unknown>
  const only = (allowed: string[]): void => {
    for (const key of Object.keys(input)) if (!allowed.includes(key)) throw new SpecError(`unknown field "${key}"`)
  }
  if (type === 'domains') {
    only(['hosts', 'ports', 'inject', 'udp'])
    if (!Array.isArray(input.hosts) || !input.hosts.length || input.hosts.length > 32) throw new SpecError('hosts must be a list of 1 to 32 host names')
    const hosts = [...new Set(input.hosts.map(host => String(host).trim().toLowerCase()))]
    for (const host of hosts) if (host !== '*' && !HOST.test(host)) throw new SpecError(`not a host name: ${host} (use a name like github.com or *.github.com; IP addresses belong in direct destinations)`)
    const ports = [...new Set((input.ports as number[] | undefined) ?? DEFAULT_PORTS)]
    if (!ports.length || ports.length > 8) throw new SpecError('ports must list 1 to 8 ports')
    for (const port of ports) int(port, 'port', 1, 65535)
    if (input.udp !== undefined && typeof input.udp !== 'boolean') throw new SpecError('udp must be true or false')
    // UDP (QUIC, for one) cannot carry an injected header: the injecting component only reads TCP.
    if (input.udp && input.inject !== undefined) throw new SpecError('a rule that injects a secret cannot allow udp')
    const rule: Domain = { hosts, ports, ...(input.udp ? { udp: true } : {}), ...(input.inject === undefined ? {} : { inject: validateInject(input.inject, hosts) }) }
    const publicWebProblem = publicWebError(rule)
    if (publicWebProblem) throw new SpecError(publicWebProblem)
    return rule
  }
  if (type === 'groups') {
    only(['rules', 'description'])
    if (!Array.isArray(input.rules) || !input.rules.length || input.rules.length > 32) throw new SpecError('rules must be a list of 1 to 32 rule names')
    const rules = [...new Set(input.rules as string[])]
    for (const rule of rules) {
      if (typeof rule !== 'string' || !(policy.routes?.[rule] || policy.destinations?.[rule] || policy.domains?.[rule])) throw new SpecError(`not a rule: ${rule} (a group holds routes, destinations and domain rules, not other groups)`)
    }
    if (input.description !== undefined && (typeof input.description !== 'string' || input.description.length > 120 || /[\r\n]/.test(input.description))) throw new SpecError('description must be one line of at most 120 characters')
    return { rules, ...(input.description ? { description: String(input.description) } : {}) }
  }
  if (type === 'routes') {
    only(['upstream', 'header', 'prefix', 'secret'])
    let url: URL
    try {
      url = new URL(String(input.upstream))
    } catch {
      throw new SpecError('upstream must be a full URL such as https://api.example.com')
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new SpecError('upstream must start with http:// or https://')
    if (!/^[a-z][a-z0-9-]{0,40}$/i.test(String(input.header ?? ''))) throw new SpecError('header must be a header name such as authorization')
    if (input.prefix !== undefined && (typeof input.prefix !== 'string' || input.prefix.length > 40 || /[\r\n]/.test(input.prefix))) throw new SpecError('prefix must be a short single-line string')
    if (!isSecretName(input.secret)) throw new SpecError('secret must be the name of a stored secret')
    return { upstream: url.origin + url.pathname.replace(/\/$/, ''), header: String(input.header).toLowerCase(), ...(input.prefix ? { prefix: String(input.prefix) } : {}), secret: input.secret }
  }
  if (type === 'destinations') {
    only(['ip', 'port'])
    if (!isIPv4(String(input.ip ?? ''))) throw new SpecError('ip must be an IPv4 address')
    if (input.ip === policy.network.gateway) throw new SpecError('that address is the bridge gateway; use a route or a domain rule instead')
    return { ip: String(input.ip), port: int(input.port, 'port', 1, 65535) }
  }
  throw new SpecError('rule type must be routes, destinations, domains or groups')
}

export const containerName = (name: string): string => `box-${name}`
export const homeVolumeName = (boxName: string): string => `sa-box-home-${boxName}`

/**
 * Filters `ContainerInspect.Mounts` down to host `bind` mounts only, hiding Docker-managed internal volumes (such as
 * `sa-box-home-<name>`) so `Box.mounts` never exposes `/var/lib/docker/volumes/...` as a host bind mount.
 */
export function visibleBoxMounts(
  mounts: { Type?: string; Source: string; Destination: string; RW: boolean }[] | null | undefined,
): { src: string; dst: string; readonly: boolean }[] {
  return (mounts ?? [])
    .filter(mount => (mount.Type ?? 'bind') === 'bind')
    .map(mount => ({ src: mount.Source, dst: mount.Destination, readonly: mount.RW === false }))
}

/** Picks the lowest free address in .10-.250 of the policy's /24; `used` holds the addresses of existing boxes. */
export function allocateIp(policy: Policy, used: Set<string>): string {
  const prefix = policy.network.subnet.replace(/\.0\/24$/, '')
  for (let last = 10; last <= 250; last++) if (!used.has(`${prefix}.${last}`)) return `${prefix}.${last}`
  throw new SpecError('no free address left in the box network')
}

/** Returns the normalized spec, or throws SpecError. `usedPorts` holds host ports already published by other boxes. */
export function validate(spec: unknown, policy: Policy, usedPorts = new Set<number>()): BoxSpec {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) throw new SpecError('spec must be an object')
  const input = spec as Record<string, unknown>
  for (const key of Object.keys(input)) if (!KNOWN.has(key)) throw new SpecError(`unknown field "${key}"`)
  if (typeof input.name !== 'string' || !NAME.test(input.name)) throw new SpecError('name must match [a-z0-9][a-z0-9-]{1,30}')
  if (typeof input.image !== 'string' || !policy.images.includes(input.image)) throw new SpecError(`image is not allowed: ${String(input.image)}`)

  const { limits } = policy
  const memoryMB = int(input.memoryMB ?? limits.defaultMemoryMB, 'memoryMB', 64, limits.memoryMB)
  const pids = int(input.pids ?? limits.defaultPids, 'pids', 16, limits.pids)
  const cpus = (input.cpus ?? limits.defaultCpus) as number
  if (typeof cpus !== 'number' || !(cpus > 0 && cpus <= limits.cpus)) throw new SpecError(`cpus must be in (0, ${limits.cpus}]`)

  const rwRoots = policy.rwRoots.map(real)
  const roRoots = [...rwRoots, ...policy.roRoots.map(real)]
  const mounts: Mount[] = []
  const mountList = (input.mounts ?? []) as Record<string, unknown>[]
  if (!Array.isArray(mountList) || mountList.length > 16) throw new SpecError('mounts must be an array of at most 16')
  for (const mount of mountList) {
    if (!mount || typeof mount.src !== 'string' || typeof mount.dst !== 'string') throw new SpecError('a mount needs src and dst')
    if (!SAFE_PATH.test(mount.src) || !SAFE_PATH.test(mount.dst)) throw new SpecError(`mount paths must be absolute and use only letters, digits, _ . / -: ${mount.src} -> ${mount.dst}`)
    const src = real(mount.src)
    const readonly = mount.ro !== false
    if (!(readonly ? roRoots : rwRoots).some(root => under(root, src))) {
      throw new SpecError(`${readonly ? 'read-only' : 'writable'} mount source is outside the allowed roots: ${mount.src}`)
    }
    mounts.push({ src, dst: mount.dst, readonly })
  }
  if (new Set(mounts.map(mount => mount.dst)).size !== mounts.length) throw new SpecError('two mounts share a destination')

  const env = (input.env ?? {}) as Record<string, unknown>
  if (typeof env !== 'object' || Array.isArray(env) || Object.keys(env).length > 50) throw new SpecError('env must be an object of at most 50 entries')
  for (const [key, value] of Object.entries(env)) {
    if (!ENV_KEY.test(key)) throw new SpecError(`bad env name: ${key}`)
    if (typeof value !== 'string' || value.length > 4096) throw new SpecError(`env ${key} must be a string of at most 4096 characters`)
  }

  const network = (input.network ?? 'none') as 'none' | 'allowlist'
  if (network !== 'none' && network !== 'allowlist') throw new SpecError('network must be "none" or "allowlist"')
  const known = knownNames(policy)
  const allow = (input.allow ?? []) as unknown[]
  if (!Array.isArray(allow) || allow.length > 16 || allow.some(name => typeof name !== 'string' || !known.has(name))) {
    throw new SpecError(`allow must list names from the policy: ${[...known].join(', ') || '(none defined)'}`)
  }
  if (allow.length && network === 'none') throw new SpecError('a box with network "none" cannot allow anything')

  const ports = (input.ports ?? []) as { host?: unknown; container?: unknown }[]
  if (!Array.isArray(ports) || ports.length > 8) throw new SpecError('ports must be an array of at most 8')
  if (ports.length && network === 'none') throw new SpecError('a box with network "none" cannot publish ports')
  const [low, high] = policy.hostPorts
  const seen = new Set<number>()
  const normalizedPorts = ports.map(port => {
    const host = int(port?.host, 'host port', low, high)
    const container = int(port?.container, 'container port', 1, 65535)
    if (usedPorts.has(host) || seen.has(host)) throw new SpecError(`host port ${host} is already in use`)
    seen.add(host)
    return { host, container }
  })

  const cmd = (input.cmd ?? []) as unknown[]
  if (!Array.isArray(cmd) || cmd.length > 20 || cmd.some(item => typeof item !== 'string' || item.length > 1024)) throw new SpecError('cmd must be an array of at most 20 strings')
  if (input.autostart !== undefined && typeof input.autostart !== 'boolean') throw new SpecError('autostart must be a boolean')
  if (input.ephemeral !== undefined && typeof input.ephemeral !== 'boolean') throw new SpecError('ephemeral must be a boolean')

  return {
    name: input.name,
    ...(input.repo === undefined ? {} : { repo: validateRepo(input.repo) }),
    image: input.image,
    mounts,
    env: env as Record<string, string>,
    ports: normalizedPorts,
    memoryMB,
    pids,
    cpus,
    network,
    allow: [...new Set(allow as string[])],
    cmd: cmd as string[],
    autostart: (input.autostart as boolean | undefined) ?? true,
    ...(typeof input.ephemeral === 'boolean' ? { ephemeral: input.ephemeral } : {}),
  }
}

export interface CreateTrust {
  bundle: string
  cert: string
}

export const DOCKER_IMAGE = 'sa-repo-docker:0'
export const DOCKER_INIT = '/usr/local/bin/truebot-docker-init'

/** The old runsc default predates the built-in Docker image. */
export function withBuiltInDockerImage(policy: Policy): string[] {
  const { images } = policy
  return policy.runtime === 'runsc' && !policy.imagesExplicit && images.length === 1 && images[0] === 'sa-repo:0'
    ? [...images, DOCKER_IMAGE]
    : [...images]
}

export const isDockerImage = (image: string, labels?: Record<string, string> | null): boolean =>
  image === DOCKER_IMAGE || labels?.['provisioner.docker'] === '1'

export function dockerRuntime(policy: Policy): string {
  const runtime = policy.dindRuntime ?? (policy.runtime === 'runsc' ? 'runsc-dind' : '')
  if (!/^runsc[\w.-]*$/.test(runtime)) throw new SpecError('Docker boxes require a gVisor runtime such as runsc-dind registered in /etc/docker/daemon.json')
  if (policy.user !== '1000:1000') throw new SpecError('Docker boxes require policy.user 1000:1000 to match the Docker image init user')
  return runtime
}

/**
 * The body of `POST /containers/create` for a validated spec. The hardening is fixed here: no capability, no privilege
 * escalation, the policy's runtime and user, and the box network only when the box is an allowlist box.
 */
export function createConfig(spec: BoxSpec, policy: Policy, ip: string | undefined, resolv: string | undefined, trust: CreateTrust | null): unknown {
  const docker = spec.docker === true
  const runtime = docker ? dockerRuntime(policy) : policy.runtime
  const binds = spec.mounts.map(mount => `${mount.src}:${mount.dst}${mount.readonly ? ':ro' : ''}`)
  if (resolv) binds.push(`${resolv}:/etc/resolv.conf:ro`)
  if (trust && ip) binds.push(`${trust.bundle}:${TRUST_BUNDLE}:ro`, `${trust.cert}:${TRUST_CERT}:ro`)
  const hasHomeMount = spec.mounts.some(m => m.dst === '/home/ubuntu' || m.dst.startsWith('/home/ubuntu/'))
  const env = Object.entries(spec.env).map(([key, value]) => `${key}=${value}`)
  if (trust && ip) {
    // After the spec's own variables, so these win: curl, git, Python and Node all read one of them.
    env.push(`SSL_CERT_FILE=${TRUST_BUNDLE}`, `REQUESTS_CA_BUNDLE=${TRUST_BUNDLE}`, `NODE_EXTRA_CA_CERTS=${TRUST_CERT}`, `GIT_SSL_CAINFO=${TRUST_BUNDLE}`)
  }
  const portBindings: Record<string, { HostIp: string; HostPort: string }[]> = {}
  for (const port of spec.ports) portBindings[`${port.container}/tcp`] = [{ HostIp: policy.bindHost, HostPort: String(port.host) }]
  const labels: Record<string, string> = {
    provisioner: '1',
    'provisioner.name': spec.name,
    'provisioner.autostart': String(spec.autostart),
    'provisioner.allow': spec.allow.join(','),
    ...(spec.ephemeral ? { 'provisioner.ephemeral': '1' } : {}),
    ...(ip ? { 'provisioner.ip': ip } : {}),
    ...(docker ? { 'provisioner.docker': '1', 'provisioner.exec_user': policy.user } : {}),
  }
  return {
    Image: spec.image,
    ...(docker ? { User: '0:0', Entrypoint: [DOCKER_INIT] } : {}),
    Cmd: spec.cmd.length ? spec.cmd : docker ? ['/usr/bin/sleep', 'infinity'] : [],
    Env: env,
    Labels: labels,
    HostConfig: {
      Runtime: runtime,
      ...(docker ? {
        CapAdd: ['ALL'],
        SecurityOpt: ['seccomp=unconfined'],
        Tmpfs: { '/var/lib/docker': 'rw,exec,nosuid,nodev' },
      } : { CapDrop: ['ALL'], SecurityOpt: ['no-new-privileges'], User: policy.user }),
      Memory: spec.memoryMB * 1048576,
      MemorySwap: spec.memoryMB * 1048576,
      PidsLimit: spec.pids,
      NanoCpus: Math.round(spec.cpus * 1e9),
      RestartPolicy: { Name: wantedRestartPolicy(spec.autostart && !docker) },
      NetworkMode: spec.network === 'none' ? 'none' : policy.network.name,
      Binds: binds,
      ...(hasHomeMount || spec.ephemeral ? {} : { Mounts: [{ Type: 'volume', Source: homeVolumeName(spec.name), Target: '/home/ubuntu' }] }),
      ...(Object.keys(portBindings).length ? { PortBindings: portBindings } : {}),
    },
    ...(ip ? { NetworkingConfig: { EndpointsConfig: { [policy.network.name]: { IPAMConfig: { IPv4Address: ip } } } } } : {}),
  }
}

/** The two files a box needs to trust the gateway's injection CA, when sa-netd has made them. */
export function readTrust(stateDir: string): CreateTrust | null {
  const bundle = `${stateDir}/inject-ca/bundle.pem`
  const cert = `${stateDir}/inject-ca/ca.pub.crt`
  return isFile(bundle) && isFile(cert) ? { bundle, cert } : null
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile()
  } catch {
    return false
  }
}

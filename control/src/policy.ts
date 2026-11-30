// The policy: what the provisioner may do, and the rules a box's grants can name.
//
// Only the parts the control plane decides are modelled here. The network half (subnet, gateway address, kernel, host
// ports) is passed through untouched to `sa-netd`, which owns it; this file must not grow an opinion about it.
import { readFileSync } from 'node:fs'
import { int } from './util.ts'

export interface Inject {
  header: string
  prefix?: string
  secret: string
  plain?: boolean
}

export interface Domain {
  hosts: string[]
  ports?: number[]
  udp?: boolean
  inject?: Inject
}

export interface Destination {
  ip: string
  port: number
}

export interface Route {
  upstream: string
  header: string
  prefix?: string
  secret: string
}

export interface Group {
  rules: string[]
  description?: string
}

export interface Kernel {
  name?: string
  path?: string
  binary?: string
}

export interface Limits {
  memoryMB: number
  pids: number
  cpus: number
  defaultMemoryMB: number
  defaultPids: number
  defaultCpus: number
}

export interface Policy {
  listen: { host: string; port: number }
  tokenFile: string
  stateDir: string
  runtime: string
  dindRuntime?: string
  protectedBoxes?: string[]
  user: string
  bindHost: string
  /** `[first, last]` host ports the gateway publishes once, for the agent's own port claims. */
  hostPorts: [number, number]
  images: string[]
  /** Records an explicit allowlist that would otherwise be recognized as the legacy default. */
  imagesExplicit?: true
  rwRoots: string[]
  roRoots: string[]
  /** The mount roots a `boxes`-scoped API key may use instead of rwRoots / roRoots. Absent: such a key can mount nothing. */
  keyRwRoots?: string[]
  keyRoRoots?: string[]
  limits: Limits
  network: { name: string; subnet: string; gateway: string; bridge: string }
  gateway: { host: string; port: number; upstreamDns?: string[]; kernel?: Kernel }
  routes?: Record<string, Route>
  destinations?: Record<string, Destination>
  domains?: Record<string, Domain>
  groups?: Record<string, Group>
}

/** Rules added through the API and stored in `<stateDir>/rules.json`. */
export interface RuntimeRules {
  routes?: Record<string, Route>
  destinations?: Record<string, Destination>
  domains?: Record<string, Domain>
  groups?: Record<string, Group>
}

export type RuleType = 'routes' | 'destinations' | 'domains' | 'groups'

export const RULE_TYPES: RuleType[] = ['routes', 'destinations', 'domains', 'groups']

export const RULE_NAME = /^[a-z0-9][a-z0-9-]{0,30}$/
export const SECRET_NAME = /^[a-z0-9][a-z0-9-]{0,40}$/
/** A host name with at least one dot, optionally `*.` to cover every name below it. IP addresses are destinations. */
export const HOST = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/
export const DEFAULT_PORTS = [443, 80]

/** A bare wildcard uses the gateway's public HTTP/HTTPS relay. */
export function publicWebError(rule: Domain): string | undefined {
  if (!rule.hosts.includes('*')) return
  const ports = rule.ports ?? DEFAULT_PORTS
  if (rule.hosts.length !== 1 || rule.inject !== undefined || rule.udp || !Array.isArray(ports) || !ports.length || ports.some(port => !DEFAULT_PORTS.includes(port))) {
    return "'*' must be the only host and can only allow TCP ports 80 and 443 without injection"
  }
}

export const isSecretName = (name: unknown): name is string => typeof name === 'string' && SECRET_NAME.test(name)

/** The policy plus the rules added at runtime: a runtime rule of the same name wins, which is how a built-in is overridden. */
export function effectivePolicy(policy: Policy, rules: RuntimeRules = {}): Policy {
  return {
    ...policy,
    routes: { ...policy.routes, ...rules.routes },
    destinations: { ...policy.destinations, ...rules.destinations },
    domains: { ...policy.domains, ...rules.domains },
    groups: { ...policy.groups, ...rules.groups },
  }
}

/** Every rule and group name the policy defines. */
export function knownNames(policy: Policy): Set<string> {
  return new Set([
    ...Object.keys(policy.routes ?? {}),
    ...Object.keys(policy.destinations ?? {}),
    ...Object.keys(policy.domains ?? {}),
    ...Object.keys(policy.groups ?? {}),
  ])
}

/**
 * Reads and validates the policy before it is applied.
 */
export function readPolicy(file: string): Policy {
  const policy = JSON.parse(readFileSync(file, 'utf8')) as Policy
  checkPolicy(policy)
  return policy
}

export function checkPolicy(policy: Policy): void {
  if (policy.protectedBoxes !== undefined && (!Array.isArray(policy.protectedBoxes) ||
    policy.protectedBoxes.some(name => typeof name !== 'string' || !name.trim()))) {
    throw new Error('policy.protectedBoxes must be an array of non-empty strings')
  }
  if (policy.dindRuntime !== undefined && (typeof policy.dindRuntime !== 'string' || !/^runsc[\w.-]*$/.test(policy.dindRuntime))) {
    throw new Error('policy.dindRuntime must name a runsc runtime')
  }
  if (!/^\d+\.\d+\.\d+\.0\/24$/.test(policy.network?.subnet ?? '')) throw new Error('policy.network.subnet must be an a.b.c.0/24 network')
  const names = [...Object.keys(policy.routes ?? {}), ...Object.keys(policy.destinations ?? {}), ...Object.keys(policy.domains ?? {}), ...Object.keys(policy.groups ?? {})]
  if (new Set(names).size !== names.length) throw new Error('a route, a destination, a domain rule and a group share a name')
  if (names.includes('web-docs') && !policy.groups?.['web-docs']) throw new Error('web-docs is reserved for the public web group')
  for (const [name, group] of Object.entries(policy.groups ?? {})) {
    if (!RULE_NAME.test(name)) throw new Error(`bad group name ${name}`)
    if (!Array.isArray(group.rules) || !group.rules.length) throw new Error(`group ${name} must list existing rules (a group cannot contain a group)`)
    for (const rule of group.rules) {
      if (!(policy.routes?.[rule] || policy.destinations?.[rule] || policy.domains?.[rule])) throw new Error(`group ${name} must list existing rules (a group cannot contain a group)`)
      if (name === 'web-docs') {
        const domain = policy.domains?.[rule]
        if (!Array.isArray(domain?.hosts) || domain.hosts[0] !== '*' || publicWebError(domain)) throw new Error('web-docs must only grant public web domain rules without injection')
      }
    }
  }
  for (const [name, rule] of Object.entries(policy.domains ?? {})) {
    if (!RULE_NAME.test(name)) throw new Error(`bad domain rule name ${name}`)
    if (!Array.isArray(rule.hosts) || !rule.hosts.length || rule.hosts.some(host => host !== '*' && !HOST.test(host))) throw new Error(`domain rule ${name} needs a list of host names`)
    const publicWebProblem = publicWebError(rule)
    if (publicWebProblem) throw new Error(`domain rule ${name}: ${publicWebProblem}`)
    for (const port of rule.ports ?? DEFAULT_PORTS) int(port, `domain rule ${name} port`, 1, 65535)
  }
  for (const [name, route] of Object.entries(policy.routes ?? {})) {
    if (!RULE_NAME.test(name)) throw new Error(`bad route name ${name}`)
    if (!isSecretName(route.secret) || !route.upstream || !route.header) throw new Error(`route ${name} needs upstream, header and a valid secret name`)
    new URL(route.upstream)
  }
  for (const [name, dest] of Object.entries(policy.destinations ?? {})) {
    if (dest.ip === policy.network?.gateway) throw new Error(`destination ${name} points at the bridge gateway; use a route instead`)
    int(dest.port, `destination ${name} port`, 1, 65535)
  }
  if ((Object.keys(policy.routes ?? {}).length || Object.keys(policy.domains ?? {}).length) && !policy.gateway?.port) throw new Error('routes and domain rules need policy.gateway.port')
  if (policy.gateway?.port === 7890) throw new Error('policy.gateway.port 7890 is reserved for the HTTP proxy')
  const dns = policy.gateway?.upstreamDns
  if (dns !== undefined && (!Array.isArray(dns) || !dns.length || dns.some(server => !/^\d+\.\d+\.\d+\.\d+$/.test(server)))) throw new Error('policy.gateway.upstreamDns must be a list of IPv4 addresses')
  if (policy.gateway?.host && policy.gateway.host !== policy.network?.gateway) throw new Error('policy.gateway.host must be the network gateway address (the gateway container owns it)')
}

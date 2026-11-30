// The gateway container, as far as the control plane is concerned.
//
// Everything about *what* the gateway is lives in `sa-netd` (Rust): the networks, the container, the host rules, the
// mihomo configuration, the host route. This module only asks it to make that true again, and tells a running gateway to
// reload a configuration it wrote a moment ago. Keeping the ownership there is the point: one program decides, so the
// control plane can never act on an idea of the network that the gateway does not share.
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { execInFull, inspect } from './docker.ts'

export const GATEWAY_CONTAINER = 'sa-gateway'
/** The configuration inside the gateway container; sa-netd writes it from the state directory. */
const GATEWAY_CONFIG = '/etc/mihomo/config.yaml'
const NETD = process.env.SA_NETD ?? '/usr/local/bin/sa-netd'

/** What `sa-netd ensure` reports. */
export interface EnsureResult {
  gateway: { container: string; gatewayAddress: string; containerAddress: string; replaced: boolean; spec: string; startedAt?: string | null }
  network: { name: string; subnet: string; bridge: string; created: boolean; hostAddress: string }
  outer: { name: string; created: boolean }
  files: { configChanged: boolean; scriptChanged: boolean }
  trustBundle: string | null
  antiSpoof?: { active: boolean; protectedBoxes: number; protectedIps: string[] }
  boxes: { ip: string; allow: string[] }[]
}

/**
 * Makes the network, the gateway container and the host rules match the policy and the boxes on disk. Idempotent: a
 * second run with nothing changed reports `replaced: false` and `configChanged: false`.
 */
export async function ensureNetwork(policyFile: string, stateDir: string): Promise<EnsureResult> {
  const run = promisify(execFile)
  const { stdout } = await run(NETD, ['ensure', '--policy', policyFile, '--state-dir', stateDir], { maxBuffer: 8_000_000 })
  return JSON.parse(stdout) as EnsureResult
}

/**
 * Loads the configuration file again, in place. Only used when the file actually changed: a reload is cheap but it ends
 * the connections the gateway holds, so a caller that merely moved a rule waits for the next one.
 */
export async function reloadGateway(): Promise<number> {
  // mihomo only loads a config *path* under its home directory or SAFE_PATHS; /etc/mihomo is neither, so `{path}` is
  // refused with 400 ("path is not subpath of home directory"). The file is read from the container and sent as
  // `{payload}` instead, through stdin so a large config is not limited by the size of one argv string.
  const read = await execInFull(GATEWAY_CONTAINER, ['cat', GATEWAY_CONFIG])
  if (read.exitCode !== 0 || !read.stdout.length) throw new Error(`cannot read ${GATEWAY_CONFIG} in the gateway: ${read.stderr.trim().slice(0, 200) || `cat exit ${read.exitCode}`}`)
  const { stdout, stderr, exitCode } = await execInFull(GATEWAY_CONTAINER, [
    'curl', '-s', '-w', '\n%{http_code}',
    '-X', 'PUT', '-H', 'Content-Type: application/json',
    '--data-binary', '@-',
    'http://127.0.0.1:9090/configs?force=true',
  ], JSON.stringify({ payload: read.stdout.toString('utf8') }))
  const text = stdout.toString('utf8').trim()
  const status = text.slice(text.lastIndexOf('\n') + 1)
  if (exitCode !== 0 || status !== '204') throw new Error(`the gateway refused its configuration: ${text.slice(0, 200) || stderr.trim().slice(0, 200) || `curl exit ${exitCode}`}`)
  // Loading new rules does not end what the old ones let through: a revoked grant would keep its open downloads and
  // streams until they finish by themselves. So every connection whose rule is gone is closed right after the load.
  const closed = await closeDisallowed()
  if (closed) console.log(`${new Date().toISOString()} gateway: closed ${closed} connection(s) the new rules no longer allow`)
  return closed
}

interface MihomoRule { type: string; payload: string; proxy: string }
interface MihomoConnection { id: string; rule: string; rulePayload: string; chains: string[]; metadata: { sourceIP: string; host: string } }

const controller = async <T>(path: string): Promise<T> => {
  const { stdout, exitCode } = await execInFull(GATEWAY_CONTAINER, ['curl', '-s', '-f', `http://127.0.0.1:9090${path}`])
  if (exitCode !== 0) throw new Error(`the gateway's controller did not answer ${path} (curl exit ${exitCode})`)
  return JSON.parse(stdout.toString('utf8')) as T
}

/**
 * Closes every open connection whose rule is not in the configuration the gateway now runs. A connection is kept only
 * when a loaded rule has the same type, payload and target as the one it matched when it opened: every rule names its
 * box's address, so a revoked grant, an expired one, a narrowed host list or a target that changed (DIRECT to the
 * injector, say) all end the connections the old rule allowed. A rule that still exists unchanged keeps its connections.
 * Returns how many were closed.
 */
export async function closeDisallowed(): Promise<number> {
  const { rules } = await controller<{ rules: MihomoRule[] }>('/rules')
  if (!rules?.length) throw new Error('the gateway reported no rules; not closing anything on an empty answer')
  const loaded = new Set(rules.map(rule => `${rule.type}\u0000${rule.payload}\u0000${rule.proxy}`))
  const { connections } = await controller<{ connections: MihomoConnection[] | null }>('/connections')
  const stale = (connections ?? []).filter(connection => {
    const target = connection.chains?.[connection.chains.length - 1] ?? ''
    return !loaded.has(`${connection.rule}\u0000${connection.rulePayload}\u0000${target}`)
  })
  if (!stale.length) return 0
  const { stdout } = await execInFull(GATEWAY_CONTAINER, [
    'sh', '-c', 'for id in "$@"; do curl -s -o /dev/null -w "%{http_code}\\n" -X DELETE "http://127.0.0.1:9090/connections/$id"; done', 'sh',
    ...stale.map(connection => connection.id),
  ])
  return stdout.toString('utf8').split('\n').filter(code => code.trim() === '204').length
}

/** Current Docker start generation, including restarts that finish between health checks. */
export async function gatewayRunning(): Promise<{ running: boolean; startedAt: string }> {
  try {
    const { Running, StartedAt } = (await inspect(GATEWAY_CONTAINER)).State
    return { running: Running, startedAt: StartedAt }
  } catch {
    return { running: false, startedAt: '' }
  }
}

export interface Deny {
  at: string
  source: string
  target: string
  reason: string
}

const DENY_LINE = /(?:^|\s)time="([^"]+)".*\[(TCP|UDP)\] ([\d.]+):\d+ --> (\S+) .*using REJECT/

/**
 * One refused connection from a mihomo log line, or null. mihomo logs a refusal as
 * `time="..." level=info msg="[TCP] 172.30.0.3:39700 --> github.com:443 match Match using REJECT"`.
 */
export function parseDeny(line: string): Deny | null {
  const match = DENY_LINE.exec(line)
  if (!match) return null
  return { at: match[1], source: match[3], target: match[4], reason: 'REJECT' }
}

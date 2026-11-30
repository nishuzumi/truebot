import { open } from 'node:fs/promises'

export interface EgressEvent {
  at: string
  box: string | null
  ip: string
  kind: 'route' | 'inject' | 'domain'
  action: 'allow' | 'deny'
  method: string
  host: string
  target: string
  rule: string | null
  status: number | null
  ms: number | null
  reason: string | null
}

const SECRET_PARAM = /token|key|secret|auth|sig|password|cookie/i
const ROUTE_LINE = /^(\S+) (\S+) (\S+) route (\S+) -> (https?:\/\/\S+) (\d{3})(?: (.+))?$/
const ROUTE_DENY_LINE = /^(\S+) deny (\S+) route (\S+): (.+)$/
const ROUTE_UPSTREAM_ERR_LINE = /^(\S+) ([A-Z]+) (\S+) route (\S+): upstream error /
const TCP_LINE = /\btime="([^"]+)".*?\bmsg="\[TCP\] (\d+\.\d+\.\d+\.\d+):\d+ --> ((?:\[[\da-f:.]+\]|[^:/?#@\\\s"]+):\d+) match .*? using ([^\s"]+)(?=[\s"]|$)/i
const TCP_DIAL_ERR_LINE = /\btime="([^"]+)".*?\bmsg="\[TCP\] dial (public-web|DIRECT) \(.+?\) (\d+\.\d+\.\d+\.\d+):(\d+) --> ((?:\[[\da-f:.]+\]|[^:/?#@\\\s"]+):\d+) error: ([^"]+)"/i
const AUDIT_BYTES = 256 * 1024
const AUDIT_LINES = 500
const GATEWAY_EVENTS = 1000

export interface ParsedGatewayEgress {
  event: EgressEvent
  /** Fixed deduplication key when retries should collapse into a single event (e.g. gVisor SYN retries). */
  dedupKey?: string
}

function sanitizeTarget(host: string, target: string): string {
  const [path, query] = target.split(/\?(.*)/s, 2)
  if (!query) return host + path
  const sanitized = query.split('&').map(field => {
    const equals = field.indexOf('=')
    if (equals < 0) return field
    // URLSearchParams decodes escaped keys, even when another escape in the key is malformed.
    const key = new URLSearchParams(field).keys().next().value
    return key && SECRET_PARAM.test(key) ? `${field.slice(0, equals + 1)}%5Bredacted%5D` : field
  })
  return `${host}${path}?${sanitized.join('&')}`
}

export function parseGatewayLine(line: string, boxesByIp: ReadonlyMap<string, string>): ParsedGatewayEgress | null {
  const route = ROUTE_LINE.exec(line)
  if (route) {
    const [, at, method, ip, name, upstream, code, statusText] = route
    const url = URL.parse(upstream)
    if (!url || !Number.isFinite(Date.parse(at))) return null
    const status = Number(code)
    return {
      event: {
        at, ip, box: boxesByIp.get(ip) ?? null, kind: 'route', method, host: name,
        target: sanitizeTarget(name, url.pathname + url.search), rule: name, status, ms: null,
        action: status < 400 ? 'allow' : 'deny', reason: status >= 400 ? statusText ?? null : null,
      },
    }
  }

  const routeDeny = ROUTE_DENY_LINE.exec(line)
  if (routeDeny) {
    const [, at, ip, name, rawReason] = routeDeny
    if (!Number.isFinite(Date.parse(at))) return null
    const noGrant = rawReason === 'no grant'
    const missingSecret = /^secret [a-z0-9-]+ is not set$/i.test(rawReason)
    if (!noGrant && !missingSecret) return null
    return {
      event: {
        at, ip, box: boxesByIp.get(ip) ?? null, kind: 'route', method: 'HTTP', host: name,
        target: name, rule: name, status: noGrant ? 403 : 502, ms: null,
        action: 'deny', reason: rawReason,
      },
    }
  }

  const routeUpstreamErr = ROUTE_UPSTREAM_ERR_LINE.exec(line)
  if (routeUpstreamErr) {
    const [, at, method, ip, name] = routeUpstreamErr
    if (!Number.isFinite(Date.parse(at))) return null
    // Never echo the reqwest error chain: it contains the raw upstream LAN authority and path.
    return {
      event: {
        at, ip, box: boxesByIp.get(ip) ?? null, kind: 'route', method, host: name,
        target: name, rule: name, status: 502, ms: null, action: 'deny', reason: 'upstream unreachable',
      },
    }
  }

  const tcp = TCP_LINE.exec(line)
  if (tcp) {
    const [, at, ip, target, rule] = tcp
    // Injection connections are represented by their HTTP audit records. Only direct, public-web and blocked TCP lines count here.
    if (rule !== 'DIRECT' && rule !== 'public-web' && rule !== 'REJECT') return null
    if (!Number.isFinite(Date.parse(at))) return null
    const denied = rule === 'REJECT'
    const host = target.slice(0, target.lastIndexOf(':')).replace(/^\[|\]$/g, '')
    return {
      event: {
        at, ip, box: boxesByIp.get(ip) ?? null, kind: 'domain', method: 'TCP', host, target, rule,
        action: denied ? 'deny' : 'allow', status: denied ? 403 : null, ms: null, reason: denied ? 'blocked' : null,
      },
    }
  }

  const dialErr = TCP_DIAL_ERR_LINE.exec(line)
  if (!dialErr) return null
  const [, at, rule, ip, srcPort, target, errText] = dialErr
  const ts = Date.parse(at)
  if (!Number.isFinite(ts)) return null
  const codeMatch = /err code:\s*(\d{3})/i.exec(errText)
  const status = codeMatch ? Number(codeMatch[1]) : 502
  const host = target.slice(0, target.lastIndexOf(':')).replace(/^\[|\]$/g, '')
  return {
    event: {
      at, ip, box: boxesByIp.get(ip) ?? null, kind: 'domain', method: 'TCP', host, target, rule,
      action: 'deny', status, ms: null, reason: status === 403 ? 'blocked' : 'dial failed',
    },
    // Collapse gVisor SYN retries on the same source socket within the same minute into one event.
    dedupKey: JSON.stringify(['dial-err', Math.floor(ts / 60_000), ip, srcPort, target, rule, status]),
  }
}

export function parseGatewayEgress(line: string, boxesByIp: ReadonlyMap<string, string>): EgressEvent | null {
  return parseGatewayLine(line, boxesByIp)?.event ?? null
}

export function parseInjectAudit(line: string): EgressEvent | null {
  let entry: Record<string, unknown> | null
  try {
    entry = JSON.parse(line)
  } catch {
    return null
  }
  if (!entry) return null
  const { at, box, ip, host, method, target, status, ms, rule, error } = entry
  if (typeof at !== 'string' || !Number.isFinite(Date.parse(at)) || typeof ip !== 'string' ||
      typeof host !== 'string' || typeof method !== 'string' || typeof target !== 'string') return null
  return {
    at, ip, box: typeof box === 'string' ? box : null, kind: 'inject', host, method,
    target: sanitizeTarget(host, target), rule: typeof rule === 'string' ? rule : null,
    action: !error && typeof status === 'number' && status < 400 ? 'allow' : 'deny',
    status: typeof status === 'number' ? status : null, ms: typeof ms === 'number' ? ms : null,
    reason: typeof error === 'string' ? error : null,
  }
}

/** Reads up to `maxLines` audit entries from the tail of one file descriptor, safe across concurrent rotation. */
async function readAuditFile(file: string, maxLines: number): Promise<EgressEvent[]> {
  if (maxLines <= 0) return []
  try {
    const audit = await open(file, 'r')
    try {
      const { size } = await audit.stat()
      if (size === 0) return []
      // Read one extra byte to tell whether the tail starts on a line boundary.
      const buffer = Buffer.allocUnsafe(Math.min(size, AUDIT_BYTES + 1))
      const start = size - buffer.length
      const { bytesRead } = await audit.read(buffer, 0, buffer.length, start)
      let first = 0
      if (size > AUDIT_BYTES) {
        first = buffer.subarray(0, bytesRead).indexOf(10) + 1
        if (first === 0) return []
      }
      const lines = buffer.toString('utf8', first, bytesRead).trimEnd().split('\n')
      const events: EgressEvent[] = []
      for (const line of lines.slice(-maxLines)) {
        const event = parseInjectAudit(line)
        if (event) events.push(event)
      }
      return events
    } finally {
      await audit.close()
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw error
  }
}

/** Reads the tail of the current audit file, falling back to the rotated `.1` file right after rotation. */
export async function readInjectAudit(file: string): Promise<EgressEvent[]> {
  const current = await readAuditFile(file, AUDIT_LINES)
  if (current.length >= AUDIT_LINES) return current
  const previous = await readAuditFile(`${file}.1`, AUDIT_LINES - current.length)
  return previous.length ? [...previous, ...current] : current
}

/** Keeps the most recent gateway log entries in ingestion order and deduplicates overlapping reads. */
export class GatewayEgressHistory {
  private readonly events = new Map<string, EgressEvent>()

  private put(key: string, event: EgressEvent): void {
    if (this.events.has(key)) return
    this.events.set(key, event)
    if (this.events.size > GATEWAY_EVENTS) this.events.delete(this.events.keys().next().value!)
  }

  private baseKey(event: EgressEvent): string {
    const { at, ip, kind, target, method, status } = event
    return JSON.stringify([at, ip, kind, target, method, status])
  }

  add(event: EgressEvent, dedupKey?: string): void {
    this.put(dedupKey ?? this.baseKey(event), event)
  }

  /**
   * Adds one gateway log poll batch. Identical lines within the same batch (e.g. multiple 1-second `sa-routes`
   * completions in the same second) receive distinct per-batch occurrence indices, while overlapping polls
   * re-reading that second produce the same occurrence indices and are deduplicated.
   */
  addBatch(items: Iterable<ParsedGatewayEgress | EgressEvent>): void {
    const counts = new Map<string, number>()
    for (const item of items) {
      const parsed = 'event' in item ? item : { event: item }
      if (parsed.dedupKey) {
        this.put(parsed.dedupKey, parsed.event)
        continue
      }
      const base = this.baseKey(parsed.event)
      const seq = counts.get(base) ?? 0
      counts.set(base, seq + 1)
      this.put(seq === 0 ? base : `${base}#${seq}`, parsed.event)
    }
  }

  values(): Iterable<EgressEvent> {
    return this.events.values()
  }
}

function newestFirst(a: string, b: string): number {
  // Mihomo may log sub-millisecond timestamps. The other producers write UTC seconds or milliseconds.
  return Date.parse(b) - Date.parse(a) || b.replace(/Z$/, '').localeCompare(a.replace(/Z$/, ''))
}

const SECOND_LEVEL_LABELS: Record<string, true> = {
  co: true, com: true, net: true, org: true, gov: true, edu: true, ac: true, ne: true, or: true,
}

export function rootDomainOf(host: string, kind: EgressEvent['kind']): string {
  if (kind === 'route') return host.trim()
  let name = host.trim().toLowerCase()
  if (name.startsWith('[')) name = name.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1')
  else if (name.indexOf(':') === name.lastIndexOf(':')) name = name.replace(/:\d+$/, '')
  name = name.replace(/\.+$/, '')
  if (!name.includes('.') || name.includes(':') || /^\d+(\.\d+){3}$/.test(name)) return name
  const labels = name.split('.').filter(Boolean)
  const take = labels.length >= 3 && Object.hasOwn(SECOND_LEVEL_LABELS, labels.at(-2)!) && labels.at(-1)!.length === 2 ? 3 : 2
  return labels.slice(-take).join('.')
}

function targetKey(event: EgressEvent): string {
  return event.kind === 'domain' ? event.target : event.target.split('?', 1)[0]
}

const MAX_DATE_MS = 8_640_000_000_000_000

function timestamp(value: string | null): number | undefined {
  const text = value?.trim() ?? ''
  const ms = /^[+-]?\d+$/.test(text) ? Number(text)
    : /^\d{4}-\d{2}-\d{2}(?:T|$)/.test(text) ? Date.parse(text) : NaN
  return Math.abs(ms) <= MAX_DATE_MS ? ms : undefined
}

type TimeBucket = { from: string; to: string; count: number; allowed: number; denied: number }

function timeBuckets(events: EgressEvent[], from: number, to: number, slices: number): TimeBucket[] {
  const count = Math.min(slices, to - from)
  const step = (to - from) / count
  // Round up internal boundaries so the serialized ranges partition integer epoch milliseconds without zero-width duplicates.
  const ends = Array.from({ length: count }, (_, i) => i === count - 1 ? to : Math.ceil(from + (i + 1) * step))
  const buckets = ends.map((end, i) => ({
    from: new Date(i === 0 ? from : ends[i - 1]).toISOString(), to: new Date(end).toISOString(),
    count: 0, allowed: 0, denied: 0,
  }))
  for (const event of events) {
    const at = Date.parse(event.at)
    if (at < from) continue
    const index = ends.findIndex(end => at < end)
    if (index === -1) continue
    const bucket = buckets[index]
    bucket.count++
    if (event.action === 'allow') bucket.allowed++
    else bucket.denied++
  }
  return buckets
}

type TargetSummary = {
  target: string
  host: string
  rootDomain: string
  kind: EgressEvent['kind']
  count: number
  allowed: number
  denied: number
  boxes: Set<string>
  lastStatus: number | null
  lastAt: string
}

export function egressView(history: Iterable<EgressEvent>, params: URLSearchParams) {
  const box = params.get('box')
  const action = params.get('action')
  const kind = params.get('kind')
  const query = params.get('q')?.trim().toLowerCase()
  const target = params.get('target')
  const from = timestamp(params.get('from'))
  const to = timestamp(params.get('to'))
  let windowFrom = timestamp(params.get('windowFrom'))
  let windowTo = timestamp(params.get('windowTo'))
  const slices = params.get('slices')
  const requestedSlices = Number(slices?.trim() || 6)
  const sliceCount = Number.isFinite(requestedSlices) ? Math.max(2, Math.min(12, Math.trunc(requestedSlices))) : 6
  const requestedLimit = Number(params.get('limit') || 200)
  const limit = Number.isFinite(requestedLimit) ? Math.max(1, Math.min(500, Math.trunc(requestedLimit))) : 200
  const baseEvents = Array.from(history).filter(event => {
    if (box && event.box !== box) return false
    if ((action === 'allow' || action === 'deny') && event.action !== action) return false
    if ((kind === 'route' || kind === 'inject' || kind === 'domain') && event.kind !== kind) return false
    if (target !== null && targetKey(event) !== target) return false
    return !query || [event.target, event.host, event.rule, event.box, event.method, event.reason]
      .some(value => value?.toLowerCase().includes(query))
  })

  const wantBuckets = slices !== null || params.has('windowFrom') || params.has('windowTo')
  const invalidExplicitWindow = windowFrom !== undefined && windowTo !== undefined && windowTo <= windowFrom
  if (wantBuckets && !invalidExplicitWindow && (windowFrom === undefined || windowTo === undefined || !params.has('to'))) {
    let min = Infinity
    let max = -Infinity
    for (const event of baseEvents) {
      const at = Date.parse(event.at)
      if (!Number.isFinite(at)) continue
      if (at < min) min = at
      if (at > max) max = at
    }
    if (min <= max) {
      if (windowFrom === undefined && !params.has('windowFrom')) windowFrom = min
      if (windowTo === undefined && !params.has('windowTo')) {
        windowTo = Math.min(MAX_DATE_MS, max + (windowFrom === max ? 60_000 : 1))
      } else if (!params.has('to') && windowTo !== undefined && max >= windowTo) {
        windowTo = Math.min(MAX_DATE_MS, max + 1)
      }
      if (windowFrom !== undefined && windowTo !== undefined && windowFrom === windowTo) {
        windowTo = Math.min(MAX_DATE_MS, windowFrom + 60_000)
      }
    }
  }
  const buckets = wantBuckets && windowFrom !== undefined && windowTo !== undefined && windowTo > windowFrom
    ? timeBuckets(baseEvents, windowFrom, windowTo, sliceCount) : []
  const events = (from === undefined && to === undefined ? baseEvents : baseEvents.filter(event => {
    const at = Date.parse(event.at)
    return (from === undefined || at >= from) && (to === undefined || at < to)
  })).sort((a, b) => newestFirst(a.at, b.at))

  let allowed = 0
  const targets = new Map<string, TargetSummary>()
  for (const event of events) {
    const target = targetKey(event)
    let group = targets.get(target)
    if (!group) {
      group = {
        target, host: event.host, kind: event.kind, count: 0, allowed: 0, denied: 0,
        rootDomain: rootDomainOf(event.host, event.kind),
        boxes: new Set(), lastStatus: event.status, lastAt: event.at,
      }
      targets.set(target, group)
    }
    group.count++
    if (event.action === 'allow') {
      group.allowed++
      allowed++
    } else {
      group.denied++
    }
    if (event.box) group.boxes.add(event.box)
  }
  const byTarget = Array.from(targets.values())
    .sort((a, b) => b.count - a.count || newestFirst(a.lastAt, b.lastAt))
    .slice(0, 200)
    .map(group => ({ ...group, boxes: Array.from(group.boxes).sort() }))
  return {
    summary: {
      total: events.length, allowed, denied: events.length - allowed, uniqueTargets: targets.size, byTarget,
      ...(wantBuckets ? { buckets } : {}),
    },
    events: events.slice(0, limit),
  }
}

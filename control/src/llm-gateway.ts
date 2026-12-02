import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { join } from 'node:path'
import type { Policy, Route } from './policy.ts'
import { RepoEnvs, validateRepo } from './repo-envs.ts'
import { HttpError, SpecError, readJson, writeJson } from './util.ts'

const idPattern = /^[a-z0-9][a-z0-9-]{0,30}$/

function gatewayOwner(policy: Policy): { uid: number; gid: number } | undefined {
  if (process.getuid?.() !== 0) return undefined
  const match = /^(\d+):(\d+)$/.exec(policy.user ?? '')
  return match ? { uid: Number(match[1]), gid: Number(match[2]) } : undefined
}

type Upstream = Route & { id: string; label: string; routeName: string; pathPrefix: string; models: string[]; defaultModel?: string; enabled: boolean; updatedAt: string; source: 'custom' | 'synced' }
type Key = { id: string; name: string; repo: string; upstreamId: string; allowedModels: string[]; enabled: boolean; expiresAt: string | null; keyHash: string; keyPrefix: string; createdAt: string }
type State = { upstreams: Record<string, Upstream>; keys: Key[] }
type HighRiskEnv = { key: string; value: string; repo: string }

export function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new SpecError('expected object')
  return value as Record<string, unknown>
}

export function text(value: unknown, name: string, max = 200, min = 1): string {
  if (typeof value !== 'string' || value.length < min || value.length > max || /[\x00-\x1f\x7f]/.test(value)) throw new SpecError(`invalid ${name}`)
  return value
}

function flag(value: unknown, name: string): boolean {
  if (typeof value !== 'boolean') throw new SpecError(`invalid ${name}`)
  return value
}

function models(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 200) throw new SpecError('invalid models')
  return [...new Set(value.map(item => text(item, 'model')))]
}

function expiry(value: unknown): string | null {
  if (value === null) return null
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z$/.test(value) || !Number.isFinite(Date.parse(value))) throw new SpecError('invalid expiresAt')
  return new Date(value).toISOString()
}

function publicKey({ keyHash: _hash, ...key }: Key) { return key }

/** Stores LLM gateway registrations and writes the per-box state consumed by the Rust gateway. */
export class LlmGateway {
  private readonly stateDir: string
  private readonly repoEnvs: RepoEnvs
  private readonly policy: () => Policy
  private readonly own: (paths: string[]) => void

  constructor(stateDir: string, repoEnvs: RepoEnvs, policy: () => Policy, own: (paths: string[]) => void) {
    this.stateDir = stateDir
    this.repoEnvs = repoEnvs
    this.policy = policy
    this.own = own
  }

  read(): State {
    const { upstreams, keys } = readJson<State>(join(this.stateDir, 'llm-gateway.json'), { upstreams: {}, keys: [] })
    return { upstreams, keys: keys.map(({ redactionEnabled: _legacy, ...key }: Key & { redactionEnabled?: unknown }) => key) }
  }

  private write(state: State): void {
    const file = join(this.stateDir, 'llm-gateway.json')
    writeJson(file, state, 0o600, gatewayOwner(this.policy()))
    this.own([file])
  }

  upstreams(state: State): Record<string, Upstream> {
    const routes = this.policy().routes ?? {}
    const upstreams: Record<string, Upstream> = Object.create(null)
    for (const [name, route] of Object.entries(routes)) {
      if (!name.startsWith('model-')) continue
      upstreams[name] = { ...route, prefix: route.prefix ?? '', id: name, label: name, routeName: name, pathPrefix: '', models: [], enabled: true, updatedAt: '', source: 'synced' }
    }
    for (const [id, registration] of Object.entries(state.upstreams)) {
      const route = routes[registration.routeName]
      upstreams[id] = route ? { ...registration, ...route, prefix: route.prefix ?? '' } : { ...registration, enabled: false }
    }
    return upstreams
  }

  baseUrl(): string {
    const { host, port } = this.policy().gateway
    return `http://${host}:${port}/llm`
  }

  view() {
    const state = this.read()
    return { gatewayBaseUrl: this.baseUrl(), upstreams: Object.values(this.upstreams(state)), keys: state.keys.map(publicKey) }
  }

  async putUpstream(id: string, body: unknown, putRoute: (name: string, route: Route) => Promise<unknown>, putSecret: (name: string, body: { value: string }) => unknown) {
    if (!idPattern.test(id) || id === 'llm') throw new SpecError('invalid upstream id')
    const input = object(body)
    const previous = this.upstreams(this.read())[id]
    const routeName = previous?.routeName ?? id
    if (!previous && this.policy().routes?.[routeName]) throw new HttpError(409, 'route already exists')
    const synced = id.startsWith('model-') && this.policy().routes?.[id]
    const upstream = text(input.upstream === undefined && synced ? synced.upstream : input.upstream, 'upstream', 2048)
    let url: URL
    try { url = new URL(upstream) } catch { throw new SpecError('invalid upstream URL') }
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) throw new SpecError('invalid upstream URL')
    const pathPrefix = input.pathPrefix === undefined ? previous?.pathPrefix ?? '' : text(input.pathPrefix, 'pathPrefix', 256, 0)
    if (pathPrefix && (!/^\/(?:[A-Za-z0-9_~-]+\/)*[A-Za-z0-9_~-]+$/.test(pathPrefix))) throw new SpecError('invalid pathPrefix')
    const header = input.header === undefined ? previous?.header ?? 'authorization' : text(input.header, 'header', 128).toLowerCase()
    if (!/^[a-z0-9-]+$/.test(header) || /^(?:host|content-length|connection|transfer-encoding|proxy-.*|x-truebot-box)$/.test(header)) throw new SpecError('invalid upstream header')
    const prefix = input.prefix === undefined
      ? (previous ? (previous.prefix ?? '') : (header === 'authorization' ? 'Bearer ' : ''))
      : text(input.prefix, 'prefix', 128, 0)
    const secret = input.secret === undefined ? previous?.secret ?? `llm-${id}` : text(input.secret, 'secret', 41)
    if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(secret)) throw new SpecError('invalid secret name')
    const apiKey = input.apiKey === undefined ? undefined : text(input.apiKey, 'apiKey', 8192)
    const entry: Upstream = { id, routeName, upstream, pathPrefix, header, prefix, secret,
      label: input.label === undefined ? previous?.label ?? id : text(input.label, 'label'),
      models: input.models === undefined ? previous?.models ?? [] : models(input.models),
      defaultModel: input.defaultModel === undefined ? previous?.defaultModel : input.defaultModel === null || input.defaultModel === '' ? undefined : text(input.defaultModel, 'defaultModel'),
      enabled: input.enabled === undefined ? previous?.enabled ?? true : flag(input.enabled, 'enabled'),
      updatedAt: new Date().toISOString(), source: synced ? 'synced' : previous?.source ?? 'custom',
    }
    const routeChanged = !synced || synced.upstream !== upstream || synced.header !== header || (synced.prefix ?? '') !== prefix || synced.secret !== secret
    if (routeChanged) {
      await putRoute(routeName, { upstream, header, prefix, secret })
    }
    if (apiKey !== undefined) putSecret(secret, { value: apiKey })
    const current = this.read()
    current.upstreams[id] = entry
    this.write(current)
    return entry
  }

  async deleteUpstream(id: string, deleteRoute: (name: string) => Promise<unknown>) {
    if (!idPattern.test(id)) throw new SpecError('invalid upstream id')
    const state = this.read()
    const entry = this.upstreams(state)[id]
    if (!entry) throw new HttpError(404, 'upstream not found')
    if (entry.source === 'synced' || !state.upstreams[id]) throw new HttpError(403, 'synced upstream cannot be deleted here')
    if (state.keys.some(key => key.upstreamId === id && key.enabled)) throw new HttpError(409, 'upstream has enabled keys')
    await deleteRoute(entry.routeName)
    const current = this.read()
    delete current.upstreams[id]
    this.write(current)
    return { deleted: id }
  }

  createKey(body: unknown) {
    const input = object(body)
    const state = this.read()
    const upstreamId = text(input.upstreamId, 'upstreamId', 31)
    const upstream = this.upstreams(state)[upstreamId]
    if (!upstream?.enabled) throw new SpecError('upstream is unavailable')
    const plaintextKey = `tbk_${randomBytes(32).toString('base64url')}`
    const key: Key = { id: randomUUID(), name: text(input.name, 'name'), repo: validateRepo(input.repo), upstreamId,
      allowedModels: models(input.allowedModels ?? []),
      enabled: true, expiresAt: expiry(input.expiresAt ?? null), keyHash: createHash('sha256').update(plaintextKey).digest('hex'),
      keyPrefix: plaintextKey.slice(0, 12), createdAt: new Date().toISOString(),
    }
    const endpoint = `${this.baseUrl()}/${upstreamId}${upstream.pathPrefix}`
    const updates: [string, unknown][] = []
    if (input.injectToRepoEnv !== undefined) {
      const injection = object(input.injectToRepoEnv)
      if (injection.baseUrlKey !== undefined) updates.push([text(injection.baseUrlKey, 'baseUrlKey', 64), { value: endpoint, sensitive: false }])
      if (injection.apiKeyKey !== undefined) updates.push([text(injection.apiKeyKey, 'apiKeyKey', 64), { value: plaintextKey, sensitive: true }])
      if (updates.length === 2 && updates[0][0] === updates[1][0]) throw new SpecError('baseUrlKey and apiKeyKey must differ')
      if (updates.length) this.repoEnvs.putMany(key.repo, updates)
    }
    state.keys.push(key)
    this.write(state)
    return { key: publicKey(key), plaintextKey, endpoint, injected: updates.length > 0 }
  }

  patchKey(id: string, body: unknown) {
    const input = object(body)
    const state = this.read()
    const key = state.keys.find(item => item.id === id)
    if (!key) throw new HttpError(404, 'key not found')
    if (input.name !== undefined) key.name = text(input.name, 'name')
    if (input.enabled !== undefined) key.enabled = flag(input.enabled, 'enabled')
    if (input.allowedModels !== undefined) key.allowedModels = models(input.allowedModels)
    if (input.upstreamId !== undefined) key.upstreamId = text(input.upstreamId, 'upstreamId', 31)
    if (input.expiresAt !== undefined) key.expiresAt = expiry(input.expiresAt)
    if (key.enabled && !this.upstreams(state)[key.upstreamId]?.enabled) throw new SpecError('upstream is unavailable')
    this.write(state)
    return publicKey(key)
  }

  deleteKey(id: string) {
    const state = this.read()
    const keys = state.keys.filter(item => item.id !== id)
    if (keys.length === state.keys.length) throw new HttpError(404, 'key not found')
    this.write({ ...state, keys })
    return { deleted: id }
  }

  writeRedactionIndex(boxes: { ip: string | null; repo?: string | null }[]): void {
    const file = join(this.stateDir, 'redaction.json')
    const byBox: Record<string, HighRiskEnv[]> = Object.create(null)
    const byRepo = new Map<string, HighRiskEnv[]>()
    for (const { ip, repo } of boxes) {
      if (!ip || !repo) continue
      let entries = byRepo.get(repo)
      if (!entries) {
        entries = this.highRisk(repo)
        byRepo.set(repo, entries)
      }
      if (entries.length) byBox[ip] = entries
    }
    const next = { byBox }
    if (JSON.stringify(readJson(file, null)) === JSON.stringify(next)) return
    writeJson(file, next, 0o600, gatewayOwner(this.policy()))
    this.own([file])
  }

  private highRisk(repo: string): HighRiskEnv[] {
    return this.repoEnvs.entries(repo).filter(entry => entry.sensitive && entry.value.length >= 6)
      .map(({ key, value }) => ({ key, value, repo })).sort((a, b) => b.value.length - a.value.length)
  }
}

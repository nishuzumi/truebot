import { spawn, type ChildProcess } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { accessSync, constants } from 'node:fs'
import { createServer, request, type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders, type Server, type ServerResponse } from 'node:http'
import { request as httpsRequest } from 'node:https'
import type { AddressInfo } from 'node:net'
import { delimiter, join } from 'node:path'
import type { Duplex } from 'node:stream'
import { setTimeout as delay } from 'node:timers/promises'
import { dialBoxPort, type BoxDialOptions } from './dial.ts'
import { HttpError, SpecError } from './util.ts'
import { rejectUpgrade } from './ws.ts'

export const MAX_PREVIEWS = 10
export const OWNER_TOKEN_TTL_MS = 60 * 1000
export const HEALTH_PATH = '/__sb_health'
export const AUTH_PATH = '/__sb_auth'
export const COOKIE_NAME = '__Host-sb'

const STARTUP_TIMEOUT_MS = 15_000
const HEALTH_TIMEOUT_MS = 25_000
const HEALTH_INTERVAL_MS = 500
const TUNNEL_HOST = /https:\/\/([a-z0-9-]+\.trycloudflare\.com)(?=[\s|]|$)/
const CREDENTIAL = /^[0-9a-f]{64}$/
const AUTH_FORM_LIMIT = 4096
const PROXY_HEADERS = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']

type PreviewTarget = Omit<BoxDialOptions, 'signal' | 'secretsFile'> & { box: string }
type PreviewLinkOptions = { confirm?: boolean; reusable?: boolean }
type TokenRecord = { expiresAt: number | null; reusable: boolean; confirm: boolean }

export interface Preview {
  id: string
  box: string
  port: number
  status: 'starting' | 'ready'
  tunnelHost: string | null
  createdAt: number
  lastActivityAt: number
  idleTimeoutMs: number | null
}

interface Entry {
  preview: Preview
  target: PreviewTarget
  server: Server
  child?: ChildProcess
  abort: AbortController
  ready?: Promise<void>
  stopped?: Promise<void>
  idleTimer?: NodeJS.Timeout
  tokens: Map<string, TokenRecord>
  sessions: Set<string>
  sockets: Set<Duplex>
  activeConns: number
}

interface PreviewOptions {
  secretsFile: string
  cloudflaredBin?: string
  dial?: (options: BoxDialOptions) => Promise<Duplex>
  healthProbe?: (url: string, signal: AbortSignal) => Promise<boolean>
  idleTimeoutMs?: number | null
}

const DOH_ENDPOINTS = [
  (host: string) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
  (host: string) => `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
]

async function probeHealth(url: string, signal: AbortSignal, attempt = 0): Promise<boolean> {
  const target = new URL(url)
  // Resolve via public DoH (alternating resolvers on retry) so polling never poisons local systemd-resolved with NXDOMAIN.
  const dohUrl = DOH_ENDPOINTS[attempt % DOH_ENDPOINTS.length](target.hostname)
  let ip: string | undefined
  let dohReached = false
  try {
    const doh = await fetch(dohUrl, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.any([signal, AbortSignal.timeout(2_500)]),
    })
    if (doh.ok) {
      dohReached = true
      const body = (await doh.json()) as { Answer?: { type?: number; data?: string }[] }
      ip = body.Answer?.find(answer => answer.type === 1 && typeof answer.data === 'string')?.data
    }
  } catch {
    /* fall through to direct fetch if DoH is unreachable */
  }
  if (dohReached) {
    if (!ip) return false
    return await new Promise<boolean>((resolve) => {
      const req = httpsRequest({
        host: ip,
        port: 443,
        path: `${target.pathname}${target.search}`,
        servername: target.hostname,
        headers: { host: target.hostname },
        signal: AbortSignal.any([signal, AbortSignal.timeout(3_000)]),
      }, res => {
        res.resume()
        resolve(res.statusCode === 200)
      })
      req.on('error', () => resolve(false))
      req.end()
    })
  }
  const response = await fetch(url, { signal: AbortSignal.any([signal, AbortSignal.timeout(2_500)]), redirect: 'manual' })
  await response.body?.cancel()
  return response.status === 200
}

function cookieValue(cookie: string, name: string): string | undefined {
  const separator = cookie.indexOf('=')
  if (separator !== -1 && cookie.slice(0, separator).trim() === name) return cookie.slice(separator + 1).trim()
}

function proxyHeaders(headers: IncomingHttpHeaders, upgrade: boolean): OutgoingHttpHeaders {
  const result: OutgoingHttpHeaders = { ...headers }
  const connection = (headers.connection ?? '').split(',').map(value => value.trim().toLowerCase())
  for (const name of [...connection, ...PROXY_HEADERS]) delete result[name]
  if (upgrade) {
    result.connection = 'Upgrade'
    result.upgrade = headers.upgrade
  }
  return result
}

function proxyResponse(headers: IncomingHttpHeaders, preview: Preview, upgrade = false): OutgoingHttpHeaders {
  const result = proxyHeaders(headers, upgrade)
  if (Array.isArray(result['set-cookie'])) {
    const cookies = result['set-cookie'].filter(value => cookieValue(value.split(';', 1)[0], COOKIE_NAME) === undefined)
    if (cookies.length) result['set-cookie'] = cookies
    else delete result['set-cookie']
  }
  const location = result.location
  if (typeof location === 'string') {
    for (const host of ['localhost', '127.0.0.1']) {
      const prefix = `http://${host}:${preview.port}`
      if (location.startsWith(prefix) && (location.length === prefix.length || '/?#'.includes(location[prefix.length]))) {
        result.location = `https://${preview.tunnelHost}${location.slice(prefix.length)}`
        break
      }
    }
  }
  // The public tunnel must never serve a previously authorized page out of a shared cache, nor buffer-compress SSE streams.
  result['cache-control'] = 'private, no-store, no-transform'
  return result
}

function sendText(response: ServerResponse, status: number, text: string): void {
  response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
  response.end(text)
}

const HTML_ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }

function sendConfirmation(response: ServerResponse, preview: Preview, token: string): void {
  const box = preview.box.replace(/[&<>"']/g, char => HTML_ESCAPES[char])
  const nonce = randomBytes(16).toString('base64url')
  response.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-robots-tag': 'noindex, nofollow',
    'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'self'`,
  })
  response.end(`<!doctype html>
<html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>网页预览 / Web Preview</title>
<style>
  :root { color-scheme: light dark; font: 15px/1.5 system-ui, -apple-system, sans-serif; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1.5rem; box-sizing: border-box; }
  main { width: 100%; max-width: 24rem; padding: 1.5rem; border: 1px solid color-mix(in srgb, currentColor 14%, transparent); border-radius: 12px; text-align: center; overflow-wrap: anywhere; }
  h1 { margin: 0 0 .5rem; font-size: 1.1rem; font-weight: 600; }
  p { margin: 0 0 1.25rem; opacity: .72; font-size: .9rem; }
  button { font: inherit; padding: .55em 1.2em; border-radius: 8px; border: 1px solid color-mix(in srgb, currentColor 20%, transparent); background: transparent; color: inherit; cursor: pointer; }
</style>
<main>
  <h1>正在进入预览 / Opening Preview…</h1>
  <p>${box}:${preview.port}</p>
  <form method="POST" action="${AUTH_PATH}"><input type="hidden" name="token" value="${token}"><button type="submit">进入预览 / Open Preview</button></form>
</main>
<script nonce="${nonce}">(() => {
  const go = () => document.forms[0]?.submit();
  if (document.prerendering) document.addEventListener('prerenderingchange', go, { once: true });
  else go();
})();</script></html>`)
}

/** Owns the lifetime, credentials and local origin of each Cloudflare Quick Tunnel. */
export class PreviewManager {
  private readonly entries = new Map<string, Entry>()
  private readonly stopping = new Set<Promise<void>>()
  private readonly secretsFile: string
  private readonly cloudflaredBin: string
  private readonly dial: NonNullable<PreviewOptions['dial']>
  private readonly healthProbe: NonNullable<PreviewOptions['healthProbe']>
  private readonly idleTimeoutMs: number | null
  private readonly maxPreviews: number
  private closing = false

  constructor(options: PreviewOptions) {
    this.secretsFile = options.secretsFile
    this.cloudflaredBin = options.cloudflaredBin ?? (process.env.CLOUDFLARED_BIN || 'cloudflared')
    this.dial = options.dial ?? dialBoxPort
    this.healthProbe = options.healthProbe ?? probeHealth
    const configuredMax = Number(process.env.PREVIEW_MAX || MAX_PREVIEWS)
    this.maxPreviews = Number.isFinite(configuredMax) ? Math.min(50, Math.max(1, Math.trunc(configuredMax))) : MAX_PREVIEWS
    const idle = options.idleTimeoutMs === undefined ? Number(process.env.PREVIEW_IDLE_TIMEOUT_MS) : options.idleTimeoutMs
    this.idleTimeoutMs = idle !== null && Number.isFinite(idle) && idle > 0 ? idle : null
  }

  list(box?: string): { previews: Preview[]; maxPreviews: number; cloudflaredAvailable: boolean } {
    const bin = this.cloudflaredBin
    const paths = bin.includes('/') ? [bin] : (process.env.PATH ?? '/usr/bin:/bin').split(delimiter).map(dir => join(dir, bin))
    const cloudflaredAvailable = paths.some(path => {
      try { accessSync(path, constants.X_OK); return true } catch { return false }
    })
    const previews = [...this.entries.values()].filter(entry => box === undefined || entry.preview.box === box).map(entry => ({ ...entry.preview }))
    return { previews, maxPreviews: this.maxPreviews, cloudflaredAvailable }
  }

  async createOrReuse(target: PreviewTarget): Promise<{ preview: Preview; openUrl: string }> {
    if (this.closing) throw new HttpError(503, 'preview manager is shutting down')
    let entry = [...this.entries.values()].find(({ preview }) => preview.box === target.box && preview.port === target.port)
    if (!entry) {
      if (this.entries.size >= this.maxPreviews) throw new HttpError(409, `preview limit reached (max ${this.maxPreviews}); stop an existing preview first`)
      const now = Date.now()
      const preview: Preview = {
        id: randomBytes(16).toString('hex'), box: target.box, port: target.port,
        status: 'starting', tunnelHost: null, createdAt: now, lastActivityAt: now, idleTimeoutMs: this.idleTimeoutMs,
      }
      const server = createServer()
      entry = {
        preview, target, server, abort: new AbortController(), tokens: new Map(), sessions: new Set(), sockets: new Set(), activeConns: 0,
      }
      this.entries.set(preview.id, entry)
      entry.ready = this.start(entry)
    } else {
      entry.target = target
    }
    await entry.ready
    if (entry.abort.signal.aborted) throw new HttpError(502, 'preview stopped before it was ready')
    const { url } = this.mint(entry, OWNER_TOKEN_TTL_MS)
    return { preview: { ...entry.preview }, openUrl: url }
  }

  mintLink(id: string, ttlSeconds: number | null = null, options?: PreviewLinkOptions): { url: string; expiresAt: number | null } {
    const entry = this.entries.get(id)
    if (!entry) throw new HttpError(404, 'preview not found')
    if (entry.preview.status !== 'ready') throw new HttpError(409, 'preview is starting')
    if (ttlSeconds === null) return this.mint(entry, null, options)
    if (typeof ttlSeconds !== 'number' || !Number.isFinite(ttlSeconds)) throw new SpecError('ttlSeconds must be a finite number or null')
    return this.mint(entry, Math.min(604_800, Math.max(60, Math.trunc(ttlSeconds))) * 1000, options)
  }

  async stop(id: string): Promise<void> {
    const entry = this.entries.get(id)
    if (!entry) throw new HttpError(404, 'preview not found')
    await this.dispose(entry)
  }

  async stopForBox(box: string): Promise<void> {
    await Promise.all([...this.entries.values()].filter(entry => entry.preview.box === box).map(entry => this.dispose(entry)))
  }

  async stopAll(): Promise<void> {
    this.closing = true
    await Promise.all([...this.stopping, ...[...this.entries.values()].map(entry => this.dispose(entry))])
  }

  private mint(entry: Entry, ttl: number | null, options?: PreviewLinkOptions): { url: string; expiresAt: number | null } {
    const now = Date.now()
    for (const [key, record] of entry.tokens) if (record.expiresAt !== null && record.expiresAt <= now) entry.tokens.delete(key)
    const token = randomBytes(32).toString('hex')
    const expiresAt = ttl === null ? null : now + ttl
    const confirm = options?.confirm === true
    entry.tokens.set(createHash('sha256').update(token).digest('hex'), { expiresAt, reusable: options?.reusable === true, confirm })
    return { url: `https://${entry.preview.tunnelHost}${AUTH_PATH}?token=${token}${confirm ? '&confirm=1' : ''}`, expiresAt }
  }

  private async start(entry: Entry): Promise<void> {
    const { server, abort, preview } = entry
    const signal = abort.signal
    server.on('connection', socket => {
      entry.sockets.add(socket)
      socket.once('close', () => entry.sockets.delete(socket))
    })
    server.on('request', (req, res) => { void this.handleRequest(entry, req, res) })
    server.on('upgrade', (req, socket, head) => { void this.handleUpgrade(entry, req, socket, head) })
    try {
      const listening = once(server, 'listening', { signal })
      server.listen({ host: '127.0.0.1', port: 0, signal })
      await listening
      const { port } = server.address() as AddressInfo
      const protocol = process.env.CLOUDFLARED_PROTOCOL || 'http2'
      const child = spawn(this.cloudflaredBin, ['tunnel', '--url', `http://127.0.0.1:${port}`, '--protocol', protocol, '--no-autoupdate'], {
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      entry.child = child
      const host = Promise.withResolvers<string>()
      const registered = Promise.withResolvers<void>()
      const onAbort = (): void => { host.reject(new HttpError(502, 'preview stopped during startup')); registered.resolve() }
      signal.addEventListener('abort', onAbort, { once: true })
      const urlTimeout = setTimeout(() => host.reject(new HttpError(502, 'cloudflared did not report a tunnel URL')), STARTUP_TIMEOUT_MS).unref()
      child.once('error', () => host.reject(new HttpError(502, 'cloudflared could not start')))
      child.once('exit', () => {
        host.reject(new HttpError(502, 'cloudflared exited during preview startup'))
        registered.resolve()
        if (preview.status === 'ready') void this.dispose(entry)
        else abort.abort()
      })
      let stderr = ''
      const readLog = (chunk: Buffer): void => {
        stderr = (stderr + chunk.toString()).slice(-8192)
        const match = TUNNEL_HOST.exec(stderr)
        if (match) host.resolve(match[1])
        if (stderr.includes('Registered tunnel connection')) registered.resolve()
      }
      child.stderr.on('data', readLog)
      let tunnelHost: string
      try {
        tunnelHost = await host.promise
        if (this.healthProbe === probeHealth) {
          // Wait until cloudflared finishes edge registration + brief DNS publish grace so the very first DoH query never caches NXDOMAIN.
          await Promise.race([registered.promise, delay(5_000, undefined, { signal })])
          await delay(2_500, undefined, { signal })
        }
      } finally {
        clearTimeout(urlTimeout)
        signal.removeEventListener('abort', onAbort)
        child.stderr.off('data', readLog)
        child.stderr.resume()
      }
      const healthSignal = AbortSignal.any([signal, AbortSignal.timeout(HEALTH_TIMEOUT_MS)])
      const url = `https://${tunnelHost}${HEALTH_PATH}`
      try {
        for (let attempt = 0; ; attempt += 1) {
          healthSignal.throwIfAborted()
          const ok = this.healthProbe === probeHealth
            ? await probeHealth(url, healthSignal, attempt).catch(() => false)
            : await this.healthProbe(url, healthSignal).catch(() => false)
          if (ok) break
          await delay(HEALTH_INTERVAL_MS, undefined, { signal: healthSignal })
        }
        healthSignal.throwIfAborted()
      } catch {
        throw new HttpError(502, 'cloudflared tunnel did not become healthy')
      }
      preview.tunnelHost = tunnelHost
      preview.status = 'ready'
      preview.lastActivityAt = Date.now()
      this.scheduleIdle(entry)
    } catch (error) {
      await this.dispose(entry)
      if (error instanceof HttpError) throw error
      throw new HttpError(502, 'could not start the preview proxy')
    }
  }

  private dispose(entry: Entry): Promise<void> {
    if (entry.stopped) return entry.stopped
    this.entries.delete(entry.preview.id)
    clearTimeout(entry.idleTimer)
    entry.abort.abort()
    entry.tokens.clear()
    entry.sessions.clear()
    for (const socket of entry.sockets) socket.destroy()
    entry.server.close()
    const child = entry.child
    const done = Promise.withResolvers<void>()
    entry.stopped = done.promise
    this.stopping.add(done.promise)
    void done.promise.then(() => this.stopping.delete(done.promise))
    if (!child?.pid || child.exitCode !== null || child.signalCode !== null) done.resolve()
    else {
      const timer = setTimeout(() => { child.kill('SIGKILL') }, 2_000)
      child.once('exit', () => {
        clearTimeout(timer)
        done.resolve()
      })
      child.kill('SIGTERM')
    }
    return done.promise
  }

  private scheduleIdle(entry: Entry): void {
    const timeout = this.idleTimeoutMs
    if (timeout === null || timeout <= 0) return
    clearTimeout(entry.idleTimer)
    if (entry.activeConns !== 0 || entry.preview.status !== 'ready' || entry.abort.signal.aborted) return
    entry.idleTimer = setTimeout(() => {
      if (Date.now() - entry.preview.lastActivityAt >= timeout) void this.dispose(entry)
      else this.scheduleIdle(entry)
    }, Math.min(2 ** 31 - 1, Math.max(1, timeout - (Date.now() - entry.preview.lastActivityAt)))).unref()
  }

  private connection(entry: Entry, owner: ServerResponse | Duplex): AbortSignal {
    const connection = new AbortController()
    entry.activeConns += 1
    entry.preview.lastActivityAt = Date.now()
    this.scheduleIdle(entry)
    owner.once('close', () => {
      connection.abort()
      entry.activeConns -= 1
      entry.preview.lastActivityAt = Date.now()
      this.scheduleIdle(entry)
    })
    return AbortSignal.any([entry.abort.signal, connection.signal])
  }

  private headers(entry: Entry, req: IncomingMessage, upgrade = false): OutgoingHttpHeaders | undefined {
    const cookies = (req.headers.cookie ?? '').split(';')
    const hasSession = cookies.some(cookie => {
      const value = cookieValue(cookie, COOKIE_NAME)
      return value !== undefined && entry.sessions.has(value)
    })
    if (!hasSession) return undefined
    const headers = proxyHeaders(req.headers, upgrade)
    const applicationCookies = cookies.filter(cookie => cookieValue(cookie, COOKIE_NAME) === undefined).map(cookie => cookie.trim()).filter(Boolean)
    if (applicationCookies.length) headers.cookie = applicationCookies.join('; ')
    else delete headers.cookie
    headers.host = `localhost:${entry.preview.port}`
    if (entry.preview.tunnelHost && headers.origin === `https://${entry.preview.tunnelHost}`) {
      headers.origin = `http://localhost:${entry.preview.port}`
    }
    headers['x-forwarded-host'] = entry.preview.tunnelHost ?? undefined
    headers['x-forwarded-proto'] = 'https'
    return headers
  }

  private async handleAuth(entry: Entry, req: IncomingMessage, res: ServerResponse, query: URLSearchParams): Promise<void> {
    let token = query.get('token')
    if (req.method === 'POST') {
      const origin = req.headers.origin
      // A no-referrer form navigation can send Origin: null. Fetch Metadata still identifies the same-origin submission.
      if (origin !== undefined && origin !== `https://${entry.preview.tunnelHost}`
        && !(origin === 'null' && req.headers['sec-fetch-site'] === 'same-origin')) {
        return sendText(res, 403, 'Invalid preview origin')
      }
      if (req.headers['content-type']?.split(';', 1)[0].trim().toLowerCase() !== 'application/x-www-form-urlencoded') {
        return sendText(res, 415, 'Expected a URL-encoded form')
      }
      const chunks: Buffer[] = []
      let size = 0
      try {
        for await (const chunk of req.iterator({ destroyOnReturn: false })) {
          size += chunk.length
          if (size > AUTH_FORM_LIMIT) {
            res.setHeader('connection', 'close')
            return sendText(res, 413, 'Preview form is too large')
          }
          chunks.push(chunk)
        }
      } catch {
        if (!res.destroyed) sendText(res, 400, 'Could not read preview form')
        return
      }
      token = new URLSearchParams(Buffer.concat(chunks, size).toString('utf8')).get('token')
    } else if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('allow', 'HEAD, GET, POST')
      return sendText(res, 405, 'Method not allowed')
    }

    if (!token || !CREDENTIAL.test(token) || entry.preview.status !== 'ready' || entry.abort.signal.aborted) {
      return sendText(res, 403, 'Invalid or expired preview link')
    }
    const digest = createHash('sha256').update(token).digest('hex')
    const record = entry.tokens.get(digest)
    if (!record || (record.expiresAt !== null && record.expiresAt <= Date.now())) return sendText(res, 403, 'Invalid or expired preview link')
    if (req.method === 'HEAD') return sendText(res, 200, '')
    if (req.method === 'GET' && (record.confirm || query.get('confirm') === '1')) return sendConfirmation(res, entry.preview, token)

    if (!record.reusable) entry.tokens.delete(digest)
    const sid = randomBytes(32).toString('hex')
    entry.sessions.add(sid)
    res.writeHead(req.method === 'POST' ? 303 : 302, {
      location: '/', 'set-cookie': `${COOKIE_NAME}=${sid}; Path=/; HttpOnly; Secure; SameSite=Lax`,
      'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
    })
    res.end()
  }

  private async handleRequest(entry: Entry, req: IncomingMessage, res: ServerResponse): Promise<void> {
    const path = req.url ?? '/'
    if (req.method === 'GET' && path === HEALTH_PATH) return sendText(res, 200, 'ok')
    if (path.split('?', 1)[0] === AUTH_PATH) return this.handleAuth(entry, req, res, new URLSearchParams(path.slice(AUTH_PATH.length)))
    const headers = this.headers(entry, req)
    if (!headers) return sendText(res, 403, 'Preview access requires a valid link')
    if (!path.startsWith('/') || path.startsWith('//')) return sendText(res, 400, 'Invalid preview request path')
    const signal = this.connection(entry, res)
    let socket: Duplex | undefined
    try {
      socket = await this.dial({ ...entry.target, secretsFile: this.secretsFile, signal })
      signal.throwIfAborted()
      const upstream = request({ method: req.method, path, headers, signal, createConnection: () => socket! }, response => {
        res.writeHead(response.statusCode ?? 502, proxyResponse(response.headers, entry.preview))
        res.flushHeaders()
        response.on('error', () => res.destroy())
        response.pipe(res)
      })
      upstream.on('error', () => {
        if (res.destroyed) return
        if (res.headersSent) res.destroy()
        else sendText(res, 502, 'Could not reach the preview app')
      })
      upstream.once('socket', () => socket!.resume())
      req.pipe(upstream)
    } catch {
      socket?.destroy()
      if (!res.destroyed) sendText(res, 502, 'Could not reach the preview app')
    }
  }

  private async handleUpgrade(entry: Entry, req: IncomingMessage, client: Duplex, head: Buffer): Promise<void> {
    client.pause()
    client.on('error', () => client.destroy())
    const headers = this.headers(entry, req, true)
    if (!headers) return rejectUpgrade(client, 403, 'Preview access requires a valid link')
    const path = req.url ?? '/'
    if (req.method !== 'GET' || !path.startsWith('/') || path.startsWith('//') || req.headers.upgrade?.toLowerCase() !== 'websocket') {
      return rejectUpgrade(client, 400, 'Invalid preview WebSocket upgrade')
    }
    const signal = this.connection(entry, client)
    let socket: Duplex | undefined
    try {
      socket = await this.dial({ ...entry.target, secretsFile: this.secretsFile, signal })
      signal.throwIfAborted()
      const upstream = request({ method: 'GET', path, headers, signal, createConnection: () => socket! })
      upstream.once('upgrade', (response, upgraded, upstreamHead) => {
        if (signal.aborted) { upgraded.destroy(); return }
        upgraded.on('error', () => client.destroy())
        upgraded.on('close', () => client.destroy())
        client.once('close', () => upgraded.destroy())
        const responseHeaders = proxyResponse(response.headers, entry.preview, true)
        const fields = Object.entries(responseHeaders).flatMap(([name, value]) =>
          (Array.isArray(value) ? value : [value]).map(item => `${name}: ${item}`))
        client.write(['HTTP/1.1 101 Switching Protocols', ...fields, '', ''].join('\r\n'))
        if (upstreamHead.length) client.write(upstreamHead)
        if (head.length) upgraded.write(head)
        client.pipe(upgraded).pipe(client)
      })
      upstream.once('response', response => {
        response.destroy()
        rejectUpgrade(client, 502, 'Preview app refused the WebSocket upgrade')
      })
      upstream.once('error', () => rejectUpgrade(client, 502, 'Could not reach the preview app'))
      upstream.once('socket', () => socket!.resume())
      upstream.end()
    } catch {
      socket?.destroy()
      rejectUpgrade(client, 502, 'Could not reach the preview app')
    }
  }
}

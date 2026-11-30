import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request, type ClientRequest, type IncomingHttpHeaders } from 'node:http'
import { createConnection, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { BoxDialOptions } from './dial.ts'
import { AUTH_PATH, COOKIE_NAME, HEALTH_PATH, MAX_PREVIEWS, PreviewManager } from './previews.ts'
import { HttpError } from './util.ts'

async function setup(t: TestContext, idleTimeoutMs?: number, unhealthy = false) {
  const dir = mkdtempSync(join(tmpdir(), 'sa-previews-'))
  const binary = join(dir, 'cloudflared')
  const originsFile = join(dir, 'origins')
  writeFileSync(binary, `#!/usr/bin/env node
const { appendFileSync, readFileSync } = require('node:fs');
if (process.argv[2] !== 'tunnel' || process.argv[3] !== '--url' || process.argv[5] !== '--protocol' || process.argv[6] !== 'http2' || process.argv[7] !== '--no-autoupdate') process.exit(1);
const file = ${JSON.stringify(originsFile)};
appendFileSync(file, JSON.stringify({ address: process.argv[4], pid: process.pid }) + '\\n');
const index = new URL(process.argv[4]).port;
process.stderr.write('level=info https://');
setImmediate(() => process.stderr.write('test-preview-' + index + '.trycloudflare.com\\n'));
// Hold the process open until signaled, like cloudflared's network I/O.
require('node:net').createServer().listen(0, '127.0.0.1');
`, { mode: 0o700 })
  const seen: IncomingHttpHeaders[] = []
  const websocketHeaders: IncomingHttpHeaders[] = []
  const app = createServer(async (req, res) => {
    seen.push(req.headers)
    if (req.url === '/redirect') {
      res.writeHead(302, {
        location: `http://127.0.0.1:${req.headers.host?.split(':')[1]}/next?q=yes`,
        'set-cookie': [`${COOKIE_NAME}=collision; Secure; Path=/`, 'app=updated; Path=/'],
      }).end()
    } else {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk)
      res.end(Buffer.concat(chunks).length ? Buffer.concat(chunks) : 'app')
    }
  })
  app.on('upgrade', (req, socket, head) => {
    websocketHeaders.push(req.headers)
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n' +
      `Set-Cookie: ${COOKIE_NAME}=collision; Path=/\r\nSet-Cookie: app=hmr\r\n\r\n`)
    socket.write(`hmr:${head.toString()}`)
    socket.on('data', data => socket.write(data))
    socket.on('end', () => socket.end())
    socket.on('error', () => socket.destroy())
  })
  const listening = once(app, 'listening')
  app.listen(0, '127.0.0.1')
  await listening
  const appPort = (app.address() as AddressInfo).port
  const addresses = new Map<string, string>()
  let probes = 0
  const dialed: BoxDialOptions[] = []
  const manager = new PreviewManager({
    secretsFile: join(dir, 'secrets.json'), cloudflaredBin: binary, idleTimeoutMs,
    dial: async options => {
      dialed.push(options)
      const socket = createConnection(appPort, '127.0.0.1')
      await once(socket, 'connect')
      return socket
    },
    healthProbe: async (url, signal) => {
      const expected = new URL(url)
      const number = Number(expected.hostname.split('.')[0].split('-').at(-1))
      const origins = readFileSync(originsFile, 'utf8').trim().split('\n')
        .map(line => JSON.parse(line) as { address: string; pid: number })
      const { address, pid } = origins.find(origin => Number(new URL(origin.address).port) === number)!
      addresses.set(expected.hostname, address)
      probes++
      if (unhealthy) process.kill(pid, 'SIGTERM')
      if (probes === 1 || unhealthy) return false
      const response = await fetch(`${address}${expected.pathname}`, { signal })
      return response.status === 200 && await response.text() === 'ok'
    },
  })
  t.after(async () => {
    await manager.stopAll()
    app.closeAllConnections()
    app.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const local = (url: string): string => {
    const publicUrl = new URL(url)
    return `${addresses.get(publicUrl.hostname)}${publicUrl.pathname}${publicUrl.search}`
  }
  return { manager, local, seen, websocketHeaders, dialed, probes: () => probes }
}

const target = { box: 'box-a', container: 'test-box', boxIp: '172.30.0.3', port: 3000, loopbackOnly: false }

async function redeem(url: string): Promise<string> {
  const res = await fetch(url, { redirect: 'manual' })
  assert.equal(res.status, 302)
  assert.equal(res.headers.get('location'), '/')
  assert.equal(res.headers.get('cache-control'), 'no-store')
  const cookie = res.headers.get('set-cookie') ?? ''
  assert.match(cookie, /^__Host-sb=[0-9a-f]{64}; Path=\/; HttpOnly; Secure; SameSite=Lax$/)
  return cookie.split(';')[0]
}

function postLink(url: string, origin?: string, padding = ''): Promise<Response> {
  const link = new URL(url)
  return fetch(new URL(AUTH_PATH, link), {
    method: 'POST', redirect: 'manual', headers: origin === undefined ? {} : { origin },
    body: new URLSearchParams({ token: link.searchParams.get('token') ?? '', padding }),
  })
}

function upgrade(origin: string, cookie?: string): ClientRequest {
  const client = request(`${origin}/hmr`, {
    headers: { connection: 'Upgrade', upgrade: 'websocket', ...(cookie ? { cookie } : {}) },
  })
  client.end()
  return client
}

test('starts once, waits for public health and gives each owner an independent one-use session link', async t => {
  const { manager, local, probes } = await setup(t)
  const first = manager.createOrReuse(target)
  const second = manager.createOrReuse(target)
  assert.equal(manager.list().previews[0].status, 'starting')
  const [a, b] = await Promise.all([first, second])
  assert.equal(probes(), 2)
  assert.deepEqual(a.preview, b.preview)
  assert.equal(a.preview.status, 'ready')
  assert.notEqual(a.openUrl, b.openUrl)
  assert.equal(new URL(a.openUrl).pathname, AUTH_PATH)
  const origin = new URL(local(a.openUrl)).origin
  assert.equal(await (await fetch(`${origin}${HEALTH_PATH}`)).text(), 'ok')
  assert.equal((await fetch(origin)).status, 403)
  const [ok, reused] = await Promise.all([fetch(local(a.openUrl), { redirect: 'manual' }), fetch(local(a.openUrl), { redirect: 'manual' })])
  assert.deepEqual([ok.status, reused.status].sort(), [302, 403])
  const cookie = await redeem(local(b.openUrl))
  assert.equal(await (await fetch(origin, { headers: { cookie } })).text(), 'app')
  assert.equal(manager.list().cloudflaredAvailable, true)
})

test('keeps default previews and reusable guest links alive while their tunnel is open', async t => {
  const { manager, local } = await setup(t)
  const { preview, openUrl } = await manager.createOrReuse(target)
  assert.equal(preview.idleTimeoutMs, null)
  const implicit = manager.mintLink(preview.id)
  assert.equal(implicit.expiresAt, null)
  assert.equal((await fetch(local(implicit.url), { method: 'HEAD' })).status, 200)
  const permanent = manager.mintLink(preview.id, null, { confirm: true, reusable: true })
  assert.equal(permanent.expiresAt, null)
  const clock = t.mock.method(Date, 'now', () => preview.createdAt + 8 * 86_400_000)
  const link = local(permanent.url)
  let cookie: string
  try {
    manager.mintLink(preview.id, 60) // Pruning expired credentials must preserve the permanent links.
    assert.equal((await fetch(local(openUrl), { method: 'HEAD' })).status, 403)
    assert.equal((await fetch(local(implicit.url), { method: 'HEAD' })).status, 200)
    const [first, second] = await Promise.all([postLink(link), postLink(link)])
    assert.deepEqual([first.status, second.status], [303, 303])
    assert.notEqual(first.headers.get('set-cookie'), second.headers.get('set-cookie'))
    cookie = first.headers.get('set-cookie')!.split(';')[0]
    assert.equal(await (await fetch(new URL('/', link), { headers: { cookie } })).text(), 'app')
  } finally { clock.mock.restore() }
  await manager.stop(preview.id)
  await assert.rejects(fetch(link))
  const replacement = await manager.createOrReuse(target)
  const origin = new URL(local(replacement.openUrl)).origin
  assert.equal((await postLink(`${origin}${new URL(link).pathname}${new URL(link).search}`)).status, 403)
  assert.equal((await fetch(origin, { headers: { cookie } })).status, 403)
})

test('HEAD and confirmation GET leave a one-use token for the same-origin form POST', async t => {
  const { manager, local } = await setup(t)
  const { preview } = await manager.createOrReuse({ ...target, box: '<em>&"box"</em>' })
  const { url } = manager.mintLink(preview.id, undefined, { confirm: true })
  const publicUrl = new URL(url)
  assert.equal(publicUrl.searchParams.get('confirm'), '1')
  const head = await fetch(local(url), { method: 'HEAD' })
  assert.equal(head.status, 200)
  assert.equal(head.headers.get('cache-control'), 'no-store')
  assert.equal(head.headers.get('set-cookie'), null)
  const confirmation = await fetch(local(url))
  assert.equal(confirmation.status, 200)
  assert.equal(confirmation.headers.get('content-type'), 'text/html; charset=utf-8')
  assert.equal(confirmation.headers.get('cache-control'), 'no-store')
  assert.equal(confirmation.headers.get('referrer-policy'), 'no-referrer')
  assert.equal(confirmation.headers.get('x-robots-tag'), 'noindex, nofollow')
  const csp = confirmation.headers.get('content-security-policy') ?? ''
  const nonceMatch = csp.match(/^default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-([A-Za-z0-9_-]{22})'; form-action 'self'$/)
  assert.ok(nonceMatch, `unexpected CSP: ${csp}`)
  assert.equal(confirmation.headers.get('set-cookie'), null)
  const html = await confirmation.text()
  assert.ok(html.includes('&lt;em&gt;&amp;&quot;box&quot;&lt;/em&gt;:3000'))
  assert.ok(html.includes(`<form method="POST" action="${AUTH_PATH}"><input type="hidden" name="token" value="${publicUrl.searchParams.get('token')}">`))
  assert.ok(html.includes(`<script nonce="${nonceMatch[1]}">`))
  assert.ok(html.includes('document.prerendering'))
  const [first, second] = await Promise.all([postLink(local(url), publicUrl.origin), postLink(local(url), publicUrl.origin)])
  assert.deepEqual([first.status, second.status].sort(), [303, 403])
  const redeemed = first.status === 303 ? first : second
  assert.equal(redeemed.headers.get('location'), '/')
  assert.equal(redeemed.headers.get('cache-control'), 'no-store')
  assert.equal(redeemed.headers.get('referrer-policy'), 'no-referrer')
  const cookie = redeemed.headers.get('set-cookie') ?? ''
  assert.match(cookie, /^__Host-sb=[0-9a-f]{64}; Path=\/; HttpOnly; Secure; SameSite=Lax$/)
  assert.equal(await (await fetch(new URL('/', local(url)), { headers: { cookie: cookie.split(';')[0] } })).text(), 'app')
  assert.equal((await fetch(local(url), { method: 'HEAD' })).status, 403)
})

test('keeps confirmation required when the link loses its confirm parameter', async t => {
  const { manager, local } = await setup(t)
  const { preview } = await manager.createOrReuse(target)
  const { url } = manager.mintLink(preview.id, undefined, { confirm: true })
  const link = new URL(url)
  link.searchParams.delete('confirm')
  const confirmation = await fetch(local(link.href), { redirect: 'manual' })
  assert.equal(confirmation.status, 200)
  assert.equal(confirmation.headers.get('referrer-policy'), 'no-referrer')
  assert.equal(confirmation.headers.get('set-cookie'), null)
  assert.match(await confirmation.text(), /<form method="POST"/)
  assert.equal((await postLink(local(link.href), 'null')).status, 403)
  const redeemed = await fetch(new URL(AUTH_PATH, local(link.href)), {
    method: 'POST', redirect: 'manual', headers: { origin: 'null', 'sec-fetch-site': 'same-origin' },
    body: new URLSearchParams({ token: link.searchParams.get('token')! }),
  })
  assert.equal(redeemed.status, 303)
  assert.match(redeemed.headers.get('set-cookie') ?? '', /^__Host-sb=/)
  assert.equal((await postLink(local(link.href))).status, 403)
})

test('reusable confirmation links mint independent sessions until their expiration', async t => {
  const { manager, local } = await setup(t)
  const { preview } = await manager.createOrReuse(target)
  const { url, expiresAt } = manager.mintLink(preview.id, 60, { confirm: true, reusable: true })
  const [a, b] = await Promise.all([postLink(local(url)), postLink(local(url))])
  assert.deepEqual([a.status, b.status], [303, 303])
  assert.notEqual(a.headers.get('set-cookie'), b.headers.get('set-cookie'))
  assert.ok(expiresAt !== null)
  const clock = t.mock.method(Date, 'now', () => expiresAt)
  try {
    assert.equal((await postLink(local(url))).status, 403)
    assert.equal((await fetch(local(url))).status, 403)
    assert.equal((await fetch(local(url), { method: 'HEAD' })).status, 403)
  } finally { clock.mock.restore() }
})

test('rejects cross-origin, oversized and invalid redemptions without consuming a valid token', async t => {
  const { manager, local } = await setup(t)
  const { preview } = await manager.createOrReuse(target)
  const { url } = manager.mintLink(preview.id, undefined, { confirm: true })
  assert.equal((await postLink(local(url), 'https://elsewhere.example')).status, 403)
  assert.equal((await postLink(local(url), undefined, 'p'.repeat(4096))).status, 413)
  const invalid = new URL(url)
  invalid.searchParams.set('token', '0'.repeat(64))
  assert.equal((await fetch(local(invalid.href))).status, 403)
  assert.equal((await fetch(local(invalid.href), { method: 'HEAD' })).status, 403)
  assert.equal((await postLink(local(url))).status, 303)
})

test('authenticates HTTP, preserves app cookies, strips protected response cookies and rewrites host and redirects', async t => {
  const { manager, local, seen, dialed } = await setup(t)
  const { openUrl, preview } = await manager.createOrReuse(target)
  const cookie = await redeem(local(openUrl))
  const origin = new URL(local(openUrl)).origin
  const denied = await fetch(origin, { headers: { cookie: `${COOKIE_NAME}=bad; app=a` } })
  assert.equal(denied.status, 403)
  assert.equal(seen.length, 0)
  const response = await fetch(`${origin}/redirect`, {
    redirect: 'manual', headers: { cookie: `before=1; ${cookie}; after=2`, 'x-forwarded-host': 'spoof', 'x-forwarded-proto': 'http' },
  })
  assert.equal(response.status, 302)
  assert.equal(response.headers.get('location'), `https://${preview.tunnelHost}/next?q=yes`)
  assert.deepEqual(response.headers.getSetCookie(), ['app=updated; Path=/'])
  assert.equal(seen[0].host, 'localhost:3000')
  assert.equal(seen[0]['x-forwarded-host'], preview.tunnelHost)
  assert.equal(seen[0]['x-forwarded-proto'], 'https')
  assert.equal(seen[0].cookie, 'before=1; after=2')
  const body = Buffer.from([0, 255, 4, 10])
  const result = await fetch(origin, { method: 'POST', body, headers: { cookie } })
  assert.deepEqual(Buffer.from(await result.arrayBuffer()), body)
  assert.equal(dialed[0].container, target.container)
  assert.equal(dialed[0].port, target.port)
})

test('authenticates HMR upgrades, preserves head bytes and keeps an open WebSocket past idle expiry', async t => {
  const idle = 180
  const { manager, local, websocketHeaders } = await setup(t, idle)
  const { preview, openUrl } = await manager.createOrReuse(target)
  const origin = new URL(local(openUrl)).origin
  const cookie = await redeem(local(openUrl))
  const [denied] = await once(upgrade(origin), 'response')
  assert.equal(denied.statusCode, 403)
  denied.resume()

  const [response, socket, head] = await once(upgrade(origin, `${cookie}; app=hmr`), 'upgrade')
  t.after(() => socket.destroy())
  assert.equal(response.statusCode, 101)
  assert.deepEqual(response.headers['set-cookie'], ['app=hmr'])
  assert.equal(websocketHeaders[0].host, 'localhost:3000')
  assert.equal(websocketHeaders[0].cookie, 'app=hmr')
  assert.equal((head.length ? head : (await once(socket, 'data'))[0]).toString(), 'hmr:')
  const reflected = once(socket, 'data')
  socket.write('live-reload')
  assert.equal((await reflected)[0].toString(), 'live-reload')
  // Use the real clock for the idle deadline while the independently running proxy handles the open socket.
  await delay(idle * 2)
  assert.equal(manager.list().previews.length, 1)
  const closed = once(socket, 'close')
  await manager.stopForBox(target.box)
  await closed
  assert.deepEqual(manager.list(target.box).previews, [])
  assert.throws(() => manager.mintLink(preview.id), { status: 404 })
})

test('caps previews, isolates guest sessions by preview and clamps link TTLs', async t => {
  const { manager, local } = await setup(t)
  assert.equal(MAX_PREVIEWS, 10)
  assert.equal(manager.list().maxPreviews, 10)
  const pending = Array.from({ length: MAX_PREVIEWS }, (_, index) => manager.createOrReuse({ ...target, port: 3000 + index }))
  await assert.rejects(manager.createOrReuse({ ...target, port: 3333 }), { status: 409, message: 'preview limit reached (max 10); stop an existing preview first' })
  const [first, second] = await Promise.all(pending)
  const before = Date.now()
  const guest = manager.mintLink(first.preview.id, 1)
  assert.ok(guest.expiresAt !== null && guest.expiresAt >= before + 60_000 && guest.expiresAt <= Date.now() + 60_000)
  const long = manager.mintLink(first.preview.id, 999_999)
  assert.ok(long.expiresAt !== null && long.expiresAt >= before + 604_800_000 && long.expiresAt <= Date.now() + 604_800_000)
  const foreignOrigin = new URL(local(second.openUrl)).origin
  assert.equal((await fetch(`${foreignOrigin}${new URL(guest.url).pathname}${new URL(guest.url).search}`)).status, 403)
  const cookie = await redeem(local(guest.url))
  assert.equal((await fetch(foreignOrigin, { headers: { cookie } })).status, 403)
  assert.equal((await fetch(local(guest.url), { redirect: 'manual' })).status, 403)
  await manager.stop(first.preview.id)
  assert.equal(manager.list().previews.length, MAX_PREVIEWS - 1)
  assert.equal((await manager.createOrReuse({ ...target, port: 3333 })).preview.status, 'ready')
})

test('clamps the configured preview cap and uses the effective cap when refusing a new tunnel', async t => {
  const previous = process.env.PREVIEW_MAX
  t.after(() => {
    if (previous === undefined) delete process.env.PREVIEW_MAX
    else process.env.PREVIEW_MAX = previous
  })
  process.env.PREVIEW_MAX = '500'
  assert.equal(new PreviewManager({ secretsFile: '' }).list().maxPreviews, 50)
  process.env.PREVIEW_MAX = '0'
  const { manager } = await setup(t)
  assert.equal(manager.list().maxPreviews, 1)
  const first = manager.createOrReuse(target)
  await assert.rejects(manager.createOrReuse({ ...target, port: 3333 }), { status: 409, message: 'preview limit reached (max 1); stop an existing preview first' })
  await first
})

test('expires idle previews and cleans up a tunnel that exits before health succeeds', async t => {
  const { manager } = await setup(t, 35)
  const { preview } = await manager.createOrReuse(target)
  assert.equal(preview.idleTimeoutMs, 35)
  const timeout = AbortSignal.timeout(2_000)
  while (manager.list().previews.length) await delay(10, undefined, { signal: timeout })
  assert.throws(() => manager.mintLink(preview.id), { status: 404 })
  const { manager: unhealthy } = await setup(t, undefined, true)
  await assert.rejects(unhealthy.createOrReuse(target), (error: unknown) => error instanceof HttpError && error.status === 502)
  assert.deepEqual(unhealthy.list().previews, [])
})

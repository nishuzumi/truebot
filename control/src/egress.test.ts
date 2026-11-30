import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { egressView, GatewayEgressHistory, parseGatewayEgress, parseGatewayLine, parseInjectAudit, readInjectAudit, rootDomainOf, type EgressEvent } from './egress.ts'

const boxes = new Map([['172.30.0.11', 'worker'], ['172.30.0.12', 'builder']])
const at = '2026-11-26T11:22:00Z'
const auditAt = '2026-11-26T11:22:00.123Z'

function auditLine(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    at: auditAt, box: 'worker', ip: '172.30.0.11', method: 'GET', host: 'api.github.com', port: 443,
    target: '/repos/proj/contents/foo?ref=main', status: 200, ms: 14, rule: 'github-push', error: null,
    secret: 'secret-reference', header: 'Authorization', reqSha256: 'body-digest', ...overrides,
  })
}

function inject(overrides?: Record<string, unknown>): EgressEvent {
  const event = parseInjectAudit(auditLine(overrides))
  assert.ok(event)
  return event
}

function tcpLine(rule: string, target = 'registry.npmjs.org:443', time = '2026-11-26T11:21:56.607Z'): string {
  return `time="${time}" level=info msg="[TCP] 172.30.0.11:25222 --> ${target} match AND(SRC-IP-CIDR) using ${rule}"`
}

test('route completions show the route name, path and status without the upstream authority', () => {
  assert.deepEqual(parseGatewayEgress(
    `${at} POST 172.30.0.11 route model-demo -> http://192.0.2.222:3425/chat/completions 200 OK`, boxes,
  ), {
    at, box: 'worker', ip: '172.30.0.11', kind: 'route', action: 'allow', method: 'POST', host: 'model-demo',
    target: 'model-demo/chat/completions', rule: 'model-demo', status: 200, ms: null, reason: null,
  })
  assert.deepEqual(parseGatewayEgress(
    `${at} PUT 172.30.0.99 route model -> https://u:p@[fd00::2]:3425/v1/models?ref=dev&api%5fkey=hide 429 Too Many Requests`, boxes,
  ), {
    at, box: null, ip: '172.30.0.99', kind: 'route', action: 'deny', method: 'PUT', host: 'model',
    target: 'model/v1/models?ref=dev&api%5fkey=%5Bredacted%5D', rule: 'model', status: 429, ms: null,
    reason: 'Too Many Requests',
  })
  assert.equal(parseGatewayEgress(`${at} POST 172.30.0.11 route model -> http://[malformed/x 200 OK`, boxes), null)
  assert.deepEqual(parseGatewayEgress(`${at} deny 172.30.0.11 route model: no grant`, boxes), {
    at, box: 'worker', ip: '172.30.0.11', kind: 'route', action: 'deny', method: 'HTTP', host: 'model',
    target: 'model', rule: 'model', status: 403, ms: null, reason: 'no grant',
  })
  assert.deepEqual(parseGatewayEgress(`${at} deny 172.30.0.11 route model: secret demo-secret is not set`, boxes), {
    at, box: 'worker', ip: '172.30.0.11', kind: 'route', action: 'deny', method: 'HTTP', host: 'model',
    target: 'model', rule: 'model', status: 502, ms: null, reason: 'secret demo-secret is not set',
  })
  const upstreamFail = parseGatewayEgress(
    `${at} POST 172.30.0.11 route model: upstream error error sending request for url (http://192.0.2.222:3425/v1/chat) <- connection refused`, boxes,
  )
  assert.deepEqual(upstreamFail, {
    at, box: 'worker', ip: '172.30.0.11', kind: 'route', action: 'deny', method: 'POST', host: 'model',
    target: 'model', rule: 'model', status: 502, ms: null, reason: 'upstream unreachable',
  })
  assert.doesNotMatch(JSON.stringify(upstreamFail), /192\.0\.2\.222/)
})

test('mihomo TCP distinguishes public-web, DIRECT, REJECT, and dial errors and skips injection', () => {
  const allowed = parseGatewayEgress(tcpLine('public-web'), boxes)
  assert.deepEqual(allowed, {
    at: '2026-11-26T11:21:56.607Z', box: 'worker', ip: '172.30.0.11', kind: 'domain', action: 'allow', method: 'TCP',
    host: 'registry.npmjs.org', target: 'registry.npmjs.org:443', rule: 'public-web', status: null, ms: null, reason: null,
  })
  assert.deepEqual(parseGatewayEgress(tcpLine('DIRECT', '[2001:db8::1]:80'), boxes), {
    ...allowed, host: '2001:db8::1', target: '[2001:db8::1]:80', rule: 'DIRECT',
  })
  assert.deepEqual(parseGatewayEgress(tcpLine('REJECT', 'base-ui.com:443').replace('AND(SRC-IP-CIDR)', 'Match'), boxes), {
    ...allowed, action: 'deny', host: 'base-ui.com', target: 'base-ui.com:443', rule: 'REJECT', status: 403, reason: 'blocked',
  })
  const ssrfLine = (time: string, srcPort = 45372) =>
    `time="${time}" level=warning msg="[TCP] dial public-web (match AND(SrcIPCIDR)) 172.30.0.11:${srcPort} --> 169.254.169.254:80 error: can not connect remote err code: 403"`
  assert.deepEqual(parseGatewayEgress(ssrfLine('2026-11-26T11:21:57.100Z'), boxes), {
    at: '2026-11-26T11:21:57.100Z', box: 'worker', ip: '172.30.0.11', kind: 'domain', action: 'deny', method: 'TCP',
    host: '169.254.169.254', target: '169.254.169.254:80', rule: 'public-web', status: 403, ms: null, reason: 'blocked',
  })
  const history = new GatewayEgressHistory()
  const retry1 = parseGatewayLine(ssrfLine('2026-11-26T11:21:57.100Z', 45372), boxes)
  const retry2 = parseGatewayLine(ssrfLine('2026-11-26T11:21:58.200Z', 45372), boxes)
  const nextConn = parseGatewayLine(ssrfLine('2026-11-26T11:21:58.500Z', 45373), boxes)
  assert.ok(retry1 && retry2 && nextConn)
  history.addBatch([retry1, retry2, nextConn])
  assert.equal(Array.from(history.values()).length, 2)
  assert.equal(parseGatewayEgress(tcpLine('inject-172.30.0.11', 'api.github.com:443'), boxes), null)
  assert.equal(parseGatewayEgress(tcpLine('REJECT').replace('[TCP]', '[UDP]'), boxes), null)
  assert.equal(parseGatewayEgress(tcpLine('REJECT', 'bad.example?token=private:443'), boxes), null)
  assert.equal(parseGatewayEgress('unrelated log message', boxes), null)
})

test('injection audit exposes request metadata and derives allow or deny from the status and error', () => {
  assert.deepEqual(inject(), {
    at: auditAt, box: 'worker', ip: '172.30.0.11', kind: 'inject', action: 'allow', method: 'GET', host: 'api.github.com',
    target: 'api.github.com/repos/proj/contents/foo?ref=main', rule: 'github-push', status: 200, ms: 14, reason: null,
  })
  const upstreamError = inject({ error: 'upstream connect timed out', status: 200 })
  assert.equal(upstreamError.action, 'deny')
  assert.equal(upstreamError.reason, 'upstream connect timed out')
  assert.equal(inject({ status: 404 }).action, 'deny')
  const incomplete = inject({ status: undefined, box: null, ms: undefined, rule: undefined, error: undefined })
  assert.deepEqual(incomplete, { ...inject(), box: null, action: 'deny', status: null, ms: null, rule: null, reason: null })
  assert.equal(parseInjectAudit('null'), null)
  assert.equal(parseInjectAudit('{"at":'), null)
  assert.equal(parseInjectAudit(auditLine({ target: undefined })), null)
})

test('target redaction handles repeated, mixed-case, and percent-encoded sensitive keys', () => {
  const fields = [
    'access_token=hidden1', 'access_token=hidden2', 'APIKey=hidden3', 'client_secret=hidden4',
    'AUTHORIZATION=hidden5', 'x-amz-signature=hidden6', 'Password=hidden7', 'set-cookie=hidden8', '%74oken%ZZ=hidden9',
  ]
  const event = inject({ target: `/repos/x?${fields.join('&')}&ref=feature%2Fdocs&search=a+b?c` })
  assert.doesNotMatch(event.target, /hidden\d/)
  assert.equal(event.target, `api.github.com/repos/x?${fields.map(field => field.replace(/hidden\d/, '%5Bredacted%5D')).join('&')}&ref=feature%2Fdocs&search=a+b?c`)
})

test('audit tail treats a missing file as empty and keeps at most the last 500 lines', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-audit-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const file = join(dir, 'inject-audit.jsonl')
  assert.deepEqual(await readInjectAudit(file), [])
  const lines = Array.from({ length: 502 }, (_, i) => auditLine({ target: `/items/${i}` }))
  await writeFile(file, lines.join('\n') + '\n')
  const events = await readInjectAudit(file)
  assert.equal(events.length, 500)
  assert.equal(events[0].target, 'api.github.com/items/2')
  assert.equal(events.at(-1)?.target, 'api.github.com/items/501')
})

test('audit tail keeps complete JSONL records across the byte boundary and ignores malformed lines', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-audit-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const file = join(dir, 'inject-audit.jsonl')
  await writeFile(file, `${auditLine({ target: '/too-old' })}\n${auditLine({ target: '/' + 'a'.repeat(256 * 1024) })}\n${auditLine()}\n{\"at\":`)
  assert.deepEqual(await readInjectAudit(file), [inject()])

  const last = auditLine() + '\n'
  const prefix = 'a'.repeat(256 * 1024 - Buffer.byteLength(last) + 1) + '\n'
  await writeFile(file, prefix + last)
  assert.deepEqual(await readInjectAudit(file), [inject()])
})

test('audit tail falls back to the rotated .1 file right after rotation', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'egress-rotate-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const file = join(dir, 'inject-audit.jsonl')
  const prevLines = Array.from({ length: 10 }, (_, i) => auditLine({ target: `/old/${i}` }))
  await writeFile(`${file}.1`, prevLines.join('\n') + '\n')
  await writeFile(file, `${auditLine({ target: '/new/0' })}\n`)
  const events = await readInjectAudit(file)
  assert.equal(events.length, 11)
  assert.equal(events[0].target, 'api.github.com/old/0')
  assert.equal(events.at(-1)?.target, 'api.github.com/new/0')
})

test('gateway history addBatch keeps multiple same-second route hits while deduplicating overlapping polls', () => {
  const line = `${at} POST 172.30.0.11 route model -> http://192.0.2.10/v1/chat 200 OK`
  const first = parseGatewayLine(line, boxes)
  const second = parseGatewayLine(line, boxes)
  const third = parseGatewayLine(line, boxes)
  assert.ok(first && second && third)
  const history = new GatewayEgressHistory()
  history.addBatch([first, second])
  assert.equal(Array.from(history.values()).length, 2)
  // Overlapping poll re-reads the first two and sees a third hit in the same second.
  history.addBatch([first, second, third])
  assert.equal(Array.from(history.values()).length, 3)
})

test('gateway history deduplicates overlapping reads by the complete event key', () => {
  const event = parseGatewayEgress(tcpLine('DIRECT'), boxes)
  assert.ok(event)
  const history = new GatewayEgressHistory()
  const distinct: EgressEvent[] = [
    event, { ...event, at }, { ...event, ip: '172.30.0.12' }, { ...event, kind: 'route' },
    { ...event, target: 'registry.npmjs.org:80' }, { ...event, method: 'GET' }, { ...event, status: 403 },
  ]
  for (const row of distinct) history.add(row)
  history.add({ ...event, box: 'renamed', rule: 'public-web' })
  for (const row of distinct.slice(2)) history.add(row)
  assert.deepEqual(Array.from(history.values()), distinct)
})

test('gateway history evicts the oldest entry at 1,000 distinct events', () => {
  const event = parseGatewayEgress(tcpLine('DIRECT'), boxes)
  assert.ok(event)
  const history = new GatewayEgressHistory()
  history.add(event)
  for (let i = 1; i < 1000; i++) history.add({ ...event, target: `host-${i}.example:443` })
  history.add(event)
  history.add({ ...event, target: 'host-1000.example:443' })
  const rows = Array.from(history.values())
  assert.equal(rows.length, 1000)
  assert.equal(rows[0].target, 'host-1.example:443')
  assert.equal(rows.at(-1)?.target, 'host-1000.example:443')
})

test('summary normalizes route and inject queries, counts boxes and actions, and sorts groups', () => {
  const injectLatest = inject({ at: auditAt, status: 404, box: 'builder', target: '/repos/proj/contents/foo?ref=dev' })
  const injectOlder = inject({ at, target: '/repos/proj/contents/foo?ref=main' })
  const injectClean = inject({ at: '2026-11-26T11:21:59Z', box: null, target: '/repos/proj/contents/foo' })
  const routeOlder = parseGatewayEgress(`${at} GET 172.30.0.11 route model -> http://192.0.2.10/v1?rev=dev 200 OK`, boxes)
  const routeLatest = parseGatewayEgress(`${at} POST 172.30.0.12 route model -> http://192.0.2.10/v1?rev=main 503 Service Unavailable`, boxes)
  const tcpOlder = parseGatewayEgress(tcpLine('DIRECT'), boxes)
  const tcpLatest = parseGatewayEgress(tcpLine('REJECT', 'base-ui.com:443', '2026-11-26T11:22:00.000000001Z'), boxes)
  assert.ok(routeLatest && routeOlder && tcpOlder && tcpLatest)
  const { summary, events } = egressView(
    [routeLatest, tcpOlder, injectOlder, injectClean, injectLatest, tcpLatest, routeOlder], new URLSearchParams('limit=2'),
  )
  assert.deepEqual(events, [injectLatest, tcpLatest])
  assert.deepEqual(summary, {
    total: 7, allowed: 4, denied: 3, uniqueTargets: 4,
    byTarget: [
      { target: 'api.github.com/repos/proj/contents/foo', host: 'api.github.com', rootDomain: 'github.com', kind: 'inject', count: 3, allowed: 2, denied: 1,
        boxes: ['builder', 'worker'], lastStatus: 404, lastAt: auditAt },
      { target: 'model/v1', host: 'model', rootDomain: 'model', kind: 'route', count: 2, allowed: 1, denied: 1,
        boxes: ['builder', 'worker'], lastStatus: 503, lastAt: at },
      { target: tcpLatest.target, host: tcpLatest.host, rootDomain: 'base-ui.com', kind: 'domain', count: 1, allowed: 0, denied: 1,
        boxes: ['worker'], lastStatus: 403, lastAt: tcpLatest.at },
      { target: tcpOlder.target, host: tcpOlder.host, rootDomain: 'npmjs.org', kind: 'domain', count: 1, allowed: 1, denied: 0,
        boxes: ['worker'], lastStatus: null, lastAt: tcpOlder.at },
    ],
  })
})

test('filters combine box, action, kind and case-insensitive text across searchable fields', () => {
  const allowed = inject()
  const denied = inject({ box: 'builder', method: 'PATCH', status: 403 })
  const domain = parseGatewayEgress(tcpLine('REJECT', 'base-ui.com:443'), boxes)
  assert.ok(domain)
  const history = [allowed, denied, domain]
  const view = (query: string) => egressView(history, new URLSearchParams(query))
  assert.deepEqual(view('box=worker').events, [allowed, domain])
  assert.deepEqual(view('action=deny').events, [denied, domain])
  assert.deepEqual(view('kind=domain').events, [domain])
  assert.deepEqual(view('q=CONTENTS%2FFOO').events, [allowed, denied])
  assert.deepEqual(view('q=BuILdeR').events, [denied])
  assert.deepEqual(view('q=PaTcH').events, [denied])
  assert.deepEqual(view('q=GITHUB-PUSH').events, [allowed, denied])
  assert.deepEqual(view('q=BASE-UI.COM').events, [domain])
  assert.deepEqual(view('q=%20blocked%20').events, [domain])
  assert.deepEqual(view('box=builder&action=deny&kind=inject&q=paTCh&limit=1').summary, {
    total: 1, allowed: 0, denied: 1, uniqueTargets: 1,
    byTarget: [{ target: 'api.github.com/repos/proj/contents/foo', host: 'api.github.com', rootDomain: 'github.com', kind: 'inject', count: 1,
      allowed: 0, denied: 1, boxes: ['builder'], lastStatus: 403, lastAt: auditAt }],
  })
  assert.deepEqual(view('box=missing').summary, { total: 0, allowed: 0, denied: 0, uniqueTargets: 0, byTarget: [] })
})

test('event limits and top-target cap leave full summary counts available', () => {
  const history = Array.from({ length: 505 }, (_, i) => inject({ target: `/items/${i}` }))
  const view = (query: string) => egressView(history, new URLSearchParams(query))
  const defaults = view('action=all&kind=all')
  assert.equal(defaults.events.length, 200)
  assert.equal(defaults.summary.byTarget.length, 200)
  assert.equal(defaults.summary.uniqueTargets, 505)
  assert.equal(defaults.summary.total, 505)
  assert.equal(view('limit=10000').events.length, 500)
  assert.equal(view('limit=1').events.length, 1)
  assert.equal(view('limit=bad').events.length, 200)
})

test('root domains normalize hostnames, ports, IPv6, and ccTLDs while preserving routes', () => {
  for (const [host, root] of [
    ['API.GitHub.com.', 'github.com'], ['api.github.com:443', 'github.com'], ['github.com', 'github.com'],
    ['registry.npmjs.org', 'npmjs.org'], ['raw.githubusercontent.com', 'githubusercontent.com'],
    ['a.b.example.co.uk', 'example.co.uk'], ['www.service.gov.uk', 'service.gov.uk'], ['a.ne.jp', 'a.ne.jp'],
    ['a.b.ne.jp', 'b.ne.jp'], ['a.example.com.cn', 'example.com.cn'], ['co.uk', 'co.uk'],
    ['[2001:DB8::1]', '2001:db8::1'], ['[2001:DB8::1]:443', '2001:db8::1'], ['2001:db8::1', '2001:db8::1'],
    ['169.254.169.254', '169.254.169.254'], ['10.0.0.5:8080', '10.0.0.5'], ['LOCALHOST', 'localhost'], ['', ''],
  ]) assert.equal(rootDomainOf(host, 'domain'), root, host)
  assert.equal(rootDomainOf('Model.Magpie', 'route'), 'Model.Magpie')
})

test('exact targets match query variants before applying the event limit', () => {
  const target = 'api.github.com/items/exact'
  const first = inject({ target: '/items/exact?ref=main', at })
  const second = inject({ target: '/items/exact?ref=dev', at })
  const other = inject({ target: '/items/exactly', at: auditAt })
  const domain = { ...first, kind: 'domain' as const }
  const history = [...Array<EgressEvent>(201).fill(other), first, second, domain]
  const view = egressView(history, new URLSearchParams({ target }))
  assert.deepEqual(view.events, [first, second])
  assert.equal(view.summary.total, 2)
  assert.deepEqual(egressView(history, new URLSearchParams({ target: domain.target })).events, [domain])
})

test('window buckets retain base-filtered counts when an active half-open slice is selected and extend on live polls', () => {
  const start = Date.parse(at)
  const iso = (offset: number) => new Date(start + offset).toISOString()
  const first = inject({ at: iso(0), target: '/items?ref=main' })
  const second = inject({ at: iso(1000), target: '/items?ref=dev', status: 403 })
  const live = inject({ at: iso(2500), target: '/items?ref=live' })
  const history = [first, second, { ...first, at: iso(2000) }, { ...first, at: iso(-1) },
    { ...first, box: 'builder' }, { ...first, kind: 'route' as const }, inject({ at, target: '/other' })]
  const params = new URLSearchParams({
    from: String(start), to: iso(2000), windowFrom: String(start), windowTo: iso(2000), slices: '2',
    target: 'api.github.com/items', box: 'worker', kind: 'inject', q: ' REF ',
  })
  const whole = egressView(history, params)
  assert.deepEqual(whole.events, [second, first])
  assert.equal(whole.summary.total, 2)
  assert.deepEqual(whole.summary.buckets, [
    { from: iso(0), to: iso(1000), count: 1, allowed: 1, denied: 0 },
    { from: iso(1000), to: iso(2000), count: 1, allowed: 0, denied: 1 },
  ])
  params.set('from', iso(0))
  params.set('to', String(start + 1000))
  const slice = egressView(history, params)
  assert.deepEqual(slice.events, [first])
  assert.equal(slice.summary.total, 1)
  assert.deepEqual(slice.summary.buckets, whole.summary.buckets)
  params.set('action', 'deny')
  assert.deepEqual(egressView(history, params).summary.buckets?.map(bucket => bucket.count), [0, 1])

  // Open-ended live poll (no `to`) extends `windowTo` to include post-anchor events, and partial `windowTo` derives `windowFrom`.
  const openPoll = egressView([first, second, live], new URLSearchParams({ windowTo: iso(2000), slices: '2' }))
  assert.equal(openPoll.summary.total, 3)
  assert.equal(openPoll.summary.buckets?.reduce((sum, b) => sum + b.count, 0), 3)
  assert.equal(openPoll.summary.buckets?.at(-1)?.to, iso(2501))
})

test('implicit bucket windows span matching timestamps, avoid zero-width burst buckets, and ignore malformed bounds', () => {
  const early = inject({ at })
  const late = inject({ at: auditAt })
  const view = (query: string) => egressView([early, late], new URLSearchParams(query))
  assert.deepEqual(view('from=invalid&to=9000000000000000&windowFrom=bad&windowTo=also-bad&slices=2').events, [late, early])
  assert.deepEqual(view(`from=${auditAt}&to=bad`).events, [late])
  assert.deepEqual(view(`from=bad&to=${auditAt}`).events, [early])
  assert.deepEqual(view('windowFrom=2000&windowTo=1000').summary.buckets, [])
  const { buckets } = view('slices=1').summary
  assert.ok(buckets)
  assert.deepEqual(buckets.map(bucket => bucket.count), [1, 1])
  assert.equal(buckets[0].from, '2026-11-26T11:22:00.000Z')
  assert.equal(buckets[1].to, '2026-11-26T11:22:00.124Z')
  assert.equal(view('slices=40').summary.buckets?.length, 12)
  assert.equal(view('slices=bad').summary.buckets?.length, 6)
  const single = egressView([early], new URLSearchParams('slices=2')).summary.buckets!
  assert.equal(single[1].to, '2026-11-26T11:23:00.000Z')
  assert.deepEqual(single.map(bucket => bucket.count), [1, 0])

  // Burst events 1ms apart must not emit duplicate zero-width buckets.
  const burst = egressView(
    [inject({ at: '2026-11-26T11:22:00.000Z' }), inject({ at: '2026-11-26T11:22:00.001Z' })],
    new URLSearchParams('slices=6'),
  ).summary.buckets!
  assert.equal(burst.length, 2)
  assert.equal(new Set(burst.map(b => b.from)).size, burst.length)
  assert.ok(burst.every(b => Date.parse(b.to) > Date.parse(b.from)))
})

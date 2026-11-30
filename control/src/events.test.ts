// Run with: node --test src/events.test.ts
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { parseEvents, watchBoxEvents, type BoxEvent } from './events.ts'

const line = (action: string, attributes: Record<string, string>, type = 'container'): string =>
  JSON.stringify({ Type: type, Action: action, Actor: { ID: 'abc', Attributes: attributes } }) + '\n'

test('box lifecycle events and gateway starts are selected from container events', () => {
  const text =
    line('start', { name: 'box-m1', provisioner: '1' }) +
    line('start', { name: 'other' }) +
    line('die', { name: 'box-m1', provisioner: '1', 'provisioner.name': 'm1' }) +
    line('stop', { name: 'box-m1', provisioner: '1', 'provisioner.name': 'm1' }) +
    line('start', { name: 'sa-gateway', 'provisioner.gateway': '1' }) +
    line('die', { name: 'sa-gateway', 'provisioner.gateway': '1' }) +
    line('start', { name: 'box-net', provisioner: '1' }, 'network') +
    'not json\n'
  assert.deepEqual(parseEvents(text).events, [
    { action: 'start', box: undefined, name: 'box-m1', id: 'abc' },
    { action: 'die', box: 'm1', name: 'box-m1', id: 'abc' },
    { action: 'stop', box: 'm1', name: 'box-m1', id: 'abc' },
    { action: 'start', box: undefined, name: 'sa-gateway', id: 'abc' },
  ])
})

test('a line split across chunks is joined', () => {
  const full = line('start', { name: 'box-a', provisioner: '1' })
  const first = parseEvents(full.slice(0, 20))
  assert.deepEqual(first.events, [])
  const second = parseEvents(first.rest + full.slice(20))
  assert.deepEqual(second.events, [{ action: 'start', box: undefined, name: 'box-a', id: 'abc' }])
  assert.equal(second.rest, '')
})

test('the watcher subscribes to box lifecycle events and reconnects when the stream ends', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-events-'))
  const socket = join(dir, 'docker.sock')
  let connections = 0
  const server = createServer((req, res) => {
    connections += 1
    assert.match(req.url ?? '', /^\/events\?filters=/)
    const filters = JSON.parse(new URL(req.url!, 'http://docker').searchParams.get('filters')!)
    assert.deepEqual(filters, { type: ['container'], event: ['start', 'stop', 'die'] })
    res.writeHead(200, { 'content-type': 'application/json' })
    const body = line(connections === 1 ? 'start' : 'die', { name: `box-${connections}`, provisioner: '1' })
    // Split mid-line, then end the stream so the watcher has to reconnect.
    res.write(body.slice(0, 10))
    setTimeout(() => res.end(body.slice(10)), 20)
  })
  await new Promise<void>(resolve => server.listen(socket, resolve))
  const seen: BoxEvent[] = []
  let reconnects = 0
  const watcher = watchBoxEvents(event => seen.push(event), () => (reconnects += 1), () => undefined, socket, 50)
  for (let i = 0; i < 100 && seen.length < 2; i++) await new Promise(resolve => setTimeout(resolve, 20))
  watcher.stop()
  server.close()
  rmSync(dir, { recursive: true, force: true })
  assert.deepEqual(seen.slice(0, 2).map(event => event.name), ['box-1', 'box-2'])
  assert.deepEqual(seen.slice(0, 2).map(event => event.action), ['start', 'die'])
  assert.ok(reconnects >= 2, `reconnects ${reconnects}`)
})

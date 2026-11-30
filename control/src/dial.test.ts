import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer as httpServer } from 'node:http'
import { createServer as tcpServer } from 'node:net'
import { endianness, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { dialBoxPort, DockerStdout, listBoxListeningPorts, parseListeningPorts } from './dial.ts'

function row(address: string, port: number, state = '0A'): string {
  const native = Buffer.from(address, 'hex')
  if (endianness() === 'LE') native.swap32()
  return `  0: ${native.toString('hex')}:${port.toString(16).padStart(4, '0')} 00000000:0000 ${state} 00000000:00000000\n`
}

function frame(stream: number, bytes: Buffer | string): Buffer {
  const payload = Buffer.from(bytes)
  const hdr = Buffer.alloc(8)
  hdr[0] = stream
  hdr.writeUInt32BE(payload.length, 4)
  return Buffer.concat([hdr, payload])
}

const ports = 'sl local_address rem_address st\n' + row('7f000004', 3000) + row('00000000', 3000) +
  row('ac1e0005', 8080) + row('7f000001', 3082) + row('7f000001', 3083) + row('ac1e0005', 8081, '01') +
  row('00000000000000000000000000000001', 5900) + row('00000000000000000000ffff7f000005', 5901) +
  row('00000000000000000000000000000000', 5909) + row('20010db800000000000000000000000a', 5910) +
  row('7f000001', 5909)

const expected = [
  { port: 3000, bind: '0.0.0.0', loopbackOnly: false, kind: 'http' },
  { port: 5900, bind: '::1', loopbackOnly: true, kind: 'vnc' },
  { port: 5901, bind: '::ffff:7f00:5', loopbackOnly: true, kind: 'vnc' },
  { port: 5909, bind: '::', loopbackOnly: false, kind: 'vnc' },
  { port: 5910, bind: '2001:db8::a', loopbackOnly: false, kind: 'http' },
  { port: 8080, bind: '172.30.0.5', loopbackOnly: false, kind: 'http' },
]

test('discovers listening IPv4 and IPv6 ports, sorts, excludes ACP and prefers reachable binds', () => {
  assert.deepEqual(parseListeningPorts(ports), expected)
  assert.deepEqual(parseListeningPorts(ports.split('\n').reverse().join('\n')), expected)
})

test('streams stdout and drops stderr across split headers, payloads and empty frames', async () => {
  const decoder = new DockerStdout()
  const wire = Buffer.concat([frame(2, 'stderr'), frame(1, Buffer.from([0, 255, 3])), frame(1, ''), frame(1, 'last')])
  const chunks: Buffer[] = []
  decoder.on('data', (chunk: Buffer) => chunks.push(chunk))
  const end = once(decoder, 'end')
  for (let i = 0; i < wire.length; i += 3) decoder.write(wire.subarray(i, i + 3))
  decoder.end()
  await end
  assert.deepEqual(Buffer.concat(chunks), Buffer.from([0, 255, 3, 108, 97, 115, 116]))
})

test('rejects truncated and invalid Docker streams', async () => {
  for (const [bytes, message] of [[frame(1, 'xyz').subarray(0, 9), /truncated/], [frame(3, 'x'), /invalid/]] as const) {
    const decoder = new DockerStdout()
    const err = once(decoder, 'error')
    decoder.end(bytes)
    assert.match((await err)[0].message, message)
  }
})

async function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sa-dial-'))
  const dockerPath = join(dir, 'docker.sock')
  const secretsFile = join(dir, 'secrets.json')
  writeFileSync(secretsFile, JSON.stringify({ 'control-key': { value: 'test-relay-value' } }))
  const before = process.env.DOCKER_SOCK
  process.env.DOCKER_SOCK = dockerPath
  t.after(() => {
    if (before === undefined) delete process.env.DOCKER_SOCK
    else process.env.DOCKER_SOCK = before
    rmSync(dir, { recursive: true, force: true })
  })
  const socketClosed = Promise.withResolvers<void>()
  let execs = 0
  const docker = httpServer(async (req, res) => {
    switch (req.url) {
      case '/containers/sa-gateway/json':
        res.end(JSON.stringify({ NetworkSettings: { Networks: { 'sa-gateway-up': { IPAddress: '127.0.0.1' } } } }))
        break
      case '/containers/box-one/json':
        res.end(JSON.stringify({ Id: 'box-one', Config: { Labels: { 'provisioner.docker': '1' } } }))
        break
      case '/containers/box-one/exec': {
        let json = ''
        for await (const chunk of req) json += chunk.toString()
        const body = JSON.parse(json)
        assert.equal(body.Tty, false)
        assert.equal(body.AttachStdout, true)
        assert.equal(body.AttachStderr, true)
        assert.equal(body.User, '1000:1000')
        if (body.Cmd[0] === 'node') {
          execs++
          assert.equal(body.AttachStdin, true)
          assert.equal(body.Cmd[2].includes("dial('127.0.0.1')"), true)
          assert.equal(body.Cmd[3], '3000')
          res.end('{"Id":"loop"}')
        } else {
          assert.match(body.Cmd.join(' '), /\/proc\/net\/tcp6/)
          res.end('{"Id":"list"}')
        }
        break
      }
      case '/exec/list/start':
        req.resume()
        res.end(frame(1, ports))
        break
      case '/exec/list/json':
        res.end('{"ExitCode":0,"Running":false}')
        break
      default:
        res.writeHead(404).end()
    }
  })
  docker.on('upgrade', (req, socket) => {
    assert.equal(req.url, '/exec/loop/start')
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n')
    socket.write(Buffer.concat([frame(2, 'noise'), frame(1, Buffer.from('OK\nready'))]))
    socket.on('data', (payload: Buffer) => socket.write(frame(1, payload)))
    socket.on('end', () => socket.end())
    socket.on('close', () => socketClosed.resolve())
  })
  const listening = once(docker, 'listening')
  docker.listen(dockerPath)
  await listening
  t.after(() => { docker.close() })
  return { opts: { container: 'box-one', boxIp: '172.30.0.3', port: 3000, secretsFile }, execs: () => execs, socketClosed: socketClosed.promise }
}

test('uses the inspected relay address, preserves bytes following OK, falls back only on refusal', { timeout: 8_000 }, async t => {
  const { opts, execs, socketClosed } = await setup(t)
  let reply = 'OK\nready'
  const relay = tcpServer(socket => {
    socket.once('data', (bytes: Buffer) => {
      assert.equal(bytes.toString(), 'CONNECT 172.30.0.3:3000 test-relay-value\n')
      socket.write(reply.slice(0, 2))
      if (reply.startsWith('OK')) {
        socket.write(reply.slice(2))
        socket.pipe(socket)
      } else socket.end(reply.slice(2))
    })
  })
  const listening = once(relay, 'listening')
  relay.listen(3429, '127.0.0.1')
  await listening
  t.after(() => { relay.close() })
  const stream = await dialBoxPort(opts)
  t.after(() => { stream.destroy() })
  stream.resume()
  assert.equal((await once(stream, 'data'))[0].toString(), 'ready')
  const example = Buffer.from([0, 255, 32])
  const echoed = once(stream, 'data')
  stream.write(example)
  assert.deepEqual((await echoed)[0], example)
  stream.destroy()
  assert.equal(execs(), 0)

  reply = 'ERR unauthorized\n'
  await assert.rejects(dialBoxPort(opts), /could not connect/)
  assert.equal(execs(), 0)

  reply = 'ERR connection-refused\n'
  const gone = new AbortController()
  const fallback = await dialBoxPort({ ...opts, signal: gone.signal })
  t.after(() => { fallback.destroy() })
  fallback.resume()
  assert.equal((await once(fallback, 'data'))[0].toString(), 'ready')
  const result = once(fallback, 'data')
  fallback.write(example)
  assert.deepEqual((await result)[0], example)
  assert.equal(execs(), 1)
  gone.abort()
  await socketClosed
})

test('discovers ports via Docker and skips relay credentials for loopback-only ports', { timeout: 8_000 }, async t => {
  const { opts, execs } = await setup(t)
  assert.deepEqual(await listBoxListeningPorts(opts.container), expected)
  const fallback = await dialBoxPort({ ...opts, boxIp: '', secretsFile: '/missing', loopbackOnly: true })
  t.after(() => { fallback.destroy() })
  fallback.resume()
  assert.equal((await once(fallback, 'data'))[0].toString(), 'ready')
  assert.equal(execs(), 1)
  fallback.destroy()
})

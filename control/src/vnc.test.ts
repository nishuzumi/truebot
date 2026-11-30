import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, createConnection, type AddressInfo, type Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { attachVncBridge } from './vnc.ts'
import { encodeClientFrame, WsReader, type WsEvent } from './ws.ts'

const VERSION = Buffer.from('RFB 003.008\n')
const KEY = Buffer.from('the sample nonce').toString('base64')

function input(type: number, length: number): Buffer {
  const bytes = Buffer.alloc(length)
  bytes[0] = type
  return bytes
}

function readSocket(socket: Socket) {
  let bytes = Buffer.alloc(0)
  socket.on('data', (chunk: Buffer) => { bytes = Buffer.concat([bytes, chunk]) })
  return async (n: number): Promise<Buffer> => {
    while (bytes.length < n) await once(socket, 'data', { signal: AbortSignal.timeout(1_000) })
    const result = bytes.subarray(0, n)
    bytes = bytes.subarray(n)
    return result
  }
}

async function pair(t: TestContext): Promise<[Socket, Socket]> {
  const listener = createServer()
  const bound = once(listener, 'listening')
  listener.listen(0, '127.0.0.1')
  await bound
  const accepted = once(listener, 'connection')
  const client = createConnection((listener.address() as AddressInfo).port, '127.0.0.1')
  const [server] = await accepted as [Socket]
  t.after(() => { client.destroy(); server.destroy(); listener.close() })
  return [client, server]
}

async function setup(t: TestContext, viewOnly = true, head: Buffer = Buffer.alloc(0)) {
  const [client, clientSocket] = await pair(t)
  const [server, tcpSocket] = await pair(t)
  const response = readSocket(client)
  const upstream = readSocket(server)
  attachVncBridge({ clientSocket, clientHead: head, wsKey: KEY, wsProtocol: 'other, binary', tcpSocket, viewOnly })
  const handshake = 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: binary\r\n\r\n'
  assert.equal((await response(handshake.length)).toString(), handshake)
  const reader = new WsReader({ requireMask: false })
  const nextFrame = async (): Promise<WsEvent> => {
    const header = await response(2)
    const payload = await response(header[1] & 0x7f)
    const [event] = reader.push(Buffer.concat([header, payload]))
    return event
  }
  const send = (payload: Buffer): void => { client.write(encodeClientFrame(2, payload)) }
  return { client, server, upstream, nextFrame, send }
}

test('view-only filters input across TCP and WebSocket fragmentation without blocking framebuffer updates', async t => {
  const { client, server, upstream, nextFrame, send } = await setup(t)
  server.write(VERSION.subarray(0, 5))
  assert.deepEqual(await nextFrame(), { type: 'binary', data: VERSION.subarray(0, 5) })
  server.write(VERSION.subarray(5))
  assert.deepEqual(await nextFrame(), { type: 'binary', data: VERSION.subarray(5) })
  send(VERSION.subarray(0, 7))
  send(VERSION.subarray(7))
  assert.deepEqual(await upstream(12), VERSION)
  server.write(Buffer.from([1, 1]))
  assert.deepEqual(await nextFrame(), { type: 'binary', data: Buffer.from([1, 1]) })
  send(Buffer.from([1]))
  assert.deepEqual(await upstream(1), Buffer.from([1]))
  server.write(Buffer.alloc(4))
  assert.deepEqual(await nextFrame(), { type: 'binary', data: Buffer.alloc(4) })

  const format = input(0, 20)
  const encodings = input(2, 16)
  encodings.writeUInt16BE(3, 2)
  encodings.writeInt32BE(-312, 4)
  encodings.writeInt32BE(1, 8)
  encodings.writeInt32BE(-313, 12)
  const safeEncodings = Buffer.from([2, 0, 0, 1, 0, 0, 0, 1])
  const update = input(3, 10)
  const clipboard = input(6, 17)
  clipboard.writeUInt32BE(9, 4)
  clipboard.fill(3, 8) // Dropped payload contains bytes that could otherwise resemble an update request.
  client.write(encodeClientFrame(2, Buffer.concat([Buffer.from([1]), input(4, 8), input(5, 6), clipboard.subarray(0, 5)]), undefined, false))
  client.write(encodeClientFrame(9, Buffer.from('ping')))
  assert.deepEqual(await nextFrame(), { type: 'pong', data: Buffer.from('ping') })
  const continuation = encodeClientFrame(0, clipboard.subarray(5, 11))
  client.write(continuation.subarray(0, 3))
  client.write(continuation.subarray(3))
  send(Buffer.concat([clipboard.subarray(11), input(255, 12), format, encodings, update]))
  const expected = Buffer.concat([Buffer.from([1]), format, safeEncodings, update])
  assert.deepEqual(await upstream(expected.length), expected)
  send(Buffer.from([251]))
  const close = await nextFrame()
  assert.equal(close.type, 'close')
  if (close.type === 'close') assert.equal(close.code, 1008)
})

test('RFB 3.3 and 3.7 unauthenticated handshakes reach normal mode without an extra result', async t => {
  for (const version of [3, 7]) {
    const { server, upstream, nextFrame, send } = await setup(t)
    const banner = Buffer.from(`RFB 003.00${version}\n`)
    server.write(banner)
    await nextFrame()
    send(banner)
    assert.deepEqual(await upstream(12), banner)
    server.write(version === 3 ? Buffer.from([0, 0, 0, 1]) : Buffer.from([1, 1]))
    await nextFrame()
    if (version === 7) {
      send(Buffer.from([1]))
      assert.deepEqual(await upstream(1), Buffer.from([1]))
    }
    const update = input(3, 10)
    send(Buffer.concat([Buffer.from([0]), input(4, 8), update]))
    assert.deepEqual(await upstream(11), Buffer.concat([Buffer.from([0]), update]))
  }
})

test('view-only passes RFB VNC authentication and drops input immediately after ClientInit', async t => {
  const { server, upstream, nextFrame, send } = await setup(t)
  server.write(VERSION)
  await nextFrame()
  send(VERSION)
  assert.deepEqual(await upstream(12), VERSION)
  server.write(Buffer.from([1, 2]))
  await nextFrame()
  send(Buffer.from([2]))
  assert.deepEqual(await upstream(1), Buffer.from([2]))
  const challenge = Buffer.alloc(16, 0xa4)
  server.write(challenge)
  assert.deepEqual(await nextFrame(), { type: 'binary', data: challenge })
  const response = Buffer.alloc(16, 0xb5)
  send(response)
  assert.deepEqual(await upstream(16), response)
  server.write(Buffer.alloc(4))
  await nextFrame()
  send(Buffer.concat([Buffer.from([1]), input(4, 8), input(3, 10)]))
  assert.deepEqual(await upstream(11), Buffer.concat([Buffer.from([1]), input(3, 10)]))
})

test('interactive VNC forwards all client input and handles upgrade head', async t => {
  const bytes = Buffer.concat([input(4, 8), input(5, 6), input(6, 8), input(255, 12)])
  const { client, server, upstream, nextFrame, send } = await setup(t, false, encodeClientFrame(2, bytes.subarray(0, 7)))
  send(bytes.subarray(7))
  assert.deepEqual(await upstream(bytes.length), bytes)
  const message = Buffer.from([0, 255, 10, 13])
  server.write(message)
  assert.deepEqual(await nextFrame(), { type: 'binary', data: message })
  client.write(encodeClientFrame(8, Buffer.alloc(0)))
  assert.deepEqual(await nextFrame(), { type: 'close', code: 1000, reason: '' })
})

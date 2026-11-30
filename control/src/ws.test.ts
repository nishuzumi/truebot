// Run with: node --test src/ws.test.ts
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'
import {
  MAX_WS_FRAME_BYTES,
  WsReader,
  attachTerminalBridge,
  clampDim,
  encodeBinary,
  encodeClientFrame,
  encodeClose,
  encodePong,
  encodeText,
  wsAccept,
} from './ws.ts'

test('wsAccept matches RFC 6455 section 1.3 vector and clampDim clamps bounds', () => {
  assert.equal(wsAccept('dGhlIHNhbXBsZSBub25jZQ=='), 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=')
  assert.equal(clampDim(null, 80, 10, 500), 80)
  assert.equal(clampDim('', 24, 2, 200), 24)
  assert.equal(clampDim('bad', 80, 10, 500), 80)
  assert.equal(clampDim('0', 80, 10, 500), 10)
  assert.equal(clampDim('-9', 24, 2, 200), 2)
  assert.equal(clampDim('999', 80, 10, 500), 500)
  assert.equal(clampDim('999', 24, 2, 200), 200)
  assert.equal(clampDim('132', 80, 10, 500), 132)
})

test('masked decoding preserves text and raw non-UTF8 binary bytes; unmasked client frame is refused', () => {
  const reader = new WsReader()
  const rawBin = Buffer.from([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff])
  const f1 = encodeClientFrame(0x01, Buffer.from('echo 你好\n', 'utf8'), Buffer.from([0x12, 0x34, 0x56, 0x78]))
  const f2 = encodeClientFrame(0x02, rawBin, Buffer.from([0xaa, 0xbb, 0xcc, 0xdd]))
  const out = reader.push(Buffer.concat([f1, f2]))
  assert.equal(out.length, 2)
  assert.deepEqual(out[0], { type: 'text', data: 'echo 你好\n' })
  assert.equal(out[1].type, 'binary')
  if (out[1].type === 'binary') assert.deepEqual(out[1].data, rawBin)

  // Unmasked frame from client must fail with 1002
  const r2 = new WsReader()
  const unmasked = encodeText('plain')
  const err = r2.push(unmasked)
  assert.deepEqual(err, [{ type: 'error', code: 1002, reason: 'client frames must be masked' }])
})

test('payload lengths 0, 125 (7-bit), 126 & 65535 (16-bit), 65536 & 262144 (64-bit) round-trip', () => {
  for (const size of [0, 1, 125, 126, 1024, 65535, 65536, 70_000, MAX_WS_FRAME_BYTES]) {
    const payload = Buffer.allocUnsafe(size)
    for (let i = 0; i < size; i++) payload[i] = (i * 31 + 7) & 0xff

    // Client -> Server (masked)
    const clientReader = new WsReader()
    const clientEvents = clientReader.push(encodeClientFrame(0x02, payload))
    assert.equal(clientEvents.length, 1, `client size=${size}`)
    assert.equal(clientEvents[0].type, 'binary')
    if (clientEvents[0].type === 'binary') {
      assert.equal(clientEvents[0].data.length, size)
      assert.equal(Buffer.compare(clientEvents[0].data, payload), 0, `client content size=${size}`)
    }

    // Server -> Client (unmasked)
    const serverReader = new WsReader({ requireMask: false })
    const serverEvents = serverReader.push(encodeBinary(payload))
    assert.equal(serverEvents.length, 1, `server size=${size}`)
    if (serverEvents[0].type === 'binary') {
      assert.equal(Buffer.compare(serverEvents[0].data, payload), 0, `server content size=${size}`)
    }
  }
})

test('single-frame limit 256 KiB rejects 262145 bytes and oversized 64-bit headers immediately with 1009', () => {
  const over = Buffer.alloc(MAX_WS_FRAME_BYTES + 1, 0x41)
  const r1 = new WsReader()
  assert.deepEqual(r1.push(encodeClientFrame(0x02, over)), [
    { type: 'error', code: 1009, reason: 'frame exceeds 256 KiB limit' },
  ])

  // Header-only 10 MiB claim must fail immediately without waiting for 10 MiB of payload
  const hugeHeader = Buffer.alloc(14)
  hugeHeader[0] = 0x82
  hugeHeader[1] = 0x80 | 127
  hugeHeader.writeBigUInt64BE(10n * 1024n * 1024n, 2)
  const r2 = new WsReader()
  assert.deepEqual(r2.push(hugeHeader), [
    { type: 'error', code: 1009, reason: 'frame exceeds 256 KiB limit' },
  ])
})

test('fragmentation, interleaved ping, sticky packets, and 1-byte split streaming', () => {
  // Multi-byte UTF-8 split mid-character across fragments + interleaved Ping
  const fullText = Buffer.from('终端交互测试-xterm-256color', 'utf8')
  const part1 = fullText.subarray(0, 5) // splits inside the second Chinese character
  const part2 = fullText.subarray(5, 13)
  const part3 = fullText.subarray(13)

  const wire = Buffer.concat([
    encodeClientFrame(0x01, part1, Buffer.from([1, 2, 3, 4]), false),
    encodeClientFrame(0x09, Buffer.from('hb'), Buffer.from([5, 6, 7, 8]), true),
    encodeClientFrame(0x00, part2, Buffer.from([9, 10, 11, 12]), false),
    encodeClientFrame(0x00, part3, Buffer.from([13, 14, 15, 16]), true),
    encodeClientFrame(0x02, Buffer.from([0xde, 0xad, 0xbe, 0xef]), Buffer.from([17, 18, 19, 20]), true),
  ])

  // Sticky packet (all at once)
  const stickyReader = new WsReader()
  const stickyEvents = stickyReader.push(wire)
  assert.deepEqual(stickyEvents, [
    { type: 'ping', data: Buffer.from('hb') },
    { type: 'text', data: '终端交互测试-xterm-256color' },
    { type: 'binary', data: Buffer.from([0xde, 0xad, 0xbe, 0xef]) },
  ])

  // 1-byte split streaming
  const splitReader = new WsReader()
  const splitEvents = []
  for (let i = 0; i < wire.length; i++) {
    splitEvents.push(...splitReader.push(wire.subarray(i, i + 1)))
  }
  assert.deepEqual(splitEvents, stickyEvents)

  // Fragmented message exceeding 256 KiB total is rejected with 1009
  const fragLimitReader = new WsReader()
  const half = Buffer.alloc(140 * 1024, 0x61)
  assert.deepEqual(fragLimitReader.push(encodeClientFrame(0x02, half, undefined, false)), [])
  assert.deepEqual(fragLimitReader.push(encodeClientFrame(0x00, half, undefined, true)), [
    { type: 'error', code: 1009, reason: 'fragmented message exceeds 256 KiB limit' },
  ])
})

test('Ping/Pong, Close codes, and protocol error checks', () => {
  const reader = new WsReader()
  const closePayload = Buffer.allocUnsafe(6)
  closePayload.writeUInt16BE(1000, 0)
  Buffer.from('done').copy(closePayload, 2)
  const events = reader.push(encodeClientFrame(0x08, closePayload))
  assert.deepEqual(events, [{ type: 'close', code: 1000, reason: 'done' }])

  // Pong encoder and Close encoder decoded by unmasked reader
  const serverReader = new WsReader({ requireMask: false })
  assert.deepEqual(serverReader.push(encodePong(Buffer.from('xyz'))), [{ type: 'pong', data: Buffer.from('xyz') }])
  assert.deepEqual(serverReader.push(encodeClose(1000, 'bye')), [{ type: 'close', code: 1000, reason: 'bye' }])

  // Invalid 1-byte close frame
  assert.deepEqual(new WsReader().push(encodeClientFrame(0x08, Buffer.from([0x03]))), [
    { type: 'error', code: 1002, reason: 'invalid close payload length' },
  ])
  // Fragmented ping is illegal
  assert.deepEqual(new WsReader().push(encodeClientFrame(0x09, Buffer.alloc(0), undefined, false)), [
    { type: 'error', code: 1002, reason: 'control frames must not be fragmented' },
  ])
  // RSV bits must be 0
  const badRsv = Buffer.from([0x91, 0x80, 0, 0, 0, 0])
  assert.deepEqual(new WsReader().push(badRsv), [
    { type: 'error', code: 1002, reason: 'non-zero RSV bits' },
  ])
})

test('attachTerminalBridge bridges binary I/O, resize, input, ping/pong, and exit + Close(1000)', async () => {
  // Client wire: clientToServer writes to serverSide, serverToClient writes to clientSide
  const clientIn = new PassThrough()
  const clientOut = new PassThrough()
  const serverClientSock = Object.assign(new PassThrough(), {
    write: (chunk: Buffer | string) => clientOut.write(chunk),
    end: (chunk?: Buffer | string) => clientOut.end(chunk),
  })
  clientIn.on('data', c => serverClientSock.emit('data', c))
  clientIn.on('end', () => serverClientSock.emit('end'))

  const dockerIn = new PassThrough()
  const dockerOut = new PassThrough()
  const serverDockerSock = Object.assign(new PassThrough(), {
    write: (chunk: Buffer | string) => dockerIn.write(chunk),
    end: (chunk?: Buffer | string) => dockerIn.end(chunk),
  })
  dockerOut.on('data', c => serverDockerSock.emit('data', c))
  dockerOut.on('end', () => serverDockerSock.emit('end'))

  const dockerReceived: Buffer[] = []
  dockerIn.on('data', (c: Buffer) => dockerReceived.push(c))

  const resizes: [number, number][] = []
  const clientWireChunks: Buffer[] = []
  clientOut.on('data', (c: Buffer) => clientWireChunks.push(c))

  attachTerminalBridge({
    clientSocket: serverClientSock,
    clientHead: Buffer.alloc(0),
    wsKey: 'dGhlIHNhbXBsZSBub25jZQ==',
    cols: 80,
    rows: 24,
    dockerSock: serverDockerSock,
    drainInitial: () => ({ chunks: [Buffer.from('$ ')], ended: false }),
    onResize: (c, r) => resizes.push([c, r]),
    inspectExit: async () => 42,
  })

  // Send binary stdin, JSON input, JSON resize, and Ping
  clientIn.write(encodeClientFrame(0x02, Buffer.from('ls\n')))
  clientIn.write(encodeClientFrame(0x01, Buffer.from(JSON.stringify({ type: 'input', data: 'pwd\n' }))))
  clientIn.write(encodeClientFrame(0x01, Buffer.from(JSON.stringify({ type: 'resize', cols: 132, rows: 43 }))))
  clientIn.write(encodeClientFrame(0x09, Buffer.from('p1')))

  // Emit PTY output and end docker stream
  dockerOut.write(Buffer.from('output-bytes\r\n'))
  dockerOut.end()

  await new Promise<void>(resolve => clientOut.on('end', () => resolve()))

  assert.equal(Buffer.concat(dockerReceived).toString('utf8'), 'ls\npwd\n')
  assert.deepEqual(resizes, [[132, 43]])

  const wire = Buffer.concat(clientWireChunks)
  const sep = wire.indexOf('\r\n\r\n')
  assert.ok(sep > 0)
  const httpHead = wire.subarray(0, sep).toString('utf8')
  assert.match(httpHead, /^HTTP\/1\.1 101 Switching Protocols/)
  assert.match(httpHead, /Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK\+xOo=/)

  const serverFrames = new WsReader({ requireMask: false }).push(wire.subarray(sep + 4))
  assert.deepEqual(serverFrames, [
    { type: 'binary', data: Buffer.from('$ ') },
    { type: 'pong', data: Buffer.from('p1') },
    { type: 'binary', data: Buffer.from('output-bytes\r\n') },
    { type: 'text', data: JSON.stringify({ type: 'exit', exitCode: 42 }) },
    { type: 'close', code: 1000, reason: '' },
  ])
})

test('attachTerminalBridge sends PTY EOF and closes dockerSock immediately when client disconnects', async () => {
  const clientOut = new PassThrough()
  const serverClientSock = Object.assign(new PassThrough(), {
    write: (chunk: Buffer | string) => clientOut.write(chunk),
    end: (chunk?: Buffer | string) => clientOut.end(chunk),
  })
  const dockerIn = new PassThrough()
  const serverDockerSock = Object.assign(new PassThrough(), {
    write: (chunk: Buffer | string) => dockerIn.write(chunk),
    end: (chunk?: Buffer | string) => dockerIn.end(chunk),
  })

  const writtenToDocker: Buffer[] = []
  dockerIn.on('data', (c: Buffer) => writtenToDocker.push(c))
  let dockerEnded = false
  dockerIn.on('end', () => { dockerEnded = true })

  attachTerminalBridge({
    clientSocket: serverClientSock,
    clientHead: Buffer.alloc(0),
    wsKey: 'dGhlIHNhbXBsZSBub25jZQ==',
    cols: 80,
    rows: 24,
    dockerSock: serverDockerSock,
    drainInitial: () => ({ chunks: [], ended: false }),
    onResize: () => {},
    inspectExit: async () => 0,
  })

  // Simulate abrupt browser disconnect
  serverClientSock.emit('close')
  await new Promise(r => setTimeout(r, 20))
  assert.equal(dockerEnded, true)
  assert.deepEqual(Buffer.concat(writtenToDocker), Buffer.from([0x03, 0x15, 0x04]))
})

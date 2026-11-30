// Minimal RFC 6455 WebSocket framing and Docker PTY terminal bridge (zero external dependencies).
import { Buffer } from 'node:buffer'
import { createHash } from 'node:crypto'
import type { Duplex } from 'node:stream'

export const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
export const MAX_WS_FRAME_BYTES = 256 * 1024

export const wsAccept = (key: string): string =>
  createHash('sha1').update(key.trim() + WS_GUID).digest('base64')

/** Clamps a terminal dimension to `min..max`, falling back to `fallback` when missing or non-numeric. */
export function clampDim(raw: unknown, fallback: number, min: number, max: number): number {
  if (raw === null || raw === undefined || raw === '') return fallback
  const n = typeof raw === 'number' ? raw : Number(raw)
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, Math.trunc(n)))
}

/** Encodes an unmasked server-to-client RFC 6455 frame. `payload` bytes are copied as-is without UTF-8 conversion. */
export function encodeFrame(opcode: number, payload: Buffer, fin = true): Buffer {
  const first = (fin ? 0x80 : 0x00) | (opcode & 0x0f)
  const len = payload.length
  let header: Buffer
  if (len <= 125) {
    header = Buffer.allocUnsafe(2)
    header[0] = first
    header[1] = len
  } else if (len <= 65535) {
    header = Buffer.allocUnsafe(4)
    header[0] = first
    header[1] = 126
    header.writeUInt16BE(len, 2)
  } else {
    header = Buffer.allocUnsafe(10)
    header[0] = first
    header[1] = 127
    header.writeBigUInt64BE(BigInt(len), 2)
  }
  return len === 0 ? header : Buffer.concat([header, payload])
}

export const encodeBinary = (payload: Buffer): Buffer => encodeFrame(0x02, payload)
export const encodeText = (text: string): Buffer => encodeFrame(0x01, Buffer.from(text, 'utf8'))
export const encodePong = (payload: Buffer = Buffer.alloc(0)): Buffer => encodeFrame(0x0a, payload.subarray(0, 125))

export function encodeClose(code = 1000, reason = ''): Buffer {
  const reasonBuf = reason ? Buffer.from(reason, 'utf8').subarray(0, 123) : Buffer.alloc(0)
  const payload = Buffer.allocUnsafe(2 + reasonBuf.length)
  payload.writeUInt16BE(code, 0)
  if (reasonBuf.length > 0) reasonBuf.copy(payload, 2)
  return encodeFrame(0x08, payload)
}

/** Encodes a masked client-to-server RFC 6455 frame (used by unit and integration tests). */
export function encodeClientFrame(
  opcode: number,
  payload: Buffer,
  mask: Buffer = Buffer.from([0x37, 0xfa, 0x21, 0x3d]),
  fin = true,
): Buffer {
  const first = (fin ? 0x80 : 0x00) | (opcode & 0x0f)
  const len = payload.length
  let header: Buffer
  if (len <= 125) {
    header = Buffer.allocUnsafe(6)
    header[0] = first
    header[1] = 0x80 | len
    mask.copy(header, 2, 0, 4)
  } else if (len <= 65535) {
    header = Buffer.allocUnsafe(8)
    header[0] = first
    header[1] = 0x80 | 126
    header.writeUInt16BE(len, 2)
    mask.copy(header, 4, 0, 4)
  } else {
    header = Buffer.allocUnsafe(14)
    header[0] = first
    header[1] = 0x80 | 127
    header.writeBigUInt64BE(BigInt(len), 2)
    mask.copy(header, 10, 0, 4)
  }
  const maskedPayload = Buffer.allocUnsafe(len)
  for (let i = 0; i < len; i++) {
    maskedPayload[i] = payload[i] ^ mask[i & 3]
  }
  return len === 0 ? header : Buffer.concat([header, maskedPayload])
}

export type WsEvent =
  | { type: 'binary'; data: Buffer }
  | { type: 'text'; data: string }
  | { type: 'ping'; data: Buffer }
  | { type: 'pong'; data: Buffer }
  | { type: 'close'; code: number; reason: string }
  | { type: 'error'; code: number; reason: string }

export interface WsReaderOptions {
  maxFrameBytes?: number
  requireMask?: boolean
}

/**
 * Streaming RFC 6455 frame parser: handles masked payloads, 7/16/64-bit lengths, fragmented messages (including
 * interleaved control frames), sticky/split TCP chunks, and enforces a strict single-frame / message size cap.
 */
export class WsReader {
  private buf: Buffer = Buffer.alloc(0)
  private fragOpcode = 0
  private fragChunks: Buffer[] = []
  private fragBytes = 0
  private closed = false
  private readonly maxFrameBytes: number
  private readonly requireMask: boolean

  constructor(options: WsReaderOptions = {}) {
    this.maxFrameBytes = options.maxFrameBytes ?? MAX_WS_FRAME_BYTES
    this.requireMask = options.requireMask ?? true
  }

  push(chunk: Buffer): WsEvent[] {
    if (this.closed || chunk.length === 0) return []
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk])
    const events: WsEvent[] = []

    while (!this.closed && this.buf.length >= 2) {
      const b0 = this.buf[0]
      const b1 = this.buf[1]
      const fin = (b0 & 0x80) !== 0
      if ((b0 & 0x70) !== 0) {
        this.closed = true
        events.push({ type: 'error', code: 1002, reason: 'non-zero RSV bits' })
        break
      }
      const opcode = b0 & 0x0f
      if (opcode !== 0x00 && opcode !== 0x01 && opcode !== 0x02 && opcode !== 0x08 && opcode !== 0x09 && opcode !== 0x0a) {
        this.closed = true
        events.push({ type: 'error', code: 1002, reason: 'unsupported opcode' })
        break
      }
      const masked = (b1 & 0x80) !== 0
      if (this.requireMask && !masked) {
        this.closed = true
        events.push({ type: 'error', code: 1002, reason: 'client frames must be masked' })
        break
      }
      const isControl = opcode >= 0x08
      if (isControl && !fin) {
        this.closed = true
        events.push({ type: 'error', code: 1002, reason: 'control frames must not be fragmented' })
        break
      }

      let len = b1 & 0x7f
      let offset = 2
      if (len === 126) {
        if (isControl) {
          this.closed = true
          events.push({ type: 'error', code: 1002, reason: 'control frame payload exceeds 125 bytes' })
          break
        }
        if (this.buf.length < 4) break
        len = this.buf.readUInt16BE(2)
        offset = 4
      } else if (len === 127) {
        if (isControl) {
          this.closed = true
          events.push({ type: 'error', code: 1002, reason: 'control frame payload exceeds 125 bytes' })
          break
        }
        if (this.buf.length < 10) break
        if ((this.buf[2] & 0x80) !== 0) {
          this.closed = true
          events.push({ type: 'error', code: 1002, reason: 'invalid 64-bit frame length' })
          break
        }
        const big = this.buf.readBigUInt64BE(2)
        if (big > BigInt(this.maxFrameBytes)) {
          this.closed = true
          events.push({ type: 'error', code: 1009, reason: 'frame exceeds 256 KiB limit' })
          break
        }
        len = Number(big)
        offset = 10
      }

      if (len > this.maxFrameBytes) {
        this.closed = true
        events.push({ type: 'error', code: 1009, reason: 'frame exceeds 256 KiB limit' })
        break
      }
      if (opcode === 0x00 && this.fragOpcode === 0) {
        this.closed = true
        events.push({ type: 'error', code: 1002, reason: 'unexpected continuation frame' })
        break
      }
      if ((opcode === 0x01 || opcode === 0x02) && this.fragOpcode !== 0) {
        this.closed = true
        events.push({ type: 'error', code: 1002, reason: 'interleaved data frame before FIN' })
        break
      }
      if (opcode === 0x00 && this.fragBytes + len > this.maxFrameBytes) {
        this.closed = true
        events.push({ type: 'error', code: 1009, reason: 'fragmented message exceeds 256 KiB limit' })
        break
      }

      const maskBytes = masked ? 4 : 0
      const totalLen = offset + maskBytes + len
      if (this.buf.length < totalLen) break

      const payload = Buffer.allocUnsafe(len)
      const dataStart = offset + maskBytes
      if (masked) {
        const m0 = this.buf[offset]
        const m1 = this.buf[offset + 1]
        const m2 = this.buf[offset + 2]
        const m3 = this.buf[offset + 3]
        const masks = [m0, m1, m2, m3]
        for (let i = 0; i < len; i++) {
          payload[i] = this.buf[dataStart + i] ^ masks[i & 3]
        }
      } else if (len > 0) {
        this.buf.copy(payload, 0, dataStart, dataStart + len)
      }

      this.buf = totalLen === this.buf.length ? Buffer.alloc(0) : Buffer.from(this.buf.subarray(totalLen))

      if (opcode === 0x08) {
        this.closed = true
        if (payload.length === 1) {
          events.push({ type: 'error', code: 1002, reason: 'invalid close payload length' })
          break
        }
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005
        const reason = payload.length > 2 ? payload.subarray(2).toString('utf8') : ''
        events.push({ type: 'close', code, reason })
        break
      }
      if (opcode === 0x09) {
        events.push({ type: 'ping', data: payload })
        continue
      }
      if (opcode === 0x0a) {
        events.push({ type: 'pong', data: payload })
        continue
      }
      if (opcode === 0x01 || opcode === 0x02) {
        if (fin) {
          events.push(opcode === 0x02 ? { type: 'binary', data: payload } : { type: 'text', data: payload.toString('utf8') })
        } else {
          this.fragOpcode = opcode
          this.fragChunks = [payload]
          this.fragBytes = payload.length
        }
        continue
      }
      if (opcode === 0x00) {
        this.fragChunks.push(payload)
        this.fragBytes += payload.length
        if (fin) {
          const full = Buffer.concat(this.fragChunks, this.fragBytes)
          const doneOp = this.fragOpcode
          this.fragOpcode = 0
          this.fragChunks = []
          this.fragBytes = 0
          events.push(doneOp === 0x02 ? { type: 'binary', data: full } : { type: 'text', data: full.toString('utf8') })
        }
      }
    }

    return events
  }
}

const STATUS_TEXT: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  409: 'Conflict',
  500: 'Internal Server Error',
}

/** Sends an HTTP JSON error response over an un-upgraded socket and closes it. */
export function rejectUpgrade(socket: Duplex, status: number, message: string): void {
  if (socket.destroyed) return
  const body = Buffer.from(JSON.stringify({ error: message }), 'utf8')
  const head = [
    `HTTP/1.1 ${status} ${STATUS_TEXT[status] ?? 'Error'}`,
    'Content-Type: application/json',
    `Content-Length: ${body.length}`,
    'Connection: close',
    '',
    '',
  ].join('\r\n')
  try {
    socket.write(head)
    socket.end(body)
  } catch {
    socket.destroy()
  }
  setTimeout(() => {
    if (!socket.destroyed) socket.destroy()
  }, 500).unref()
}

export interface TerminalBridgeOptions {
  clientSocket: Duplex
  clientHead: Buffer
  wsKey: string
  cols: number
  rows: number
  dockerSock: Duplex
  drainInitial: () => { chunks: Buffer[]; ended: boolean }
  onResize: (cols: number, rows: number) => void
  inspectExit: () => Promise<number | null>
}

/**
 * Completes the 101 WebSocket handshake and bridges bidirectional PTY I/O between `clientSocket` and `dockerSock`.
 * Ensures client disconnection sends PTY EOF/interrupt and destroys `dockerSock` so no orphan shell stays in gVisor.
 */
export function attachTerminalBridge(opts: TerminalBridgeOptions): void {
  const { clientSocket, clientHead, wsKey, dockerSock, drainInitial, onResize, inspectExit } = opts
  let cols = opts.cols
  let rows = opts.rows
  let dockerEnded = false
  let clientClosed = false
  let exitSent = false

  const terminateDocker = (): void => {
    if (dockerEnded) return
    dockerEnded = true
    if (!dockerSock.destroyed) {
      try {
        if (dockerSock.writable) {
          // Interrupt foreground process group, clear line buffer, deliver VEOF to login shell, then close stream.
          dockerSock.write(Buffer.from([0x03, 0x15, 0x04]))
        }
        dockerSock.end()
      } catch {
        /* ignore */
      }
      setTimeout(() => {
        if (!dockerSock.destroyed) dockerSock.destroy()
      }, 100).unref()
    }
  }

  const closeFromClient = (replyCloseCode?: number, replyReason?: string): void => {
    if (clientClosed) return
    clientClosed = true
    if (replyCloseCode !== undefined && !clientSocket.destroyed && clientSocket.writable) {
      try {
        clientSocket.end(encodeClose(replyCloseCode, replyReason))
      } catch {
        clientSocket.destroy()
      }
    } else if (!clientSocket.destroyed) {
      clientSocket.destroy()
    }
    setTimeout(() => {
      if (!clientSocket.destroyed) clientSocket.destroy()
    }, 200).unref()
    terminateDocker()
  }

  const sendToClient = (frame: Buffer): void => {
    if (clientClosed || clientSocket.destroyed || !clientSocket.writable) return
    try {
      const ok = clientSocket.write(frame)
      if (!ok && !dockerEnded && !dockerSock.destroyed && clientSocket.writableLength > 1024 * 1024) {
        dockerSock.pause()
        clientSocket.once('drain', () => {
          if (!dockerEnded && !dockerSock.destroyed) dockerSock.resume()
        })
      }
    } catch {
      closeFromClient()
    }
  }

  const handleDockerEnd = async (): Promise<void> => {
    if (exitSent) return
    exitSent = true
    dockerEnded = true
    if (clientClosed || clientSocket.destroyed) return
    const code = (await inspectExit()) ?? -1
    if (clientClosed || clientSocket.destroyed || !clientSocket.writable) return
    clientClosed = true
    try {
      clientSocket.write(encodeText(JSON.stringify({ type: 'exit', exitCode: code })))
      clientSocket.end(encodeClose(1000))
    } catch {
      clientSocket.destroy()
    }
    setTimeout(() => {
      if (!clientSocket.destroyed) clientSocket.destroy()
    }, 1000).unref()
  }

  if (clientSocket.destroyed || !clientSocket.writable) {
    terminateDocker()
    return
  }

  const accept = wsAccept(wsKey)
  clientSocket.write([
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${accept}`,
    '',
    '',
  ].join('\r\n'))

  const reader = new WsReader()
  const onClientData = (chunk: Buffer): void => {
    if (clientClosed) return
    const events = reader.push(chunk)
    for (const ev of events) {
      if (clientClosed) break
      if (ev.type === 'binary') {
        if (ev.data.length > 0 && !dockerEnded && !dockerSock.destroyed && dockerSock.writable) {
          dockerSock.write(ev.data)
        }
      } else if (ev.type === 'text') {
        let msg: unknown
        try {
          msg = JSON.parse(ev.data)
        } catch {
          continue
        }
        if (!msg || typeof msg !== 'object') continue
        const rec = msg as Record<string, unknown>
        if (rec.type === 'resize') {
          cols = clampDim(rec.cols, cols, 10, 500)
          rows = clampDim(rec.rows, rows, 2, 200)
          onResize(cols, rows)
        } else if (rec.type === 'input' && typeof rec.data === 'string' && rec.data.length > 0) {
          if (!dockerEnded && !dockerSock.destroyed && dockerSock.writable) {
            dockerSock.write(Buffer.from(rec.data, 'utf8'))
          }
        }
      } else if (ev.type === 'ping') {
        sendToClient(encodePong(ev.data))
      } else if (ev.type === 'close') {
        const valid = ev.code >= 1000 && ev.code < 5000 && ev.code !== 1005 && ev.code !== 1006 && ev.code !== 1015
        closeFromClient(valid ? ev.code : 1000)
        return
      } else if (ev.type === 'error') {
        closeFromClient(ev.code, ev.reason)
        return
      }
    }
  }

  clientSocket.on('data', onClientData)
  clientSocket.on('end', () => closeFromClient())
  clientSocket.on('close', () => closeFromClient())
  clientSocket.on('error', () => closeFromClient())

  const { chunks: initialChunks, ended: initialEnded } = drainInitial()
  dockerSock.on('data', (chunk: Buffer) => {
    if (chunk.length > 0) sendToClient(encodeBinary(chunk))
  })
  dockerSock.on('end', () => { void handleDockerEnd() })
  dockerSock.on('close', () => { void handleDockerEnd() })
  dockerSock.on('error', () => { void handleDockerEnd() })

  for (const chunk of initialChunks) {
    if (chunk.length > 0) sendToClient(encodeBinary(chunk))
  }
  if (initialEnded) {
    void handleDockerEnd()
    return
  }
  if (clientHead.length > 0) {
    onClientData(clientHead)
  }
}

import type { Duplex } from 'node:stream'
import { encodeBinary, encodeClose, encodeFrame, encodePong, wsAccept, WsReader } from './ws.ts'

const MAX_FRAME_BYTES = 16 * 1024 * 1024
const PING_INTERVAL_MS = 30_000
const IDLE_TIMEOUT_MS = 5 * 60_000
const FRAME_CHUNK_BYTES = 64 * 1024

// Viewers use ordinary framebuffer polling. Avoid negotiating extensions that require other client messages.
const VIEW_ONLY_DISABLED_ENCODINGS = new Set([0xfffffecc, 0xfffffec8, 0xfffffec7, 0xc0a1e5ce])
// The encodings above are ExtendedDesktopSize (-308), Fence (-312), ContinuousUpdates (-313), and ExtendedClipboard.

type Phase = 'server-version' | 'client-version' | 'security' | 'select-security' | 'challenge' | 'response' | 'result' | 'client-init' | 'normal'
const EMPTY = Buffer.alloc(0)

class RfbViewOnly {
  private phase: Phase = 'server-version'
  private serverVersion = 0
  private version = 0
  private securityTypes = EMPTY
  private serverPending = EMPTY
  private clientPending = EMPTY
  private discardBytes = 0

  private parseVersion(data: Buffer): number {
    const match = /^RFB 003\.00([378])\n$/.exec(data.toString('latin1'))
    if (!match) throw new Error('unsupported RFB version')
    return Number(match[1])
  }

  private selected(type: number): void {
    if (type === 1) this.phase = this.version === 8 ? 'result' : 'client-init'
    else if (type === 2) this.phase = 'challenge'
    else throw new Error('unsupported RFB security type for view-only')
  }

  server(chunk: Buffer): void {
    if (this.phase === 'normal') return
    let data = this.serverPending.length ? Buffer.concat([this.serverPending, chunk]) : chunk
    while (data.length) {
      let size: number
      switch (this.phase) {
        case 'server-version':
          size = 12
          if (data.length < size) break
          this.serverVersion = this.parseVersion(data.subarray(0, size))
          this.phase = 'client-version'
          break
        case 'security':
          size = this.version === 3 ? 4 : 1 + data[0]
          if (data.length < size) break
          if (this.version === 3) this.selected(data.readUInt32BE(0))
          else {
            if (size === 1) throw new Error('RFB server refused security negotiation')
            this.securityTypes = Buffer.from(data.subarray(1, size))
            this.phase = 'select-security'
          }
          break
        case 'challenge':
          size = 16
          if (data.length < size) break
          this.phase = 'response'
          break
        case 'result':
          size = 4
          if (data.length < size) break
          if (data.readUInt32BE(0) !== 0) throw new Error('RFB authentication failed')
          this.phase = 'client-init'
          break
        default:
          throw new Error('unexpected RFB server handshake data')
      }
      if (data.length < size) break
      data = data.subarray(size)
    }
    this.serverPending = data.length ? Buffer.from(data) : EMPTY
  }

  client(chunk: Buffer, send: (data: Buffer) => void): void {
    let data = this.clientPending.length ? Buffer.concat([this.clientPending, chunk]) : chunk
    this.clientPending = EMPTY
    while (data.length) {
      if (this.phase === 'normal') {
        this.messages(data, send)
        return
      }
      let size: number
      switch (this.phase) {
        case 'client-version':
          size = 12
          if (data.length < size) break
          this.version = this.parseVersion(data.subarray(0, size))
          if (this.version > this.serverVersion) throw new Error('invalid RFB version negotiation')
          this.phase = 'security'
          break
        case 'select-security':
          size = 1
          if (!this.securityTypes.includes(data[0])) throw new Error('invalid RFB security selection')
          this.selected(data[0])
          break
        case 'response':
          size = 16
          if (data.length >= size) this.phase = 'result'
          break
        case 'client-init':
          size = 1
          if (data[0] > 1) throw new Error('invalid RFB ClientInit')
          this.phase = 'normal'
          break
        default:
          throw new Error('unexpected RFB client handshake data')
      }
      if (data.length < size) {
        this.clientPending = Buffer.from(data)
        return
      }
      send(data.subarray(0, size))
      data = data.subarray(size)
    }
  }

  private messages(data: Buffer, send: (msg: Buffer) => void): void {
    while (data.length) {
      if (this.discardBytes > 0) {
        const skip = Math.min(data.length, this.discardBytes)
        data = data.subarray(skip)
        this.discardBytes -= skip
        continue
      }
      let size: number
      switch (data[0]) {
        case 0: size = 20; break // SetPixelFormat
        case 2: size = data.length < 4 ? 4 : 4 + 4 * data.readUInt16BE(2); break // SetEncodings
        case 3: size = 10; break // FramebufferUpdateRequest
        case 4: this.discardBytes = 8; continue // KeyEvent
        case 5: this.discardBytes = 6; continue // PointerEvent
        case 6: // ClientCutText, including its negative-length extended form
          if (data.length < 8) {
            size = 8
            break
          }
          this.discardBytes = 8 + Math.abs(data.readInt32BE(4))
          if (this.discardBytes > 8 + MAX_FRAME_BYTES) throw new Error('RFB clipboard message too large')
          continue
        case 255: // QEMU Extended Key Event
          if (data.length < 2) {
            size = 2
            break
          }
          if (data[1] !== 0) throw new Error('unsupported QEMU client message')
          this.discardBytes = 12
          continue
        default: throw new Error('unsupported RFB client message')
      }
      if (data.length < size) {
        this.clientPending = Buffer.from(data)
        return
      }
      const message = data.subarray(0, size)
      send(data[0] === 2 ? this.filterEncodings(message) : message)
      data = data.subarray(size)
    }
  }

  private filterEncodings(message: Buffer): Buffer {
    let filtered: Buffer | undefined
    let writeOffset = 4
    for (let readOffset = 4; readOffset < message.length; readOffset += 4) {
      if (VIEW_ONLY_DISABLED_ENCODINGS.has(message.readUInt32BE(readOffset))) {
        if (!filtered) {
          filtered = Buffer.allocUnsafe(message.length - 4)
          message.copy(filtered, 0, 0, readOffset)
        }
      } else {
        if (filtered) message.copy(filtered, writeOffset, readOffset, readOffset + 4)
        writeOffset += 4
      }
    }
    if (!filtered) return message
    filtered.writeUInt16BE((writeOffset - 4) / 4, 2)
    return filtered.subarray(0, writeOffset)
  }
}

export interface VncBridgeOptions {
  clientSocket: Duplex
  clientHead: Buffer
  wsKey: string
  wsProtocol?: string
  tcpSocket: Duplex
  viewOnly: boolean
}

/** Bridges binary WebSocket messages to RFB, with a fail-closed filter for view-only connections. */
export function attachVncBridge({ clientSocket, clientHead, wsKey, wsProtocol, tcpSocket, viewOnly }: VncBridgeOptions): void {
  if (clientSocket.destroyed || !clientSocket.writable || tcpSocket.destroyed) {
    tcpSocket.destroy()
    clientSocket.destroy()
    return
  }
  const reader = new WsReader({ maxFrameBytes: MAX_FRAME_BYTES })
  const filter = viewOnly ? new RfbViewOnly() : undefined
  let lastActivity = Date.now()
  let awaitingPong = false
  let closed = false
  const ping = setInterval(() => {
    if (awaitingPong || Date.now() - lastActivity >= IDLE_TIMEOUT_MS) return close(1001, 'VNC connection idle')
    awaitingPong = true
    sendFrame(encodeFrame(0x09, EMPTY))
  }, PING_INTERVAL_MS).unref()

  function close(code?: number, reason?: string): void {
    if (closed) return
    closed = true
    clearInterval(ping)
    tcpSocket.destroy()
    if (code !== undefined && !clientSocket.destroyed && clientSocket.writable) {
      clientSocket.end(encodeClose(code, reason))
      const timeout = setTimeout(() => clientSocket.destroy(), 500).unref()
      clientSocket.once('close', () => clearTimeout(timeout))
    } else clientSocket.destroy()
  }

  function sendFrame(frame: Buffer): void {
    if (!closed && !clientSocket.write(frame)) tcpSocket.pause()
  }

  function sendTcp(data: Buffer): void {
    if (data.length && !tcpSocket.write(data)) clientSocket.pause()
  }

  function readClient(chunk: Buffer): void {
    if (closed) return
    for (const event of reader.push(chunk)) {
      if (event.type === 'binary') {
        lastActivity = Date.now()
        try {
          if (filter) filter.client(event.data, sendTcp)
          else sendTcp(event.data)
        } catch (error) {
          return close(1008, (error as Error).message)
        }
      } else if (event.type === 'ping') sendFrame(encodePong(event.data))
      else if (event.type === 'pong') { awaitingPong = false; lastActivity = Date.now() }
      else if (event.type === 'close') return close(1000)
      else if (event.type === 'error') return close(event.code, event.reason)
      else return close(1003, 'binary WebSocket messages required')
    }
  }

  clientSocket.on('close', () => close())
  clientSocket.on('end', () => close())
  clientSocket.on('error', () => close())
  tcpSocket.on('close', () => close(1000))
  tcpSocket.on('end', () => close(1000))
  tcpSocket.on('error', () => close(1011, 'VNC upstream failed'))
  clientSocket.on('drain', () => { if (!closed) tcpSocket.resume() })
  tcpSocket.on('drain', () => { if (!closed) clientSocket.resume() })
  const handshake = [
    'HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${wsAccept(wsKey)}`,
    ...(wsProtocol?.split(',').some(protocol => protocol.trim() === 'binary') ? ['Sec-WebSocket-Protocol: binary'] : []),
    '', '',
  ].join('\r\n')
  const writable = clientSocket.write(handshake)
  tcpSocket.on('data', (chunk: Buffer) => {
    if (closed) return
    lastActivity = Date.now()
    try {
      filter?.server(chunk)
    } catch (error) {
      return close(1008, (error as Error).message)
    }
    for (let offset = 0; offset < chunk.length; offset += FRAME_CHUNK_BYTES) {
      sendFrame(encodeBinary(chunk.subarray(offset, offset + FRAME_CHUNK_BYTES)))
    }
  })
  if (writable) tcpSocket.resume()
  else tcpSocket.pause()
  clientSocket.on('data', readClient)
  if (clientHead.length) readClient(clientHead)
  if (tcpSocket.writableNeedDrain) clientSocket.pause()
  else clientSocket.resume()
}

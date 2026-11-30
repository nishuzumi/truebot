import { readFile } from 'node:fs/promises'
import { createConnection, isIPv4 } from 'node:net'
import { endianness } from 'node:os'
import { Duplex, Transform, type TransformCallback } from 'node:stream'
import { execInFull, inspect, startExecStream } from './docker.ts'
import { GATEWAY_CONTAINER } from './gateway.ts'
import { HttpError } from './util.ts'

const DIAL_TIMEOUT_MS = 5_500
const FALLBACK_GATEWAY = '172.31.0.2'
const GATEWAY_PORT = 3429
const LITTLE_ENDIAN = endianness() === 'LE'

export interface BoxPort {
  port: number
  bind: string
  loopbackOnly: boolean
  kind: 'vnc' | 'http'
}

export interface BoxDialOptions {
  container: string
  boxIp: string
  port: number
  loopbackOnly?: boolean
  secretsFile: string
  signal?: AbortSignal
}

function decodeAddress(hex: string): string {
  const bytes = Buffer.from(hex, 'hex')
  // Linux prints each native-endian 32-bit word independently in /proc/net/tcp{,6}.
  if (LITTLE_ENDIAN) bytes.swap32()
  if (bytes.length === 4) return Array.from(bytes).join('.')
  const groups = Array.from({ length: 8 }, (_, i) => bytes.readUInt16BE(i * 2).toString(16))
  return new URL(`http://[${groups.join(':')}]/`).hostname.slice(1, -1)
}

/** Parses the concatenated contents of Linux's IPv4 and IPv6 TCP socket tables. */
export function parseListeningPorts(text: string): BoxPort[] {
  const byPort = new Map<number, BoxPort>()
  for (const line of text.split('\n')) {
    const [, local, , state] = line.trim().split(/\s+/)
    if (state !== '0A') continue
    const match = /^(\p{ASCII_Hex_Digit}{8}|\p{ASCII_Hex_Digit}{32}):(\p{ASCII_Hex_Digit}{4})$/u.exec(local)
    if (!match) continue
    const port = Number.parseInt(match[2], 16)
    if (port === 0 || port === 3082 || port === 3083) continue
    const bind = decodeAddress(match[1])
    const loopbackOnly = bind.startsWith('127.') || bind === '::1' || /^::ffff:7f[0-9a-f]{2}:/.test(bind)
    const previous = byPort.get(port)
    if (previous && (previous.bind === '0.0.0.0' || loopbackOnly ||
      (!previous.loopbackOnly && bind !== '0.0.0.0' && bind !== '::'))) continue
    byPort.set(port, { port, bind, loopbackOnly, kind: port >= 5900 && port <= 5909 ? 'vnc' : 'http' })
  }
  return [...byPort.values()].sort((a, b) => a.port - b.port)
}

export async function listBoxListeningPorts(container: string): Promise<BoxPort[]> {
  const result = await execInFull(container, ['sh', '-c', 'cat /proc/net/tcp || exit; if [ -r /proc/net/tcp6 ]; then cat /proc/net/tcp6; fi'], undefined, { timeoutMs: 5_000 })
    .catch(() => { throw new HttpError(502, 'could not read the box listening ports') })
  if (result.exitCode !== 0) throw new HttpError(502, 'could not read the box listening ports')
  return parseListeningPorts(result.stdout.toString('ascii'))
}

/** Docker exec carries raw stdin and framed stdout/stderr. Stream stdout without buffering entire Docker frames. */
export class DockerStdout extends Transform {
  private readonly header = Buffer.alloc(8)
  private headerBytes = 0
  private remaining = 0
  private stdout = false

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    let offset = 0
    while (offset < chunk.length) {
      if (this.remaining === 0) {
        const copied = chunk.copy(this.header, this.headerBytes, offset, offset + 8 - this.headerBytes)
        offset += copied
        this.headerBytes += copied
        if (this.headerBytes < 8) break
        const stream = this.header[0]
        if ((stream !== 1 && stream !== 2) || this.header.readUIntBE(1, 3) !== 0) {
          callback(new Error('invalid Docker exec stream frame'))
          return
        }
        this.stdout = stream === 1
        this.remaining = this.header.readUInt32BE(4)
        this.headerBytes = 0
      }
      const end = Math.min(chunk.length, offset + this.remaining)
      if (this.stdout && end > offset) this.push(chunk.subarray(offset, end))
      this.remaining -= end - offset
      offset = end
    }
    callback()
  }

  override _flush(callback: TransformCallback): void {
    callback(this.headerBytes || this.remaining ? new Error('truncated Docker exec stream frame') : undefined)
  }
}

const LOOPBACK_SCRIPT = `
const { connect } = require('node:net');
const port = Number(process.argv[1]);
function dial(host) {
  const socket = connect({ port, host, timeout: 5000 });
  socket.once('timeout', () => socket.destroy());
  socket.once('error', failed);
  function failed() {
    if (host === '127.0.0.1') dial('::1');
    else process.stdout.end('ERR connection-refused\\n');
  }
  socket.once('connect', () => {
    socket.setTimeout(0);
    socket.off('error', failed);
    socket.on('error', () => socket.destroy());
    process.stdout.on('error', () => socket.destroy());
    process.stdout.write('OK\\n');
    process.stdin.pipe(socket);
    socket.pipe(process.stdout);
    socket.on('close', () => { process.stdin.destroy(); process.stdout.end(); });
    process.stdin.once('end', () => setTimeout(() => socket.destroy(), 2000).unref());
  });
}
dial('127.0.0.1');
`

/** Keeps cleanup bound to the lifetime of the returned socket, including cancellation between dial and handoff. */
function bindAbort(socket: Duplex, signal?: AbortSignal): void {
  const abort = (): void => { socket.destroy() }
  if (signal?.aborted) abort()
  else if (signal) {
    signal.addEventListener('abort', abort, { once: true })
    socket.once('close', () => signal.removeEventListener('abort', abort))
  }
  // A reset can occur before the consumer attaches its own listeners.
  socket.on('error', () => undefined)
}

async function readReply(socket: Duplex, timeout: number, write?: string): Promise<Duplex> {
  const { promise, resolve, reject } = Promise.withResolvers<Duplex>()
  let header = Buffer.alloc(0)
  const timer = setTimeout(() => fail(new HttpError(502, 'box dial timed out')), timeout).unref()
  const cleanup = (): void => {
    clearTimeout(timer)
    socket.off('data', data).off('error', fail).off('close', closed).off('end', closed)
  }
  function fail(error: Error): void {
    cleanup()
    socket.destroy()
    reject(error)
  }
  const closed = (): void => fail(new HttpError(502, 'box dial closed before connecting'))
  const data = (chunk: Buffer): void => {
    const newline = chunk.indexOf(10)
    const part = newline === -1 ? chunk : chunk.subarray(0, newline)
    if (header.length + part.length > 128) return fail(new HttpError(502, 'invalid box dial reply'))
    header = Buffer.concat([header, part])
    if (newline === -1) return
    const reply = header.toString('ascii')
    if (reply !== 'OK') {
      const error = new HttpError(502, 'could not connect to the box port')
      return fail(reply === 'ERR connection-refused' ? Object.assign(error, { code: 'ECONNREFUSED' }) : error)
    }
    socket.pause()
    cleanup()
    if (newline + 1 < chunk.length) socket.unshift(chunk.subarray(newline + 1))
    resolve(socket)
  }
  if (socket.destroyed) closed()
  else {
    socket.on('data', data).once('error', fail).once('close', closed).once('end', closed)
    socket.resume()
    if (write !== undefined) socket.write(write)
  }
  return promise
}

async function dialLoopback(opts: BoxDialOptions): Promise<Duplex> {
  const deadline = AbortSignal.timeout(DIAL_TIMEOUT_MS)
  const signal = opts.signal ? AbortSignal.any([opts.signal, deadline]) : deadline
  const raw = await startExecStream(opts.container, ['node', '-e', LOOPBACK_SCRIPT, String(opts.port)], signal)
  const stdout = new DockerStdout()
  const socket = Duplex.from({ readable: stdout, writable: raw })
  bindAbort(socket, opts.signal)
  raw.once('error', error => stdout.destroy(error))
  raw.once('close', () => { if (!raw.readableEnded) stdout.destroy() })
  socket.once('close', () => raw.destroy())
  raw.pipe(stdout)
  return readReply(socket, DIAL_TIMEOUT_MS)
}

export async function dialBoxPort(opts: BoxDialOptions): Promise<Duplex> {
  if (!Number.isInteger(opts.port) || opts.port < 1 || opts.port > 65535) throw new HttpError(400, 'invalid box port')
  opts.signal?.throwIfAborted()
  if (opts.loopbackOnly) return dialLoopback(opts)
  if (!isIPv4(opts.boxIp)) throw new HttpError(502, 'box has no IPv4 address')

  const timeout = AbortSignal.timeout(DIAL_TIMEOUT_MS)
  const signal = opts.signal ? AbortSignal.any([opts.signal, timeout]) : timeout
  const [gateway, secret] = await Promise.all([
    inspect(GATEWAY_CONTAINER, signal).catch(() => undefined),
    readFile(opts.secretsFile, { encoding: 'utf8', signal })
      .then(text => (JSON.parse(text) as Record<string, { value?: unknown }>)?.['control-key']?.value)
      .catch(() => undefined),
  ])
  opts.signal?.throwIfAborted()
  if (typeof secret !== 'string' || !secret || /[\x00-\x20\x7f]/.test(secret)) {
    throw new HttpError(502, 'gateway relay credential is unavailable')
  }
  const address = gateway?.NetworkSettings?.Networks?.['sa-gateway-up']?.IPAddress
  const command = `CONNECT ${opts.boxIp}:${opts.port} ${secret}\n`
  if (Buffer.byteLength(command) > 512) throw new HttpError(502, 'gateway relay credential is unavailable')
  const socket = createConnection({ host: address && isIPv4(address) ? address : FALLBACK_GATEWAY, port: GATEWAY_PORT })
  bindAbort(socket, opts.signal)
  try {
    return await readReply(socket, DIAL_TIMEOUT_MS, command)
  } catch (error) {
    opts.signal?.throwIfAborted()
    if ((error as NodeJS.ErrnoException).code === 'ECONNREFUSED') return dialLoopback(opts)
    if (error instanceof HttpError) throw error
    throw new HttpError(502, 'could not reach the gateway relay')
  }
}

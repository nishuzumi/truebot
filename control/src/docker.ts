// The Docker API over the unix socket, without a client library.
//
// The control plane runs in a container with the socket mounted, so "driving docker" means HTTP over that socket. Only
// the calls this program needs are here, and each one is named for what it does rather than which endpoint it uses.
import { request } from 'node:http'
import { createReadStream, createWriteStream, statSync } from 'node:fs'
import { Buffer } from 'node:buffer'
import { finished } from 'node:stream/promises'
import type { Duplex } from 'node:stream'

const SOCKET = process.env.DOCKER_SOCK ?? '/var/run/docker.sock'

export class DockerError extends Error {}

/** One request, body and all. A non-2xx answer becomes a DockerError carrying docker's own message. */
function raw(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<Buffer> {
  const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body))
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath: process.env.DOCKER_SOCK ?? SOCKET,
        path,
        method,
        signal,
        headers: {
          host: 'docker',
          ...(payload ? { 'content-type': 'application/json', 'content-length': String(payload.length) } : {}),
        },
      },
      res => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () => {
          const all = Buffer.concat(chunks)
          const status = res.statusCode ?? 0
          if (status >= 400) {
            let message = all.toString('utf8')
            try {
              message = (JSON.parse(message) as { message?: string }).message ?? message
            } catch {
              /* not JSON: keep the text */
            }
            reject(new DockerError(`${method} ${path.split('?')[0]} -> ${status}: ${message.trim().slice(0, 300)}`))
            return
          }
          resolve(all)
        })
        res.on('error', reject)
      },
    )
    req.on('error', reject)
    if (payload) req.write(payload)
    req.end()
  })
}

async function json<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const answer = await raw(method, path, body, signal)
  return JSON.parse(answer.toString('utf8') || 'null') as T
}

/** The labels a box carries; filters the listing so nothing else on the host is looked at. */
const BOX_LABEL = 'provisioner=1'

/** Docker's listing entry with the few fields this program reads. */
export interface ContainerListEntry {
  Id: string
  Labels: Record<string, string> | null
  State: string
}

/** The parts of `GET /containers/{id}/json` this program reads. */
export interface ContainerInspect {
  Id: string
  Name: string
  Config: {
    Image: string
    User?: string
    WorkingDir?: string
    Entrypoint?: string[] | null
    Env?: string[] | null
    Labels: Record<string, string>
    Cmd: string[] | null
  }
  State: { Status: string; ExitCode: number; StartedAt: string; Running: boolean }
  HostConfig: {
    NetworkMode: string
    Runtime?: string
    Memory: number
    NanoCpus: number
    PidsLimit: number | null
    PortBindings: Record<string, { HostIp: string; HostPort: string }[]> | null
    RestartPolicy?: { Name: string; MaximumRetryCount?: number }
  }
  Mounts: { Type?: string; Name?: string; Source: string; Destination: string; RW: boolean }[] | null
  NetworkSettings: { Networks: Record<string, { IPAddress: string }> } | null
}

export async function listBoxContainers(): Promise<ContainerListEntry[]> {
  const filters = encodeURIComponent(JSON.stringify({ label: [BOX_LABEL] }))
  return json<ContainerListEntry[]>('GET', `/containers/json?all=1&filters=${filters}`)
}

export const inspect = (id: string, signal?: AbortSignal): Promise<ContainerInspect> =>
  json<ContainerInspect>('GET', `/containers/${encodeURIComponent(id)}/json`, undefined, signal)

interface DockerRuntimeRegistration { path?: string; runtimeType?: string }

export function isRegisteredGvisor(name: string, runtimes: Record<string, DockerRuntimeRegistration>): boolean {
  const path = runtimes.runsc?.path
  const selected = runtimes[name]
  return Boolean(path && /(?:^|\/)runsc$/.test(path) && selected?.path === path && !selected.runtimeType)
}

export async function dockerRuntimeRegistered(name: string): Promise<boolean> {
  const info = await json<{ Runtimes?: Record<string, DockerRuntimeRegistration> }>('GET', '/info')
  return isRegisteredGvisor(name, info.Runtimes ?? {})
}

async function createExec(container: string, config: Record<string, unknown>, signal?: AbortSignal): Promise<{ Id: string }> {
  if (container.startsWith('box-')) {
    const box = await inspect(container, signal)
    container = box.Id
    if (box.Config.Labels?.['provisioner.docker'] === '1' && box.Config.Labels['provisioner.builder'] !== '1') {
      const user = box.Config.Labels['provisioner.exec_user'] ?? '1000:1000'
      if (user !== '1000:1000') throw new DockerError('Docker box has an invalid exec user')
      config.User = user
    }
  }
  return json('POST', `/containers/${encodeURIComponent(container)}/exec`, config, signal)
}

export async function createContainer(name: string, config: unknown): Promise<string> {
  const answer = await json<{ Id: string }>('POST', `/containers/create?name=${encodeURIComponent(name)}`, config)
  return answer.Id
}

export const startContainer = (id: string): Promise<unknown> => json('POST', `/containers/${encodeURIComponent(id)}/start`)
export const stopContainer = (id: string, seconds = 30): Promise<unknown> => json('POST', `/containers/${encodeURIComponent(id)}/stop?t=${seconds}`)
export const removeContainer = (id: string): Promise<unknown> => json('DELETE', `/containers/${encodeURIComponent(id)}`)
export const removeVolume = (name: string): Promise<unknown> => raw('DELETE', `/volumes/${encodeURIComponent(name)}`)
export const updateContainer = (id: string, body: unknown): Promise<unknown> => json('POST', `/containers/${encodeURIComponent(id)}/update`, body)

/** The parts of `GET /images/{name}/json` used when inspecting base images and saved templates. */
export interface ImageInspect {
  Id: string
  Size?: number
  Created?: string
  Config?: {
    User?: string
    WorkingDir?: string
    Env?: string[] | null
    Entrypoint?: string[] | null
    Cmd?: string[] | null
    Labels?: Record<string, string> | null
  }
}

export const inspectImage = (ref: string): Promise<ImageInspect> =>
  json<ImageInspect>('GET', `/images/${encodeURIComponent(ref)}/json`)

export const commitContainer = (id: string, repo: string, tag: string, config: unknown): Promise<{ Id: string }> =>
  json<{ Id: string }>(
    'POST',
    `/commit?container=${encodeURIComponent(id)}&repo=${encodeURIComponent(repo)}&tag=${encodeURIComponent(tag)}`,
    config,
  )

export const removeImage = (ref: string): Promise<unknown> =>
  json('DELETE', `/images/${encodeURIComponent(ref)}`)

/**
 * Streams a tar archive file into a stopped container's rootfs (`PUT /containers/{id}/archive?path=...`) in O(1) memory.
 * Used during template commit after stopping a gVisor builder container so upper-layer files land in Docker's overlay2 diff.
 */
export async function putContainerArchive(id: string, tarFile: string, destPath = '/'): Promise<void> {
  const size = statSync(tarFile).size
  if (size === 0) return
  await new Promise<void>((resolve, reject) => {
    const src = createReadStream(tarFile)
    const req = request(
      {
        socketPath: process.env.DOCKER_SOCK ?? SOCKET,
        path: `/containers/${encodeURIComponent(id)}/archive?path=${encodeURIComponent(destPath)}`,
        method: 'PUT',
        headers: {
          host: 'docker',
          'content-type': 'application/x-tar',
          'content-length': String(size),
        },
      },
      res => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () => {
          const status = res.statusCode ?? 0
          if (status >= 400) {
            const text = Buffer.concat(chunks).toString('utf8').trim().slice(0, 300)
            reject(new DockerError(`PUT /containers/${id}/archive -> ${status}: ${text}`))
            return
          }
          resolve()
        })
        res.on('error', reject)
      },
    )
    req.on('error', err => {
      src.destroy()
      reject(err)
    })
    src.on('error', err => {
      req.destroy(err)
      reject(err)
    })
    src.pipe(req)
  })
}

/**
 * Runs a command inside a container and streams demuxed stdout directly into `destFile` on disk in O(1) memory.
 */
export async function execStdoutToFile(
  container: string,
  argv: string[],
  destFile: string,
): Promise<{ exitCode: number; stderr: string }> {
  const { Id } = await createExec(container, {
    AttachStdin: false,
    AttachStdout: true,
    AttachStderr: true,
    Tty: false,
    Cmd: argv,
  })
  const payload = Buffer.from(JSON.stringify({ Detach: false, Tty: false }))
  const out = createWriteStream(destFile, { mode: 0o600 })
  const stderrChunks: Buffer[] = []
  let stderrLen = 0

  await new Promise<void>((resolve, reject) => {
    const req = request(
      {
        socketPath: process.env.DOCKER_SOCK ?? SOCKET,
        path: `/exec/${encodeURIComponent(Id)}/start`,
        method: 'POST',
        headers: {
          host: 'docker',
          'content-type': 'application/json',
          'content-length': String(payload.length),
        },
      },
      res => {
        const status = res.statusCode ?? 0
        if (status >= 400) {
          const errBufs: Buffer[] = []
          res.on('data', (c: Buffer) => errBufs.push(c))
          res.on('end', () => {
            out.destroy()
            reject(new DockerError(`POST /exec/start -> ${status}: ${Buffer.concat(errBufs).toString('utf8').trim().slice(0, 300)}`))
          })
          return
        }
        let header = Buffer.alloc(0)
        let frameType = 0
        let remaining = 0

        res.on('data', (chunk: Buffer) => {
          let offset = 0
          while (offset < chunk.length) {
            if (remaining === 0) {
              const need = 8 - header.length
              const take = Math.min(need, chunk.length - offset)
              header = Buffer.concat([header, chunk.subarray(offset, offset + take)])
              offset += take
              if (header.length < 8) break
              frameType = header[0]
              remaining = header.readUInt32BE(4)
              header = Buffer.alloc(0)
              continue
            }
            const take = Math.min(remaining, chunk.length - offset)
            const slice = chunk.subarray(offset, offset + take)
            offset += take
            remaining -= take
            if (frameType === 1) {
              if (!out.write(slice)) {
                res.pause()
                out.once('drain', () => res.resume())
              }
            } else if (frameType === 2 && stderrLen < 4096) {
              stderrChunks.push(Buffer.from(slice))
              stderrLen += slice.length
            }
          }
        })
        res.on('end', () => {
          out.end()
          finished(out).then(resolve, reject)
        })
        res.on('error', err => {
          out.destroy()
          reject(err)
        })
      },
    )
    req.on('error', err => {
      out.destroy()
      reject(err)
    })
    req.write(payload)
    req.end()
  })

  let state = await json<{ ExitCode: number | null; Running: boolean }>('GET', `/exec/${encodeURIComponent(Id)}/json`)
  for (let tries = 0; state.Running && tries < 40; tries++) {
    await new Promise(done => setTimeout(done, 25))
    state = await json<{ ExitCode: number | null; Running: boolean }>('GET', `/exec/${encodeURIComponent(Id)}/json`)
  }
  return { exitCode: state.ExitCode ?? -1, stderr: Buffer.concat(stderrChunks).toString('utf8') }
}

const GVISOR_UPPER_EXCLUDED_EXACT = new Set([
  '/proc',
  '/sys',
  '/dev',
  '/run',
  '/tmp',
  '/var/tmp',
  '/etc/resolv.conf',
  '/etc/hosts',
  '/etc/hostname',
  '/etc/gitconfig',
  '/etc/ssl/certs/ca-certificates.crt',
  '/usr/local/share/ca-certificates/sa-gateway.crt',
  '/sbin/docker-init',
])

/**
 * Returns true if an absolute container path must never be exported into a committed template image layer
 * (including `/tmp` and `/tmp/*` where repo snapshots `/tmp/repo` are unpacked during template builds).
 */
export function isExcludedGvisorUpperPath(path: string): boolean {
  return (
    GVISOR_UPPER_EXCLUDED_EXACT.has(path) ||
    path === '/tmp' ||
    path.startsWith('/tmp/') ||
    path === '/var/tmp' ||
    path.startsWith('/var/tmp/')
  )
}

export const GVISOR_EXPORT_UPPER_SCRIPT = [
  'import os, subprocess, sys',
  'root = os.path.abspath(os.environ.get("SA_EXPORT_ROOT", "/"))',
  'def host_path(vp):',
  '    return root if vp == "/" else root.rstrip("/") + vp',
  'marker = host_path("/etc/profile.d/truebot-tpl.sh")',
  'os.makedirs(os.path.dirname(marker), exist_ok=True)',
  'if not os.path.lexists(marker): open(marker, "a").close()',
  'upper_dev = os.lstat(marker).st_dev',
  'opt_tpl = host_path("/opt/tpl")',
  'init_ts = os.lstat(opt_tpl).st_mtime - 2 if os.path.lexists(opt_tpl) else os.lstat(marker).st_mtime - 2',
  'skip = {"/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/etc/resolv.conf", "/etc/hosts", "/etc/hostname", "/etc/gitconfig", "/etc/ssl/certs/ca-certificates.crt", "/usr/local/share/ca-certificates/sa-gateway.crt", "/sbin/docker-init"}',
  'def excluded(vp):',
  '    return vp in skip or vp == "/tmp" or vp.startswith("/tmp/") or vp == "/var/tmp" or vp.startswith("/var/tmp/")',
  'dirs = set()',
  'files = []',
  'def add_parents(vp):',
  '    cur = ""',
  '    for seg in [x for x in vp.split("/") if x][:-1]:',
  '        cur += "/" + seg',
  '        if not excluded(cur):',
  '            dirs.add(cur)',
  'def walk(hd, vp_prefix):',
  '    try: it = os.scandir(hd)',
  '    except OSError: return',
  '    with it:',
  '        for e in it:',
  '            vp = ("/" + e.name) if vp_prefix == "/" else (vp_prefix + "/" + e.name)',
  '            if excluded(vp): continue',
  '            try: st = e.stat(follow_symlinks=False)',
  '            except OSError: continue',
  '            if e.is_dir(follow_symlinks=False):',
  '                if vp == "/opt" or vp.startswith("/opt/") or st.st_mtime >= init_ts:',
  '                    add_parents(vp)',
  '                    dirs.add(vp)',
  '                walk(e.path, vp)',
  '            elif st.st_dev == upper_dev:',
  '                add_parents(vp)',
  '                files.append(vp)',
  'walk(root, "/")',
  'items = [p[1:] for p in sorted(dirs) + sorted(files) if len(p) > 1 and not excluded(p)]',
  'if items:',
  '    p = subprocess.Popen(["tar", "-C", root, "--numeric-owner", "--no-recursion", "-cf", "-", "--null", "-T", "-"], stdin=subprocess.PIPE)',
  '    p.communicate(b"\\0".join(x.encode("utf-8", "surrogateescape") for x in items) + b"\\0")',
  '    sys.exit(p.returncode)',
].join('\n')

export const GVISOR_EXPORT_UPPER_ARGV: string[] = ['/usr/bin/python3', '-c', GVISOR_EXPORT_UPPER_SCRIPT]

/**
 * Exports all files, symlinks, and new directories from gVisor's ephemeral `.gvisor.filestore` upper layer to `destFile`
 * as a tar archive, strictly excluding `/tmp` and `/tmp/*` (such as `/tmp/repo` source snapshots) while leaving the base
 * image's `1777` `/tmp` directory intact.
 */
export async function exportGvisorUpperTar(
  container: string,
  destFile: string,
): Promise<{ exitCode: number; stderr: string }> {
  return execStdoutToFile(container, GVISOR_EXPORT_UPPER_ARGV, destFile)
}

/**
 * Whether a failed `POST /containers/{id}/start` looks like a transient gVisor `.gvisor.filestore` orphan cleanup race
 * (after a hard host reboot, runsc's first start attempt removes the stale filestore file before failing with HTTP 500,
 * and note `raw()` slices long overlayfs error strings at 300 chars right after `creating gofer filestore files`) or a
 * transient OCI/containerd HTTP 500 startup race. Genuine 400/404/409 errors and port-allocation conflicts are never retried.
 */
export function isTransientStartError(error: unknown): boolean {
  const msg = (error as Error)?.message ?? String(error)
  if (/->\s*(?:400|404|409)\b/.test(msg)) return false
  if (/port is already allocated|address already in use/i.test(msg)) return false
  return (
    msg.includes('.gvisor.filestore') ||
    msg.includes('gofer filestore') ||
    /->\s*500\b/.test(msg) ||
    /OCI runtime|create shim task|containerd/i.test(msg)
  )
}

/**
 * Starts a container with bounded retry (400ms then 1000ms, up to 3 total attempts) on transient gVisor filestore /
 * OCI HTTP 500 startup races.
 */
export async function startContainerWithRetry(
  id: string,
  label: string,
  onLog: (message: string) => void = () => undefined,
  starter: (id: string) => Promise<unknown> = startContainer,
  delays: readonly number[] = [400, 1000],
): Promise<unknown> {
  const maxAttempts = delays.length + 1
  for (let attempt = 1; ; attempt++) {
    try {
      return await starter(id)
    } catch (error) {
      if (attempt >= maxAttempts || !isTransientStartError(error)) throw error
      const msg = (error as Error)?.message ?? String(error)
      onLog(`start ${label} attempt ${attempt} hit transient error (${msg}); retrying...`)
      await new Promise(resolve => setTimeout(resolve, delays[attempt - 1]))
    }
  }
}

/**
 * Splits Docker's multiplexed stream: each frame is an 8-byte header (stream type, padding, big-endian length) and the
 * payload. A container without a TTY produces this; one with a TTY produces plain bytes, which is returned unchanged.
 */
export function demux(buffer: Buffer): string {
  if (buffer.length === 0) return ''
  if (buffer.length < 8 || buffer[0] > 2 || buffer[1] !== 0 || buffer[2] !== 0 || buffer[3] !== 0) return buffer.toString('utf8')
  let out = ''
  let at = 0
  while (at + 8 <= buffer.length) {
    const size = buffer.readUInt32BE(at + 4)
    const start = at + 8
    const end = Math.min(start + size, buffer.length)
    out += buffer.toString('utf8', start, end)
    at = end
  }
  return out
}

/** The last `tail` lines a container printed. */
export async function containerLogs(id: string, tail: number, since?: number, until?: number): Promise<string> {
  const query = `stdout=1&stderr=1&tail=${tail}${since ? `&since=${since}` : ''}${until ? `&until=${until}` : ''}`
  return demux(await raw('GET', `/containers/${encodeURIComponent(id)}/logs?${query}`))
}

/**
 * Demux the multiplexed Docker stream into separate stdout and stderr Buffers.
 * Frame header: [streamType(1), 0, 0, 0, size(4 bytes BE)].  streamType 1=stdout, 2=stderr.
 * If no framing is detected the entire buffer is treated as stdout.
 */
function demuxBuffers(combined: Buffer): { stdout: Buffer; stderr: Buffer } {
  if (combined.length >= 8 && combined[0] <= 2 && combined[1] === 0 && combined[2] === 0 && combined[3] === 0) {
    const stdoutChunks: Buffer[] = []
    const stderrChunks: Buffer[] = []
    let at = 0
    while (at + 8 <= combined.length) {
      const streamType = combined[at]
      const size = combined.readUInt32BE(at + 4)
      const start = at + 8
      const end = Math.min(start + size, combined.length)
      if (streamType === 1) stdoutChunks.push(combined.slice(start, end))
      else if (streamType === 2) stderrChunks.push(combined.slice(start, end))
      at = end
    }
    return { stdout: Buffer.concat(stdoutChunks), stderr: Buffer.concat(stderrChunks) }
  }
  // No framing — treat as stdout.
  return { stdout: combined, stderr: Buffer.alloc(0) }
}

/** Options for `execInFull`. */
export interface ExecOptions {
  /** `KEY=VALUE` entries added to (or overriding) the container's environment, for this exec only. */
  env?: string[]
  /**
   * Aborting stops waiting: the connection is closed and whatever arrived so far is returned. It does not kill anything
   * in the box; the caller does that (a process group needs a signal sent from inside the box).
   */
  signal?: AbortSignal
  /** Bounds Docker exec creation, stream I/O and exit inspection. */
  timeoutMs?: number
}

/**
 * Runs a command in a container, optionally piping stdin (string or Buffer), and returns:
 *   stdout: Buffer  — raw bytes, never re-encoded
 *   stderr: string  — always text
 *   exitCode: number (null from docker, e.g. after an abort, is reported as -1)
 *
 * Callers that need text can do stdout.toString('utf8'); callers that need bytes use the Buffer directly.
 *
 * gVisor note: docker cp does not work in gVisor containers; writing files via `execInFull` (e.g. piping to
 * `cat > "$1"`) is the supported alternative.
 */
export async function execInFull(
  container: string,
  argv: string[],
  stdin?: Buffer | string,
  options: ExecOptions = {},
): Promise<{ stdout: Buffer; stderr: string; exitCode: number }> {
  const attachStdin = stdin !== undefined
  const deadline = options.timeoutMs === undefined ? undefined : AbortSignal.timeout(options.timeoutMs)
  const signal = deadline && options.signal ? AbortSignal.any([deadline, options.signal]) : deadline ?? options.signal

  const { Id } = await createExec(container, {
    AttachStdin: attachStdin,
    AttachStdout: true,
    AttachStderr: true,
    Tty: false,
    Cmd: argv,
    ...(options.env?.length ? { Env: options.env } : {}),
  }, signal)

  // Docker answers exec start by taking the connection over ("hijack"): after the response headers the socket carries
  // the multiplexed stream, and stdin when it is attached. We drive the raw socket so we can write arbitrary bytes into
  // stdin and read the stream in full before splitting it.
  const { createConnection } = await import('node:net')
  const combined = await new Promise<Buffer>((resolve, reject) => {
    const sock = createConnection({ path: process.env.DOCKER_SOCK ?? SOCKET })
    const chunks: Buffer[] = []
    let headersDone = false
    let settled = false
    // The header is accumulated as Buffers so no byte of the body that follows it in the same chunk is mangled.
    let head = Buffer.alloc(0)
    const finish = (error?: Error): void => {
      if (settled) return
      settled = true
      signal?.removeEventListener('abort', onAbort)
      if (error) reject(error)
      else resolve(Buffer.concat(chunks))
    }
    const onAbort = (): void => {
      sock.destroy()
      finish()
    }
    if (signal?.aborted) {
      sock.destroy()
      finish()
      return
    }
    signal?.addEventListener('abort', onAbort, { once: true })

    sock.on('error', error => finish(error))
    sock.on('data', (chunk: Buffer) => {
      if (headersDone) {
        chunks.push(chunk)
        return
      }
      head = Buffer.concat([head, chunk])
      const sep = head.indexOf('\r\n\r\n')
      if (sep === -1) return
      headersDone = true
      const status = Number(/^HTTP\/1\.[01] (\d{3})/.exec(head.subarray(0, sep).toString('latin1'))?.[1] ?? 0)
      const rest = head.subarray(sep + 4)
      if (status !== 101 && status !== 200) {
        sock.destroy()
        finish(new DockerError(`POST /exec/start -> ${status}: ${rest.toString('utf8').trim().slice(0, 300)}`))
        return
      }
      if (rest.length) chunks.push(rest)
      if (attachStdin) {
        const stdinBuf = Buffer.isBuffer(stdin) ? stdin : Buffer.from(stdin as string, 'utf8')
        sock.write(stdinBuf, () => sock.end())
      }
    })
    sock.on('end', () => finish())
    sock.on('close', () => finish())

    const body = JSON.stringify({ Detach: false, Tty: false })
    const lines = [
      `POST /exec/${Id}/start HTTP/1.1`,
      'Host: docker',
      'Content-Type: application/json',
      `Content-Length: ${Buffer.byteLength(body)}`,
      ...(attachStdin ? ['Connection: Upgrade', 'Upgrade: tcp'] : ['Connection: close']),
      '',
      body,
    ]
    sock.write(lines.join('\r\n'))
  })

  const { stdout, stderr } = demuxBuffers(combined)
  // The stream can end a moment before docker records the exit; ask again briefly rather than report a wrong code.
  deadline?.throwIfAborted()
  let state = await json<{ ExitCode: number | null; Running: boolean }>('GET', `/exec/${Id}/json`, undefined, deadline)
  for (let tries = 0; state.Running && !signal?.aborted && tries < 40; tries++) {
    await new Promise(done => setTimeout(done, 25))
    state = await json<{ ExitCode: number | null; Running: boolean }>('GET', `/exec/${Id}/json`, undefined, deadline)
  }
  return { stdout, stderr: stderr.toString('utf8'), exitCode: state.ExitCode ?? -1 }
}

/**
 * Starts a command in a container and returns at once, without attaching anything: the process keeps running in the box
 * after this returns. Used for jobs, whose output goes to files in the box rather than through docker.
 */
export async function execDetached(container: string, argv: string[], env?: string[]): Promise<void> {
  const { Id } = await createExec(container, {
    AttachStdin: false,
    AttachStdout: false,
    AttachStderr: false,
    Tty: false,
    Cmd: argv,
    ...(env?.length ? { Env: env } : {}),
  })
  await raw('POST', `/exec/${Id}/start`, { Detach: true, Tty: false })
}

export interface ExecPtySession {
  execId: string
  socket: Duplex
  /** Drains any bytes or EOF received between the HTTP 101 upgrade and attaching the caller's stream listeners. */
  drainInitial: () => { chunks: Buffer[]; ended: boolean }
}

export async function resizeExec(execId: string, cols: number, rows: number): Promise<void> {
  await raw('POST', `/exec/${encodeURIComponent(execId)}/resize?h=${rows}&w=${cols}`)
}

export async function inspectExecExit(execId: string): Promise<number | null> {
  try {
    const path = `/exec/${encodeURIComponent(execId)}/json`
    let state = await json<{ ExitCode: number | null; Running: boolean }>('GET', path)
    for (let tries = 0; state.Running && tries < 20; tries++) {
      await new Promise(done => setTimeout(done, 25))
      state = await json<{ ExitCode: number | null; Running: boolean }>('GET', path)
    }
    return typeof state.ExitCode === 'number' ? state.ExitCode : null
  } catch {
    return null
  }
}

/**
 * Starts an interactive login shell inside `container` attached to a raw PTY over Docker's HTTP Upgrade stream, and
 * immediately applies `resizeExec` so the initial window size takes effect.
 */
export async function startExecPty(container: string, cols: number, rows: number, extraEnv: readonly string[] = []): Promise<ExecPtySession> {
  const { Id } = await createExec(container, {
    AttachStdin: true,
    AttachStdout: true,
    AttachStderr: true,
    Tty: true,
    ConsoleSize: [rows, cols],
    Env: [...extraEnv, 'TERM=xterm-256color'],
    Cmd: ['/bin/sh', '-c', 'if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh; fi'],
  })

  const body = Buffer.from(JSON.stringify({ Detach: false, Tty: true }), 'utf8')
  const upgraded = await new Promise<{ socket: Duplex; drainInitial: () => { chunks: Buffer[]; ended: boolean } }>((resolve, reject) => {
    let settled = false
    const req = request({
      socketPath: SOCKET,
      path: `/exec/${encodeURIComponent(Id)}/start`,
      method: 'POST',
      headers: {
        Host: 'docker',
        'Content-Type': 'application/json',
        'Content-Length': String(body.length),
        Connection: 'Upgrade',
        Upgrade: 'tcp',
      },
    })
    req.on('upgrade', (_res, sock, head) => {
      if (settled) {
        sock.destroy()
        return
      }
      settled = true
      const earlyChunks: Buffer[] = head.length > 0 ? [head] : []
      let earlyEnded = false
      const onData = (chunk: Buffer): void => {
        if (chunk.length > 0) earlyChunks.push(chunk)
      }
      const onEnd = (): void => { earlyEnded = true }
      sock.on('data', onData)
      sock.on('end', onEnd)
      sock.on('close', onEnd)
      sock.on('error', onEnd)
      const drainInitial = (): { chunks: Buffer[]; ended: boolean } => {
        sock.off('data', onData)
        sock.off('end', onEnd)
        sock.off('close', onEnd)
        sock.off('error', onEnd)
        return { chunks: earlyChunks.splice(0), ended: earlyEnded }
      }
      resolve({ socket: sock, drainInitial })
    })
    req.on('response', res => {
      const chunks: Buffer[] = []
      res.on('data', (c: Buffer) => chunks.push(c))
      res.on('end', () => {
        if (settled) return
        settled = true
        const text = Buffer.concat(chunks).toString('utf8').trim().slice(0, 300)
        reject(new DockerError(`POST /exec/start -> ${res.statusCode ?? 0}: ${text}`))
      })
      res.on('error', err => {
        if (settled) return
        settled = true
        reject(err)
      })
    })
    req.on('error', err => {
      if (settled) return
      settled = true
      reject(err)
    })
    req.write(body)
    req.end()
  })

  await resizeExec(Id, cols, rows).catch(() => undefined)
  return { execId: Id, socket: upgraded.socket, drainInitial: upgraded.drainInitial }
}

/** Opens an attached, non-PTY exec. Docker multiplexes stdout and stderr on the returned stream. */
export async function startExecStream(container: string, argv: string[], signal: AbortSignal): Promise<Duplex> {
  const { Id } = await createExec(container, {
    AttachStdin: true, AttachStdout: true, AttachStderr: true, Tty: false, Cmd: argv,
    Env: ['NODE_OPTIONS='],
  }, signal)
  const body = JSON.stringify({ Detach: false, Tty: false })
  const { promise, resolve, reject } = Promise.withResolvers<Duplex>()
  const req = request({
    socketPath: process.env.DOCKER_SOCK ?? SOCKET,
    path: `/exec/${encodeURIComponent(Id)}/start`, method: 'POST', signal,
    headers: {
      Host: 'docker', 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body),
      Connection: 'Upgrade', Upgrade: 'tcp',
    },
  })
  req.on('upgrade', (_res, socket, head) => {
    socket.pause()
    if (head.length) socket.unshift(head)
    resolve(socket)
  })
  req.on('response', res => {
    res.resume()
    reject(new DockerError(`POST /exec/start -> ${res.statusCode ?? 0}`))
  })
  req.on('error', reject)
  req.end(body)
  return promise
}

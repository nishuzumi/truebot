// Running things inside a box: exec with cwd / env / timeout, background jobs, and the file operations behind /files.
//
// Everything here is a docker exec of `sh -c <script> sh <args...>`. The scripts are constants; every path, offset and
// version a caller sends travels as a positional argument ($1, $2, ...), so nothing a caller sends is ever parsed as
// shell. The scripts are POSIX sh and use only what both busybox (alpine) and GNU coreutils provide.
//
// Killing: a command that may need killing runs under `setsid`, so it leads a process group of its own and everything
// it starts (unless that calls setsid itself) is in that group. Killing is `kill -SIG -<pgid>`, sent from a second exec
// in the box: docker has no "kill this exec" call, and the pid docker reports is not the pid inside gVisor.
//
// Jobs keep their state in the box, under /tmp/.truebot/jobs/<id>/ (pid, wrapper, stdout, stderr, exit, grace), so the
// control plane holds nothing about them and a restart of sa-control loses nothing. Output is read by offset from those
// files: reading does not consume it.
import { randomBytes } from 'node:crypto'
import { execDetached, execInFull, type ExecOptions } from './docker.ts'
import { HttpError, SpecError } from './util.ts'

const ROOT = '/tmp/.truebot'
const JOBS = `${ROOT}/jobs`
const EXECS = `${ROOT}/exec`

// ---------------------------------------------------------------- shell pieces

/** alive PGID: true while a process that is not a zombie is in that group. Builtins only, so it forks nothing. */
const ALIVE = `alive() {
  for _s in /proc/[0-9]*/stat; do
    _l=; { read -r _l < "$_s"; } 2>/dev/null
    [ -n "$_l" ] || continue
    _r=\${_l##*) }; _st=\${_r%% *}; _r=\${_r#* }; _r=\${_r#* }; _pg=\${_r%% *}
    [ "$_pg" = "$1" ] && [ "$_st" != Z ] && [ "$_st" != X ] && return 0
  done
  return 1
}
`

/** ver FLAG PATH: the version of a file — inode, size and the nanosecond mtime, digits only. FLAG is -L or empty. */
const VER = `ver() { stat $1 -c '%i-%s-%y' -- "$2" 2>/dev/null | tr -cd '0-9-'; }
`

/** state DIR: sets st (running | exited | lost) and e (the exit code, or empty) for a job. */
const STATE = `state() {
  e=; { read -r e < "$1/exit"; } 2>/dev/null
  if [ -n "$e" ]; then st=exited; return; fi
  w=; { read -r w < "$1/wrapper"; } 2>/dev/null
  if [ -n "$w" ] && kill -0 "$w" 2>/dev/null; then st=running; return; fi
  { read -r e < "$1/exit"; } 2>/dev/null
  if [ -n "$e" ]; then st=exited; else st=lost; fi
}
`

/** $1 pidfile (empty: no timeout) $2 cwd (empty: none) $3.. the command. */
const EXEC_WRAP = `p=$1; c=$2; shift 2
if [ -n "$c" ]; then cd -- "$c" 2>/dev/null || { printf '%s' 'truebot: cwd is not a directory' >&2; exit 125; }; fi
[ -n "$p" ] || exec "$@"
mkdir -p "\${p%/*}"
setsid sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$p" "$@"
s=$?; rm -f "$p"; exit $s
`
const CWD_MARK = 'truebot: cwd is not a directory'

/** $1 pidfile: kills the process group it names, waiting briefly for the file to appear and for the group to go. */
const KILL_EXEC = `${ALIVE}
g=; i=0
while [ $i -lt 40 ]; do { read -r g < "$1"; } 2>/dev/null; [ -n "$g" ] && break; sleep 0.05; i=$((i+1)); done
[ -n "$g" ] || exit 0
kill -KILL -$g 2>/dev/null
i=0; while alive "$g" && [ $i -lt 40 ]; do sleep 0.05; i=$((i+1)); done
exit 0
`

/** $1 job dir $2 cwd $3 graceMs $4.. the command. Runs detached: records its own pid, the leader's pid, the exit code. */
const JOB_WRAP = `d=$1; c=$2; gm=$3; shift 3
mkdir -p "$d" || exit 1
echo $$ > "$d/wrapper"; echo "$gm" > "$d/grace"
: > "$d/stdout"; : > "$d/stderr"
if [ -n "$c" ] && ! cd -- "$c" 2>/dev/null; then echo cwd > "$d/error"; echo 125 > "$d/exit"; exit 0; fi
setsid sh -c 'echo $$ > "$1/pid.tmp" && mv -f "$1/pid.tmp" "$1/pid"; shift; exec "$@"' sh "$d" "$@" < /dev/null > "$d/stdout" 2> "$d/stderr"
echo $? > "$d/exit.tmp" && mv -f "$d/exit.tmp" "$d/exit"
`

/** $1 job dir: waits (up to 3s) until the job's leader has a pid or the job has already ended. */
const JOB_STARTED = `i=0
while [ ! -s "$1/pid" ] && [ ! -s "$1/exit" ] && [ $i -lt 100 ]; do sleep 0.03; i=$((i+1)); done
p=; { read -r p < "$1/pid"; } 2>/dev/null
e=; { read -r e < "$1/exit"; } 2>/dev/null
r=; { read -r r < "$1/error"; } 2>/dev/null
printf '%s|%s|%s\\n' "$p" "$e" "$r"
`

/**
 * $1 job dir $2 stdout offset $3 stderr offset $4 max bytes per stream. The state is read before the sizes: if it says
 * exited, the sizes read after it are final, so a caller that has read up to them has everything.
 */
const JOB_OUTPUT = `${STATE}
[ -d "$1" ] || exit 44
state "$1"
s1=$(wc -c < "$1/stdout" 2>/dev/null); s1=$((\${s1:-0} + 0))
s2=$(wc -c < "$1/stderr" 2>/dev/null); s2=$((\${s2:-0} + 0))
l1=$((s1 - $2)); [ $l1 -lt 0 ] && l1=0; [ $l1 -gt $4 ] && l1=$4
l2=$((s2 - $3)); [ $l2 -lt 0 ] && l2=0; [ $l2 -gt $4 ] && l2=$4
printf '%s|%s|%s|%s|%s|%s\\n' "$st" "$e" $s1 $s2 $l1 $l2
[ $l1 -gt 0 ] && tail -c +$(($2 + 1)) < "$1/stdout" | head -c $l1
[ $l2 -gt 0 ] && tail -c +$(($3 + 1)) < "$1/stderr" | head -c $l2
exit 0
`

/** $1 job dir $2 polls of 50ms. */
const JOB_WAIT = `${STATE}
[ -d "$1" ] || exit 44
i=0
while :; do state "$1"; [ "$st" = running ] || break; [ $i -ge $2 ] && break; sleep 0.05; i=$((i+1)); done
printf '%s|%s\\n' "$st" "$e"
`

/** $1 job dir $2 first signal $3 polls of 50ms before SIGKILL (empty: the job's own graceMs). */
const JOB_KILL = `${ALIVE}${STATE}
[ -d "$1" ] || exit 44
n=$3; if [ -z "$n" ]; then gm=; { read -r gm < "$1/grace"; } 2>/dev/null; n=$(( (\${gm:-5000} + 49) / 50 )); fi
g=; i=0
while [ $i -lt 40 ]; do { read -r g < "$1/pid"; } 2>/dev/null; [ -n "$g" ] && break; [ -s "$1/exit" ] && break; sleep 0.05; i=$((i+1)); done
sent=no
if [ -n "$g" ] && alive "$g"; then
  kill -$2 -$g 2>/dev/null && sent=$2
  i=0; while alive "$g" && [ $i -lt $n ]; do sleep 0.05; i=$((i+1)); done
  if alive "$g"; then
    kill -KILL -$g 2>/dev/null && sent="$sent,KILL"
    i=0; while alive "$g" && [ $i -lt 40 ]; do sleep 0.05; i=$((i+1)); done
  fi
fi
i=0; while [ ! -s "$1/exit" ] && [ $i -lt 40 ]; do sleep 0.05; i=$((i+1)); done
a=gone; [ -n "$g" ] && alive "$g" && a=alive
state "$1"
printf '%s|%s|%s|%s\\n' "$sent" "$a" "$st" "$e"
`

const JOB_LIST = `${STATE}
for d in ${JOBS}/job-*; do
  [ -d "$d" ] || continue
  state "$d"; p=; { read -r p < "$d/pid"; } 2>/dev/null
  printf '%s|%s|%s|%s\\n' "\${d##*/}" "$st" "$e" "$p"
done
exit 0
`

/**
 * $1 kill | forget. kill: SIGKILL every job and timed exec still running, then forget them (box stop / delete).
 * forget: only remove the records (box start: the processes are gone and their pids may belong to others now).
 */
const CLEANUP = `if [ "$1" = kill ]; then
  for f in ${JOBS}/*/pid ${EXECS}/*.pid; do
    [ -f "$f" ] || continue
    case $f in */jobs/*) [ -s "\${f%/pid}/exit" ] && continue;; esac
    g=; { read -r g < "$f"; } 2>/dev/null; [ -n "$g" ] && kill -KILL -$g 2>/dev/null
  done
fi
rm -rf ${JOBS} ${EXECS}
exit 0
`

/** $1 path $2 stat | lstat. Prints the stat line, the version, and for a symlink its target. */
const FILE_STAT = `${VER}
p=$1
if [ "$2" = lstat ]; then f=; [ -e "$p" ] || [ -L "$p" ] || exit 44; else f=-L; [ -e "$p" ] || exit 44; fi
stat $f -c '%F|%s|%Y|%y|%i|%a|%u|%g' -- "$p" || exit 1
ver "$f" "$p"; echo
[ -L "$p" ] && readlink -- "$p"
exit 0
`

/** $1 dir. One record per entry: the stat line, a newline, the name, a NUL (a name may hold a newline, not a NUL). */
const FILE_LIST = `[ -e "$1" ] || exit 44
[ -d "$1" ] || exit 45
cd -- "$1" || exit 1
for f in * .[!.]* ..?*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  l=$(stat -c '%F|%s|%Y|%y|%i|%a' -- "$f" 2>/dev/null) || continue
  printf '%s\\n%s\\0' "$l" "$f"
done
exit 0
`

/** $1 path $2 offset $3 length (empty: to the end). */
const FILE_RANGE = `[ -e "$1" ] || exit 44
[ -d "$1" ] && exit 45
if [ -n "$3" ]; then tail -c +$(($2 + 1)) < "$1" | head -c "$3"; else tail -c +$(($2 + 1)) < "$1"; fi
`

/**
 * $1 path $2 If-Match (empty: none; * = must exist) $3 If-None-Match * (empty: none). Content on stdin. A refused write
 * drains stdin, writes nothing and exits 41 with the current version on stderr. A path that names a directory (or ends in
 * /) exits 45; a parent that cannot be created (a file is in the way) exits 46. Prints the bytes on disk and the new
 * version.
 */
const FILE_WRITE = `${VER}
p=$1
case $p in */) cat > /dev/null; exit 45;; esac
if [ -d "$p" ]; then cat > /dev/null; exit 45; fi
cur=; [ -e "$p" ] && cur=$(ver -L "$p")
if [ -n "$2" ]; then
  if [ -z "$cur" ] || { [ "$2" != '*' ] && [ "$2" != "$cur" ]; }; then cat > /dev/null; printf '%s' "$cur" >&2; exit 41; fi
fi
if [ -n "$3" ] && { [ -e "$p" ] || [ -L "$p" ]; }; then cat > /dev/null; printf '%s' "$cur" >&2; exit 41; fi
case $p in */*) d=\${p%/*}; [ -n "$d" ] || d=/ ;; *) d=. ;; esac
mkdir -p -- "$d" 2>/dev/null || { cat > /dev/null; printf 'cannot create the parent directory %s' "$d" >&2; exit 46; }
cat > "$p" || { cat > /dev/null; exit 1; }
wc -c < "$p"
ver -L "$p"
`

// ---------------------------------------------------------------- helpers

const sh = (container: string, script: string, args: (string | number)[], stdin?: Buffer | string, options?: ExecOptions) =>
  execInFull(container, ['sh', '-c', script, 'sh', ...args.map(String)], stdin, options)

const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/
const JOB_ID = /^job-[0-9a-f]{12}$/
const SIGNALS = new Set(['TERM', 'KILL', 'INT', 'HUP', 'QUIT', 'USR1', 'USR2'])

function cmdOf(value: unknown): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.some(c => typeof c !== 'string'))
    throw new SpecError('cmd must be a non-empty array of strings')
  if (value.some(c => (c as string).includes('\0'))) throw new SpecError('cmd must not contain NUL')
  return value as string[]
}

function cwdOf(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'string' || !value || value.length > 4096 || value.includes('\0')) throw new SpecError('cwd must be a non-empty path')
  return value
}

function envOf(value: unknown): string[] | undefined {
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'object' || Array.isArray(value)) throw new SpecError('env must be an object of strings')
  const entries = Object.entries(value as Record<string, unknown>)
  if (entries.length > 200) throw new SpecError('env must have at most 200 entries')
  return entries.map(([key, item]) => {
    if (!ENV_KEY.test(key)) throw new SpecError(`bad env name: ${key}`)
    if (typeof item !== 'string' || item.length > 32768 || item.includes('\0')) throw new SpecError(`env ${key} must be a string of at most 32768 characters`)
    return `${key}=${item}`
  })
}

function intOf(value: unknown, label: string, min: number, max: number, fallback?: number): number | undefined {
  if (value === undefined || value === null || value === '') return fallback
  const number = typeof value === 'string' ? Number(value) : value
  if (typeof number !== 'number' || !Number.isInteger(number) || number < min || number > max)
    throw new SpecError(`${label} must be an integer in ${min}..${max}`)
  return number
}

const polls = (ms: number): number => Math.ceil(ms / 50)

function failed(result: { exitCode: number; stderr: string }, what: string): never {
  if (result.exitCode === 44) throw new HttpError(404, `${what}: not found`)
  if (result.exitCode === 45) throw new SpecError(`${what}: wrong type (directory where a file is expected, or the reverse)`)
  throw new HttpError(500, result.stderr.trim() || `${what} failed (exit ${result.exitCode})`)
}

// ---------------------------------------------------------------- exec

export interface ExecRequest {
  cmd: string[]
  stdin?: string
  cwd?: string
  env?: string[]
  timeoutMs?: number
}

export function parseExec(body: unknown): ExecRequest {
  const input = (body ?? {}) as Record<string, unknown>
  if (input.stdin !== undefined && typeof input.stdin !== 'string') throw new SpecError('stdin must be a string when provided')
  return {
    cmd: cmdOf(input.cmd),
    stdin: input.stdin as string | undefined,
    cwd: cwdOf(input.cwd),
    env: envOf(input.env),
    timeoutMs: intOf(input.timeoutMs, 'timeoutMs', 1, 86_400_000),
  }
}

/**
 * Runs a command and waits for it. Without cwd or timeoutMs it is exactly the plain exec it always was. With a timeout
 * the command leads its own process group; at the deadline the whole group gets SIGKILL and the answer is exitCode 137,
 * timedOut true. `cancel` (the caller hung up) kills the group the same way.
 */
export async function execBox(
  container: string,
  request: ExecRequest,
  cancel?: AbortSignal,
): Promise<{ stdout: Buffer; stderr: string; exitCode: number; timedOut: boolean }> {
  if (request.cwd === undefined && request.timeoutMs === undefined) {
    const result = await execInFull(container, request.cmd, request.stdin, { env: request.env })
    // When the runtime cannot start the command at all (not found, not executable), docker sends its error on the
    // stdout stream. The command never ran, so no real output is lost by moving that error to stderr, where the
    // wrapped form (cwd / timeoutMs) reports it too.
    if ((result.exitCode === 126 || result.exitCode === 127) && !result.stderr && result.stdout.subarray(0, 23).toString('latin1') === 'OCI runtime exec failed') {
      return { stdout: Buffer.alloc(0), stderr: result.stdout.toString('utf8'), exitCode: result.exitCode, timedOut: false }
    }
    return { ...result, timedOut: false }
  }
  const pidfile = request.timeoutMs !== undefined ? `${EXECS}/${randomBytes(8).toString('hex')}.pid` : ''
  const stop = new AbortController()
  let timedOut = false
  let killing: Promise<unknown> | undefined
  const kill = (): void => {
    if (killing || !pidfile) return
    // The group's death ends the stream by itself; the abort is only for a straggler that escaped the group and still
    // holds the output open.
    killing = sh(container, KILL_EXEC, [pidfile])
      .catch(() => undefined)
      .finally(() => setTimeout(() => stop.abort(), 2000).unref())
  }
  const timer = request.timeoutMs !== undefined ? setTimeout(() => { timedOut = true; kill() }, request.timeoutMs) : undefined
  const onCancel = (): void => kill()
  cancel?.addEventListener('abort', onCancel)
  try {
    const result = await execInFull(container, ['sh', '-c', EXEC_WRAP, 'sh', pidfile, request.cwd ?? '', ...request.cmd], request.stdin, {
      env: request.env,
      signal: stop.signal,
    })
    if (result.exitCode === 125 && result.stderr === CWD_MARK) throw new SpecError(`cwd ${request.cwd} is not a directory in the box`)
    if (timedOut) {
      await killing
      return { ...result, exitCode: 137, timedOut: true }
    }
    return { ...result, timedOut: false }
  } finally {
    if (timer) clearTimeout(timer)
    cancel?.removeEventListener('abort', onCancel)
  }
}

// ---------------------------------------------------------------- jobs

const jobDir = (id: string): string => {
  if (!JOB_ID.test(id)) throw new HttpError(404, `no job ${id}`)
  return `${JOBS}/${id}`
}

const paths = (id: string): { stdoutPath: string; stderrPath: string } => ({ stdoutPath: `${JOBS}/${id}/stdout`, stderrPath: `${JOBS}/${id}/stderr` })

export async function startJob(container: string, body: unknown, extraEnv?: (explicit: readonly string[]) => Promise<string[]>): Promise<unknown> {
  const input = (body ?? {}) as Record<string, unknown>
  const cmd = cmdOf(input.cmd)
  const cwd = cwdOf(input.cwd)
  const env = envOf(input.env)
  const graceMs = intOf(input.graceMs, 'graceMs', 0, 300_000, 5000) as number
  const id = `job-${randomBytes(6).toString('hex')}`
  const dir = jobDir(id)
  const resolvedEnv = extraEnv ? [...await extraEnv(env ?? []), ...(env ?? [])] : env
  await execDetached(container, ['sh', '-c', JOB_WRAP, 'sh', dir, cwd ?? '', String(graceMs), ...cmd], resolvedEnv)
  const started = await sh(container, JOB_STARTED, [dir])
  const [pid, exit, error] = started.stdout.toString('utf8').trim().split('|')
  if (error === 'cwd') {
    await sh(container, 'rm -rf -- "$1"', [dir]).catch(() => undefined)
    throw new SpecError(`cwd ${cwd} is not a directory in the box`)
  }
  if (!pid && !exit) throw new HttpError(500, `job ${id} did not start within 3s`)
  return { id, pid: pid ? Number(pid) : null, graceMs, ...paths(id) }
}

export async function listJobs(container: string): Promise<unknown> {
  const result = await sh(container, JOB_LIST, [])
  return result.stdout
    .toString('utf8')
    .split('\n')
    .filter(Boolean)
    .map(line => {
      const [id, state, exit, pid] = line.split('|')
      return { id, state, done: state !== 'running', exitCode: exit ? Number(exit) : null, pid: pid ? Number(pid) : null, ...paths(id) }
    })
}

export async function jobOutput(container: string, id: string, query: URLSearchParams): Promise<unknown> {
  const dir = jobDir(id)
  const stdoutFrom = intOf(query.get('stdoutFrom') ?? query.get('from'), 'stdoutFrom', 0, Number.MAX_SAFE_INTEGER, 0) as number
  const stderrFrom = intOf(query.get('stderrFrom'), 'stderrFrom', 0, Number.MAX_SAFE_INTEGER, 0) as number
  const maxBytes = intOf(query.get('maxBytes'), 'maxBytes', 1, 16 * 1048576, 4 * 1048576) as number
  const result = await sh(container, JOB_OUTPUT, [dir, stdoutFrom, stderrFrom, maxBytes])
  if (result.exitCode !== 0) failed(result, `job ${id}`)
  const newline = result.stdout.indexOf(10)
  const [state, exit, size1, size2, length1, length2] = result.stdout.subarray(0, newline).toString('utf8').split('|')
  const body = result.stdout.subarray(newline + 1)
  const [s1, s2, l1, l2] = [size1, size2, length1, length2].map(Number)
  if (body.length !== l1 + l2) throw new HttpError(500, `job ${id}: expected ${l1 + l2} bytes of output, got ${body.length}`)
  return {
    id,
    state,
    done: state !== 'running',
    exitCode: exit ? Number(exit) : null,
    stdout: body.subarray(0, l1).toString('base64'),
    stderr: body.subarray(l1).toString('base64'),
    stdoutFrom,
    stderrFrom,
    stdoutNext: stdoutFrom + l1,
    stderrNext: stderrFrom + l2,
    stdoutSize: s1,
    stderrSize: s2,
    more: stdoutFrom + l1 < s1 || stderrFrom + l2 < s2,
    lossy: false,
    ...paths(id),
  }
}

export async function waitJob(container: string, id: string, query: URLSearchParams): Promise<unknown> {
  const dir = jobDir(id)
  const timeoutMs = intOf(query.get('timeoutMs'), 'timeoutMs', 0, 600_000, 30_000) as number
  const result = await sh(container, JOB_WAIT, [dir, polls(timeoutMs)])
  if (result.exitCode !== 0) failed(result, `job ${id}`)
  const [state, exit] = result.stdout.toString('utf8').trim().split('|')
  return { id, state, done: state !== 'running', exitCode: exit ? Number(exit) : null }
}

/** SIGTERM (or `signal`) to the whole group, SIGKILL after graceMs if anything is left. `purge` also drops the record. */
export async function killJob(container: string, id: string, body: unknown, query: URLSearchParams): Promise<unknown> {
  const dir = jobDir(id)
  const input = (body ?? {}) as Record<string, unknown>
  const signal = String(input.signal ?? query.get('signal') ?? 'TERM').toUpperCase().replace(/^SIG/, '')
  if (!SIGNALS.has(signal)) throw new SpecError(`signal must be one of ${[...SIGNALS].map(s => 'SIG' + s).join(', ')}`)
  const graceMs = intOf(input.graceMs ?? query.get('graceMs'), 'graceMs', 0, 300_000)
  const result = await sh(container, JOB_KILL, [dir, signal, graceMs === undefined ? '' : polls(graceMs)])
  if (result.exitCode !== 0) failed(result, `job ${id}`)
  const [sent, group, state, exit] = result.stdout.toString('utf8').trim().split('|')
  if (query.get('purge') === '1' || input.purge === true) await sh(container, 'rm -rf -- "$1"', [dir])
  return {
    id,
    killed: group === 'gone',
    signals: sent === 'no' ? [] : sent.split(',').map(s => 'SIG' + s),
    state,
    done: state !== 'running',
    exitCode: exit ? Number(exit) : null,
    purged: query.get('purge') === '1' || input.purge === true,
  }
}

/** Box stop / delete: kill what still runs and forget it. Box start: forget records a previous run left. */
export async function cleanupBox(container: string, mode: 'kill' | 'forget'): Promise<void> {
  await sh(container, CLEANUP, [mode])
}

// ---------------------------------------------------------------- files

const TYPES: Record<string, string> = {
  'regular file': 'file',
  'regular empty file': 'file',
  directory: 'directory',
  'symbolic link': 'symlink',
}

/** One `%F|%s|%Y|%y|%i|%a...` line as the API shows it. A directory's size is reported as 0. */
function statLine(line: string): { type: string; size: number; mtimeMs: number; ino: string; mode: string } {
  const [kind, size, seconds, human, ino, mode] = line.split('|')
  const fraction = /\.(\d+)/.exec(human ?? '')?.[1] ?? ''
  const type = TYPES[kind] ?? 'other'
  return {
    type,
    size: type === 'directory' ? 0 : Number(size),
    mtimeMs: Number(seconds) * 1000 + Number((fraction + '000').slice(0, 3)),
    ino,
    mode,
  }
}

export async function statFile(container: string, path: string, lstat: boolean): Promise<unknown> {
  const result = await sh(container, FILE_STAT, [path, lstat ? 'lstat' : 'stat'])
  if (result.exitCode !== 0) failed(result, path)
  const [line, version, target] = result.stdout.toString('utf8').split('\n')
  const [, , , , , , uid, gid] = line.split('|')
  const info = statLine(line)
  return { path, ...info, uid: Number(uid), gid: Number(gid), version, ...(info.type === 'symlink' ? { target } : {}) }
}

export async function listFiles(container: string, path: string): Promise<unknown> {
  const result = await sh(container, FILE_LIST, [path])
  if (result.exitCode !== 0) failed(result, path)
  const records = result.stdout.toString('utf8').split('\0')
  records.pop() // after the last NUL
  return records.map(record => {
    const newline = record.indexOf('\n')
    return { name: record.slice(newline + 1), ...statLine(record.slice(0, newline)) }
  })
}

export async function readRange(container: string, path: string, query: URLSearchParams): Promise<Buffer> {
  const from = intOf(query.get('from'), 'from', 0, Number.MAX_SAFE_INTEGER, 0) as number
  const length = intOf(query.get('length'), 'length', 0, 64 * 1048576)
  const result = await sh(container, FILE_RANGE, [path, from, length === undefined ? '' : length])
  if (result.exitCode !== 0) failed(result, path)
  return result.stdout
}

/** If-Match / If-None-Match values: the version stat returned, optionally in quotes as an ETag would be. */
const condition = (value: string | string[] | undefined): string => String(Array.isArray(value) ? value[0] : value ?? '').trim().replace(/^W\//, '').replace(/^"(.*)"$/, '$1')

export async function writeFile(
  container: string,
  path: string,
  content: Buffer,
  ifMatch: string | string[] | undefined,
  ifNoneMatch: string | string[] | undefined,
): Promise<{ written: number; version: string }> {
  const match = condition(ifMatch)
  const noneMatch = condition(ifNoneMatch)
  if (noneMatch && noneMatch !== '*') throw new SpecError('If-None-Match supports only *')
  const result = await sh(container, FILE_WRITE, [path, match, noneMatch], content)
  if (result.exitCode === 41) {
    throw new HttpError(412, result.stderr ? `precondition failed: the current version is ${result.stderr}` : 'precondition failed: the file does not exist')
  }
  if (result.exitCode === 45) throw new SpecError(`${path} is a directory (or ends in /): PUT needs a file path`)
  if (result.exitCode === 46) throw new HttpError(409, `${path}: ${result.stderr.trim() || 'cannot create the parent directory'} (something that is not a directory is in the way)`)
  if (result.exitCode !== 0) throw new HttpError(500, result.stderr.trim() || 'write failed')
  const [written, version] = result.stdout.toString('utf8').split('\n')
  return { written: Number(written.trim()), version: (version ?? '').trim() }
}

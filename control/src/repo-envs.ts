import { join } from 'node:path'
import { HttpError, SpecError, readJson, writeJson } from './util.ts'

const reserved = 'PATH HOME USER SHELL TERM HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE NODE_EXTRA_CA_CERTS GIT_SSL_CAINFO DSH_PERMISSION_MODE NODE_PATH LLM_KEY GH_TOKEN GITHUB_TOKEN GH_PROMPT_DISABLED'.split(' ')

type RepoEnv = { key: string; value: string; sensitive: boolean; note?: string; updatedAt: string }
type Repos = Record<string, RepoEnv[]>

export const REPO_ENV_SETUP = `set -eu
cd /home/ubuntu
umask 077
tmp=$(mktemp .truebot-repo.env.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp"
mv -fT -- "$tmp" .truebot-repo.env
line='[ -f "$HOME/.truebot-repo.env" ] && . "$HOME/.truebot-repo.env"'
for file in .bashrc .profile; do
  if ! grep -Fxq -- "$line" "$file" 2>/dev/null; then
    printf '\\n%s\\n' "$line" >> "$file"
  fi
done`

export function validateRepo(value: unknown): string {
  if (typeof value !== 'string' || value.length > 120 || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(value) || value.split('/').some(part => part === '.' || part === '..')) {
    throw new SpecError('repo must be owner/name, at most 120 characters')
  }
  return value
}

function validateKey(key: string): void {
  if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(key) || reserved.includes(key)) throw new SpecError('invalid or reserved environment key')
}

function publicEntry({ value, ...entry }: RepoEnv) {
  return {
    ...entry,
    ...(entry.sensitive ? {} : { value }),
    hasValue: true,
    preview: entry.sensitive ? '••••••' : value,
    valueLength: value.length,
    redactable: entry.sensitive && value.length >= 6,
  }
}

/** Owns the control-plane-only repo bindings and environment files. */
export class RepoEnvs {
  private readonly bindingsFile: string
  private readonly envFile: string

  constructor(stateDir: string) {
    this.bindingsFile = join(stateDir, 'box-repos.json')
    this.envFile = join(stateDir, 'repo-envs.json')
  }

  repo(box: string): string | null {
    return readJson<Record<string, string | null>>(this.bindingsFile, {})[box] ?? null
  }

  managed(box: string): boolean {
    return Object.hasOwn(readJson<Record<string, string | null>>(this.bindingsFile, {}), box)
  }

  bind(box: string, repo: string | null): void {
    const bindings = readJson<Record<string, string | null>>(this.bindingsFile, {})
    bindings[box] = repo === null ? null : validateRepo(repo)
    writeJson(this.bindingsFile, bindings, 0o600)
  }

  forget(box: string): void {
    const bindings = readJson<Record<string, string | null>>(this.bindingsFile, {})
    delete bindings[box]
    writeJson(this.bindingsFile, bindings, 0o600)
  }

  private matchingEntries(repos: Repos, repo: string): RepoEnv[] {
    const target = repo.toLowerCase()
    const merged = new Map<string, RepoEnv>()
    for (const [name, list] of Object.entries(repos)) {
      if (name.toLowerCase() !== target) continue
      for (const entry of list) merged.set(entry.key, entry)
    }
    return [...merged.values()]
  }

  private findRepoKey(repos: Repos, repo: string): string {
    const target = repo.toLowerCase()
    return Object.keys(repos).find(name => name.toLowerCase() === target) ?? repo
  }

  entries(repo: string | null): RepoEnv[] {
    return repo === null ? [] : this.matchingEntries(readJson<Repos>(this.envFile, {}), repo)
  }

  redact(body: unknown) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('expected object')
    const { text, repo } = body as { text?: unknown; repo?: unknown }
    if (typeof text !== 'string' || Buffer.byteLength(text) > 256 * 1024) throw new SpecError('text must be at most 256 KiB')
    const repos = readJson<Repos>(this.envFile, {})
    const entries = repo === undefined ? Object.values(repos).flat() : this.matchingEntries(repos, validateRepo(repo))
    const matches: { start: number; end: number; key: string }[] = []
    for (const { key, value, sensitive } of entries) {
      if (!sensitive || value.length < 6) continue
      if (/^(?:0x)?[0-9a-f]{64}$/i.test(value)) {
        const pattern = new RegExp('(?:0x)?' + value.slice(-64), 'gi')
        for (const match of text.matchAll(pattern)) matches.push({ start: match.index, end: match.index + match[0].length, key })
      } else {
        for (let start = text.indexOf(value); start !== -1; start = text.indexOf(value, start + value.length)) {
          matches.push({ start, end: start + value.length, key })
        }
      }
    }
    matches.sort((a, b) => a.start - b.start || b.end - a.end)
    const keys = new Set<string>()
    let output = '', end = 0
    for (const match of matches) {
      if (match.start >= end) output += text.slice(end, match.start) + '[REDACTED:ENV_' + match.key + ']'
      end = Math.max(end, match.end)
      keys.add(match.key)
    }
    return { text: output + text.slice(end), redacted: keys.size > 0, keys: [...keys] }
  }

  list(repo?: string) {
    const repos = readJson<Repos>(this.envFile, {})
    const target = repo?.toLowerCase()
    return { repos: Object.fromEntries(Object.entries(repos).filter(([name]) => target === undefined || name.toLowerCase() === target)
      .map(([name, entries]) => [name, entries.map(publicEntry)])) }
  }

  put(repo: string, key: string, body: unknown) {
    return this.putMany(repo, [[key, body]])[0]
  }

  putMany(repo: string, updates: readonly (readonly [string, unknown])[]) {
    validateRepo(repo)
    const repos = readJson<Repos>(this.envFile, {})
    const storageKey = this.findRepoKey(repos, repo)
    const entries = new Map(this.matchingEntries(repos, repo).map(entry => [entry.key, entry]))
    const result = updates.map(([key, body]) => {
      validateKey(key)
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('expected an object')
      const input = body as Record<string, unknown>
      const current = entries.get(key)
      const sensitive = input.sensitive === undefined ? current?.sensitive ?? true : input.sensitive
      if (typeof sensitive !== 'boolean') throw new SpecError('sensitive must be a boolean')
      if (current?.sensitive && !sensitive && input.value === undefined) {
        throw new SpecError('changing a sensitive variable to non-sensitive requires a new value')
      }
      const value = input.value === undefined ? current?.value : input.value
      const note = input.note === undefined ? current?.note : input.note
      if (typeof value !== 'string' || value.length > 8192 || value.includes('\0')) throw new SpecError('value must be a string of at most 8192 characters without NUL')
      if (note !== undefined && (typeof note !== 'string' || note.length > 160)) throw new SpecError('note must be a string of at most 160 characters')
      const entry = { key, value, sensitive, note, updatedAt: new Date().toISOString() }
      entries.set(key, entry)
      return publicEntry(entry)
    })
    if (entries.size > 200) throw new SpecError('a repo can have at most 200 environment variables')
    for (const existing of Object.keys(repos)) {
      if (existing !== storageKey && existing.toLowerCase() === repo.toLowerCase()) delete repos[existing]
    }
    repos[storageKey] = [...entries.values()]
    writeJson(this.envFile, repos, 0o600)
    return result
  }

  delete(repo: string, key: string): void {
    validateRepo(repo)
    validateKey(key)
    const repos = readJson<Repos>(this.envFile, {})
    const storageKey = this.findRepoKey(repos, repo)
    const current = this.matchingEntries(repos, repo)
    const entries = current.filter(entry => entry.key !== key)
    if (entries.length === current.length) throw new HttpError(404, 'repo environment entry not found')
    for (const existing of Object.keys(repos)) {
      if (existing.toLowerCase() === repo.toLowerCase()) delete repos[existing]
    }
    if (entries.length) repos[storageKey] = entries
    writeJson(this.envFile, repos, 0o600)
  }

  env(repo: string | null, explicit: readonly string[] = []): string[] {
    const overridden = new Set(explicit.map(entry => entry.split('=', 1)[0]))
    return this.entries(repo).filter(entry => !overridden.has(entry.key)).map(({ key, value }) => `${key}=${value}`)
  }

  shell(repo: string | null, explicit: readonly string[]): string {
    return this.env(repo, explicit).map(entry => {
      const eq = entry.indexOf('=')
      return `export ${entry.slice(0, eq)}='${entry.slice(eq + 1).replaceAll("'", "'\\''")}'\n`
    }).join('')
  }
}

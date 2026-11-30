// What an API key may do. The policy's own token is the operator and may do everything; a key has a scope.
//
//  - `admin`: everything the token can, except managing keys (only the token creates, lists or deletes them, so a key
//    cannot mint a wider one). Keys made before scopes existed are admin.
//  - `boxes`: what a box manager needs and nothing that reads or changes a secret, a rule or the policy: list and read
//    boxes, create, start, stop, delete, change grants or autostart, read logs, and read templates, the policy, health and port claims (those carry
//    secret names and lengths, never values). No exec, jobs, files, terminal, listening-port discovery, VNC or previews
//    (they reach into a box), no override, no building/deleting templates. The grants it
//    may give are limited to SCOPED_GRANTS, and the mounts it may ask for to the policy's keyRwRoots / keyRoRoots.

export type Scope = 'admin' | 'boxes'
export const SCOPES: Scope[] = ['admin', 'boxes']

/** The only rules or groups a `boxes` key may grant. */
export const SCOPED_GRANTS = ['models', 'control', 'github-push']

export type Caller = { kind: 'token' } | { kind: 'key'; name: string; scope: Scope }

/** Whether `caller` may send `method` to the path `/v1/<kind>/<name>/<action>/…`; a reason when it may not. */
export function refusal(caller: Caller, method: string, parts: string[]): string | null {
  if (caller.kind === 'token') return null
  const [, kind, name, action] = parts
  if (kind === 'keys') return 'only the operator token manages API keys'
  if (caller.scope === 'admin') return null
  if (caller.scope !== 'boxes') return `a ${caller.scope} key cannot use ${action ?? kind ?? '/'}`
  if (kind === 'previews' || (kind === 'boxes' && (action === 'ports' || action === 'previews' || action === 'vnc'))) {
    return `a ${caller.scope} key cannot use ${kind === 'boxes' ? action : kind}`
  }
  const read = method === 'GET'
  if (kind === 'health' && read) return null
  if (kind === 'policy' && !name && read) return null
  if (kind === 'ports' && !name && read) return null
  if (kind === 'templates' && !name && read) return null
  if (kind === 'boxes') {
    if (!name) return read || method === 'POST' ? null : 'not allowed'
    if (!action) return read || method === 'DELETE' ? null : 'not allowed'
    if ((action === 'allow' || action === 'autostart') && method === 'PUT') return null
    if ((action === 'start' || action === 'stop') && method === 'POST') return null
    if (action === 'logs' && read) return null
    return `a ${caller.scope} key cannot use ${action}`
  }
  return `a ${caller.scope} key cannot use ${kind ?? '/'}`
}

/** The grant names in an allow list (strings or {name, minutes}) that a `boxes` key may not give. */
export function forbiddenGrants(list: unknown): string[] {
  if (!Array.isArray(list)) return []
  return list
    .map(item => (typeof item === 'string' ? item : String((item as { name?: unknown } | null)?.name ?? '')))
    .filter(name => !SCOPED_GRANTS.includes(name))
}

const BOX_NAME = /^[a-z0-9][a-z0-9-]{1,30}$/

/**
 * The writable roots a `boxes` key may mount from when it creates `name`: only `<root>/<name>` under each of the policy's
 * keyRwRoots, so a box manager cannot mount another box's home or runtime into a new box and read it. A directory that
 * does not exist is left out, and so is one whose real path is not exactly `<real root>/<name>` (a symlink pointing at
 * another box's directory). A name that is not a box name gives no roots at all; the spec check refuses it anyway.
 */
export function ownRoots(roots: string[], name: unknown, realpath: (path: string) => string | null): string[] {
  if (typeof name !== 'string' || !BOX_NAME.test(name)) return []
  const out: string[] = []
  for (const root of roots) {
    const realRoot = realpath(root)
    if (!realRoot) continue
    const own = realpath(`${root.replace(/\/+$/, '')}/${name}`)
    if (own && own === `${realRoot.replace(/\/+$/, '')}/${name}`) out.push(own)
  }
  return out
}

/** Which key created each box: `<stateDir>/owners.json`, box name -> key name. Boxes the operator token created are absent. */
export type Owners = Record<string, string>

/**
 * A `boxes` key changes only the boxes it created itself: stop, start, delete, grants and autostart on any other box are
 * refused, reading is not. (The plugin's own "protected" list is a UI rule; this is the one the API enforces.)
 */
export function ownerRefusal(caller: Caller, method: string, parts: string[], owners: Owners): string | null {
  if (caller.kind !== 'key' || caller.scope !== 'boxes') return null
  const [, kind, name, action] = parts
  if (kind !== 'boxes' || !name || method === 'GET') return null
  const changes =
    (!action && method === 'DELETE') ||
    ((action === 'allow' || action === 'autostart') && method === 'PUT') ||
    ((action === 'start' || action === 'stop') && method === 'POST')
  if (!changes) return null
  return owners[name] === caller.name ? null : `box ${name} was not created by key ${caller.name}; it may only be changed by its creator or the operator`
}

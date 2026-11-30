// The port claims a box holds, as sa-api keeps them: `<stateDir>/box-ports.json`, box name -> { box port -> host port }.
//
// sa-api adds and removes claims on a box's own request, through the gateway. A box that is deleted can no longer ask,
// so the control plane gives its claims back when it deletes the box; otherwise the host ports stay taken by a name that
// no longer exists, and the pool slowly runs out.
import { existsSync, readFileSync } from 'node:fs'
import { writeJson } from './util.ts'

export type PortClaims = Record<string, Record<string, number>>

/**
 * Removes every claim `box` holds and returns what was released. The file is rewritten only when something was there,
 * and never from a file that does not parse: a corrupt file is left for an operator rather than replaced by a guess that
 * would drop every other box's claims. Written world-readable (sa-api runs as another user and must read it back).
 */
export function releaseClaims(file: string, box: string): { container: number; host: number }[] {
  if (!existsSync(file)) return []
  let claims: PortClaims
  try {
    const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object')
    claims = parsed as PortClaims
  } catch (error) {
    throw new Error(`${file} is not a valid claims file (${(error as Error).message}); not changing it`)
  }
  const mine = claims[box]
  if (!mine) return []
  const { [box]: _gone, ...keep } = claims
  writeJson(file, keep, 0o644)
  return Object.entries(mine).map(([container, host]) => ({ container: Number(container), host: Number(host) }))
}

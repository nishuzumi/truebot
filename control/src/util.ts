// Small helpers every other module shares: the two error kinds the API turns into status codes, strict integer checks,
// and the file store. Nothing here knows about docker or the gateway.
import { chownSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'

/** A caller's mistake: 400, and the message is meant for them. */
export class SpecError extends Error {}

/** An answer with a status the caller picked: 404 (no such box), 409 (still in use), 403. */
export class HttpError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

/** An integer inside `min..max`, or a SpecError naming the field. */
export function int(value: unknown, label: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new SpecError(`${label} must be an integer in ${min}..${max}`)
  }
  return value
}

/** Reads a JSON file; a missing file yields the fallback, a corrupt one throws (silently starting over would lose state). */
export function readJson<T>(file: string, fallback: T): T {
  try {
    return JSON.parse(readFileSync(file, 'utf8')) as T
  } catch (error) {
    if ((error as { code?: string }).code === 'ENOENT') return fallback
    throw error
  }
}

/** Replaces a JSON file in one step: readers never see a half-written file. */
export function writeJson(file: string, value: unknown, mode?: number, owner?: { uid: number; gid: number }): void {
  const temporary = `${file}.${process.pid}.tmp`
  writeFileSync(temporary, JSON.stringify(value, null, 2), { mode })
  // Owned before it is renamed into place, so a reader running as `owner` never sees the new file as someone else's.
  if (owner) {
    try {
      chownSync(temporary, owner.uid, owner.gid)
    } catch (error) {
      rmSync(temporary, { force: true })
      throw error
    }
  }
  renameSync(temporary, file)
}

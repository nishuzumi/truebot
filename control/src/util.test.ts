// Run with: node --test src/util.test.ts
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { writeJson } from './util.ts'

const scratch = (): { dir: string; file: string } => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-util-'))
  return { dir, file: join(dir, 'secrets.json') }
}

test('writeJson without an owner replaces the file as before', () => {
  const { dir, file } = scratch()
  writeJson(file, { a: 1 }, 0o600)
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { a: 1 })
  assert.equal(statSync(file).mode & 0o777, 0o600)
  assert.deepEqual(readdirSync(dir), ['secrets.json'])
  rmSync(dir, { recursive: true })
})

test('writeJson with an owner gives the file to that owner and leaves no temporary file', () => {
  const { dir, file } = scratch()
  const uid = process.getuid!()
  const gid = process.getgid!()
  writeJson(file, { b: 2 }, 0o600, { uid, gid })
  const stat = statSync(file)
  assert.equal(stat.uid, uid)
  assert.equal(stat.gid, gid)
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { b: 2 })
  assert.deepEqual(readdirSync(dir), ['secrets.json'])
  rmSync(dir, { recursive: true })
})

test('the owner is set before the rename: a chown that fails leaves the old file in place', { skip: process.getuid?.() === 0 ? 'root may chown to anyone' : false }, () => {
  const { dir, file } = scratch()
  writeFileSync(file, JSON.stringify({ old: true }), { mode: 0o600 })
  // A non-root process cannot give a file to another uid: if chown came after the rename, the new content would already
  // be in place when it failed.
  assert.throws(() => writeJson(file, { new: true }, 0o600, { uid: process.getuid!() + 1, gid: process.getgid!() }), /EPERM/)
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { old: true })
  assert.deepEqual(readdirSync(dir), ['secrets.json'])
  rmSync(dir, { recursive: true })
})

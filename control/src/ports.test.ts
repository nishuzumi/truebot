// Run with: node --test src/ports.test.ts
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { releaseClaims } from './ports.ts'

const scratch = (): { dir: string; file: string } => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-ports-'))
  return { dir, file: join(dir, 'box-ports.json') }
}

test('deleting a box releases all of its claims and keeps every other box', () => {
  const { dir, file } = scratch()
  writeFileSync(file, JSON.stringify({ 'sa-dev': { '3082': 3100 }, gone: { '3082': 3101, '8080': 3102 } }))
  assert.deepEqual(releaseClaims(file, 'gone'), [{ container: 3082, host: 3101 }, { container: 8080, host: 3102 }])
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { 'sa-dev': { '3082': 3100 } })
  assert.equal(statSync(file).mode & 0o777, 0o644)
  rmSync(dir, { recursive: true })
})

test('a box with no claims leaves the file untouched', () => {
  const { dir, file } = scratch()
  const text = JSON.stringify({ 'sa-dev': { '3082': 3100 } })
  writeFileSync(file, text)
  const before = statSync(file).mtimeMs
  assert.deepEqual(releaseClaims(file, 'other'), [])
  assert.equal(readFileSync(file, 'utf8'), text)
  assert.equal(statSync(file).mtimeMs, before)
  rmSync(dir, { recursive: true })
})

test('no claims file at all is nothing to release', () => {
  const { dir, file } = scratch()
  assert.deepEqual(releaseClaims(file, 'any'), [])
  rmSync(dir, { recursive: true })
})

test('a corrupt claims file is refused, not overwritten', () => {
  const { dir, file } = scratch()
  writeFileSync(file, '{ not json')
  assert.throws(() => releaseClaims(file, 'gone'), /not a valid claims file/)
  assert.equal(readFileSync(file, 'utf8'), '{ not json')
  rmSync(dir, { recursive: true })
})

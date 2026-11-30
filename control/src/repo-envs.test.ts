import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { RepoEnvs, validateRepo } from './repo-envs.ts'

test('repo envs preserve sensitivity and caller overrides across reloads', t => {
  const directory = mkdtempSync(join(tmpdir(), 'truebot-repo-env-'))
  t.after(() => execFileSync('rm', ['-rf', directory]))
  const repo = 'owner/project'
  const secret = `fixture 'quoted'\n$(echo unsafe)`
  const store = new RepoEnvs(directory)
  store.bind('vm-fixture', repo)
  store.put(repo, 'FIXTURE', { value: secret, sensitive: true })
  store.put(repo, 'VISIBLE', { value: '', sensitive: false })
  store.put(repo, 'FIXTURE', { note: 'rotated' })
  const reopened = new RepoEnvs(directory)
  assert.equal(reopened.repo('vm-fixture'), repo)
  assert.deepEqual(reopened.env(repo, ['FIXTURE=explicit']), ['VISIBLE='])
  const [hidden, visible] = reopened.list(repo).repos[repo]
  assert.equal(Object.hasOwn(hidden, 'value'), false)
  assert.equal(hidden.valueLength, secret.length)
  assert.equal(hidden.redactable, true)
  assert.equal(hidden.note, 'rotated')
  assert.equal(visible.value, '')
  assert.equal(visible.redactable, false)
  assert.equal(execFileSync('/bin/sh', ['-c', `${reopened.shell(repo, [])}\nprintf %s "$FIXTURE"`], { encoding: 'utf8' }), secret)
  for (const name of ['repo-envs.json', 'box-repos.json']) assert.equal(statSync(join(directory, name)).mode & 0o777, 0o600)
  reopened.delete(repo, 'FIXTURE')
  reopened.bind('vm-fixture', null)
  assert.equal(reopened.repo('vm-fixture'), null)
  assert.deepEqual(reopened.env(repo), ['VISIBLE='])
  assert.ok(!readFileSync(join(directory, 'repo-envs.json'), 'utf8').includes('quoted'))
})

test('invalid repo input and reserved keys fail before any partial batch is saved', t => {
  const directory = mkdtempSync(join(tmpdir(), 'truebot-repo-env-'))
  t.after(() => execFileSync('rm', ['-rf', directory]))
  const store = new RepoEnvs(directory)
  for (const repo of ['a/../b', 'a/..', 'one', 'a/b/c', 'a/b\n']) assert.throws(() => validateRepo(repo))
  assert.throws(() => store.putMany('owner/project', [['ALLOWED', { value: 'visible' }], ['LLM_KEY', { value: 'reserved' }]]), /reserved/)
  assert.throws(() => store.put('owner/project', 'ALLOWED', { value: 'has\0nul' }), /without NUL/)
  assert.deepEqual(store.list(), { repos: {} })
})

test('downgrading a sensitive variable to non-sensitive requires providing a new value', t => {
  const directory = mkdtempSync(join(tmpdir(), 'truebot-repo-env-'))
  t.after(() => execFileSync('rm', ['-rf', directory]))
  const store = new RepoEnvs(directory)
  store.put('owner/project', 'SECRET_ITEM', { value: 'super-secret-value', sensitive: true })
  assert.throws(() => store.put('owner/project', 'SECRET_ITEM', { sensitive: false }), /requires a new value/)
  const downgraded = store.put('owner/project', 'SECRET_ITEM', { value: 'public-replacement', sensitive: false })
  assert.equal(downgraded.sensitive, false)
  assert.equal(downgraded.value, 'public-replacement')
})

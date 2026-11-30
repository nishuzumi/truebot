import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { LlmGateway } from './llm-gateway.ts'
import { type Policy, type Route } from './policy.ts'
import { RepoEnvs } from './repo-envs.ts'

function fixture(t: TestContext) {
  const directory = mkdtempSync(join(tmpdir(), 'truebot-llm-test-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const repoEnvs = new RepoEnvs(directory)
  const policy = { gateway: { host: '172.30.0.1', port: 3427 }, routes: {} as Record<string, Route> } as Policy
  const gateway = new LlmGateway(directory, repoEnvs, () => policy, () => {})
  return { directory, repoEnvs, policy, gateway }
}

test('custom and synced upstreams, repo key hashing, explicit injection and revocation', async t => {
  const { directory, repoEnvs, policy, gateway } = fixture(t)
  const route = { upstream: 'https://models.example.test', header: 'authorization', prefix: 'Bearer ', secret: 'sample' }
  policy.routes!['model-synced'] = route
  let written: { name: string; value: string } | undefined
  await gateway.putUpstream('custom', { upstream: route.upstream, pathPrefix: '/v1', apiKey: 'fixture-upstream-key' }, async (name, route) => {
    policy.routes![name] = route
  }, (name, { value }) => { written = { name, value } })
  assert.deepEqual(written, { name: 'llm-custom', value: 'fixture-upstream-key' })
  const repo = 'owner/project'
  const { key, plaintextKey, endpoint } = gateway.createKey({ name: 'test', repo, upstreamId: 'custom', allowedModels: ['approved'],
    injectToRepoEnv: { baseUrlKey: 'MODEL_BASE_URL', apiKeyKey: 'MODEL_TOKEN' },
  })
  assert.match(plaintextKey, /^tbk_[A-Za-z0-9_-]{43}$/)
  assert.equal(endpoint, 'http://172.30.0.1:3427/llm/custom/v1')
  assert.equal(key.keyPrefix, plaintextKey.slice(0, 12))
  assert.equal(repoEnvs.entries(repo).find(entry => entry.key === 'MODEL_TOKEN')?.value, plaintextKey)
  const state = readFileSync(join(directory, 'llm-gateway.json'), 'utf8')
  assert.ok(!state.includes(plaintextKey))
  assert.ok(state.includes(createHash('sha256').update(plaintextKey).digest('hex')))
  const legacy = JSON.parse(state)
  legacy.redaction = { mode: 'block' }
  legacy.keys[0].redactionEnabled = true
  writeFileSync(join(directory, 'llm-gateway.json'), JSON.stringify(legacy))
  const view = gateway.view()
  assert.deepEqual(Object.keys(view).sort(), ['gatewayBaseUrl', 'keys', 'upstreams'])
  assert.ok(!('redactionEnabled' in view.keys[0]))
  assert.deepEqual(view.upstreams.map(item => [item.id, item.source]).sort(), [['custom', 'custom'], ['model-synced', 'synced']])
  assert.ok(!JSON.stringify(view).includes('keyHash'))
  assert.ok(!JSON.stringify(view).includes('fixture-upstream-key'))
  await assert.rejects(gateway.deleteUpstream('custom', async () => {}), /enabled keys/)
  gateway.patchKey(key.id, { enabled: false, expiresAt: null })
  gateway.deleteKey(key.id)
  assert.deepEqual(gateway.view().keys, [])
})

test('redaction index contains only long sensitive variables for bound boxes', t => {
  const { directory, repoEnvs, gateway } = fixture(t)
  const repo = 'owner/project'
  repoEnvs.putMany(repo, [['TOKEN', { value: 'fixture-secret' }], ['SHORT', { value: 'a' }], ['PUBLIC', { value: 'public-value', sensitive: false }]])
  gateway.writeRedactionIndex([{ ip: '172.30.0.10', repo }, { ip: '172.30.0.11', repo: null }])
  const path = join(directory, 'redaction.json')
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), { byBox: { '172.30.0.10': [{ key: 'TOKEN', value: 'fixture-secret', repo }] } })
  assert.equal(statSync(path).mode & 0o777, 0o600)
})

test('synced upstream accepts metadata without rewriting its policy route, secret, or empty x-api-key prefix', async t => {
  const { policy, repoEnvs, gateway } = fixture(t)
  const route = { upstream: 'http://127.0.0.1:3425', header: 'x-api-key', secret: 'k' }
  policy.routes!['model-synced'] = route
  const metadata = { label: 'Catalog model', models: ['m1', 'm2'], defaultModel: 'm1', pathPrefix: '/v1' }
  const unexpected = () => assert.fail('metadata update must not write routes or secrets')
  await gateway.putUpstream('model-synced', metadata, unexpected, unexpected)
  assert.deepEqual(gateway.view().upstreams[0], {
    ...route, ...metadata, id: 'model-synced', routeName: 'model-synced', prefix: '', enabled: true,
    updatedAt: gateway.view().upstreams[0].updatedAt, source: 'synced',
  })
  await assert.rejects(() => gateway.deleteUpstream('model-synced', unexpected), /synced upstream/)
  // Case-insensitive owner/repo matching prevents silent redaction misses
  repoEnvs.put('Owner/Project', 'PK', { value: 'fixture-secret', sensitive: true })
  assert.equal(repoEnvs.redact({ text: 'leak fixture-secret', repo: 'owner/project' }).text, 'leak [REDACTED:ENV_PK]')
})

test('custom upstream can clear its default model', async t => {
  const { gateway } = fixture(t)
  await gateway.putUpstream('custom', { upstream: 'https://api.example.test', defaultModel: 'm1' }, async () => {}, () => {})
  assert.equal((await gateway.view()).upstreams.find(u => u.id === 'custom')?.defaultModel, 'm1')
  await gateway.putUpstream('custom', { upstream: 'https://api.example.test', defaultModel: null }, async () => {}, () => {})
  assert.equal((await gateway.view()).upstreams.find(u => u.id === 'custom')?.defaultModel, undefined)
})

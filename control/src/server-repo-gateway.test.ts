import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

test('control API reconciles gateway restarts, allocates box addresses, and enforces repo gateway scope', { timeout: 12000 }, async t => {
  const directory = mkdtempSync(join(tmpdir(), 'truebot-server-repo-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const token = 'a'.repeat(40)
  const socket = join(directory, 'docker.sock')
  const names = ['sandbox-fixture', 'protected-fixture', 'env-protected-fixture']
  const created = new Map<string, { Image: string; Labels: Record<string, string>; HostConfig: object }>()
  let dockerImageInstalled = false
  let gatewayStartedAt = '2026-01-01T00:00:00Z'
  let eventStream: ServerResponse | undefined
  const docker = createServer(async (req, res) => {
    const url = new URL(req.url!, 'http://docker')
    if (url.pathname === '/events') {
      eventStream = res
      res.writeHead(200, { 'content-type': 'application/json' }).flushHeaders()
      return
    }
    if (url.pathname === '/containers/sa-gateway/json') {
      return res.end(JSON.stringify({ State: { Running: true, StartedAt: gatewayStartedAt } }))
    }
    if (req.method === 'POST' && url.pathname === '/containers/create') {
      const id = url.searchParams.get('name')!
      const buffers: Buffer[] = []
      for await (const chunk of req) buffers.push(chunk)
      const config = JSON.parse(Buffer.concat(buffers).toString())
      // Keep the first create in flight long enough for a second request to read the old list without serialization.
      await delay(30)
      created.set(id, config)
      return res.end(JSON.stringify({ Id: id }))
    }
    const [, , id, action] = url.pathname.split('/')
    const box = created.get(id)
    if (box && action === 'json') {
      return res.end(JSON.stringify({ Id: id, Config: box, HostConfig: box.HostConfig, Mounts: [], State: { Status: 'created', StartedAt: '' } }))
    }
    if (box && action === 'start' && id === 'box-failing-fixture') {
      res.statusCode = 400
      return res.end('{"message":"fixture start failed"}')
    }
    if (box && (action === 'start' || action === 'stop')) return res.end('{}')
    if (box && req.method === 'DELETE') {
      created.delete(id)
      return res.end('{}')
    }
    const name = names.find(name => req.url?.includes(`/containers/${name}/json`))
    res.setHeader('content-type', 'application/json')
    if (name) return res.end(JSON.stringify({
      Config: { Image: 'sa-repo:0', Labels: { 'provisioner.name': name, 'provisioner.autostart': 'false' }, Env: [] },
      HostConfig: { NetworkMode: 'none', Memory: 134217728, NanoCpus: 1000000000, RestartPolicy: { Name: 'no' } },
      State: { Status: 'exited', ExitCode: 0, StartedAt: '' }, Mounts: [],
    }))
    if (req.url?.startsWith('/containers/json?')) return res.end(JSON.stringify([...names, ...created.keys()].map(Id => ({ Id }))))
    if (req.url === '/images/sa-repo-docker%3A0/json' && dockerImageInstalled) return res.end(JSON.stringify({ Id: 'docker-image' }))
    if (req.url === '/images/sa-repo%3A0/json') return res.end(JSON.stringify({ Id: 'repo-image' }))
    if (req.url === '/info') return res.end(JSON.stringify({ Runtimes: {
      runsc: { path: '/usr/local/bin/runsc' }, 'runsc-dind': { path: '/usr/bin/runc' },
    } }))
    res.statusCode = 404
    res.end('{}')
  })
  docker.listen(socket)
  await once(docker, 'listening')
  t.after(() => { docker.closeAllConnections(); docker.close() })
  const probe = createServer().listen(0, '127.0.0.1')
  await once(probe, 'listening')
  const address = probe.address()
  assert.ok(address && typeof address !== 'string')
  const closed = once(probe, 'close')
  probe.close()
  await closed
  const policy = JSON.parse(readFileSync(new URL('../../policy.example.json', import.meta.url), 'utf8'))
  Object.assign(policy, { stateDir: directory, listen: { host: address.address, port: address.port }, routes: { 'model-test': { upstream: 'https://example.test', header: 'authorization', prefix: 'Bearer ', secret: 'test' } } })
  policy.images = ['sa-repo:0']
  policy.protectedBoxes = [names[1]]
  policy.rwRoots = []
  policy.roRoots = []
  const policyFile = join(directory, 'policy-fixture.json')
  writeFileSync(policyFile, JSON.stringify(policy))
  const netd = join(directory, 'netd-fixture.sh')
  const netdResult = join(directory, 'netd-result.json')
  writeFileSync(netd, '#!/bin/sh\ncat "$NETD_FIXTURE_RESULT"\n', { mode: 0o700 })
  const recordGateway = () => writeFileSync(netdResult, JSON.stringify({ gateway: { startedAt: gatewayStartedAt }, files: { configChanged: false } }))
  recordGateway()
  const child = spawn(process.execPath, [fileURLToPath(new URL('./server.ts', import.meta.url))], {
    env: { ...process.env, DOCKER_SOCK: socket, PROVISIONER_POLICY: policyFile, PROVISIONER_TOKEN: token, SA_NETD: netd, NETD_FIXTURE_RESULT: netdResult, TRUEBOT_PROTECTED_BOXES: ` , ${names[2]} , ` },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let boot = ''
  const exited = once(child, 'exit')
  t.after(async () => { child.kill(); await exited })
  const ready = Promise.withResolvers<void>()
  child.stdout.on('data', chunk => {
    boot += chunk
    if (boot.includes('provisioner listening')) ready.resolve()
  })
  child.stderr.on('data', chunk => { boot += chunk })
  child.once('exit', code => ready.reject(new Error(`fixture exited ${code}\n${boot}`)))
  await ready.promise
  const call = (path: string, method = 'GET', body?: unknown, credential = token) => fetch(`http://127.0.0.1:${address.port}/v1/${path}`, {
    method, headers: { authorization: `Bearer ${credential}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const health = async () => {
    const result = await (await call('health')).json() as { gateway: { ready: boolean; lastApplied: string } }
    return result.gateway
  }
  const waitForSync = async (previous: string, timeoutMs: number) => {
    const deadline = Date.now() + timeoutMs
    do {
      const state = await health()
      if (state.ready && state.lastApplied !== previous) return state.lastApplied
      // Exercise the real Docker event debounce and periodic health check in the child process.
      await delay(25)
    } while (Date.now() < deadline)
    assert.fail('gateway was not reconciled before the deadline')
  }
  const initialGateway = await health()
  assert.equal(initialGateway.ready, true)
  // Let the stream's initial reconnect reconciliation finish before injecting a restart event.
  const connectedAt = await waitForSync(initialGateway.lastApplied, 2000)
  assert.ok(eventStream)
  gatewayStartedAt = '2026-01-01T00:01:00Z'
  recordGateway()
  eventStream.write(JSON.stringify({ Type: 'container', Action: 'start', Actor: { Attributes: { name: 'sa-gateway', 'provisioner.gateway': '1' } } }) + '\n')
  const eventAppliedAt = await waitForSync(connectedAt, 2000)
  gatewayStartedAt = '2026-01-01T00:02:00Z'
  recordGateway()
  await waitForSync(eventAppliedAt, 6000)
  dockerImageInstalled = true
  const scopedResponse = await call('keys', 'POST', { name: 'operator-fixture', scope: 'boxes' })
  assert.equal(scopedResponse.status, 201)
  const { key: scoped } = (await scopedResponse.json()) as { key: string }
  const templates = await (await call('templates')).json() as { templates: { image: string; builtin?: boolean; docker?: boolean }[] }
  assert.ok(templates.templates.some(item => item.image === 'sa-repo-docker:0' && item.builtin && item.docker))
  const denied = await call('boxes', 'POST', { name: 'docker-fixture', image: 'sa-repo-docker:0' }, scoped)
  assert.equal(denied.status, 400)
  assert.match((await denied.json() as { error: string }).error, /registered in \/etc\/docker\/daemon.json/)
  const spoofed = await call('boxes', 'POST', { name: 'docker-fixture', image: 'sa-repo:0', docker: true }, scoped)
  assert.equal(spoofed.status, 400)
  assert.deepEqual(await spoofed.json(), { error: 'unknown field "docker"' })

  const patchImages = async (body: unknown) => {
    const response = await call('policy', 'PATCH', body)
    assert.equal(response.status, 200)
    const policy = await response.json() as { images: string[] }
    return policy.images
  }
  assert.deepEqual(await patchImages({ dindRuntime: 'runsc-custom' }), ['sa-repo:0', 'sa-repo-docker:0'])
  assert.deepEqual(await patchImages({ limits: { defaultMemoryMB: 512 } }), ['sa-repo:0', 'sa-repo-docker:0'])
  assert.deepEqual(await patchImages({ images: ['sa-repo:0'] }), ['sa-repo:0'])
  assert.deepEqual(await patchImages({ limits: { defaultMemoryMB: 640 } }), ['sa-repo:0'])
  const afterDisable = await (await call('templates')).json() as typeof templates
  assert.ok(afterDisable.templates.every(item => item.image !== 'sa-repo-docker:0'))

  const [boxResponse, builderResponse] = await Promise.all([
    call('boxes', 'POST', { name: 'parallel-fixture', image: 'sa-repo:0', network: 'allowlist' }),
    call('template-builders', 'POST', { name: 'tpl-build-fixture' }),
  ])
  assert.equal(boxResponse.status, 201)
  assert.equal(builderResponse.status, 201)
  const boxResult = await boxResponse.json() as { ip: string }
  const builderResult = await builderResponse.json() as { ip: string }
  assert.ok(boxResult.ip && builderResult.ip)
  assert.notEqual(boxResult.ip, builderResult.ip)

  const failed = await call('boxes', 'POST', { name: 'failing-fixture', image: 'sa-repo:0', network: 'allowlist' })
  assert.equal(failed.status, 500)
  assert.ok(!created.has('box-failing-fixture'))
  const badJson = await fetch(`http://127.0.0.1:${address.port}/v1/repo-envs/redact`, {
    method: 'POST', headers: { authorization: 'Bearer ' + token }, body: 'malformed-secret-fixture',
  })
  assert.equal(badJson.status, 400)
  assert.deepEqual(await badJson.json(), { error: 'invalid JSON body' })
  assert.equal((await call('llm-gateway', 'GET', undefined, scoped)).status, 403)
  assert.equal((await call('repo-envs', 'GET', undefined, scoped)).status, 403)
  assert.equal((await call('repo-envs/redact', 'POST', { text: 'fixture' }, scoped)).status, 403)
  assert.equal((await call('repo-envs/redact', 'POST', { text: 'fixture' }, 'invalid')).status, 401)
  const admin = await call('keys', 'POST', { name: 'admin-fixture', scope: 'admin' })
  assert.equal(admin.status, 201)
  assert.equal((await call('repo-envs/redact', 'POST', { text: 'fixture' }, (await admin.json() as { key: string }).key)).status, 403)
  const repo = 'owner/project'
  assert.equal((await call(`boxes/${names[1]}/repo`, 'PUT', { repo })).status, 403)
  assert.equal((await call(`boxes/${names[2]}/repo`, 'PUT', { repo })).status, 403)
  const binding = await call(`boxes/${names[0]}/repo`, 'PUT', { repo })
  assert.equal(binding.status, 200)
  assert.equal(((await binding.json()) as { repo: string }).repo, repo)
  const put = await call(`repo-envs/${repo}/TOKEN`, 'PUT', { value: 'fixture-secret', sensitive: true })
  assert.equal(put.status, 200)
  assert.ok(!(await put.text()).includes('fixture-secret'))
  const env = await call(`repo-envs?repo=${encodeURIComponent(repo)}`)
  assert.ok(!(await env.text()).includes('fixture-secret'))
  const hex = 'ab1c234d'.repeat(8)
  assert.equal((await call(`repo-envs/${repo}/WALLET`, 'PUT', { value: '0x' + hex, sensitive: true })).status, 200)
  const variants = ['0x' + hex, '0X' + hex.toUpperCase(), hex, hex.toUpperCase()].join(' ')
  const masked = Array(4).fill('[REDACTED:ENV_WALLET]').join(' ')
  const redact = await call('repo-envs/redact', 'POST', { text: variants + ' fixture-secret', repo })
  assert.equal(redact.status, 200)
  assert.equal(redact.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await redact.json(), { text: masked + ' [REDACTED:ENV_TOKEN]', redacted: true, keys: ['WALLET', 'TOKEN'] })
  assert.deepEqual(await (await call('repo-envs/redact', 'POST', { text: variants })).json(), { text: masked, redacted: true, keys: ['WALLET'] })
  assert.deepEqual(await (await call('repo-envs/redact', 'POST', { text: 'fixture-secret', repo: 'owner/other' })).json(),
    { text: 'fixture-secret', redacted: false, keys: [] })
  assert.equal((await call('repo-envs/redact', 'POST', { text: '\u0001'.repeat(256 * 1024) })).status, 200)
  assert.equal((await call('repo-envs/redact', 'POST', { text: '字'.repeat(90000) })).status, 400)
  const metadata = await call('llm-gateway/upstreams/model-test', 'PUT', { models: ['m1'], defaultModel: 'm1', label: 'Synced Test', pathPrefix: '/v1' })
  assert.equal(metadata.status, 200)
  assert.equal(((await metadata.json()) as { source: string }).source, 'synced')
  const response = await call('llm-gateway/keys', 'POST', { name: 'model user', repo, upstreamId: 'model-test' })
  assert.equal(response.status, 201)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  const { plaintextKey } = (await response.json()) as { plaintextKey: string }
  assert.match(plaintextKey, /^tbk_/)
  assert.ok(!(await (await call('llm-gateway')).text()).includes(plaintextKey))
})

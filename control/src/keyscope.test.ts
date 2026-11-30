// Run with: node --test src/keyscope.test.ts
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { forbiddenGrants, ownRoots, ownerRefusal, refusal, type Caller } from './keyscope.ts'

const token: Caller = { kind: 'token' }
const admin: Caller = { kind: 'key', name: 'ops', scope: 'admin' }
const boxes: Caller = { kind: 'key', name: 'dsh-truebot', scope: 'boxes' }
const p = (path: string): string[] => path.split('/').filter(Boolean)

test('the token may do everything', () => {
  for (const [method, path] of [['POST', '/v1/keys'], ['PUT', '/v1/secrets/x'], ['PATCH', '/v1/policy'], ['GET', '/v1/boxes/m1/terminal'], ['POST', '/v1/boxes/m1/terminal']])
    assert.equal(refusal(token, method, p(path)), null)
})

test('no key manages keys, whatever its scope', () => {
  for (const caller of [admin, boxes]) {
    assert.ok(refusal(caller, 'GET', p('/v1/keys')))
    assert.ok(refusal(caller, 'POST', p('/v1/keys')))
    assert.ok(refusal(caller, 'DELETE', p('/v1/keys/ops')))
  }
})

test('an admin key may do the rest', () => {
  assert.equal(refusal(admin, 'PUT', p('/v1/secrets/x')), null)
  assert.equal(refusal(admin, 'PATCH', p('/v1/policy')), null)
  assert.equal(refusal(admin, 'GET', p('/v1/boxes/m1/terminal')), null)
  assert.equal(refusal(admin, 'POST', p('/v1/boxes/m1/terminal')), null)
})

test('a boxes key may manage boxes', () => {
  for (const [method, path] of [
    ['GET', '/v1/boxes'], ['POST', '/v1/boxes'], ['GET', '/v1/boxes/m1'], ['DELETE', '/v1/boxes/m1'],
    ['PUT', '/v1/boxes/m1/allow'], ['PUT', '/v1/boxes/m1/autostart'],
    ['POST', '/v1/boxes/m1/start'], ['POST', '/v1/boxes/m1/stop'], ['GET', '/v1/boxes/m1/logs'],
    ['GET', '/v1/templates'], ['GET', '/v1/policy'], ['GET', '/v1/health'], ['GET', '/v1/ports'],
  ]) assert.equal(refusal(boxes, method, p(path)), null, `${method} ${path}`)
})

test('a boxes key may not touch secrets, rules, the policy or the inside of a box', () => {
  for (const [method, path] of [
    ['GET', '/v1/secrets'], ['PUT', '/v1/secrets/github-token'], ['DELETE', '/v1/secrets/x'],
    ['PATCH', '/v1/policy'], ['PUT', '/v1/rules/routes/x'], ['DELETE', '/v1/rules/groups/models'],
    ['POST', '/v1/boxes/m1/exec'], ['POST', '/v1/boxes/m1/jobs'], ['GET', '/v1/boxes/m1/files'], ['PUT', '/v1/boxes/m1/files'],
    ['GET', '/v1/boxes/m1/terminal'], ['POST', '/v1/boxes/m1/terminal'],
    ['GET', '/v1/boxes/m1/autostart'], ['POST', '/v1/boxes/m1/autostart'],
    ['POST', '/v1/template-builders'], ['POST', '/v1/templates'], ['DELETE', '/v1/templates/sa-tpl-rust:v1'],
    ['PUT', '/v1/boxes/m1/override'], ['GET', '/v1/egress'], ['PUT', '/v1/boxes'],
  ]) assert.ok(refusal(boxes, method, p(path)), `${method} ${path}`)
})

test('preview and remote display endpoints require an admin key or the operator token', () => {
  for (const [method, path] of [
    ['GET', '/v1/previews'], ['POST', '/v1/previews/123/links'], ['DELETE', '/v1/previews/123'],
    ['GET', '/v1/boxes/m1/ports'], ['GET', '/v1/boxes/m1/previews'], ['POST', '/v1/boxes/m1/previews'],
    ['GET', '/v1/boxes/m1/vnc'],
  ]) {
    assert.ok(refusal(boxes, method, p(path)), `${method} ${path}`)
    assert.equal(refusal(admin, method, p(path)), null)
    assert.equal(refusal(token, method, p(path)), null)
  }
})

test('a boxes key may grant only models, control and github-push', () => {
  assert.deepEqual(forbiddenGrants(['models', 'control', { name: 'github-push', minutes: 30 }]), [])
  assert.deepEqual(forbiddenGrants(['models', 'model', 'worker-dev', { name: 'gh-api' }]), ['model', 'worker-dev', 'gh-api'])
  assert.deepEqual(forbiddenGrants('models'), [])
})

test('a boxes key writes only below its own box name', () => {
  const fs: Record<string, string> = { '/r/box': '/r/box', '/r/box/m3': '/r/box/m3', '/r/box/vm1': '/r/box/vm1', '/r/proto': '/r/proto', '/r/box/evil': '/r/box/vm1' }
  const real = (path: string): string | null => fs[path.replace(/\/+$/, '')] ?? null
  assert.deepEqual(ownRoots(['/r/box', '/r/proto'], 'm3', real), ['/r/box/m3'])
  assert.deepEqual(ownRoots(['/r/box/'], 'vm1', real), ['/r/box/vm1'])
  assert.deepEqual(ownRoots(['/r/box'], 'evil', real), [], 'a symlink to another box is not its own')
  assert.deepEqual(ownRoots(['/r/box'], 'none', real), [], 'missing directory')
  assert.deepEqual(ownRoots(['/r/box'], '../box', real), [])
  assert.deepEqual(ownRoots(['/r/box'], undefined, real), [])
})

test('a boxes key changes only the boxes it created', () => {
  const owners = { 'mini-demo': 'dsh-truebot', other: 'someone-else' }
  const p2 = (path: string): string[] => path.split('/').filter(Boolean)
  for (const [method, path] of [
    ['POST', '/v1/boxes/vm1/stop'], ['POST', '/v1/boxes/vm1/start'], ['DELETE', '/v1/boxes/vm1'],
    ['PUT', '/v1/boxes/vm1/allow'], ['PUT', '/v1/boxes/vm1/autostart'],
    ['PUT', '/v1/boxes/other/autostart'], ['DELETE', '/v1/boxes/other'],
  ]) assert.ok(ownerRefusal(boxes, method, p2(path), owners), `${method} ${path}`)
  for (const [method, path] of [
    ['POST', '/v1/boxes/mini-demo/stop'], ['DELETE', '/v1/boxes/mini-demo'],
    ['PUT', '/v1/boxes/mini-demo/allow'], ['PUT', '/v1/boxes/mini-demo/autostart'],
    ['GET', '/v1/boxes/vm1'], ['GET', '/v1/boxes/vm1/logs'], ['GET', '/v1/boxes'], ['POST', '/v1/boxes'], ['GET', '/v1/ports'],
  ]) assert.equal(ownerRefusal(boxes, method, p2(path), owners), null, `${method} ${path}`)
  assert.equal(ownerRefusal(token, 'DELETE', p2('/v1/boxes/vm1'), owners), null)
  assert.equal(ownerRefusal(admin, 'DELETE', p2('/v1/boxes/vm1'), owners), null)
  assert.equal(ownerRefusal(token, 'PUT', p2('/v1/boxes/vm1/autostart'), owners), null)
  assert.equal(ownerRefusal(admin, 'PUT', p2('/v1/boxes/vm1/autostart'), owners), null)
  assert.equal(ownerRefusal(token, 'POST', p2('/v1/boxes/vm1/terminal'), owners), null)
  assert.equal(ownerRefusal(admin, 'POST', p2('/v1/boxes/vm1/terminal'), owners), null)
  assert.ok(refusal(boxes, 'POST', p2('/v1/boxes/mini-demo/terminal')) ?? ownerRefusal(boxes, 'POST', p2('/v1/boxes/mini-demo/terminal'), owners))
})

test('PUT /v1/boxes/:name/autostart scope & ownership matrix', () => {
  const owners = { 'mini-demo': 'dsh-truebot', other: 'someone-else' }
  const check = (caller: Caller, box: string): string | null => {
    const parts = p(`/v1/boxes/${box}/autostart`)
    return refusal(caller, 'PUT', parts) ?? ownerRefusal(caller, 'PUT', parts, owners)
  }
  assert.equal(check(token, 'vm1'), null, 'operator token allowed on any box')
  assert.equal(check(admin, 'vm1'), null, 'admin key allowed on any box')
  assert.equal(check(boxes, 'mini-demo'), null, 'creator boxes key allowed on owned box')
  assert.ok(check(boxes, 'vm1'), 'boxes key refused on unowned box')
  assert.ok(check(boxes, 'other'), 'boxes key refused on another key box')
  for (const scope of ['read', 'exec']) {
    const restricted = { kind: 'key', name: 'limited', scope } as unknown as Caller
    assert.ok(check(restricted, 'mini-demo'), `${scope} key refused`)
  }
})

test('templates and template-builders authorization matrix', () => {
  for (const caller of [token, admin]) {
    assert.equal(refusal(caller, 'GET', p('/v1/templates')), null)
    assert.equal(refusal(caller, 'POST', p('/v1/template-builders')), null)
    assert.equal(refusal(caller, 'POST', p('/v1/templates')), null)
    assert.equal(refusal(caller, 'DELETE', p('/v1/templates/sa-tpl-rust:v1')), null)
    assert.equal(refusal(caller, 'PUT', p('/v1/templates/sa-tpl-rust:v1/allow')), null)
  }
  assert.equal(refusal(boxes, 'GET', p('/v1/templates')), null)
  assert.ok(refusal(boxes, 'POST', p('/v1/template-builders')))
  assert.ok(refusal(boxes, 'POST', p('/v1/templates')))
  assert.ok(refusal(boxes, 'DELETE', p('/v1/templates/sa-tpl-rust:v1')))
  assert.ok(refusal(boxes, 'PUT', p('/v1/templates/sa-tpl-rust:v1/allow')))
})

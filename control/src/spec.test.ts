// Run with: node --test src/spec.test.ts
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkPolicy, type Policy } from './policy.ts'
import {
  createConfig, homeVolumeName, parseAutostartBody, resolveAutostart, validate, validateRule, visibleBoxMounts, wantedRestartPolicy,
} from './spec.ts'
import { SpecError } from './util.ts'

const makePolicy = (dir: string): Policy => ({
  listen: { host: '127.0.0.1', port: 3200 },
  tokenFile: join(dir, 'token'),
  stateDir: join(dir, 'state'),
  runtime: 'runsc',
  user: '1000:1000',
  bindHost: '127.0.0.1',
  images: ['sa-repo:0'],
  rwRoots: [dir],
  roRoots: [],
  hostPorts: [3100, 3199],
  limits: {
    memoryMB: 8192,
    pids: 512,
    cpus: 4,
    defaultMemoryMB: 1024,
    defaultPids: 256,
    defaultCpus: 1,
  },
  network: {
    name: 'sa-net',
    subnet: '172.30.0.0/24',
    gateway: '172.30.0.2',
    bridge: 'br-sanet',
  },
  gateway: {
    host: '172.30.0.2',
    port: 7890,
  },
})

test('Docker boxes use gVisor, a root init and control-plane autostart only', () => {
  const policy = { ...makePolicy('/unused'), rwRoots: [], images: ['sa-repo-docker:0'] }
  assert.throws(() => validate({ name: 'docker-box', image: 'sa-repo-docker:0', docker: true }, policy), /unknown field "docker"/)
  const spec = { ...validate({ name: 'docker-box', image: 'sa-repo-docker:0', cmd: [] }, policy), docker: true }
  const config = createConfig(spec, policy, undefined, undefined, null) as {
    User: string; Entrypoint: string[]; Cmd: string[]; Labels: Record<string, string>; HostConfig: Record<string, unknown>
  }
  assert.equal(config.User, '0:0')
  assert.deepEqual(config.Entrypoint, ['/usr/local/bin/truebot-docker-init'])
  assert.deepEqual(config.Cmd, ['/usr/bin/sleep', 'infinity'])
  assert.equal(config.Labels['provisioner.docker'], '1')
  assert.equal(config.Labels['provisioner.exec_user'], '1000:1000')
  assert.equal(config.HostConfig.Runtime, 'runsc-dind')
  assert.deepEqual(config.HostConfig.CapAdd, ['ALL'])
  assert.equal(config.HostConfig.CapDrop, undefined)
  assert.deepEqual(config.HostConfig.SecurityOpt, ['seccomp=unconfined'])
  assert.deepEqual(config.HostConfig.Tmpfs, { '/var/lib/docker': 'rw,exec,nosuid,nodev' })
  assert.deepEqual(config.HostConfig.RestartPolicy, { Name: 'no' })
  assert.throws(() => createConfig(spec, { ...policy, runtime: 'runc' }, undefined, undefined, null), /require a gVisor runtime/)
  assert.throws(() => createConfig(spec, { ...policy, dindRuntime: 'runc' }, undefined, undefined, null), /require a gVisor runtime/)
})

test('bare wildcard rules only authorize HTTP and HTTPS without credentials', () => {
  const policy = makePolicy('/unused')
  assert.deepEqual(validateRule('domains', { hosts: ['*'], ports: [80, 443] }, policy), { hosts: ['*'], ports: [80, 443] })
  const inject = { header: 'authorization', secret: 'github' }
  assert.deepEqual(validateRule('domains', { hosts: ['github.com'], ports: [443], inject }, policy), { hosts: ['github.com'], ports: [443], inject })
  for (const rule of [
    { hosts: ['*', 'github.com'] },
    { hosts: ['*'], ports: [80, 22] },
    { hosts: ['*'], ports: [] },
    { hosts: ['*'], udp: true },
    { hosts: ['*'], inject },
  ]) {
    assert.throws(() => validateRule('domains', rule, policy), SpecError)
    assert.throws(() => checkPolicy({ ...policy, domains: { web: rule } }), /without injection/)
  }
})

test('createConfig maps spec.autostart to Docker RestartPolicy unless-stopped / no', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-spec-'))
  try {
    const policy = makePolicy(dir)
    const defaultSpec = validate({ name: 'demo-on', image: 'sa-repo:0' }, policy)
    assert.equal(defaultSpec.autostart, true)
    const cfgOn = createConfig(defaultSpec, policy, undefined, undefined, null) as {
      Labels: Record<string, string>
      HostConfig: { RestartPolicy: { Name: string } }
    }
    assert.deepEqual(cfgOn.HostConfig.RestartPolicy, { Name: 'unless-stopped' })
    assert.equal(cfgOn.Labels['provisioner.autostart'], 'true')

    const offSpec = validate({ name: 'demo-off', image: 'sa-repo:0', autostart: false }, policy)
    assert.equal(offSpec.autostart, false)
    const cfgOff = createConfig(offSpec, policy, undefined, undefined, null) as {
      Labels: Record<string, string>
      HostConfig: { RestartPolicy: { Name: string } }
    }
    assert.deepEqual(cfgOff.HostConfig.RestartPolicy, { Name: 'no' })
    assert.equal(cfgOff.Labels['provisioner.autostart'], 'false')

    assert.throws(() => validate({ name: 'bad-auto', image: 'sa-repo:0', autostart: 'yes' }, policy), SpecError)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('resolveAutostart, parseAutostartBody and wantedRestartPolicy enforce runtime autostart contract', () => {
  assert.equal(resolveAutostart('m1', { 'provisioner.autostart': 'true' }, {}), true)
  assert.equal(resolveAutostart('m1', { 'provisioner.autostart': 'false' }, {}), false)
  assert.equal(resolveAutostart('m1', { 'provisioner.autostart': 'true' }, { m1: false }), false)
  assert.equal(resolveAutostart('m1', { 'provisioner.autostart': 'false' }, { m1: true }), true)

  assert.equal(parseAutostartBody({ autostart: true }), true)
  assert.equal(parseAutostartBody({ autostart: false }), false)
  for (const bad of [null, undefined, [], {}, { autostart: 'true' }, { autostart: 1 }]) {
    assert.throws(() => parseAutostartBody(bad), SpecError)
  }

  assert.equal(wantedRestartPolicy(true), 'unless-stopped')
  assert.equal(wantedRestartPolicy(false), 'no')
})

test('createConfig attaches sa-box-home-<name> Docker volume unless /home/ubuntu is explicitly mounted, and visibleBoxMounts hides volume mounts', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-spec-vol-'))
  try {
    const policy = makePolicy(dir)
    assert.equal(homeVolumeName('worker-1'), 'sa-box-home-worker-1')

    // 1) Zero host mounts -> attaches Docker-managed volume at /home/ubuntu alongside resolv/CA Binds
    const zeroSpec = validate({ name: 'worker-1', image: 'sa-repo:0', network: 'allowlist' }, policy)
    const zeroCfg = createConfig(zeroSpec, policy, '172.30.0.10', '/state/resolv.conf', {
      bundle: '/state/ca/bundle.pem',
      cert: '/state/ca/ca.crt',
    }) as {
      HostConfig: {
        Binds: string[]
        Mounts?: { Type: string; Source: string; Target: string }[]
      }
    }
    assert.equal(zeroCfg.HostConfig.Binds.length, 3)
    assert.deepEqual(zeroCfg.HostConfig.Mounts, [
      { Type: 'volume', Source: 'sa-box-home-worker-1', Target: '/home/ubuntu' },
    ])


    const ephemeral = validate({ name: 'eph-12345678', image: 'sa-repo:0', ephemeral: true, autostart: false }, policy)
    const ephemeralConfig = createConfig(ephemeral, policy, undefined, undefined, null) as typeof zeroCfg & { Labels: Record<string, string> }
    assert.equal(ephemeralConfig.Labels['provisioner.ephemeral'], '1')
    assert.equal(ephemeralConfig.HostConfig.Mounts, undefined)
    assert.throws(() => validate({ name: 'worker-1', image: 'sa-repo:0', ephemeral: 'true' }, policy), /ephemeral must be a boolean/)
    // 2) Mount outside /home/ubuntu -> still attaches sa-box-home-<name>
    const dataDir = join(dir, 'data')
    mkdirSync(dataDir, { recursive: true })
    const otherMountSpec = validate(
      { name: 'worker-2', image: 'sa-repo:0', mounts: [{ src: dataDir, dst: '/opt/data', ro: true }] },
      policy,
    )
    const otherCfg = createConfig(otherMountSpec, policy, undefined, undefined, null) as typeof zeroCfg
    assert.deepEqual(otherCfg.HostConfig.Mounts, [
      { Type: 'volume', Source: 'sa-box-home-worker-2', Target: '/home/ubuntu' },
    ])

    // 3) Explicit /home/ubuntu or /home/ubuntu/... mount -> omits Docker volume so bind mount wins cleanly
    for (const dst of ['/home/ubuntu', '/home/ubuntu/workspace']) {
      const explicitSpec = validate(
        { name: 'worker-explicit', image: 'sa-repo:0', mounts: [{ src: dataDir, dst, ro: false }] },
        policy,
      )
      const explicitCfg = createConfig(explicitSpec, policy, undefined, undefined, null) as typeof zeroCfg
      assert.equal(explicitCfg.HostConfig.Mounts, undefined, `expected no volume Mounts when ${dst} is mounted`)
    }

    // 4) visibleBoxMounts filters out Docker volume mounts while preserving bind mounts
    const filtered = visibleBoxMounts([
      { Type: 'volume', Source: '/var/lib/docker/volumes/sa-box-home-worker-1/_data', Destination: '/home/ubuntu', RW: true },
      { Type: 'bind', Source: '/state/resolv.conf', Destination: '/etc/resolv.conf', RW: false },
      { Source: '/legacy/untyped', Destination: '/opt/legacy', RW: true },
      { Type: 'tmpfs', Source: '', Destination: '/run', RW: true },
    ])
    assert.deepEqual(filtered, [
      { src: '/state/resolv.conf', dst: '/etc/resolv.conf', readonly: true },
      { src: '/legacy/untyped', dst: '/opt/legacy', readonly: false },
    ])
    assert.deepEqual(visibleBoxMounts(null), [])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

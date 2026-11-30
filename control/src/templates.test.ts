// Run with: node --test src/templates.test.ts
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkPolicy, effectivePolicy, type Policy, type RuntimeRules } from './policy.ts'
import { boxAllow, normalizeGrants, validate } from './spec.ts'
import {
  BUILDER_CLEANUP_SCRIPT,
  BUILDER_INIT_CMD,
  BUILDER_INIT_GH_CMD,
  BUILDER_WIPE_TMP_SCRIPT,
  PKG_BUILD_GH_GROUP_NAME,
  PKG_BUILD_GROUP_NAME,
  TEMPLATE_IMAGE,
  TEMPLATE_RUNTIME_PATH,
  buildCommitConfig,
  createBuilderConfig,
  ensurePackageRegistryRules,
  ensurePkgBuildRules,
  mergeTemplateImages,
  parseBuilderSpec,
  parseCommitTemplateBody,
  parseTemplateAllowBody,
  validateDeleteTemplateRef,
} from './templates.ts'
import { SpecError } from './util.ts'

const makePolicy = (dir: string): Policy => ({
  listen: { host: '127.0.0.1', port: 3200 },
  tokenFile: join(dir, 'token'),
  stateDir: join(dir, 'state'),
  runtime: 'runsc',
  user: '1000:1000',
  bindHost: '127.0.0.1',
  images: ['sa-repo:0', 'custom-base:0'],
  rwRoots: [dir],
  roRoots: [],
  hostPorts: [3100, 3199],
  limits: {
    memoryMB: 4096,
    pids: 1024,
    cpus: 4,
    defaultMemoryMB: 2048,
    defaultPids: 512,
    defaultCpus: 2,
  },
  network: {
    name: 'sa-net',
    subnet: '172.30.0.0/24',
    gateway: '172.30.0.1',
    bridge: 'br-sa',
  },
  gateway: {
    host: '172.30.0.1',
    port: 3427,
  },
})

test('Docker template commits keep the init and Docker label for built-in and derived images', () => {
  for (const [image, config] of [
    ['sa-repo-docker:0', {}],
    ['sa-tpl-custom:0', { Labels: { 'provisioner.docker': '1' } }],
  ] as const) {
    const result = buildCommitConfig(image, config) as {
      User: string; Cmd: string[]; Entrypoint: string[]; Labels: Record<string, string>
    }
    assert.equal(result.User, 'ubuntu')
    assert.deepEqual(result.Entrypoint, ['/usr/local/bin/truebot-docker-init'])
    assert.deepEqual(result.Cmd, ['/usr/bin/sleep', 'infinity'])
    assert.equal(result.Labels['provisioner.docker'], '1')
  }
})

test('package registry defaults preserve administrator rules and are idempotent', () => {
  const policy = { ...makePolicy('/unused'), domains: { npm: { hosts: ['npm.example'] } } }
  const initial: RuntimeRules = { destinations: { 'pkg-go': { ip: '192.0.2.1', port: 443 } } }
  const first = ensurePackageRegistryRules(policy, initial)
  const effective = effectivePolicy(policy, first.nextRules)
  checkPolicy(effective)
  assert.equal(first.changed, true)
  assert.deepEqual(effective.domains?.npm, policy.domains.npm)
  assert.deepEqual(effective.groups?.['pkg-python']?.rules, ['pypi', 'uv'])
  assert.deepEqual(effective.groups?.['pkg-npm']?.rules, ['npm'])
  assert.deepEqual(effective.groups?.['pkg-rust']?.rules, ['rust'])
  assert.deepEqual(effective.groups?.['pkg-apt']?.rules, ['apt'])
  assert.deepEqual(effective.groups?.['pkg-docker']?.rules, ['docker-registry'])
  assert.deepEqual(effective.domains?.['docker-registry']?.ports, [443])
  assert.ok(effective.domains?.['docker-registry']?.hosts.includes('production.cloudflare.docker.com'))
  assert.ok(effective.domains?.['docker-registry']?.hosts.includes('production.cloudfront.docker.com'))
  assert.deepEqual(boxAllow(effective, { name: 'plain', grants: [], local: { domains: [], destinations: [] }, deny: [] }), [])
  assert.equal(effective.groups?.['pkg-go'], undefined)
  assert.equal(effective.domains?.github, undefined)
  assert.deepEqual(ensurePackageRegistryRules(policy, first.nextRules), { changed: false, nextRules: first.nextRules })
})

const legacyDockerRegistry = {
  hosts: [
    'registry-1.docker.io', 'auth.docker.io', 'production.cloudflare.docker.com',
    'index.docker.io', 'ghcr.io', 'pkg-containers.githubusercontent.com',
  ],
  ports: [443],
}

test('package registry defaults migrate the exact legacy Docker rule once', () => {
  const policy = makePolicy('/unused')
  const defaults = ensurePackageRegistryRules(policy, {}).nextRules
  const initial = { ...defaults, domains: { ...defaults.domains, 'docker-registry': legacyDockerRegistry } }

  const migrated = ensurePackageRegistryRules(policy, initial)
  assert.deepEqual(migrated, { changed: true, nextRules: defaults })
  assert.deepEqual(ensurePackageRegistryRules(policy, migrated.nextRules), { changed: false, nextRules: migrated.nextRules })
})

test('package registry defaults preserve customized Docker runtime rules', () => {
  const policy = makePolicy('/unused')
  const defaults = ensurePackageRegistryRules(policy, {}).nextRules
  for (const custom of [
    { ...legacyDockerRegistry, hosts: [...legacyDockerRegistry.hosts.slice(0, -1), 'registry.example.com'] },
    { ...legacyDockerRegistry, ports: [443, 80] },
    { ...legacyDockerRegistry, inject: { header: 'authorization', secret: 'docker-token' } },
    { ...legacyDockerRegistry, udp: true },
  ]) {
    const initial = { ...defaults, domains: { ...defaults.domains, 'docker-registry': custom } }
    const result = ensurePackageRegistryRules(policy, initial)
    assert.equal(result.changed, false)
    assert.equal(result.nextRules, initial)
  }
})

test('web-docs is opt-in and cannot be edited to grant an injected domain', () => {
  const base = makePolicy(tmpdir())
  const { nextRules } = ensurePackageRegistryRules(base, {})
  const policy = effectivePolicy(base, nextRules)
  checkPolicy(policy)
  const spec = { name: 'docs-worker', image: 'sa-repo:0', network: 'allowlist' }
  const defaultBox = validate(spec, policy)
  const grantedBox = validate({ ...spec, allow: ['web-docs'] }, policy)
  assert.deepEqual(boxAllow(policy, { name: defaultBox.name, grants: normalizeGrants(defaultBox.allow, policy) }), [])
  assert.deepEqual(boxAllow(policy, { name: grantedBox.name, grants: normalizeGrants(grantedBox.allow, policy) }), ['public-web'])
  const github = { hosts: ['github.com'], inject: { header: 'authorization', secret: 'github' } }
  assert.throws(() => checkPolicy({
    ...policy,
    domains: { ...policy.domains, 'github-push': github },
    groups: { ...policy.groups, 'web-docs': { rules: ['public-web', 'github-push'] } },
  }), /web-docs must only grant public web/)
  const collision = ensurePackageRegistryRules({ ...base, domains: { 'public-web': github } }, {})
  assert.equal(collision.nextRules.groups?.['web-docs'], undefined)
})

test('template network defaults validate known names, preserve omissions and accept clearing', () => {
  const base = makePolicy('/unused')
  const policy = effectivePolicy(base, ensurePackageRegistryRules(base, {}).nextRules)
  const commit = { box: 'tpl-build-rust1', name: 'rust' }
  assert.equal(parseCommitTemplateBody(commit, policy).allow, undefined)
  assert.deepEqual(parseCommitTemplateBody({ ...commit, allow: ['pkg-rust', 'pkg-rust'] }, policy).allow, ['pkg-rust'])
  assert.deepEqual(parseTemplateAllowBody({ allow: [] }, policy), [])
  for (const body of [{}, { allow: [], extra: true }, { allow: ['missing'] }, { allow: [1] }, { allow: [' '] }, { allow: Array(17).fill('pkg-rust') }]) {
    assert.throws(() => parseTemplateAllowBody(body, policy), SpecError)
  }
  assert.throws(() => parseCommitTemplateBody({ ...commit, allow: ['missing'] }, policy), SpecError)
})

test('ensurePkgBuildRules provisions missing package rules without overwriting existing rules and passes checkPolicy', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-tpl-'))
  try {
    const policy = makePolicy(dir)
    const initial: RuntimeRules = {
      domains: {
        github: { hosts: ['github.com', '*.githubusercontent.com'], ports: [443] },
      },
    }
    const first = ensurePkgBuildRules(policy, initial)
    assert.equal(first.changed, true)
    // Existing github rule is preserved untouched
    assert.deepEqual(first.nextRules.domains?.github, { hosts: ['github.com', '*.githubusercontent.com'], ports: [443] })
    // Missing rules were populated (including gh-git, gh-api, gh-content)
    for (const r of ['apt', 'npm', 'pypi', 'rust', 'pkg-extra', 'gh-git', 'gh-api', 'gh-content']) {
      assert.ok(first.nextRules.domains?.[r], `expected domain rule ${r}`)
    }
    assert.deepEqual(first.nextRules.domains?.['gh-git']?.inject, {
      header: 'authorization',
      prefix: 'Basic ',
      secret: 'github-basic',
    })
    assert.deepEqual(first.nextRules.domains?.['gh-api']?.inject, {
      header: 'authorization',
      prefix: 'Bearer ',
      secret: 'github-token',
    })
    assert.deepEqual(first.nextRules.groups?.[PKG_BUILD_GROUP_NAME]?.rules, [
      'apt', 'npm', 'pypi', 'github', 'rust', 'pkg-extra',
    ])
    // pkg-build-gh MUST omit uninjected 'github' so gh-git Basic injection is never shadowed
    assert.deepEqual(first.nextRules.groups?.[PKG_BUILD_GH_GROUP_NAME]?.rules, [
      'apt', 'npm', 'pypi', 'rust', 'pkg-extra', 'gh-git', 'gh-api', 'gh-content',
    ])
    assert.equal(first.nextRules.groups?.[PKG_BUILD_GH_GROUP_NAME]?.rules.includes('github'), false)
    // Resulting policy passes strict checkPolicy
    checkPolicy(effectivePolicy(policy, first.nextRules))

    // Second run is a no-op
    const second = ensurePkgBuildRules(policy, first.nextRules)
    assert.equal(second.changed, false)

    // Upgrading an older rules.json that had pkg-build but lacked pkg-build-gh adds pkg-build-gh cleanly
    const legacyRules: RuntimeRules = {
      ...first.nextRules,
      groups: { [PKG_BUILD_GROUP_NAME]: first.nextRules.groups![PKG_BUILD_GROUP_NAME] },
    }
    const upgraded = ensurePkgBuildRules(policy, legacyRules)
    assert.equal(upgraded.changed, true)
    assert.ok(upgraded.nextRules.groups?.[PKG_BUILD_GH_GROUP_NAME])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('parseBuilderSpec and createBuilderConfig enforce zero host mounts, gVisor, root caps, and no no-new-privileges', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-tpl-cfg-'))
  try {
    const policy = makePolicy(dir)
    policy.images = mergeTemplateImages(policy.images, ['sa-tpl-rust:v1'])

    const spec = parseBuilderSpec({ name: 'tpl-build-rust1' }, policy)
    assert.equal(spec.baseImage, 'sa-repo:0')
    assert.equal(spec.memoryMB, 2048)
    assert.equal(spec.cpus, 2)
    assert.equal(spec.githubAuth, false)

    const ghSpec = parseBuilderSpec({ name: 'tpl-build-gh1', githubAuth: true }, policy)
    assert.equal(ghSpec.githubAuth, true)
    assert.throws(() => parseBuilderSpec({ name: 'tpl-build-ghbad', githubAuth: 'yes' }, policy), SpecError)

    const chained = parseBuilderSpec({ name: 'tpl-build-foundry', baseImage: 'sa-tpl-rust:v1', memoryMB: 3072, cpus: 3 }, policy)
    assert.equal(chained.baseImage, 'sa-tpl-rust:v1')

    // A policy-approved image must still be a supported builder base.
    assert.throws(() => parseBuilderSpec({ name: 'vm1' }, policy), SpecError)
    assert.throws(() => parseBuilderSpec({ name: 'tpl-build-a' }, policy), SpecError)
    assert.throws(() => parseBuilderSpec({ name: 'tpl-build-ok', baseImage: 'custom-base:0' }, policy), SpecError)
    assert.throws(() => parseBuilderSpec({ name: 'tpl-build-ok', baseImage: 'sa-tpl-missing:v1' }, policy), SpecError)

    const cfg = createBuilderConfig(spec, policy, '172.30.0.55', '/state/resolv.conf', {
      bundle: '/state/inject-ca/bundle.pem',
      cert: '/state/inject-ca/ca.pub.crt',
    }) as {
      Image: string
      User: string
      Entrypoint: string[]
      Cmd: string[]
      Env: string[]
      Labels: Record<string, string>
      HostConfig: {
        Runtime: string
        Init: boolean
        CapDrop: string[]
        CapAdd: string[]
        SecurityOpt?: string[]
        RestartPolicy: { Name: string }
        Binds: string[]
        Mounts?: unknown
      }
    }

    assert.equal(cfg.Image, 'sa-repo:0')
    assert.equal(cfg.User, '0:0')
    assert.deepEqual(cfg.Entrypoint, ['/bin/sh', '-c'])
    assert.deepEqual(cfg.Cmd, [BUILDER_INIT_CMD])
    assert.equal(cfg.HostConfig.Runtime, 'runsc')
    assert.equal(cfg.HostConfig.Init, true)
    assert.deepEqual(cfg.HostConfig.CapDrop, ['ALL'])
    assert.deepEqual(cfg.HostConfig.CapAdd, ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'SETGID', 'SETUID', 'KILL'])
    assert.equal(cfg.HostConfig.SecurityOpt, undefined)
    assert.deepEqual(cfg.HostConfig.RestartPolicy, { Name: 'no' })
    // Strictly zero host user mounts: only resolv.conf and inject-ca read-only files
    assert.deepEqual(cfg.HostConfig.Binds, [
      '/state/resolv.conf:/etc/resolv.conf:ro',
      '/state/inject-ca/bundle.pem:/etc/ssl/certs/ca-certificates.crt:ro',
      '/state/inject-ca/ca.pub.crt:/usr/local/share/ca-certificates/sa-gateway.crt:ro',
    ])
    assert.equal(cfg.HostConfig.Mounts, undefined)
    assert.equal(cfg.Labels['provisioner.builder'], '1')
    assert.equal(cfg.Labels['provisioner.autostart'], 'false')
    assert.equal(cfg.Labels['provisioner.allow'], 'pkg-build')
    assert.ok(cfg.Env.includes(`PATH=${TEMPLATE_RUNTIME_PATH}`))
    assert.ok(cfg.Env.includes('SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt'))
    assert.equal(cfg.Env.some(e => e.startsWith('GH_TOKEN=')), false)

    // githubAuth: true switches allow to pkg-build-gh, injects placeholder env vars, and configures /etc/gitconfig helper
    const ghCfg = createBuilderConfig(ghSpec, policy, '172.30.0.56', '/state/resolv.conf', {
      bundle: '/state/inject-ca/bundle.pem',
      cert: '/state/inject-ca/ca.pub.crt',
    }) as typeof cfg
    assert.equal(ghCfg.Labels['provisioner.allow'], 'pkg-build-gh')
    assert.deepEqual(ghCfg.Cmd, [BUILDER_INIT_GH_CMD])
    assert.ok(ghCfg.Cmd[0].includes('git config --system credential.https://github.com.helper'))
    assert.ok(ghCfg.Env.includes('GH_TOKEN=gateway-managed'))
    assert.ok(ghCfg.Env.includes('GITHUB_TOKEN=gateway-managed'))
    assert.ok(ghCfg.Env.includes('GH_PROMPT_DISABLED=1'))
    assert.ok(ghCfg.Env.includes('GIT_TERMINAL_PROMPT=0'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('parseCommitTemplateBody, buildCommitConfig, validateDeleteTemplateRef and mergeTemplateImages', () => {
  const parsed = parseCommitTemplateBody({ box: 'tpl-build-rust1', name: 'rust-foundry', description: 'Rust + Foundry' })
  assert.equal(parsed.tag, 'v1')
  assert.equal(parsed.repo, 'sa-tpl-rust-foundry')
  assert.equal(parsed.image, 'sa-tpl-rust-foundry:v1')
  assert.equal(parsed.cleanup, true)
  assert.equal(parsed.destroyBox, true)
  assert.equal('dockerfile' in parsed, false)
  assert.ok(TEMPLATE_IMAGE.test(parsed.image))

  // dockerfile: preserved when valid non-empty string, omitted cleanly when empty/whitespace, SpecError on non-string or > 65536
  const sampleDockerfile = 'FROM sa-repo:0\nUSER root\nRUN apt-get update && apt-get install -y jq\nUSER ubuntu\n'
  const withDf = parseCommitTemplateBody({
    box: 'tpl-build-rust1',
    name: 'rust-foundry',
    dockerfile: sampleDockerfile,
  })
  assert.equal(withDf.dockerfile, sampleDockerfile)

  const maxDf = 'x'.repeat(65536)
  assert.equal(parseCommitTemplateBody({ box: 'tpl-build-rust1', name: 'rust-foundry', dockerfile: maxDf }).dockerfile, maxDf)

  for (const emptyDf of ['', '   \n\t  ']) {
    const omitted = parseCommitTemplateBody({ box: 'tpl-build-rust1', name: 'rust-foundry', dockerfile: emptyDf })
    assert.equal(omitted.dockerfile, undefined)
    assert.equal('dockerfile' in omitted, false)
  }

  for (const badDf of [123, null, ['FROM sa-repo:0'], { text: 'FROM' }, 'x'.repeat(65537)]) {
    assert.throws(
      () => parseCommitTemplateBody({ box: 'tpl-build-rust1', name: 'rust-foundry', dockerfile: badDf }),
      SpecError,
    )
  }

  assert.throws(() => parseCommitTemplateBody({ box: 'tpl-build-rust1', name: 'BAD_UPPER' }), SpecError)
  assert.throws(() => parseCommitTemplateBody({ box: 'tpl-build-rust1', name: 'ok', description: 'x'.repeat(401) }), SpecError)

  const commitCfg = buildCommitConfig('sa-repo:0', {
    User: 'ubuntu',
    WorkingDir: '/home/ubuntu',
    Entrypoint: ['/usr/bin/node', '/usr/lib/node_modules/@deepseek-ai/dsh/lib/bin.js'],
    Cmd: null,
  }) as {
    User: string
    WorkingDir: string
    Entrypoint: string[]
    Cmd: string[]
    Env: string[]
    Labels: Record<string, string>
  }
  assert.equal(commitCfg.User, 'ubuntu')
  assert.equal(commitCfg.WorkingDir, '/home/ubuntu')
  assert.deepEqual(commitCfg.Entrypoint, [])
  assert.deepEqual(commitCfg.Cmd, ['/usr/bin/sleep', 'infinity'])
  assert.ok(commitCfg.Env.includes(`PATH=${TEMPLATE_RUNTIME_PATH}`))
  assert.ok(commitCfg.Env.includes('HOME=/home/ubuntu'))
  assert.equal(commitCfg.Labels['truebot.template'], '1')
  assert.equal(commitCfg.Labels['truebot.base_image'], 'sa-repo:0')
  assert.equal(commitCfg.Labels['provisioner'], '')
  assert.equal(commitCfg.Labels['provisioner.builder'], '')

  assert.equal(validateDeleteTemplateRef('sa-tpl-rust-foundry:v1'), 'sa-tpl-rust-foundry:v1')
  assert.throws(() => validateDeleteTemplateRef('sa-repo:0'), SpecError)
  assert.throws(() => validateDeleteTemplateRef('ubuntu:24.04'), SpecError)

  // Both BUILDER_WIPE_TMP_SCRIPT (unconditional) and BUILDER_CLEANUP_SCRIPT wipe /tmp/*, hidden dotfiles, and /etc/gitconfig
  for (const script of [BUILDER_WIPE_TMP_SCRIPT, BUILDER_CLEANUP_SCRIPT]) {
    assert.ok(script.includes('/tmp/*'), script)
    assert.ok(script.includes('/tmp/.[!.]*'), script)
    assert.ok(script.includes('/tmp/..?*'), script)
    assert.ok(script.includes('/etc/gitconfig'), script)
  }
  assert.ok(commitCfg.Env.includes('GH_TOKEN='))
  assert.ok(commitCfg.Env.includes('GITHUB_TOKEN='))

  // Worker VM validate() accepts merged template images
  const dir = mkdtempSync(join(tmpdir(), 'sa-tpl-vm-'))
  try {
    const policy = makePolicy(dir)
    policy.images = mergeTemplateImages(policy.images, ['sa-tpl-rust-foundry:v1'])
    const workerSpec = validate({ name: 'worker-1', image: 'sa-tpl-rust-foundry:v1' }, policy)
    assert.equal(workerSpec.image, 'sa-tpl-rust-foundry:v1')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

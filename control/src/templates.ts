// Environment image templates and ephemeral gVisor builder containers.
//
// A builder container starts from a trusted base (`sa-repo:0` or an existing `sa-tpl-*` template) with zero host user
// mounts, runs under gVisor with package-manager network access (`pkg-build`), installs toolchains under `/opt` and
// `/usr/local`, and is committed back into a clean runtime image whose `User`, `WorkingDir`, `Entrypoint`, `Cmd`, `Env`
// and `Labels` are restored for unprivileged Worker VMs.
import { isDeepStrictEqual } from 'node:util'
import type { ImageInspect } from './docker.ts'
import { DEFAULT_PORTS, effectivePolicy, knownNames, publicWebError, type Domain, type Policy, type RuntimeRules } from './policy.ts'
import { DOCKER_IMAGE, DOCKER_INIT, isDockerImage, NAME, TRUST_BUNDLE, TRUST_CERT, type CreateTrust } from './spec.ts'
import { SpecError, int } from './util.ts'

export const TEMPLATE_IMAGE = /^sa-tpl-[a-z0-9][a-z0-9-]{0,30}:[a-z0-9][a-z0-9._-]{0,20}$/
export const TEMPLATE_NAME = /^[a-z0-9][a-z0-9-]{0,30}$/
export const TEMPLATE_TAG = /^[a-z0-9][a-z0-9._-]{0,20}$/
export const BUILDER_NAME = /^tpl-build-[a-z0-9][a-z0-9-]{1,20}$/

export const TEMPLATE_RUNTIME_PATH =
  '/opt/tpl/bin:/opt/cargo/bin:/opt/foundry/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'

export const BUILDER_GIT_CREDENTIAL_CMD =
  "git config --system credential.https://github.com.helper '!f() { echo username=x-access-token; echo password=gateway-managed; }; f' && chmod 644 /etc/gitconfig"

const BUILDER_INIT_SETUP =
  'mkdir -p /opt/tpl/bin /opt/cargo /opt/rustup /opt/uv-python /opt/foundry /etc/profile.d && ' +
  'printf "%s\\n" "export CARGO_HOME=/opt/cargo RUSTUP_HOME=/opt/rustup UV_PYTHON_INSTALL_DIR=/opt/uv-python FOUNDRY_DIR=/opt/foundry" ' +
  '"export PATH=/opt/tpl/bin:/opt/cargo/bin:/opt/foundry/bin:\\$PATH" > /etc/profile.d/truebot-tpl.sh && ' +
  'chmod 644 /etc/profile.d/truebot-tpl.sh && chmod -R 755 /opt/tpl'

export const BUILDER_INIT_CMD = `${BUILDER_INIT_SETUP} && exec sleep infinity`
export const BUILDER_INIT_GH_CMD = `${BUILDER_INIT_SETUP} && ${BUILDER_GIT_CREDENTIAL_CMD} && exec sleep infinity`

/** Runs unconditionally before template commit (even when `cleanup=false`) so `/tmp/repo` snapshots and `/etc/gitconfig` never persist. */
export const BUILDER_WIPE_TMP_SCRIPT =
  'chmod -R u+rwX /tmp/* /tmp/.[!.]* /tmp/..?* 2>/dev/null || true; rm -rf /tmp/* /tmp/.[!.]* /tmp/..?*; rm -f /etc/gitconfig 2>/dev/null || true'

export const BUILDER_CLEANUP_SCRIPT =
  'apt-get clean >/dev/null 2>&1 || true; rm -rf /var/lib/apt/lists/* /tmp/* /tmp/.[!.]* /tmp/..?* /var/tmp/* /var/tmp/.[!.]* /var/tmp/..?* /root/.cache /home/ubuntu/.cache /etc/gitconfig 2>/dev/null || true; chmod 644 /etc/profile.d/truebot-tpl.sh 2>/dev/null || true; chmod -R a+rX /opt/tpl /opt/cargo /opt/rustup /opt/uv-python /opt/foundry /usr/local 2>/dev/null || true'

export interface TemplateEntry {
  image: string
  name: string
  tag: string
  baseImage: string
  description: string
  dockerfile?: string
  sizeBytes?: number
  createdAt: string
  builtin?: boolean
  docker?: boolean
  allow?: string[]
}

export interface BuilderSpec {
  name: string
  baseImage: string
  memoryMB: number
  cpus: number
  githubAuth?: boolean
}

export interface CommitTemplateInput {
  box: string
  name: string
  tag: string
  repo: string
  image: string
  description: string
  dockerfile?: string
  allow?: string[]
  cleanup: boolean
  destroyBox: boolean
}

export const PKG_BUILD_GROUP_NAME = 'pkg-build'
export const PKG_BUILD_GROUP_DESCRIPTION = '模版构建容器临时包管理源出站组'
export const PKG_BUILD_GH_GROUP_NAME = 'pkg-build-gh'
export const PKG_BUILD_GH_GROUP_DESCRIPTION = '模版构建容器临时包管理源出站组（含网关 GitHub 鉴权注入）'

export const PKG_BUILD_DOMAINS: Record<string, Domain> = {
  apt: {
    hosts: ['archive.ubuntu.com', 'security.ubuntu.com', 'ports.ubuntu.com', '*.archive.ubuntu.com'],
    ports: [...DEFAULT_PORTS],
  },
  npm: {
    hosts: ['registry.npmjs.org'],
    ports: [...DEFAULT_PORTS],
  },
  pypi: {
    hosts: ['pypi.org', 'files.pythonhosted.org'],
    ports: [...DEFAULT_PORTS],
  },
  github: {
    hosts: ['github.com', '*.githubusercontent.com', 'codeload.github.com'],
    ports: [...DEFAULT_PORTS],
  },
  rust: {
    hosts: ['static.rust-lang.org', 'sh.rustup.rs', 'crates.io', '*.crates.io'],
    ports: [...DEFAULT_PORTS],
  },
  'pkg-extra': {
    hosts: [
      'astral.sh',
      '*.astral.sh',
      'proxy.golang.org',
      'sum.golang.org',
      'storage.googleapis.com',
      'dl.google.com',
      'deb.nodesource.com',
    ],
    ports: [...DEFAULT_PORTS],
  },
}

/**
 * Gateway-injected GitHub domain rules used by `pkg-build-gh`. Note `pkg-build-gh` intentionally omits the uninjected
 * `github` rule so `github.com` is never shadowed and always receives `gh-git` Basic credential injection.
 */
export const PKG_BUILD_GH_DOMAINS: Record<string, Domain> = {
  'gh-git': {
    hosts: ['github.com'],
    ports: [443],
    inject: { header: 'authorization', prefix: 'Basic ', secret: 'github-basic' },
  },
  'gh-api': {
    hosts: ['api.github.com', 'uploads.github.com'],
    ports: [443],
    inject: { header: 'authorization', prefix: 'Bearer ', secret: 'github-token' },
  },
  'gh-content': {
    hosts: ['codeload.github.com', '*.githubusercontent.com'],
    ports: [443],
  },
}

export const PKG_BUILD_GH_RULES = ['apt', 'npm', 'pypi', 'rust', 'pkg-extra', 'gh-git', 'gh-api', 'gh-content'] as const

const KNOWN_BUILDER_FIELDS = new Set(['name', 'baseImage', 'memoryMB', 'cpus', 'githubAuth'])
const KNOWN_COMMIT_FIELDS = new Set(['box', 'name', 'tag', 'description', 'dockerfile', 'cleanup', 'destroyBox', 'allow'])

const LEGACY_DOCKER_REGISTRY: Domain = {
  hosts: [
    'registry-1.docker.io', 'auth.docker.io', 'production.cloudflare.docker.com',
    'index.docker.io', 'ghcr.io', 'pkg-containers.githubusercontent.com',
  ],
  ports: [443],
}

const PACKAGE_REGISTRY_DOMAINS: Record<string, Domain> = {
  npm: { hosts: ['registry.npmjs.org'], ports: [443] },
  pypi: { hosts: ['pypi.org', 'files.pythonhosted.org'], ports: [443] },
  uv: { hosts: ['astral.sh', '*.astral.sh'], ports: [443] },
  rust: { hosts: ['static.rust-lang.org', 'sh.rustup.rs', 'crates.io', '*.crates.io'], ports: [443, 80] },
  go: { hosts: ['proxy.golang.org', 'sum.golang.org'], ports: [443] },
  apt: { hosts: ['archive.ubuntu.com', 'security.ubuntu.com', 'ports.ubuntu.com', '*.archive.ubuntu.com'], ports: [443, 80] },
  'docker-registry': {
    ...LEGACY_DOCKER_REGISTRY,
    hosts: [...LEGACY_DOCKER_REGISTRY.hosts, 'production.cloudfront.docker.com'],
  },
  'public-web': { hosts: ['*'], ports: [80, 443] },
}

const PACKAGE_REGISTRY_GROUPS = {
  'pkg-npm': { rules: ['npm'], description: 'Node.js / npm / pnpm / yarn 包管理源' },
  'pkg-python': { rules: ['pypi', 'uv'], description: 'Python / pip / uv 包管理源' },
  'pkg-rust': { rules: ['rust'], description: 'Rust / Cargo / crates.io 包管理源' },
  'pkg-go': { rules: ['go'], description: 'Go Module 官方代理与校验源' },
  'pkg-apt': { rules: ['apt'], description: 'Ubuntu APT 系统软件源' },
  'pkg-docker': { rules: ['docker-registry'], description: 'Docker Hub / GHCR 容器镜像拉取源' },
  'web-docs': { rules: ['public-web'], description: '允许访问公网 HTTP/HTTPS 文档站点（严格禁止内网与本机回环地址）' },
}

export function ensurePackageRegistryRules(basePolicy: Policy, runtimeRules: RuntimeRules): { changed: boolean; nextRules: RuntimeRules } {
  const effective = effectivePolicy(basePolicy, runtimeRules)
  const names = knownNames(effective)
  const domains = { ...runtimeRules.domains }
  const groups = { ...runtimeRules.groups }
  let changed = false
  if (isDeepStrictEqual(domains['docker-registry'], LEGACY_DOCKER_REGISTRY)) {
    domains['docker-registry'] = PACKAGE_REGISTRY_DOMAINS['docker-registry']
    changed = true
  }
  for (const [name, domain] of Object.entries(PACKAGE_REGISTRY_DOMAINS)) {
    if (names.has(name)) continue
    domains[name] = domain
    changed = true
  }
  for (const [name, group] of Object.entries(PACKAGE_REGISTRY_GROUPS)) {
    if (names.has(name)) continue
    if (name === 'web-docs') {
      const publicWeb = domains['public-web'] ?? effective.domains?.['public-web']
      if (publicWeb?.hosts?.[0] !== '*' || publicWebError(publicWeb)) continue
    }
    // A group cannot contain another group. An administrator may already own a member name.
    const rules = group.rules.filter(rule => !effective.groups?.[rule])
    if (!rules.length) continue
    groups[name] = { ...group, rules }
    changed = true
  }
  return { changed, nextRules: changed ? { ...runtimeRules, domains, groups } : runtimeRules }
}

/**
 * Idempotently ensures both `pkg-build` and `pkg-build-gh` rule groups and their underlying domain rules exist without
 * overwriting any rule the operator already configured.
 */
export function ensurePkgBuildRules(basePolicy: Policy, runtimeRules: RuntimeRules): { changed: boolean; nextRules: RuntimeRules } {
  const effective = effectivePolicy(basePolicy, runtimeRules)
  if (effective.groups?.[PKG_BUILD_GROUP_NAME] && effective.groups?.[PKG_BUILD_GH_GROUP_NAME]) {
    return { changed: false, nextRules: runtimeRules }
  }
  const domains: Record<string, Domain> = { ...runtimeRules.domains }
  const groups = { ...runtimeRules.groups }
  let changed = false

  const allDefaultDomains: Record<string, Domain> = { ...PKG_BUILD_DOMAINS, ...PKG_BUILD_GH_DOMAINS }
  for (const [ruleName, def] of Object.entries(allDefaultDomains)) {
    const existsSingle = Boolean(effective.routes?.[ruleName] || effective.destinations?.[ruleName] || effective.domains?.[ruleName])
    if (!existsSingle && !effective.groups?.[ruleName]) {
      domains[ruleName] = {
        hosts: [...def.hosts],
        ports: [...(def.ports ?? DEFAULT_PORTS)],
        ...(def.inject ? { inject: { ...def.inject } } : {}),
      }
      changed = true
    }
  }

  const hasSingleRule = (ruleName: string): boolean =>
    Boolean(effective.routes?.[ruleName] || effective.destinations?.[ruleName] || effective.domains?.[ruleName] || domains[ruleName])

  if (!effective.groups?.[PKG_BUILD_GROUP_NAME]) {
    groups[PKG_BUILD_GROUP_NAME] = {
      rules: Object.keys(PKG_BUILD_DOMAINS).filter(hasSingleRule),
      description: PKG_BUILD_GROUP_DESCRIPTION,
    }
    changed = true
  }

  if (!effective.groups?.[PKG_BUILD_GH_GROUP_NAME]) {
    groups[PKG_BUILD_GH_GROUP_NAME] = {
      rules: PKG_BUILD_GH_RULES.filter(hasSingleRule),
      description: PKG_BUILD_GH_GROUP_DESCRIPTION,
    }
    changed = true
  }

  return {
    changed,
    nextRules: {
      ...runtimeRules,
      domains,
      groups,
    },
  }
}

export function parseBuilderSpec(body: unknown, policy: Policy): BuilderSpec {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('builder spec must be an object')
  const input = body as Record<string, unknown>
  for (const key of Object.keys(input)) {
    if (!KNOWN_BUILDER_FIELDS.has(key)) throw new SpecError(`unknown field "${key}"`)
  }
  if (typeof input.name !== 'string' || !BUILDER_NAME.test(input.name)) {
    throw new SpecError('name must match /^tpl-build-[a-z0-9][a-z0-9-]{1,20}$/')
  }
  const baseImage = input.baseImage === undefined ? 'sa-repo:0' : input.baseImage
  if (
    typeof baseImage !== 'string' ||
    !policy.images.includes(baseImage) ||
    (baseImage !== 'sa-repo:0' && baseImage !== DOCKER_IMAGE && !TEMPLATE_IMAGE.test(baseImage))
  ) {
    throw new SpecError(`baseImage is not allowed: ${String(baseImage)}`)
  }
  if (input.githubAuth !== undefined && typeof input.githubAuth !== 'boolean') {
    throw new SpecError('githubAuth must be a boolean')
  }
  const { limits } = policy
  const memoryMB = int(input.memoryMB ?? limits.defaultMemoryMB, 'memoryMB', 64, limits.memoryMB)
  const cpus = (input.cpus ?? limits.defaultCpus) as number
  if (typeof cpus !== 'number' || !(cpus > 0 && cpus <= limits.cpus)) {
    throw new SpecError(`cpus must be in (0, ${limits.cpus}]`)
  }
  return {
    name: input.name,
    baseImage,
    memoryMB,
    cpus,
    githubAuth: input.githubAuth === true,
  }
}

/**
 * Docker `/containers/create` payload for an ephemeral gVisor template builder:
 * zero host user mounts, root inside the gVisor sandbox with minimal package-install capabilities, no `no-new-privileges`.
 */
export function createBuilderConfig(
  spec: BuilderSpec,
  policy: Policy,
  ip: string,
  resolv: string,
  trust: CreateTrust | null,
): unknown {
  const binds = [`${resolv}:/etc/resolv.conf:ro`]
  if (trust) binds.push(`${trust.bundle}:${TRUST_BUNDLE}:ro`, `${trust.cert}:${TRUST_CERT}:ro`)
  const githubAuth = spec.githubAuth === true
  const allowGroup = githubAuth ? PKG_BUILD_GH_GROUP_NAME : PKG_BUILD_GROUP_NAME

  const env = [
    `PATH=${TEMPLATE_RUNTIME_PATH}`,
    'DEBIAN_FRONTEND=noninteractive',
    'HOME=/root',
    'CARGO_HOME=/opt/cargo',
    'RUSTUP_HOME=/opt/rustup',
    'UV_INSTALL_DIR=/opt/tpl/bin',
    'UV_PYTHON_INSTALL_DIR=/opt/uv-python',
    'FOUNDRY_DIR=/opt/foundry',
    'NPM_CONFIG_PREFIX=/usr/local',
  ]
  if (githubAuth) {
    env.push(
      'GH_TOKEN=gateway-managed',
      'GITHUB_TOKEN=gateway-managed',
      'GH_PROMPT_DISABLED=1',
      'GIT_TERMINAL_PROMPT=0',
    )
  }
  if (trust) {
    env.push(
      `SSL_CERT_FILE=${TRUST_BUNDLE}`,
      `REQUESTS_CA_BUNDLE=${TRUST_BUNDLE}`,
      `NODE_EXTRA_CA_CERTS=${TRUST_CERT}`,
      `GIT_SSL_CAINFO=${TRUST_BUNDLE}`,
    )
  }

  const labels: Record<string, string> = {
    provisioner: '1',
    'provisioner.name': spec.name,
    'provisioner.builder': '1',
    'provisioner.base_image': spec.baseImage,
    'provisioner.autostart': 'false',
    'provisioner.allow': allowGroup,
    'provisioner.ip': ip,
  }

  return {
    Image: spec.baseImage,
    User: '0:0',
    Entrypoint: ['/bin/sh', '-c'],
    Cmd: [githubAuth ? BUILDER_INIT_GH_CMD : BUILDER_INIT_CMD],
    Env: env,
    Labels: labels,
    HostConfig: {
      Runtime: policy.runtime,
      Init: true,
      CapDrop: ['ALL'],
      CapAdd: ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'SETGID', 'SETUID', 'KILL'],
      Memory: spec.memoryMB * 1048576,
      MemorySwap: spec.memoryMB * 1048576,
      PidsLimit: policy.limits.pids,
      NanoCpus: Math.round(spec.cpus * 1e9),
      RestartPolicy: { Name: 'no' },
      NetworkMode: policy.network.name,
      Binds: binds,
    },
    NetworkingConfig: {
      EndpointsConfig: {
        [policy.network.name]: {
          IPAMConfig: { IPv4Address: ip },
        },
      },
    },
  }
}

function parseTemplateAllow(allow: unknown, policy?: Policy): string[] {
  if (!Array.isArray(allow) || allow.length > 16) throw new SpecError('allow must be an array of at most 16 rule names')
  const names = policy && knownNames(policy)
  const rules = new Set<string>()
  for (const rule of allow) {
    if (typeof rule !== 'string' || !rule.trim()) throw new SpecError('allow must contain non-empty rule names')
    if (names && !names.has(rule)) throw new SpecError(`unknown rule "${rule}"`)
    rules.add(rule)
  }
  return [...rules]
}

export function parseTemplateAllowBody(body: unknown, policy: Policy): string[] {
  if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length !== 1 || !('allow' in body) || !Object.hasOwn(body, 'allow')) {
    throw new SpecError('template allow body must contain only allow')
  }
  return parseTemplateAllow(body.allow, policy)
}

export function parseCommitTemplateBody(body: unknown, policy?: Policy): CommitTemplateInput {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new SpecError('template commit body must be an object')
  const input = body as Record<string, unknown>
  for (const key of Object.keys(input)) {
    if (!KNOWN_COMMIT_FIELDS.has(key)) throw new SpecError(`unknown field "${key}"`)
  }
  if (typeof input.box !== 'string' || !NAME.test(input.box)) {
    throw new SpecError('box must be a valid container name')
  }
  if (typeof input.name !== 'string' || !TEMPLATE_NAME.test(input.name)) {
    throw new SpecError('name must match /^[a-z0-9][a-z0-9-]{0,30}$/')
  }
  const tag = input.tag === undefined || input.tag === '' ? 'v1' : input.tag
  if (typeof tag !== 'string' || !TEMPLATE_TAG.test(tag)) {
    throw new SpecError('tag must match /^[a-z0-9][a-z0-9._-]{0,20}$/')
  }
  const description = input.description === undefined ? '' : input.description
  if (typeof description !== 'string' || description.length > 400) {
    throw new SpecError('description must be a string of at most 400 characters')
  }
  let dockerfile: string | undefined
  if (input.dockerfile !== undefined) {
    if (typeof input.dockerfile !== 'string' || input.dockerfile.length > 65536) {
      throw new SpecError('dockerfile must be a string of at most 65536 characters')
    }
    if (input.dockerfile.trim().length > 0) {
      dockerfile = input.dockerfile
    }
  }
  if (input.cleanup !== undefined && typeof input.cleanup !== 'boolean') {
    throw new SpecError('cleanup must be a boolean')
  }
  if (input.destroyBox !== undefined && typeof input.destroyBox !== 'boolean') {
    throw new SpecError('destroyBox must be a boolean')
  }
  const repo = `sa-tpl-${input.name}`
  const image = `${repo}:${tag}`
  if (!TEMPLATE_IMAGE.test(image)) {
    throw new SpecError('resulting template image does not match sa-tpl-<name>:<tag>')
  }
  return {
    box: input.box,
    name: input.name,
    tag,
    repo,
    image,
    description,
    ...(dockerfile !== undefined ? { dockerfile } : {}),
    ...(input.allow !== undefined ? { allow: parseTemplateAllow(input.allow, policy) } : {}),
    cleanup: input.cleanup !== false,
    destroyBox: input.destroyBox !== false,
  }
}

/**
 * Builds the `POST /commit` Config body that restores unprivileged `User: 'ubuntu'` and `WorkingDir: '/home/ubuntu'`,
 * sets a neutral runtime `Entrypoint: []` + `Cmd: ['/usr/bin/sleep', 'infinity']` (so bare `POST /v1/boxes`, Minimal VMs
 * and Full VMs with explicit `cmd` all work without crashing on unmounted host paths), bakes `/opt` toolchain directories
 * into `PATH`, and strips builder-only container labels and CA overrides.
 */
export function buildCommitConfig(baseImage: string, baseConfig: NonNullable<ImageInspect['Config']> = {}): unknown {
  const docker = isDockerImage(baseImage, baseConfig.Labels)
  return {
    User: docker ? 'ubuntu' : baseConfig.User || 'ubuntu',
    WorkingDir: baseConfig.WorkingDir || '/home/ubuntu',
    Entrypoint: docker ? [DOCKER_INIT] : [],
    Cmd: ['/usr/bin/sleep', 'infinity'],
    Env: [
      `PATH=${TEMPLATE_RUNTIME_PATH}`,
      'HOME=/home/ubuntu',
      'CARGO_HOME=/opt/cargo',
      'RUSTUP_HOME=/opt/rustup',
      'UV_PYTHON_INSTALL_DIR=/opt/uv-python',
      'FOUNDRY_DIR=/opt/foundry',
      'NODE_EXTRA_CA_CERTS=',
      'GH_TOKEN=',
      'GITHUB_TOKEN=',
    ],
    Labels: {
      'org.opencontainers.image.version': '24.04',
      'truebot.template': '1',
      'truebot.base_image': baseImage,
      provisioner: '',
      'provisioner.name': '',
      'provisioner.builder': '',
      'provisioner.base_image': '',
      'provisioner.autostart': '',
      'provisioner.allow': '',
      ...(docker ? { 'provisioner.docker': '1' } : {}),
      'provisioner.ip': '',
    },
  }
}

export function validateDeleteTemplateRef(ref: string): string {
  if (!ref.startsWith('sa-tpl-') || !TEMPLATE_IMAGE.test(ref)) {
    throw new SpecError('ref must be a custom template image matching sa-tpl-<name>:<tag>')
  }
  return ref
}

/** Merges static policy images with verified custom `sa-tpl-*` template images without duplicates. */
export function mergeTemplateImages(staticImages: readonly string[], activeTemplateImages: readonly string[]): string[] {
  const baseOnly = staticImages.filter(img => !TEMPLATE_IMAGE.test(img))
  const out = new Set<string>(baseOnly)
  for (const img of activeTemplateImages) {
    if (TEMPLATE_IMAGE.test(img)) out.add(img)
  }
  return [...out]
}

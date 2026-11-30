// Run with: node --test src/docker.test.ts
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createServer } from 'node:http'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  DockerError, GVISOR_EXPORT_UPPER_ARGV, commitContainer, execStdoutToFile, exportGvisorUpperTar, inspectImage,
  isExcludedGvisorUpperPath, isTransientStartError, putContainerArchive, removeImage, removeVolume,
  execDetached, execInFull, isRegisteredGvisor, startExecPty,
  startContainerWithRetry, updateContainer,
} from './docker.ts'

test('Docker runtime aliases must use the registered runsc binary', () => {
  const runsc = { path: '/usr/local/bin/runsc' }
  assert.equal(isRegisteredGvisor('runsc-dind', { runsc, 'runsc-dind': runsc }), true)
  assert.equal(isRegisteredGvisor('runsc-dind', { runsc, 'runsc-dind': { path: '/usr/bin/runc' } }), false)
  assert.equal(isRegisteredGvisor('runsc-dind', { runsc }), false)
})

test('command, background job and terminal exec all specify the Docker box user', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-dind-exec-'))
  const socket = join(dir, 'docker.sock')
  const bodies: Record<string, unknown>[] = []
  const server = createServer(async (req, res) => {
    if (req.url === '/containers/box-docker/json') {
      res.end(JSON.stringify({ Id: 'resolved-id', Config: { Labels: { 'provisioner.docker': '1' } } }))
      return
    }
    assert.equal(req.url, '/containers/resolved-id/exec')
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk)
    bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')))
    res.writeHead(409).end('fixture stops after exec creation')
  })
  const { promise: listening, resolve: listened } = Promise.withResolvers<void>()
  server.listen(socket, listened)
  await listening
  const prev = process.env.DOCKER_SOCK
  process.env.DOCKER_SOCK = socket
  t.after(() => {
    if (prev === undefined) delete process.env.DOCKER_SOCK
    else process.env.DOCKER_SOCK = prev
    server.close()
    rmSync(dir, { recursive: true, force: true })
  })
  await assert.rejects(execInFull('box-docker', ['id']), /409/)
  await assert.rejects(execDetached('box-docker', ['id']), /409/)
  await assert.rejects(startExecPty('box-docker', 80, 24), /409/)
  assert.deepEqual(bodies.map(({ User, Tty, AttachStdout }) => [User, Tty, AttachStdout]), [
    ['1000:1000', false, true], ['1000:1000', false, false], ['1000:1000', true, true],
  ])
})

test('updateContainer posts JSON body to /containers/:id/update', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-docker-'))
  const socket = join(dir, 'docker.sock')
  const prev = process.env.DOCKER_SOCK
  let seenMethod = ''
  let seenUrl = ''
  let seenBody: unknown = null

  const server = createServer((req, res) => {
    seenMethod = req.method ?? ''
    seenUrl = req.url ?? ''
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      seenBody = JSON.parse(Buffer.concat(chunks).toString('utf8'))
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ Warnings: null }))
    })
  })
  await new Promise<void>(resolve => server.listen(socket, resolve))
  process.env.DOCKER_SOCK = socket
  try {
    const out = await updateContainer('box-mini-demo', { RestartPolicy: { Name: 'unless-stopped' } })
    assert.deepEqual(out, { Warnings: null })
    assert.equal(seenMethod, 'POST')
    assert.equal(seenUrl, '/containers/box-mini-demo/update')
    assert.deepEqual(seenBody, { RestartPolicy: { Name: 'unless-stopped' } })
  } finally {
    if (prev === undefined) delete process.env.DOCKER_SOCK
    else process.env.DOCKER_SOCK = prev
    server.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('inspectImage, commitContainer and removeImage talk to Docker Engine image endpoints', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-docker-img-'))
  const socket = join(dir, 'docker.sock')
  const prev = process.env.DOCKER_SOCK
  const calls: { method: string; url: string; body: string }[] = []

  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      calls.push({ method: req.method ?? '', url: req.url ?? '', body })
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ Id: 'sha256:111', Size: 289687348, Config: { User: 'ubuntu', WorkingDir: '/home/ubuntu' } }))
      } else if (req.method === 'POST') {
        res.writeHead(201, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ Id: 'sha256:222' }))
      } else if (req.url?.startsWith('/volumes/')) {
        res.writeHead(204)
        res.end()
      } else {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify([{ Untagged: 'sa-tpl-rust:v1' }]))
      }
    })
  })
  await new Promise<void>(resolve => server.listen(socket, resolve))
  process.env.DOCKER_SOCK = socket
  try {
    const img = await inspectImage('sa-repo:0')
    assert.equal(img.Size, 289687348)
    assert.equal(img.Config?.User, 'ubuntu')

    const committed = await commitContainer('box-tpl-build-rust', 'sa-tpl-rust', 'v1', { User: 'ubuntu' })
    assert.equal(committed.Id, 'sha256:222')

    await removeImage('sa-tpl-rust:v1')
    await removeVolume('sa-box-home-worker-1')

    assert.equal(calls.length, 4)
    assert.equal(calls[0].method, 'GET')
    assert.equal(calls[0].url, '/images/sa-repo%3A0/json')
    assert.equal(calls[1].method, 'POST')
    assert.equal(calls[1].url, '/commit?container=box-tpl-build-rust&repo=sa-tpl-rust&tag=v1')
    assert.deepEqual(JSON.parse(calls[1].body), { User: 'ubuntu' })
    assert.equal(calls[2].method, 'DELETE')
    assert.equal(calls[2].url, '/images/sa-tpl-rust%3Av1')
    assert.equal(calls[3].method, 'DELETE')
    assert.equal(calls[3].url, '/volumes/sa-box-home-worker-1')
  } finally {
    if (prev === undefined) delete process.env.DOCKER_SOCK
    else process.env.DOCKER_SOCK = prev
    server.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('execStdoutToFile demuxes split Docker frames to disk and putContainerArchive uploads tar stream', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sa-docker-tar-'))
  const socket = join(dir, 'docker.sock')
  const outTar = join(dir, 'layer.tar')
  const prev = process.env.DOCKER_SOCK
  let uploadedTar = Buffer.alloc(0)
  let archiveUrl = ''

  const makeFrame = (type: number, data: Buffer): Buffer => {
    const hdr = Buffer.alloc(8)
    hdr[0] = type
    hdr.writeUInt32BE(data.length, 4)
    return Buffer.concat([hdr, data])
  }
  const expectedPayload = Buffer.from('ustar-mock-binary-payload-0123456789abcdef', 'utf8')
  const combinedStream = Buffer.concat([
    makeFrame(1, expectedPayload.subarray(0, 15)),
    makeFrame(2, Buffer.from('minor warning\n', 'utf8')),
    makeFrame(1, expectedPayload.subarray(15)),
  ])

  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (req.url === '/containers/box-tpl-build-x/json') {
        res.end(JSON.stringify({ Id: 'box-tpl-build-x', Config: { Labels: { 'provisioner.builder': '1' } } }))
        return
      }
      if (req.url?.endsWith('/exec') && req.method === 'POST') {
        res.writeHead(201, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ Id: 'exec-tar-1' }))
      } else if (req.url === '/exec/exec-tar-1/start' && req.method === 'POST') {
        res.writeHead(200, { 'content-type': 'application/vnd.docker.raw-stream' })
        // Drip 3 bytes at a time to test header/payload split handling
        let at = 0
        const step = (): void => {
          if (at >= combinedStream.length) {
            res.end()
            return
          }
          res.write(combinedStream.subarray(at, at + 3))
          at += 3
          setImmediate(step)
        }
        step()
      } else if (req.url === '/exec/exec-tar-1/json' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ Running: false, ExitCode: 0 }))
      } else if (req.url?.includes('/archive') && req.method === 'PUT') {
        archiveUrl = req.url
        uploadedTar = Buffer.concat(chunks)
        res.writeHead(200)
        res.end()
      }
    })
  })
  await new Promise<void>(resolve => server.listen(socket, resolve))
  process.env.DOCKER_SOCK = socket
  try {
    const res = await execStdoutToFile('box-tpl-build-x', ['/usr/bin/python3', '-c', 'pass'], outTar)
    assert.equal(res.exitCode, 0)
    assert.equal(res.stderr, 'minor warning\n')
    assert.deepEqual(readFileSync(outTar), expectedPayload)

    await putContainerArchive('box-tpl-build-x', outTar, '/')
    assert.equal(archiveUrl, '/containers/box-tpl-build-x/archive?path=%2F')
    assert.deepEqual(uploadedTar, expectedPayload)

    // Empty file is a safe no-op
    const emptyTar = join(dir, 'empty.tar')
    writeFileSync(emptyTar, '')
    archiveUrl = ''
    await putContainerArchive('box-tpl-build-x', emptyTar, '/')
    assert.equal(archiveUrl, '')
  } finally {
    if (prev === undefined) delete process.env.DOCKER_SOCK
    else process.env.DOCKER_SOCK = prev
    server.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('startContainerWithRetry self-heals gVisor filestore & transient 500 races, without retrying 404/409', async () => {
  // 1) Real 300-char-truncated gVisor filestore error from hard reboot recovers on 2nd attempt
  const truncatedFilestoreErr = new DockerError(
    'POST /containers/box-sshbox/start -> 500: failed to create task for container: failed to create shim task: OCI runtime create failed: creating container: cannot create gofer process: creating gofer filestore files: "/var/lib/docker/rootfs/overlayfs/392e8c1bcb2b0430a7df73cd951bcb715f0a1e5f09b95a6b610aeab68193bc1f" mount source already has a ',
  )
  assert.equal(isTransientStartError(truncatedFilestoreErr), true)
  assert.equal(isTransientStartError(new DockerError('mount source already has a filestore file ".gvisor.filestore.123"')), true)

  const logs: string[] = []
  let calls = 0
  await startContainerWithRetry(
    'box-sshbox',
    'sshbox',
    msg => logs.push(msg),
    async () => {
      calls += 1
      if (calls === 1) throw truncatedFilestoreErr
      return null
    },
    [5, 10],
  )
  assert.equal(calls, 2)
  assert.equal(logs.length, 1)
  assert.match(logs[0], /^start sshbox attempt 1 hit transient error \(.+\); retrying\.\.\.$/)

  // 2) Fails on attempt 1 and 2, succeeds on attempt 3
  let calls3 = 0
  const logs3: string[] = []
  await startContainerWithRetry(
    'box-m2',
    'm2',
    msg => logs3.push(msg),
    async () => {
      calls3 += 1
      if (calls3 < 3) throw new DockerError('POST /containers/box-m2/start -> 500: failed to create shim task: containerd transient race')
      return null
    },
    [5, 10],
  )
  assert.equal(calls3, 3)
  assert.equal(logs3.length, 2)

  // 3) Exhausts 3 attempts and rethrows
  let callsFail = 0
  await assert.rejects(
    () =>
      startContainerWithRetry(
        'box-bad',
        'bad',
        () => undefined,
        async () => {
          callsFail += 1
          throw new DockerError('POST /containers/box-bad/start -> 500: creating gofer filestore files: .gvisor.filestore.dead')
        },
        [5, 10],
      ),
    DockerError,
  )
  assert.equal(callsFail, 3)

  // 4) Genuine 404, 409, and port conflicts are NOT retried
  for (const permanentMsg of [
    'POST /containers/box-missing/start -> 404: No such container: box-missing',
    'POST /containers/box-paused/start -> 409: cannot start a paused container',
    'POST /containers/box-port/start -> 500: Bind for 127.0.0.1:3101 failed: port is already allocated',
  ]) {
    assert.equal(isTransientStartError(new DockerError(permanentMsg)), false, permanentMsg)
    let tries = 0
    await assert.rejects(
      () =>
        startContainerWithRetry(
          'box-x',
          'x',
          () => undefined,
          async () => {
            tries += 1
            throw new DockerError(permanentMsg)
          },
          [5, 10],
        ),
      DockerError,
    )
    assert.equal(tries, 1)
  }
})

test('exportGvisorUpperTar & GVISOR_EXPORT_UPPER_ARGV exclude /tmp and /tmp/* while keeping /opt/tpl/bin/*', async () => {
  assert.equal(isExcludedGvisorUpperPath('/tmp'), true)
  assert.equal(isExcludedGvisorUpperPath('/tmp/repo'), true)
  assert.equal(isExcludedGvisorUpperPath('/tmp/repo/secret-src.txt'), true)
  assert.equal(isExcludedGvisorUpperPath('/tmp/.env'), true)
  assert.equal(isExcludedGvisorUpperPath('/var/tmp/cache'), true)
  assert.equal(isExcludedGvisorUpperPath('/etc/gitconfig'), true)
  assert.equal(isExcludedGvisorUpperPath('/opt/tpl/bin/keep-tool'), false)

  const dir = mkdtempSync(join(tmpdir(), 'sa-gvisor-upper-'))
  const fakeRoot = join(dir, 'rootfs')
  const outTar = join(dir, 'upper.tar')
  const socket = join(dir, 'docker.sock')
  const prev = process.env.DOCKER_SOCK
  try {
    mkdirSync(join(fakeRoot, 'tmp', 'repo', '.git'), { recursive: true })
    chmodSync(join(fakeRoot, 'tmp'), 0o1777)
    writeFileSync(join(fakeRoot, 'tmp', 'repo', 'secret-src.txt'), 'TOP_SECRET_BUSINESS_CODE\n')
    writeFileSync(join(fakeRoot, 'tmp', 'repo', '.git', 'config'), '[core]\n')
    writeFileSync(join(fakeRoot, 'tmp', '.hidden-secret'), 'DOTFILE_IN_TMP\n')
    symlinkSync('secret-src.txt', join(fakeRoot, 'tmp', 'repo', 'secret-link'))
    mkdirSync(join(fakeRoot, 'var', 'tmp'), { recursive: true })
    writeFileSync(join(fakeRoot, 'var', 'tmp', 'scratch.txt'), 'scratch\n')
    mkdirSync(join(fakeRoot, 'opt', 'tpl', 'bin'), { recursive: true })
    writeFileSync(join(fakeRoot, 'opt', 'tpl', 'bin', 'keep-tool'), '#!/bin/sh\necho keep\n', { mode: 0o755 })
    mkdirSync(join(fakeRoot, 'etc', 'profile.d'), { recursive: true })
    writeFileSync(join(fakeRoot, 'etc', 'profile.d', 'truebot-tpl.sh'), 'export PATH=/opt/tpl/bin:$PATH\n')
    writeFileSync(join(fakeRoot, 'etc', 'gitconfig'), '[credential "https://github.com"]\n\thelper = gateway\n')

    // Execute the exact Python upper-layer exporter against fakeRoot
    const tarBytes = execFileSync(GVISOR_EXPORT_UPPER_ARGV[0], GVISOR_EXPORT_UPPER_ARGV.slice(1), {
      env: { ...process.env, SA_EXPORT_ROOT: fakeRoot },
      maxBuffer: 10 * 1024 * 1024,
    })
    writeFileSync(outTar, tarBytes)
    const entries = execFileSync('tar', ['-tf', outTar], { encoding: 'utf8' })
      .split('\n')
      .map(s => s.trim())
      .filter(Boolean)

    assert.ok(entries.includes('opt/tpl/bin/keep-tool'), `expected keep-tool in tar, got: ${entries.join(', ')}`)
    assert.ok(entries.includes('etc/profile.d/truebot-tpl.sh'))
    assert.equal(entries.includes('etc/gitconfig'), false, 'must not export /etc/gitconfig into committed template')
    for (const item of entries) {
      assert.equal(item === 'tmp' || item.startsWith('tmp/'), false, `leaked /tmp entry into tar: ${item}`)
      assert.equal(item === 'var/tmp' || item.startsWith('var/tmp/'), false, `leaked /var/tmp entry into tar: ${item}`)
    }
    assert.equal(tarBytes.includes(Buffer.from('TOP_SECRET_BUSINESS_CODE')), false)
    assert.equal(tarBytes.includes(Buffer.from('DOTFILE_IN_TMP')), false)

    // Verify exportGvisorUpperTar invokes GVISOR_EXPORT_UPPER_ARGV via Docker exec API
    let seenExecCmd: string[] = []
    const frame = Buffer.alloc(8 + tarBytes.length)
    frame[0] = 1
    frame.writeUInt32BE(tarBytes.length, 4)
    tarBytes.copy(frame, 8)

    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        if (req.url === '/containers/box-tpl-build-repo1/json') {
          res.end(JSON.stringify({ Id: 'box-tpl-build-repo1', Config: { Labels: { 'provisioner.builder': '1', 'provisioner.docker': '1' } } }))
          return
        }
        if (req.url?.endsWith('/exec') && req.method === 'POST') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { Cmd: string[]; User?: string }
          assert.equal(body.User, undefined)
          seenExecCmd = body.Cmd
          res.writeHead(201, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ Id: 'exec-upper-1' }))
        } else if (req.url === '/exec/exec-upper-1/start') {
          res.writeHead(200, { 'content-type': 'application/vnd.docker.raw-stream' })
          res.end(frame)
        } else {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ Running: false, ExitCode: 0 }))
        }
      })
    })
    await new Promise<void>(resolve => server.listen(socket, resolve))
    process.env.DOCKER_SOCK = socket
    try {
      const sockTar = join(dir, 'sock-upper.tar')
      const res = await exportGvisorUpperTar('box-tpl-build-repo1', sockTar)
      assert.equal(res.exitCode, 0)
      assert.deepEqual(seenExecCmd, GVISOR_EXPORT_UPPER_ARGV)
      assert.deepEqual(readFileSync(sockTar), tarBytes)
    } finally {
      server.close()
    }
  } finally {
    if (prev === undefined) delete process.env.DOCKER_SOCK
    else process.env.DOCKER_SOCK = prev
    rmSync(dir, { recursive: true, force: true })
  }
})

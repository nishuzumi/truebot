#!/bin/sh
set -eu
umask 022
export TRUEBOT_DATA_DIR="${TRUEBOT_DATA_DIR:-/var/lib/truebot}"
data=$TRUEBOT_DATA_DIR
policy=$data/policy.json

if [ "${1:-}" = health ]; then
  exec node --input-type=module -e '
    import { readFileSync } from "node:fs";
    const token = readFileSync(`${process.env.TRUEBOT_DATA_DIR}/token`, "utf8").trim();
    const response = await fetch("http://127.0.0.1:3200/v1/health", {
      headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(4000),
    });
    if (!response.ok) process.exit(1);
    const health = await response.json();
    process.exit(health.ok === true && health.gateway?.ready === true ? 0 : 1);
  '
fi

case ${TRUEBOT_ROLE:-control} in
  api)
    for attempt in $(seq 120); do
      if [ -x "$data/bin/sa-api" ] && [ -f "$policy" ] \
        && ip -o -4 addr show | grep -q ' inet 172\.31\.0\.1/'; then
        exec "$data/bin/sa-api" --policy "$policy" --state-dir "$data/state" \
          --listen 172.31.0.1:3428 --public-host 127.0.0.1
      fi
      sleep 1
    done
    echo 'Timed out waiting for Truebot policy, sa-api and bridge address 172.31.0.1' >&2
    exit 1
    ;;
  control) ;;
  *) echo 'TRUEBOT_ROLE must be control or api' >&2; exit 2 ;;
esac

node --input-type=module <<'JS'
import { randomBytes } from 'node:crypto';
import { chmodSync, chownSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const data = process.env.TRUEBOT_DATA_DIR;
const state = join(data, 'state');
// Gateway processes run as UID 1000 and need traversal of the bind-mounted state directory.
mkdirSync(state, { recursive: true, mode: 0o711 });
if ((statSync(state).mode & 0o777) !== 0o711) chmodSync(state, 0o711);
const egress = join(state, 'gateway-egress');
mkdirSync(egress, { recursive: true, mode: 0o700 });
const egressStat = statSync(egress);
let egressUid = egressStat.uid;
if ((egressStat.mode & 0o777) !== 0o700) {
  if (egressUid !== 0) { chownSync(egress, 0, 0); egressUid = 0; }
  chmodSync(egress, 0o700);
}
if (egressUid !== 1000 || egressStat.gid !== 1000) chownSync(egress, 1000, 1000);
const secret = () => randomBytes(32).toString('hex');
function write(path, value, gateway = false) {
  const temp = `${path}.${randomBytes(8).toString('hex')}`;
  try {
    writeFileSync(temp, value, { flag: 'wx', mode: 0o600 });
    if (gateway) chownSync(temp, 1000, 1000);
    renameSync(temp, path);
  } finally {
    rmSync(temp, { force: true });
  }
}
const tokenFile = join(data, 'token');
if (!existsSync(tokenFile)) write(tokenFile, `${secret()}\n`);

const secretsFile = join(state, 'secrets.json');
const secrets = existsSync(secretsFile) ? JSON.parse(readFileSync(secretsFile, 'utf8')) : {};
const updatedAt = new Date().toISOString();
let changed = false;
if (!Object.hasOwn(secrets, 'control-key')) {
  secrets['control-key'] = { value: secret(), updatedAt };
  changed = true;
}
if (changed) write(secretsFile, JSON.stringify(secrets, null, 2), true);

const policy = join(data, 'policy.json');
const runtime = process.env.TRUEBOT_RUNTIME || 'runsc';
if (!existsSync(policy)) write(policy, JSON.stringify({
  listen: { host: '127.0.0.1', port: 3200 },
  tokenFile, stateDir: state,
  runtime,
  dindRuntime: process.env.TRUEBOT_DIND_RUNTIME || (runtime === 'runsc' ? 'runsc-dind' : undefined),
  user: '1000:1000', bindHost: '127.0.0.1', hostPorts: [3100, 3199],
  images: ['sa-repo:0', 'sa-repo-docker:0'], rwRoots: [], roRoots: [], keyRwRoots: [], keyRoRoots: [],
  limits: { memoryMB: 8192, pids: 1024, cpus: 4, defaultMemoryMB: 2048, defaultPids: 512, defaultCpus: 2 },
  network: { name: 'sa-net', subnet: '172.30.0.0/24', gateway: '172.30.0.1', bridge: 'br-sa' },
  gateway: { host: '172.30.0.1', port: 3427 },
  routes: {
    control: { upstream: 'http://172.31.0.1:3428', header: 'authorization', prefix: 'Bearer ', secret: 'control-key' },
  },
  domains: {
    'github-api': { hosts: ['api.github.com'], ports: [443], inject: { header: 'authorization', prefix: 'Bearer ', secret: 'github-token' } },
    'github-git': { hosts: ['github.com'], ports: [443], inject: { header: 'authorization', prefix: 'Basic ', secret: 'github-basic' } },
  },
  groups: { 'github-push': { rules: ['github-api', 'github-git'] } },
  destinations: {},
}, null, 2));
JS

[ "${1:-}" != initialize ] || exit 0

tag_image() {
  [ -n "$1" ] || return 0
  image_path=$(node -p 'encodeURIComponent(process.argv[1])' -- "$1")
  if status=$(curl --silent --show-error --globoff --unix-socket /var/run/docker.sock \
    --output /dev/null --write-out '%{http_code}' --request POST \
    "http://localhost/images/$image_path/tag?repo=${2%:*}&tag=${2##*:}"); then
    case $status in
      2[0-9][0-9]) return 0 ;;
    esac
  fi
  printf 'Cannot tag Docker image %s as %s (HTTP %s). Check that the image is pulled on the Docker host and the socket is accessible.\n' "$1" "$2" "$status" >&2
  exit 1
}

tag_image "${TRUEBOT_GATEWAY_IMAGE:-}" sa-gateway:mihomo
tag_image "${TRUEBOT_BASE_IMAGE:-}" sa-repo:0
tag_image "${TRUEBOT_DOCKER_IMAGE:-}" sa-repo-docker:0

mkdir -p "$data/bin"
for src in /opt/truebot/bin/*; do
  dst=$data/bin/${src##*/}
  if ! cmp -s "$src" "$dst"; then
    temp=$(mktemp "$dst.XXXXXXXX")
    trap 'rm -f "$temp"' EXIT
    install -m 0755 "$src" "$temp"
    mv -fT "$temp" "$dst"
    trap - EXIT
  fi
done

export PROVISIONER_POLICY="$policy" SA_NETD="$data/bin/sa-netd" DOCKER_SOCK=/var/run/docker.sock
exec node /opt/sa-control/src/server.ts

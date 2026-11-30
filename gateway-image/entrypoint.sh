#!/bin/sh
# Gateway container entrypoint. Runs on every start (also after `docker restart`), so it must not depend on earlier state:
#  1. claim the box network's gateway address (.1) on the inner interface with a fixed MAC, which makes this container the boxes' default
#     route and keeps their ARP caches valid across restarts;
#  2. create the TUN device, then apply /etc/mihomo/network.sh;
#  3. start the Rust gateway services;
#  4. run mihomo with the config the provisioner wrote. /etc/mihomo is read-only; mihomo keeps its cache in /var/lib/mihomo.
# The inner interface is the one with an address in $INNER_NET. The provisioner connects the outer network first, then the inner one.
set -e
INNER_NET="${INNER_NET:?INNER_NET is not set, e.g. 172.30.0.}"
IF=$(ip -o -4 addr show | awk -v p="$INNER_NET" 'index($4,p)==1 {print $2; exit}')
[ -n "$IF" ] || { echo "no interface in ${INNER_NET}*"; exit 1; }
OUTER_IP=$(ip -o -4 addr show scope global | awk -v inner="$IF" '$2 != inner {split($4,a,"/"); print a[1]; exit}')
MAC=$(echo "${INNER_NET}" | awk -F. '{printf "02:5a:%02x:%02x:%02x:01", $1, $2, $3}')
ip link set dev "$IF" address "$MAC"
ip addr replace "${INNER_NET}1/24" dev "$IF"
[ -f /etc/mihomo/network.sh ] || { echo "missing /etc/mihomo/network.sh"; exit 1; }
# network.sh routes 172.30.0.0/24 into the TUN with `ip route replace dev mihomo0`, so the device must exist
# before the script runs; mihomo reuses an existing device of that name. Without this the script fails its
# first route command and, under set -e, the whole entrypoint exits and the container restart-loops.
TUN=$(awk -F'[= ]' '/^TUN=/{print $2; exit}' /etc/mihomo/network.sh)
if [ -n "$TUN" ]; then
  ip tuntap add dev "$TUN" mode tun 2>/dev/null || true
  ip link set dev "$TUN" up
fi
sh /etc/mihomo/network.sh
# The route server listens on policy.gateway.port and adds stored secrets to routed requests.
if [ -x /usr/local/bin/sa-routes ]; then
  ( while true; do
      setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/tmp \
        PROVISIONER_POLICY=/etc/mihomo/policy.json GATEWAY_EGRESS_FILE=/var/lib/sa-egress/egress.json \
        /usr/local/bin/sa-routes || true
      echo "route server exited; restarting in 2s"; sleep 2
    done ) &
fi
# The port forwarder publishes a box's claimed port on this container, whose own ports Docker publishes on the host.
if [ -x /usr/local/bin/sa-forward ]; then
  RELAY_LISTEN=
  if [ -n "$OUTER_IP" ] && [ -n "${PROVISIONER_STATE_DIR}" ]; then
    RELAY_LISTEN="${OUTER_IP}:3429"
  fi
  ( while true; do
      setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/tmp FORWARDS_FILE=/etc/mihomo/forwards.json \
        RELAY_LISTEN="$RELAY_LISTEN" RELAY_SECRETS_FILE="${PROVISIONER_STATE_DIR}/secrets.json" RELAY_INNER_PREFIX="$INNER_NET" \
        /usr/local/bin/sa-forward || true
      echo "port forwarder exited; restarting in 2s"; sleep 2
    done ) &
fi
if [ -x /usr/local/bin/sa-inject ] && [ -f /etc/mihomo/inject.json ]; then
  ( while true; do
      setpriv --reuid=1000 --regid=1000 --clear-groups env INJECT_CONFIG=/etc/mihomo/inject.json INJECT_CA_DIR="${INJECT_CA_DIR}" /usr/local/bin/sa-inject || true
      echo "sa-inject exited; restarting in 2s"; sleep 2
    done ) &
fi
if [ -x /usr/local/bin/sa-dns ] && [ -n "${PROVISIONER_STATE_DIR}" ]; then
  ( while true; do
      /usr/local/bin/sa-dns --state-dir "${PROVISIONER_STATE_DIR}" --listen "${GATEWAY_ADDRESS}:53" --upstream 127.0.0.1:1053 || true
      echo "sa-dns exited; restarting in 2s"; sleep 2
    done ) &
fi
echo "gateway ${INNER_NET}1 ($MAC) on $IF; starting mihomo"
exec /usr/local/bin/mihomo -d /var/lib/mihomo -f /etc/mihomo/config.yaml
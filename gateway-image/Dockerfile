FROM ubuntu:24.04 AS mihomo
ARG MIHOMO_VERSION=v1.19.33
ARG MIHOMO_BASE_URL=https://github.com/MetaCubeX/mihomo/releases/download
ARG MIHOMO_SHA256
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq \
 && TARGETARCH="${TARGETARCH:-$(dpkg --print-architecture)}" \
 && asset="mihomo-linux-${TARGETARCH}-${MIHOMO_VERSION}.gz" \
 && curl -fsSL --retry 3 "$MIHOMO_BASE_URL/$MIHOMO_VERSION/$asset" -o /tmp/mihomo.gz \
 && digest="$MIHOMO_SHA256" \
 && if [ -z "$digest" ]; then case "$MIHOMO_VERSION/$TARGETARCH" in \
      v1.19.33/amd64) digest=132f6f3edf9a65e62f04853aed3358472e0b2b7666daa8419edfa2ddf5bb6323 ;; \
      v1.19.33/arm64) digest=ba408b317080ee265c46cb923a50018c1b82cbd708551cdd46a1e3e307396187 ;; \
      *) digest=$(curl -fsSL --retry 3 "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/$MIHOMO_VERSION" \
         | jq -er --arg asset "$asset" '.assets[] | select(.name == $asset) | .digest | select(startswith("sha256:")) | ltrimstr("sha256:")') ;; \
    esac; fi \
 && test "${#digest}" -eq 64 \
 && echo "$digest  /tmp/mihomo.gz" | sha256sum -c - \
 && gzip -dc /tmp/mihomo.gz > /usr/local/bin/mihomo \
 && chmod 0755 /usr/local/bin/mihomo

FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends iproute2 iptables ca-certificates curl procps && rm -rf /var/lib/apt/lists/*
COPY --from=mihomo /usr/local/bin/mihomo /usr/local/bin/mihomo
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
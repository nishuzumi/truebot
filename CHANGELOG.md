# Changelog

## v0.1.0 — 2026-12-01

Initial public release.

- TypeScript control plane for gVisor box lifecycle, image templates, command and file access, and port claims.
- Rust gateway services for default-deny egress, per-box DNS and grants, transparent HTTPS credential injection, and port forwarding.
- Repository environment variables and an LLM gateway with repository-scoped keys.
- Source-based Docker Compose deployment and public multi-architecture GHCR images for `linux/amd64` and `linux/arm64`.

The versioned images support anonymous pulls:

```sh
docker pull ghcr.io/nishuzumi/truebot-control:v0.1.0
docker pull ghcr.io/nishuzumi/truebot-gateway:v0.1.0
```

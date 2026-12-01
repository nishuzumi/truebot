# Security policy

## Supported versions

Security fixes target the latest stable release and the `main` branch. The current stable line is `0.1.x` (`v0.1.0`). Update to the latest patch before reporting when practical.

## Private reporting

Use [GitHub Private Vulnerability Reporting](https://github.com/nishuzumi/truebot/security/advisories/new) to report a suspected vulnerability. Include the affected release or image digest, host architecture, Docker and runtime versions, impact and a minimal reproduction. Remove credentials, private URLs and user data from all attachments. Keep vulnerability details in the private advisory while maintainers investigate.

For vulnerabilities in Superagent Hub, the DSH panel or the npm plugin, see the [ds-superbox security policy](https://github.com/nishuzumi/ds-superbox/blob/main/SECURITY.md).

## Threat model

- **Host and control plane.** Trust the Linux host, Docker daemon, Truebot operator, box base images and gateway configuration. Access to the Docker socket or the operator token is privileged. Keep the control API on loopback or behind restricted administrative access. Host mounts and explicit network grants expand the resources a workload can reach.
- **Box isolation.** The default `runsc` runtime uses gVisor to interpose a userspace kernel between workloads and the host. `TRUEBOT_RUNTIME=runc` selects ordinary Docker isolation when generating a new policy. Use that configuration only for trusted workloads and environments.
- **Network isolation.** Egress is closed by default. Boxes using allowlist networking receive per-box grants enforced by the gateway. Host forwarding rules constrain traffic between sandbox networks and the host. For nested Docker, the control plane requires bridge anti-spoofing before starting a networked box. The filter blocks unknown bridge ports and checks assigned source MAC and IPv4 addresses.
- **Credential injection.** The gateway terminates HTTPS for configured injection targets using a local CA, adds the configured header for authorized requests and establishes TLS to the upstream. The sandbox trusts the CA certificate and does not receive the CA private key or the injected secret through this mechanism. Treat the gateway and the selected upstream as trusted. A box can exercise the permissions of any credential delegated through an injection rule, so scope grants and credentials to the intended workload. Protect the host state directory, including CA keys and stored credentials.

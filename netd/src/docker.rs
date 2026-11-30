// Docker side of the boxes' network, through bollard rather than the docker command line. Two networks are involved:
//  - the outer one (`sa-gateway-up`) with Docker's usual NAT, which is the gateway container's own route to the world;
//  - the box network, created with `inhibit_ipv4=true` so the host keeps *no* address on the bridge. That is what lets the
//    gateway container hold `.1`: if the host kept it, every box would route through the host instead and reach the world
//    without passing the gateway.
//
// Docker never gives a container the gateway address of an `inhibit_ipv4` network, so the gateway container only gets `.2`;
// `.1` is claimed inside the container by its entrypoint. That split is the whole trick: the network's declared gateway is
// an address Docker refuses to hand out, and the container takes it for itself.
use anyhow::{Context, Result};
use bollard::models::{
    ContainerCreateBody, DeviceMapping, EndpointIpamConfig, EndpointSettings, HostConfig, HostConfigLogConfig, Ipam,
    IpamConfig, NetworkConnectRequest, NetworkCreateRequest, RestartPolicy, RestartPolicyNameEnum,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectContainerOptions, InspectNetworkOptions,
    RemoveContainerOptions, StartContainerOptions,
};
use bollard::Docker;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::policy::{
    Addresses, Policy, GATEWAY_CONTAINER, GATEWAY_IMAGE, LABEL_OWNER, LABEL_SPEC, OUTER_NETWORK, OUTER_SUBNET,
};

/// Where the provisioner's state directory appears inside the gateway container (read-only). Anything the gateway's
/// processes are told to read from the state has to be named by this path, not by the host's.
pub const GATEWAY_STATE_DIR: &str = "/var/lib/sa-state";

/// Where the container gets its TUN device from.
pub const TUN_DEVICE_PATH: &str = "/dev/net/tun";

pub struct DockerNet {
    pub docker: Docker,
}

/// What the gateway container is made of. Changing any of it makes `ensure` replace the container, so the answers to
/// "which image, which mounts, which capabilities" are never stale.
pub struct GatewaySpec<'a> {
    pub policy: &'a Policy,
    pub addresses: &'a Addresses,
    pub image_id: String,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub egress_dir: PathBuf,

    /// The proxy kernel to run: the image's own unless the policy names a binary to mount over it.
    pub kernel: crate::policy::Kernel,
    /// The provisioner's state directory, mounted read-only so the route server reads the boxes, rules and secrets the
    /// provisioner keeps. Nothing in the gateway writes it.
    pub state_root: PathBuf,
    /// The route server binary (`sa-routes`), run inside the container.
    pub routes_bin: Option<PathBuf>,
    /// sa-inject, which decrypts a request with the boxes' CA, adds a stored secret and re-encrypts it.
    pub inject_bin: Option<PathBuf>,
    /// The CA the boxes trust for injected hosts. The key stays here; the certificate is handed to the boxes.
    pub ca_dir: PathBuf,
    /// The port forwarder (`sa-forward`), which publishes a box's port on the host through this container.
    pub forward_bin: Option<PathBuf>,
    /// The per-box DNS filter (`sa-dns`), which sits between boxes and mihomo's DNS.
    pub dns_bin: Option<PathBuf>,
    /// The host ports to publish, as `[first, last]`.
    pub host_ports: Option<[u16; 2]>,
    /// The host address they are published on (the policy's `bindHost`).
    pub bind_host: String,
}

impl GatewaySpec<'_> {
    pub fn hash(&self) -> Result<String> {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.image_id.hash(&mut hasher);
        // Everything the container is given belongs in here, or a container stays as it was first built and a changed
        // setting silently never applies.
        TUN_DEVICE_PATH.hash(&mut hasher);
        self.addresses.gateway.hash(&mut hasher);
        self.addresses.gateway_container.hash(&mut hasher);
        self.policy.network.subnet.hash(&mut hasher);
        self.policy.network.name.hash(&mut hasher);
        self.config_dir.to_string_lossy().hash(&mut hasher);
        self.state_dir.to_string_lossy().hash(&mut hasher);
        self.egress_dir.to_string_lossy().hash(&mut hasher);

        self.state_root.to_string_lossy().hash(&mut hasher);
        self.ca_dir.to_string_lossy().hash(&mut hasher);
        self.host_ports.hash(&mut hasher);
        self.bind_host.hash(&mut hasher);
        self.kernel.name.hash(&mut hasher);
        self.kernel.binary.hash(&mut hasher);
        for path in [
            self.routes_bin.as_deref(),
            self.inject_bin.as_deref(),
            self.forward_bin.as_deref(),
            self.dns_bin.as_deref(),
            self.kernel.path.as_deref().map(Path::new),
        ] {
            path.hash(&mut hasher);
            if let Some(path) = path {
                let digest = file_digest(path).with_context(|| format!("cannot fingerprint {}", path.display()))?;
                digest.as_ref().hash(&mut hasher);
            }
        }
        Ok(format!("{:016x}", hasher.finish()))
    }
}

fn file_digest(path: &Path) -> std::io::Result<ring::digest::Digest> {
    let mut file = std::fs::File::open(path)?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0; 64 * 1024];
    loop {
        let len = file.read(&mut buf)?;
        if len == 0 {
            return Ok(digest.finish());
        }
        digest.update(&buf[..len]);
    }
}

pub struct NetworkState {
    pub created: bool,
}

impl DockerNet {
    pub async fn connect() -> Result<Self> {
        let docker = Docker::connect_with_local_defaults().context("cannot reach the Docker daemon")?;
        Ok(Self { docker })
    }

    pub async fn gateway_image_id(&self) -> Result<String> {
        self.docker
            .inspect_image(GATEWAY_IMAGE)
            .await
            .with_context(|| format!("cannot inspect gateway image {GATEWAY_IMAGE}"))?
            .id
            .with_context(|| format!("gateway image {GATEWAY_IMAGE} has no ID"))
    }

    pub async fn network_exists(&self, name: &str) -> bool {
        self.docker
            .inspect_network(name, None::<InspectNetworkOptions>)
            .await
            .is_ok()
    }

    /// The network's driver options, e.g. `com.docker.network.bridge.inhibit_ipv4`.
    pub async fn network_options(&self, name: &str) -> Option<HashMap<String, String>> {
        let inspected = self.docker.inspect_network(name, None::<InspectNetworkOptions>).await.ok()?;
        inspected.options
    }

    pub async fn ensure_outer_network(&self) -> Result<bool> {
        if self.network_exists(OUTER_NETWORK).await {
            return Ok(false);
        }
        let request = NetworkCreateRequest {
            name: OUTER_NETWORK.to_string(),
            driver: Some("bridge".to_string()),
            ipam: Some(Ipam {
                config: Some(vec![IpamConfig { subnet: Some(OUTER_SUBNET.into()), ..Default::default() }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        self.docker
            .create_network(request)
            .await
            .with_context(|| format!("cannot create the outer network {OUTER_NETWORK}"))?;
        Ok(true)
    }

    /// Creates the box network if it is missing. A network made before `inhibit_ipv4` existed holds `.1` on the host and
    /// cannot be fixed in place: its containers and the network have to be removed, which is the caller's call to make.
    pub async fn ensure_box_network(&self, policy: &Policy) -> Result<NetworkState> {
        let name = &policy.network.name;
        if let Some(options) = self.network_options(name).await {
            let inhibited = options.get("com.docker.network.bridge.inhibit_ipv4").map(String::as_str) == Some("true");
            let same_bridge = options.get("com.docker.network.bridge.name").map(String::as_str)
                == Some(policy.network.bridge.as_str());
            if !inhibited || !same_bridge {
                anyhow::bail!(
                    "network {name} exists without inhibit_ipv4 or with another bridge name; remove its containers and the network so it can be recreated for the gateway"
                );
            }
            return Ok(NetworkState { created: false });
        }

        let mut options = HashMap::new();
        options.insert("com.docker.network.bridge.name".to_string(), policy.network.bridge.clone());
        // The host keeps no address on this bridge. Without this the host takes `.1`, every box routes through it, and the
        // gateway container is bypassed entirely.
        options.insert("com.docker.network.bridge.inhibit_ipv4".to_string(), "true".to_string());
        let request = NetworkCreateRequest {
            name: name.clone(),
            driver: Some("bridge".to_string()),
            ipam: Some(Ipam {
                config: Some(vec![IpamConfig {
                    subnet: Some(policy.network.subnet.clone()),
                    gateway: Some(policy.network.gateway.clone()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            options: Some(options),
            ..Default::default()
        };
        self.docker
            .create_network(request)
            .await
            .with_context(|| format!("cannot create the box network {name}"))?;
        Ok(NetworkState { created: true })
    }

    /// The spec label of the container in place, if there is one.
    pub async fn container_spec(&self) -> Option<String> {
        let inspected = self
            .docker
            .inspect_container(GATEWAY_CONTAINER, None::<InspectContainerOptions>)
            .await
            .ok()?;
        inspected.config?.labels?.get(LABEL_SPEC).cloned()
    }

    pub async fn container_running(&self) -> bool {
        self.docker
            .inspect_container(GATEWAY_CONTAINER, None::<InspectContainerOptions>)
            .await
            .ok()
            .and_then(|info| info.state)
            .and_then(|state| state.running)
            .unwrap_or(false)
    }

    pub async fn remove_container(&self) -> Result<()> {
        self.docker
            .remove_container(GATEWAY_CONTAINER, Some(RemoveContainerOptions { force: true, ..Default::default() }))
            .await
            .context("cannot remove the gateway container")?;
        Ok(())
    }

    /// Runs a command inside the gateway container and returns its exit code and combined output.
    pub async fn exec_in_gateway(&self, argv: &[&str]) -> Result<(i64, String)> {
        use futures_util::StreamExt;
        let created = self
            .docker
            .create_exec(
                GATEWAY_CONTAINER,
                bollard::models::ExecConfig {
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    cmd: Some(argv.iter().map(|arg| arg.to_string()).collect()),
                    ..Default::default()
                },
            )
            .await
            .context("cannot create an exec in the gateway container")?;
        let mut output = String::new();
        if let bollard::exec::StartExecResults::Attached { output: mut stream, .. } =
            self.docker.start_exec(&created.id, None).await.context("cannot start an exec in the gateway container")?
        {
            while let Some(chunk) = stream.next().await {
                output.push_str(&chunk.context("reading the exec output")?.to_string());
            }
        }
        let inspected = self.docker.inspect_exec(&created.id).await.context("cannot inspect the exec")?;
        Ok((inspected.exit_code.unwrap_or(-1), output))
    }

    /// Starts a container that is in place but stopped (after a host reboot, say).
    pub async fn start_gateway(&self) -> Result<()> {
        self.docker
            .start_container(GATEWAY_CONTAINER, None::<StartContainerOptions>)
            .await
            .context("cannot start the gateway container")?;
        Ok(())
    }

    /// Creates the gateway container on the outer network, then attaches it to the box network at `.2`.
    ///
    /// The outer network is joined at creation on purpose: Docker picks a container's default route from the first network
    /// it joined, and the gateway's own traffic has to leave through the outer network's NAT.
    pub async fn create_gateway(&self, spec: &GatewaySpec<'_>, spec_hash: &str) -> Result<()> {
        let mut binds: Vec<String> = vec![
            format!("{}:/etc/mihomo:ro", spec.config_dir.display()),
            format!("{}:/var/lib/mihomo", spec.state_dir.display()),
            format!("{}:/var/lib/sa-egress", spec.egress_dir.display()),
        ];
        // A kernel named in the policy is a binary on the host mounted over the image's own. Nothing else changes: the
        // entrypoint runs whatever sits at that path.
        if let Some(path) = &spec.kernel.path {
            binds.push(format!("{path}:{}:ro", spec.kernel.binary));
        }
        // The route server and the secret injector are binaries of the provisioner's build, mounted in.
        if let Some(bin) = &spec.routes_bin {
            binds.push(format!("{}:/usr/local/bin/sa-routes:ro", bin.display()));
        }
        if let Some(bin) = &spec.inject_bin {
            binds.push(format!("{}:/usr/local/bin/sa-inject:ro", bin.display()));
        }
        if let Some(bin) = &spec.forward_bin {
            binds.push(format!("{}:/usr/local/bin/sa-forward:ro", bin.display()));
        }
        if let Some(bin) = &spec.dns_bin {
            binds.push(format!("{}:/usr/local/bin/sa-dns:ro", bin.display()));
        }
        binds.push(format!("{}:/var/lib/sa-ca:ro", spec.ca_dir.display()));
        // Mounted at a fixed inner path, not at its host path: the host path lives under /home/ubuntu, which is not
        // readable by the container's non-root ids (the boxes' file is 0600 for the provisioner user), and the
        // container drops every capability, so it cannot override that. Everything inside reads SA_STATE instead.
        binds.push(format!("{}:{GATEWAY_STATE_DIR}:ro", spec.state_root.display()));



        let mut env = vec![
            format!("INNER_NET={}.", spec.addresses.prefix),
            "PROVISIONER_POLICY=/etc/mihomo/policy.json".to_string(),
            format!("GATEWAY_ADDRESS={}", spec.addresses.gateway),
            format!("GATEWAY_CONTAINER_ADDRESS={}", spec.addresses.gateway_container),
            format!("INNER_SUBNET={}", spec.policy.network.subnet),
            format!("INNER_BRIDGE={}", spec.policy.network.bridge),
            format!("KERNEL_BINARY={}", spec.kernel.binary),
            format!("KERNEL_NAME={}", spec.kernel.name),
            format!("PROVISIONER_STATE_DIR={GATEWAY_STATE_DIR}"),
            format!("INJECT_CA_DIR=/var/lib/sa-ca"),
        ];
        env.sort();

        let labels = HashMap::from([
            (LABEL_OWNER.to_string(), "1".to_string()),
            (LABEL_SPEC.to_string(), spec_hash.to_owned()),
        ]);

        // The published ports are this container's own, on the outer network's NAT: the host needs only a route to reach
        // them, and a box's port is served by the forwarder rather than by Docker's own proxy (which cannot reach a box).
        let mut exposed: Vec<String> = Vec::new();
        let mut bindings: HashMap<String, Option<Vec<bollard::models::PortBinding>>> = HashMap::new();
        if let Some([first, last]) = spec.host_ports {
            for port in first..=last {
                if port == crate::ports::INTERNAL_RELAY_PORT {
                    continue; // The authenticated internal relay is reachable only on the outer bridge.
                }
                let key = format!("{port}/tcp");
                exposed.push(key.clone());
                bindings.insert(
                    key,
                    Some(vec![bollard::models::PortBinding {
                        host_ip: Some(spec.bind_host.clone()),
                        host_port: Some(port.to_string()),
                    }]),
                );
            }
        }

        let host_config = HostConfig {
            port_bindings: Some(bindings),
            cap_drop: Some(vec!["ALL".to_string()]),
            cap_add: Some(vec![
                "NET_ADMIN".to_string(),
                "NET_RAW".to_string(),
                "SETUID".to_string(),
                "SETGID".to_string(),
            ]),
            // The kernel device mihomo creates its TUN interface on. Without it mihomo starts and then fails to bring the
            // interface up, which leaves every box packet unroutable.
            devices: Some(vec![DeviceMapping {
                path_on_host: Some(TUN_DEVICE_PATH.to_string()),
                path_in_container: Some(TUN_DEVICE_PATH.to_string()),
                cgroup_permissions: Some("rwm".to_string()),
            }]),
            network_mode: Some(OUTER_NETWORK.to_string()),
            binds: Some(binds),
            sysctls: Some(HashMap::from([
                // Forwarding has to stay on: a TPROXY datagram is marked and delivered locally, and the kernel refuses
                // that delivery when forwarding is off — the counter climbs and nothing ever reaches mihomo.
                ("net.ipv4.ip_forward".to_string(), "1".to_string()),
                ("net.ipv4.conf.all.rp_filter".to_string(), "0".to_string()),
            ])),
            security_opt: Some(vec!["no-new-privileges".to_string()]),
            memory: Some(512 * 1024 * 1024),
            pids_limit: Some(256),
            restart_policy: Some(RestartPolicy {
                name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
                maximum_retry_count: None,
            }),
            log_config: Some(HostConfigLogConfig {
                typ: Some("json-file".to_string()),
                config: Some(HashMap::from([
                    ("max-size".to_string(), "20m".to_string()),
                    ("max-file".to_string(), "3".to_string()),
                ])),
            }),
            ..Default::default()
        };

        let body = ContainerCreateBody {
            image: Some(spec.image_id.clone()),
            labels: Some(labels),
            env: Some(env),
            exposed_ports: Some(exposed),
            host_config: Some(host_config),
            ..Default::default()
        };
        self.docker
            .create_container(Some(CreateContainerOptionsBuilder::default().name(GATEWAY_CONTAINER).build()), body)
            .await
            .with_context(|| format!("cannot create the {GATEWAY_CONTAINER} container"))?;

        self.docker
            .connect_network(
                &spec.policy.network.name,
                NetworkConnectRequest {
                    container: GATEWAY_CONTAINER.to_string(),
                    endpoint_config: Some(EndpointSettings {
                        ipam_config: Some(EndpointIpamConfig {
                            ipv4_address: Some(spec.addresses.gateway_container.clone()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                },
            )
            .await
            .with_context(|| format!("cannot attach {GATEWAY_CONTAINER} to {}", spec.policy.network.name))?;
        Ok(())
    }


}

/// The three directories the gateway container mounts: its configuration (read-only), mihomo's cache and the route
/// server's egress log.
pub fn gateway_dirs(state_dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        state_dir.join("gateway"),
        state_dir.join("gateway-state"),
        state_dir.join("gateway-egress"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_hash_tracks_image_id_and_mounted_binary_contents() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "network": {"name":"sa-net", "subnet":"172.30.0.0/24", "gateway":"172.30.0.1", "bridge":"br-sa"},
            "gateway": {"host":"172.30.0.1", "port":3427}
        })).unwrap();
        let dir = std::env::temp_dir().join(format!("sa-netd-spec-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let bin = dir.join("sa-dns");
        std::fs::write(&bin, b"old").unwrap();
        let mut spec = GatewaySpec {
            policy: &policy,
            addresses: &policy.addresses(),
            image_id: "sha256:old".into(),
            config_dir: dir.join("config"),
            state_dir: dir.join("state"),
            egress_dir: dir.join("egress"),
            kernel: crate::policy::Kernel::image_default(),
            state_root: dir.clone(),
            routes_bin: None,
            inject_bin: None,
            ca_dir: dir.join("ca"),
            forward_bin: None,
            dns_bin: Some(bin.clone()),
            host_ports: None,
            bind_host: policy.bind_host.clone(),
        };
        let original = spec.hash().unwrap();
        spec.image_id = "sha256:new".into();
        let new_image = spec.hash().unwrap();
        let replacement = dir.join("replacement");
        std::fs::write(&replacement, b"new").unwrap();
        std::fs::rename(&replacement, &bin).unwrap();
        let new_binary = spec.hash().unwrap();
        std::fs::remove_file(bin).unwrap();
        std::fs::remove_dir(dir).unwrap();

        assert_ne!(original, new_image);
        assert_ne!(new_image, new_binary);
    }
}

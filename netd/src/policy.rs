// What the network part of the policy says, and the addresses derived from it. The box network reserves three addresses:
// `.1` is the gateway every box routes through (the gateway container takes it), `.2` is the address Docker gives that
// container, and `.254` is the host's own address on the bridge, so published ports keep working.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Policy {
    pub network: Network,
    pub gateway: Gateway,
    /// Named domain rules a box's grant can refer to.
    #[serde(default)]
    pub domains: HashMap<String, Domain>,
    #[serde(default)]
    pub destinations: HashMap<String, Destination>,
    #[serde(default)]
    pub routes: HashMap<String, Route>,
    /// The host ports published for boxes, as `[first, last]`. The gateway publishes this whole range once, so a box
    /// created later needs no rebuild of the gateway — only a new entry in the forward table it reads.
    #[serde(default, rename = "hostPorts")]
    pub host_ports: Option<[u16; 2]>,
    /// The host address those ports are published on. Loopback unless the policy says otherwise: a box's port is for
    /// programs on the host, not for the network the host is on.
    #[serde(default = "default_bind_host", rename = "bindHost")]
    pub bind_host: String,
    /// The policy exactly as it was read. The route server inside the gateway reads this same file and needs fields this
    /// program does not care about (its listen address, token file, runtime, limits), so the copy it gets is the original
    /// text rather than a re-serialisation that would drop them.
    #[serde(skip)]
    pub raw: serde_json::Value,
}

/// A domain rule: the names it covers, the ports it allows, and — when the upstream needs a credential the box must not
/// hold — the header the gateway adds on its behalf.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Domain {
    pub hosts: Vec<String>,
    /// The ports a box may use; https and http when the rule does not say.
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    /// Present when the gateway adds a stored secret to the requests this rule covers. The box never holds the value:
    /// the connection is decrypted with the gateway's CA, the header is set, and it is re-encrypted to the server.
    #[serde(default)]
    pub inject: Option<Inject>,
    #[serde(default)]
    pub udp: bool,
}

impl Domain {
    pub fn is_public_web(&self) -> bool {
        self.hosts == ["*"]
            && self.inject.is_none()
            && !self.udp
            && self.ports.as_ref().is_none_or(|ports| {
                !ports.is_empty() && ports.iter().all(|port| matches!(port, 80 | 443))
            })
    }
}

/// Internal outbound CONNECT relay. The only HTTP proxy listener reachable by boxes is mihomo's box-http.
pub const PUBLIC_WEB_PORT: u16 = 7896;
pub const PUBLIC_WEB_TOKEN: &str = "sa-gateway-public-web";

/// Address ranges blocked by the gateway's legacy output filter and the public web relay.
pub const PRIVATE_RANGES: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// The header a rule adds, and which stored secret goes in it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Inject {
    /// The header to set, e.g. `authorization`.
    pub header: String,
    /// What goes before the secret, e.g. `Bearer `.
    #[serde(default)]
    pub prefix: Option<String>,
    /// The name of the stored secret whose value is the credential.
    pub secret: String,
    /// Allow this over plain http as well, where the value travels unencrypted.
    #[serde(default)]
    pub plain: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Network {
    /// The box network's Docker name.
    pub name: String,
    /// e.g. `172.30.0.0/24`; the code assumes a /24 because `.1`, `.2` and `.254` are derived from it.
    pub subnet: String,
    /// The address every box routes through. The gateway container takes it; the host does not hold it.
    pub gateway: String,
    /// The Linux bridge device Docker creates for the network.
    pub bridge: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gateway {
    /// The address the gateway container answers on: same as `network.gateway`.
    pub host: String,
    /// The gateway's own HTTP listener (route requests).
    pub port: u16,
    /// Servers the gateway resolves names through.
    #[serde(default = "default_dns")]
    pub upstream_dns: Vec<String>,

    /// Which proxy kernel to run, the way OpenClash lets one pick an core. Absent means the image's own, which is mihomo.
    #[serde(default)]
    pub kernel: Option<Kernel>,
}

/// The proxy kernel inside the gateway container.
///
/// The image carries mihomo, so a default deployment names nothing and works. A different kernel is a binary on the host
/// mounted over the image's, which is how meow-rs or a pinned mihomo build would be tried without rebuilding: `path` is
/// what gets mounted, `binary` is where the entrypoint runs it from inside the container.
///
/// Only kernels that read mihomo's configuration language can be swapped in as they are; the configuration sa-netd writes
/// is mihomo's, and the gateway script assumes the transparent listener's behaviour matches.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Kernel {
    /// A name for the log and the status output: `mihomo`, `meow`, `mihomo-1.18`, whatever identifies the build.
    #[serde(default = "default_kernel_name")]
    pub name: String,
    /// A host path to mount over the image's kernel. Absent means the image's own is used.
    #[serde(default)]
    pub path: Option<String>,
    /// Where the entrypoint finds the kernel inside the container.
    #[serde(default = "default_kernel_binary")]
    pub binary: String,
}

fn default_kernel_name() -> String {
    "mihomo".to_string()
}

fn default_kernel_binary() -> String {
    "/usr/local/bin/mihomo".to_string()
}

impl Kernel {
    /// The kernel the image ships, used when the policy names none.
    pub fn image_default() -> Self {
        Self {
            name: default_kernel_name(),
            path: None,
            binary: default_kernel_binary(),
        }
    }
}

fn default_dns() -> Vec<String> {
    vec!["8.8.8.8".into(), "1.1.1.1".into()]
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Destination {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Route {
    pub upstream: String,
}

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}

impl Policy {
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let raw: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not JSON", path.display()))?;
        let mut policy: Policy = serde_json::from_str(&text)
            .with_context(|| format!("{} is not a policy", path.display()))?;
        policy.raw = raw;
        policy.check()?;
        Ok(policy)
    }

    fn check(&self) -> Result<()> {
        let subnet = Ipv4Addr::from(
            self.network
                .subnet
                .split('/')
                .next()
                .unwrap_or_default()
                .parse::<Ipv4Addr>()
                .ok()
                .context("network.subnet is not an address")?,
        );
        if !self.network.subnet.ends_with("/24") || subnet.octets()[3] != 0 {
            bail!("network.subnet must be a /24 whose last octet is 0, got {}", self.network.subnet);
        }
        let gateway: Ipv4Addr = self.network.gateway.parse().context("network.gateway is not an address")?;
        if gateway.octets()[..3] != subnet.octets()[..3] || gateway.octets()[3] != 1 {
            bail!("network.gateway must be .1 of the subnet, got {}", self.network.gateway);
        }
        if self.gateway.host != self.network.gateway {
            bail!("gateway.host {} must be the network's gateway {}", self.gateway.host, self.network.gateway);
        }
        // Docker takes this string as it is: a name, or an empty string, would publish on every address.
        if self.bind_host.parse::<Ipv4Addr>().is_err() {
            bail!("bindHost must be an IPv4 address such as 127.0.0.1, got {:?}", self.bind_host);
        }
        for (name, domain) in &self.domains {
            if domain.hosts.iter().any(|host| host == "*") && !domain.is_public_web() {
                bail!("domain rule {name}: '*' must be the only host and can only allow TCP ports 80 and 443 without injection");
            }
        }
        Ok(())
    }

    pub fn addresses(&self) -> Addresses {
        let prefix = self.network.subnet.rsplitn(2, '.').nth(1).unwrap_or("172.30.0").to_string();
        Addresses {
            gateway: format!("{prefix}.1"),
            gateway_container: format!("{prefix}.2"),
            host: format!("{prefix}.254"),
            prefix,
        }
    }
}

/// The addresses reserved in the box network.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Addresses {
    /// `.1`, the boxes' default gateway, held by the gateway container.
    pub gateway: String,
    /// `.2`, the address Docker itself puts on the gateway container.
    pub gateway_container: String,
    /// `.254`, the host's address on the bridge.
    pub host: String,
    /// `172.30.0`, the first three octets.
    pub prefix: String,
}

/// The name Docker gives the gateway container, and the labels this program uses to recognise its own work.
pub const GATEWAY_CONTAINER: &str = "sa-gateway";
/// The gateway image: Ubuntu with the mihomo kernel. meow-rs was tried and dropped: its tproxy listener never received
/// a datagram here, and the mihomo kernel handles both TCP (REDIRECT) and UDP (TPROXY) with the same configuration.
pub const GATEWAY_IMAGE: &str = "sa-gateway:mihomo";
pub const LABEL_OWNER: &str = "provisioner.gateway";
pub const LABEL_SPEC: &str = "provisioner.gateway.spec";
/// The outer network gives the gateway container its route to the world; the box network is the inner one and has no NAT.
pub const OUTER_NETWORK: &str = "sa-gateway-up";
pub const OUTER_SUBNET: &str = "172.31.0.0/24";

#[cfg(test)]
mod bind_host_tests {
    use super::*;

    fn policy(extra: &str) -> Result<Policy> {
        let text = format!(
            r#"{{"network":{{"name":"sa-net","subnet":"172.30.0.0/24","gateway":"172.30.0.1","bridge":"br-sa"}},"gateway":{{"host":"172.30.0.1","port":3427}}{extra}}}"#
        );
        let policy: Policy = serde_json::from_str(&text)?;
        policy.check()?;
        Ok(policy)
    }

    #[test]
    fn a_policy_without_bind_host_publishes_on_loopback() {
        assert_eq!(policy("").unwrap().bind_host, "127.0.0.1");
    }

    #[test]
    fn the_policy_bind_host_is_used() {
        assert_eq!(policy(r#","bindHost":"203.0.113.128""#).unwrap().bind_host, "203.0.113.128");
    }

    #[test]
    fn a_bind_host_that_is_not_an_address_is_refused() {
        for bad in ["", "localhost", "127.0.0.1:80", "::1", "1.2.3"] {
            let error = policy(&format!(r#","bindHost":"{bad}""#)).unwrap_err().to_string();
            assert!(error.contains("bindHost"), "{bad}: {error}");
        }
    }

    #[test]
    fn public_wildcard_cannot_inject_allow_udp_or_add_ports() {
        policy(r#", "domains":{"web":{"hosts":["*"],"ports":[80,443]}}"#).unwrap();
        for rule in [
            r#"{"hosts":["*","github.com"]}"#,
            r#"{"hosts":["*"],"ports":[22]}"#,
            r#"{"hosts":["*"],"ports":[]}"#,
            r#"{"hosts":["*"],"udp":true}"#,
            r#"{"hosts":["*"],"inject":{"header":"authorization","secret":"github"}}"#,
        ] {
            let error = policy(&format!(r#","domains":{{"web":{rule}}}"#)).unwrap_err().to_string();
            assert!(error.contains("without injection"), "{rule}: {error}");
        }
    }
}

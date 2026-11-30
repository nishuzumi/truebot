// sa-netd: the boxes' network, in one place.
//
// What it guarantees, and the only reason it exists:
//  - every box packet reaches the gateway container, because that container holds the box network's gateway address and
//    the host holds no address on the bridge (`inhibit_ipv4`);
//  - a box cannot reach another box, because the host's DOCKER-USER chain drops packets whose source and destination are
//    both on the box network, while letting the gateway's own traffic through;
//  - the gateway is the only thing that reaches the world, through the outer network's NAT.
//
// Docker is driven through bollard; the host firewall through `sudo -n iptables`; everything else is file work.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

mod antispoof;
mod config;
mod docker;
mod firewall;
mod policy;
// Only part of this module is used here (`sa-api` uses the rest), so the claims machinery would read as dead code.
#[allow(dead_code)]
mod ports;

use docker::{gateway_dirs, DockerNet, GatewaySpec};
use policy::{Policy, GATEWAY_CONTAINER};

#[derive(Parser)]
#[command(
    name = "sa-netd",
    version,
    about = "The boxes' network: a gateway container every packet reaches, and no box-to-box traffic."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the networks, the gateway container and the host rules that are missing. Safe to run repeatedly.
    Ensure {
        /// The policy JSON (the network block and the rules).
        #[arg(long)]
        policy: PathBuf,
        /// Where the gateway's configuration, cache and egress log live.
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Print what is in place as JSON.
    Status {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Remove the host rules and the gateway container this program made. The box network itself is left alone.
    Clean {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Ensure { policy, state_dir } => ensure(&policy, &state_dir).await,
        Command::Status { policy, state_dir } => status(&policy, &state_dir).await,
        Command::Clean { policy, state_dir } => clean(&policy, &state_dir).await,
    }
}

async fn ensure(policy_path: &Path, state_dir: &Path) -> Result<()> {
    let policy = Policy::read(policy_path)?;
    let addresses = policy.addresses();
    let (config_dir, cache_dir, egress_dir) = gateway_dirs(state_dir);
    let ca_dir = state_dir.join("inject-ca");
    for dir in [&config_dir, &cache_dir, &egress_dir, &ca_dir] {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }

    // The boxes and their grants decide the rules; an unreadable file means no box is allowed anything, which fails
    // closed rather than open.
    let boxes_path = state_dir.join("boxes.json");
    let boxes = read_boxes(&boxes_path);
    // The forward table comes from what boxes have *claimed*, not from anything configured: an agent's port is chosen at
    // run time, so the claims file is the only place that knows it.
    let forwards = ports::forwards(&ports::read(state_dir), &ports::read_boxes(state_dir));
    // sa-inject reads the secrets inside the gateway container, where the state directory is mounted at its own path; the
    // host path does not exist there, and every injecting rule would fail with "secret is not set".
    let secrets_in_gateway = Path::new(docker::GATEWAY_STATE_DIR).join("secrets.json");
    let written = config::write_gateway_files(&config_dir, &policy, &boxes, &secrets_in_gateway, &forwards, state_dir)?;

    // The CA the boxes trust for injected hosts: sa-inject signs the names it decrypts with it, so a box that does not
    // trust this certificate sees a TLS error instead of a request carrying the gateway's secret.
    let trust = ensure_trust(&ca_dir);

    let net = DockerNet::connect().await?;

    let spec = GatewaySpec {
        policy: &policy,
        addresses: &addresses,
        image_id: net.gateway_image_id().await?,
        config_dir: config_dir.clone(),
        state_dir: cache_dir.clone(),
        egress_dir: egress_dir.clone(),
        kernel: policy.gateway.kernel.clone().unwrap_or_else(policy::Kernel::image_default),
        state_root: state_dir.to_path_buf(),
        routes_bin: sibling("sa-routes"),
        inject_bin: sibling("sa-inject"),
        ca_dir: ca_dir.clone(),
        forward_bin: sibling("sa-forward"),
        dns_bin: sibling("sa-dns"),
        host_ports: policy.host_ports,
        bind_host: policy.bind_host.clone(),
    };
    let want = spec.hash()?;
    let outer_created = net.ensure_outer_network().await?;
    let network = net.ensure_box_network(&policy).await?;

    // A container built from a different spec (image, mounts, capabilities) is replaced: the boxes lose their network for
    // about a second, which is the honest cost of never running a stale gateway.
    let present = net.container_spec().await;
    let mut replaced = false;
    let mut started = false;
    if present.as_deref() != Some(want.as_str()) {
        if present.is_some() {
            net.remove_container().await?;
            replaced = true;
        }
        net.create_gateway(&spec, &want).await?;
    }
    // A container that was just created is still stopped, and one left over from a reboot is too: either way it runs.
    if !net.container_running().await {
        net.start_gateway().await?;
        started = true;
    }

    // A gateway that just started runs the script from its entrypoint. One that was already running keeps the rules it
    // started with, so a changed script (a route or destination that adds an address the gateway may dial) is run again in
    // it. The script is written to be re-run safely: no rule is ever removed and re-added, and the output filter is
    // swapped in one transaction. If it fails anyway, the previous rules stay in force and the caller is told plainly that
    // the gateway has to be recreated.
    let mut script_rerun: Option<Value> = None;
    if written.script_changed && !started {
        let (code, output) = net.exec_in_gateway(&["sh", "/etc/mihomo/network.sh"]).await?;
        let tail: String = output.chars().rev().take(400).collect::<Vec<_>>().into_iter().rev().collect();
        script_rerun = Some(json!({ "exitCode": code, "output": tail.trim() }));
        if code != 0 {
            anyhow::bail!(
                "network.sh failed in the running gateway (exit {code}): {}; its previous rules are still in force. Recreate the gateway to apply the new ones: docker rm -f sa-gateway, then any change that syncs",
                tail.trim()
            );
        }
    }

    // A route to the gateway, not an address: the host is a client of the gateway's services (route server, control API,
    // DNS) and must reach `172.30.0.1`, but it must not itself appear on the box network.
    firewall::add_host_route(&policy.network.bridge, &policy.network.subnet)?;
    let host_rules = firewall::ensure_box_chain(
        &policy.network.subnet,
        &policy.network.gateway,
        &policy.network.bridge,
        &addresses.gateway_container,
    )?;
    // The bridge switches box-to-box frames itself, so the host firewall above never sees them (no br_netfilter): bridge
    // port isolation is what keeps one box from reaching another. A failure is reported, not fatal: it must not stop the
    // configuration above from applying, and it never isolates the gateway's own port.
    let isolation = match net.exec_in_gateway(&["sh", "-c", "cat /sys/class/net/*/iflink"]).await {
        Ok((0, text)) => firewall::isolate_box_ports(&policy.network.bridge, &firewall::parse_iflinks(&text))
            .map_err(|error| format!("{error:#}")),
        Ok((code, text)) => Err(format!("cannot read the gateway's interfaces (exit {code}): {}", text.trim())),
        Err(error) => Err(format!("cannot read the gateway's interfaces: {error:#}")),
    };
    if let Err(error) = &isolation {
        eprintln!("port isolation: {error}");
    }

    let (anti_spoof, gateway_started_at) = if std::path::Path::new(antispoof::NETNS).is_dir() {
        let (ports, started_at) = antispoof::ensure_bridge(&net, &policy.network.name, &policy.network.bridge).await?;
        (json!({ "active": true, "protectedBoxes": ports.len(), "protectedIps": ports.iter().map(|port| port.ip).collect::<Vec<_>>() }), Some(started_at))
    } else {
        (json!({ "active": false, "protectedBoxes": 0, "protectedIps": [] }), None)
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "gateway": {
                "container": GATEWAY_CONTAINER,
                "gatewayAddress": addresses.gateway,
                "containerAddress": addresses.gateway_container,
                "replaced": replaced,
                "spec": want,
                "startedAt": gateway_started_at,
            },
            "network": {
                "name": policy.network.name,
                "subnet": policy.network.subnet,
                "bridge": policy.network.bridge,
                "created": network.created,
                "hostAddress": format!("{}/24", addresses.host),
            },
            "outer": { "name": policy::OUTER_NETWORK, "created": outer_created },
            "files": { "configChanged": written.config_changed, "scriptChanged": written.script_changed },
            // Present when the changed script was run again in the running gateway; absent when it did not change or the
            // gateway had just started (its entrypoint ran it).
            "networkScript": script_rerun,
            // The certificate bundle a box has to use as its system store. The provisioner mounts it when it creates a
            // box, which is what makes an injected https request verifiable to the box.
            "trustBundle": trust.map(|path| path.display().to_string()),
            "hostRules": host_rules,
            "antiSpoof": anti_spoof,
            "portIsolation": match &isolation { Ok(ports) => json!({ "ok": true, "ports": ports }), Err(error) => json!({ "ok": false, "error": error }) },
            "boxes": boxes.iter().map(|(ip, allow)| json!({ "ip": ip, "allow": allow })).collect::<Vec<_>>(),
        }))?
    );
    Ok(())
}

async fn status(policy_path: &Path, state_dir: &Path) -> Result<()> {
    let policy = Policy::read(policy_path)?;
    let addresses = policy.addresses();
    let net = DockerNet::connect().await?;
    let (config_dir, _, _) = gateway_dirs(state_dir);
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "gateway": {
                "container": GATEWAY_CONTAINER,
                "present": net.container_spec().await.is_some(),
                "running": net.container_running().await,
                "gatewayAddress": addresses.gateway,
                "containerAddress": addresses.gateway_container,
            },
            "network": {
                "name": policy.network.name,
                "exists": net.network_exists(&policy.network.name).await,
                "inhibitIpv4": net.network_options(&policy.network.name).await
                    .and_then(|options| options.get("com.docker.network.bridge.inhibit_ipv4").cloned()),
            },
            "hostRules": { "hooked": firewall::chain_hooked(), "rules": firewall::box_chain_rules() },
            "portIsolation": firewall::bridge_ports(&policy.network.bridge).map(|ports| ports.iter()
                .map(|port| format!("{} ifindex={} isolated={}", port.name, port.ifindex, port.isolated)).collect::<Vec<_>>())
                .unwrap_or_default(),
            "files": {
                "config": config_dir.join("config.yaml").exists(),
                "script": config_dir.join("network.sh").exists(),
            },
        }))?
    );
    Ok(())
}

async fn clean(policy_path: &Path, state_dir: &Path) -> Result<()> {
    let policy = Policy::read(policy_path)?;
    let net = DockerNet::connect().await?;
    if net.container_spec().await.is_some() {
        net.remove_container().await?;
    }
    firewall::clean_host(&policy.network.bridge, &policy.network.subnet);
    let (config_dir, _, _) = gateway_dirs(state_dir);
    println!(
        "{}",
        json!({
            "removed": { "container": GATEWAY_CONTAINER, "hostRules": true },
            "kept": { "network": policy.network.name, "config": config_dir.display().to_string() },
        })
    );
    Ok(())
}


/// The boxes and their grants. An absent or unreadable file yields nothing: no box, no rule, nothing allowed.
fn read_boxes(path: &Path) -> Vec<(String, Vec<String>)> {
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    let Ok(Value::Array(boxes)) = serde_json::from_str::<Value>(&text) else { return Vec::new() };
    boxes
        .into_iter()
        .filter_map(|entry| {
            let ip = entry.get("ip")?.as_str()?.to_string();
            // A box's grants are rule names; an older file lists them as plain strings under `allow`.
            let allow = entry
                .get("allow")
                .and_then(|value| value.as_array())
                .map(|names| {
                    names
                        .iter()
                        .filter_map(|name| match name {
                            Value::String(text) => Some(text.clone()),
                            other => other.get("name")?.as_str().map(str::to_string),
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some((ip, allow))
        })
        .collect()
}

/// Creates the CA sa-inject signs with (once; an existing one is kept, so the boxes' trust survives a restart) and the
/// bundle a box uses as its system store: the host's roots plus this CA. The key stays in the state directory, which is
/// mounted into the gateway but never into a box; the boxes get the certificate only.
fn ensure_trust(ca_dir: &Path) -> Option<PathBuf> {
    let inject = sibling("sa-inject")?;
    // Its own output is captured, not inherited: `ensure` prints JSON on stdout and the tool announces itself there.
    let output = std::process::Command::new(&inject)
        .arg("init-ca")
        .arg(ca_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let ca = std::fs::read_to_string(ca_dir.join("ca.crt")).ok()?;
    let system = std::fs::read_to_string("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default();
    let bundle = format!("{}\n# sa-gateway inject CA\n{ca}", system.trim_end());
    let path = ca_dir.join("bundle.pem");
    let _ = std::fs::write(&path, bundle);
    let _ = std::fs::write(ca_dir.join("ca.pub.crt"), &ca);
    Some(path)
}

/// A binary built next to this one. The provisioner's programs ship together, so `sa-routes` and `sa-inject` are found
/// beside `sa-netd` without configuration; a missing one is simply not mounted.

fn sibling(name: &str) -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}



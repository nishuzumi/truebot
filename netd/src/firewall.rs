// The host side of the boxes' network. Docker puts every box packet through the host's FORWARD chain even when both ends
// are on the same bridge, so the host firewall is where "a box reaches the gateway and nothing else" is enforced.
//
// The rules live in one chain of our own, `SA-BOX`, reached from Docker's `DOCKER-USER` (the chain Docker promises never to
// touch). Rebuilding the chain as a whole keeps the order, which matters: the two ACCEPT entries must come before the DROP.
//
// Everything here needs root. On the host that means `sudo -n` (the provisioner's usual contract: passwordless sudo); in
// the control container the process already runs as root, and sudo is not installed there, so the program is called
// directly. One helper decides, so no call site has to know which environment it is in.
use anyhow::{Context, Result};
use std::process::Command;
use std::{io::Write, net::Ipv4Addr, process::Stdio};

const ANTI_SPOOF: &str = "SA-BOX-ANTISPOOF";

pub struct BoxPort {
    pub index: u32,
    pub name: String,
    pub ip: Ipv4Addr,
    pub mac: String,
}

fn anti_spoof_rules(bridge: &str, gateway: Option<u32>, boxes: &[BoxPort]) -> String {
    let mut script = format!("add table bridge {ANTI_SPOOF}\ndelete table bridge {ANTI_SPOOF}\n");
    script.push_str(&format!("table bridge {ANTI_SPOOF} {{\n chain ingress {{\n  type filter hook prerouting priority -300; policy accept;\n"));
    if let Some(gateway) = gateway {
        script.push_str(&format!("  meta ibrname {bridge:?} meta iif {gateway} accept\n"));
    }
    for BoxPort { index, name, ip, mac } in boxes {
        let ingress = format!("meta ibrname {bridge:?} meta iif {index} iifname {name:?}");
        script.push_str(&format!("  {ingress} ether saddr {mac} ip saddr {ip} accept\n"));
        script.push_str(&format!("  {ingress} ether saddr {mac} arp saddr ether {mac} arp saddr ip {ip} accept\n"));
    }
    script.push_str(&format!("  meta ibrname {bridge:?} drop\n }}\n}}\n"));
    script
}

/// Apply one atomic transaction before bridge forwarding, local delivery, or source MAC learning.
pub fn ensure_anti_spoof(bridge: &str, gateway: Option<u32>, boxes: &[BoxPort]) -> Result<()> {
    let script = anti_spoof_rules(bridge, gateway, boxes);
    let mut child = privileged("nft", &["-f", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let write = child.stdin.take().context("nft stdin")?.write_all(script.as_bytes());
    let output = child.wait_with_output()?;
    anyhow::ensure!(output.status.success(), "{ANTI_SPOOF}: {}", String::from_utf8_lossy(&output.stderr).trim());
    Ok(write?)
}

pub fn bridge_links(bridge: &str) -> Result<String> {
    sudo("ip", &["-o", "link", "show", "master", bridge])
}

/// The chain this program owns inside `DOCKER-USER`.
pub const CHAIN: &str = "SA-BOX";

/// The chain that closes the path the FORWARD chain cannot see: a box reaching the host's own bridge address.
pub const INPUT_CHAIN: &str = "SA-BOX-IN";

/// True when the effective user is root, read from `/proc/self/status` (no extra dependency).
fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| text.lines().find(|line| line.starts_with("Uid:")).map(str::to_string))
        .and_then(|line| line.split_whitespace().nth(2).map(str::to_string))
        .map(|uid| uid == "0")
        .unwrap_or(false)
}

/// A command that touches the network namespace, run directly as root or through `sudo -n` otherwise.
fn privileged(program: &str, args: &[&str]) -> Command {
    if is_root() {
        let mut command = Command::new(program);
        command.args(args);
        command
    } else {
        let mut command = Command::new("sudo");
        command.arg("-n").arg(program).args(args);
        command
    }
}

fn sudo(program: &str, args: &[&str]) -> Result<String> {
    let out = privileged(program, args)
        .output()
        .with_context(|| format!("cannot run {program} {}", args.join(" ")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("{program} {} failed: {}", args.join(" "), err.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Runs iptables and ignores a failure: used where "the rule was already gone" is the expected answer.
fn iptables_ignore(args: &[&str]) {
    let _ = privileged("iptables", args).output();
}

fn iptables(args: &[&str]) -> Result<String> {
    sudo("iptables", args)
}

/// True when the exact rule is present in the chain (`iptables -C` exits 0 for a match).
fn has_rule(chain: &str, rule: &[&str]) -> bool {
    let mut args = vec!["-C", chain];
    args.extend_from_slice(rule);
    privileged("iptables", &args)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// A route to the box network, and *only* a route: the host holds no address there.
///
/// It needs one because the gateway container answers on `172.30.0.1` — the route server, the control API, the DNS — and
/// the host is one of its clients. Giving the host an address as well would also publish boxes' own ports through Docker's
/// proxy, which fails anyway (the box's reply to a host address outside the box subnet is reset by the host), and would
/// put an address on the box network that a box could try to reach. The route is enough.
pub fn add_host_route(dev: &str, subnet: &str) -> Result<()> {
    sudo("ip", &["route", "replace", subnet, "dev", dev])
        .with_context(|| format!("cannot route {subnet} through {dev}"))?;
    Ok(())
}

pub fn remove_host_route(dev: &str, subnet: &str) {
    let _ = privileged("ip", &["route", "del", subnet, "dev", dev]).output();
}

/// Rebuilds `SA-BOX` for one box network and makes sure `DOCKER-USER` reaches it.
///
/// The three rules, in order:
///  1. packets to the gateway's address are let through (the rules that follow would otherwise drop them);
///  2. packets from the gateway's address are let through (mihomo's replies carry it as the source);
///  3. packets whose source *and* destination are both on the box network are dropped: that is one box talking to
///     another. A box's outbound packet has a destination off the subnet, so it does not match, and neither does a reply.
///
/// Getting this wrong is easy and the failure is silent: dropping by interface alone (`-i br-sa -o br-sa -j DROP`)
/// takes the gateway down with it, and dropping by destination alone takes mihomo's replies down, so every request hangs
/// after its SYN.
pub fn ensure_box_chain(subnet: &str, gateway: &str, bridge: &str, gateway_container: &str) -> Result<Vec<String>> {
    // Both of the gateway container's addresses are exempt. `gateway` (`.1`) is what a box talks to; `gateway_container`
    // (`.2`) is what the container's own connections come from — the port forwarder dialling a box, above all. Exempting
    // only `.1` leaves the gateway unable to reach the boxes it serves, which looks like the forwarder silently failing.
    let rules: Vec<Vec<&str>> = vec![
        vec!["-i", bridge, "-o", bridge, "-d", gateway, "-j", "ACCEPT"],
        vec!["-i", bridge, "-o", bridge, "-s", gateway, "-j", "ACCEPT"],
        vec!["-i", bridge, "-o", bridge, "-d", gateway_container, "-j", "ACCEPT"],
        vec!["-i", bridge, "-o", bridge, "-s", gateway_container, "-j", "ACCEPT"],
        vec!["-i", bridge, "-o", bridge, "-s", subnet, "-d", subnet, "-j", "DROP"],
    ];

    // A chain that does not exist yet is created; an existing one is emptied so the order is exactly the list above.
    // `-N` fails when the chain is already there, which is the ordinary case on a second run.
    if iptables(&["-N", CHAIN]).is_err() && iptables(&["-L", CHAIN]).is_err() {
        anyhow::bail!("cannot create the {CHAIN} chain");
    }
    iptables(&["-F", CHAIN]).with_context(|| format!("cannot empty the {CHAIN} chain"))?;
    for rule in &rules {
        let mut args = vec!["-A", CHAIN];
        args.extend_from_slice(rule);
        iptables(&args).with_context(|| format!("cannot add `{}` to {CHAIN}", rule.join(" ")))?;
    }

    // DOCKER-USER must reach the chain first, before Docker's own forwarding decisions.
    if !has_rule("DOCKER-USER", &["-j", CHAIN]) {
        iptables(&["-I", "DOCKER-USER", "1", "-j", CHAIN])
            .with_context(|| format!("cannot hook {CHAIN} into DOCKER-USER"))?;
    }

    // No INPUT chain is needed any more. It existed to close the hole the host's own address on the box bridge made — a
    // box could reach every service the host listens on (sshd above all) and the FORWARD rules never saw it, because a
    // packet addressed to the host is delivered locally. The host holds no address there now, so the hole is gone.
    // Any chain left by an earlier version is removed, or it would keep filtering traffic for a network it no longer serves.
    if has_rule("INPUT", &["-j", INPUT_CHAIN]) {
        iptables_ignore(&["-D", "INPUT", "-j", INPUT_CHAIN]);
    }
    iptables_ignore(&["-F", INPUT_CHAIN]);
    iptables_ignore(&["-X", INPUT_CHAIN]);

    Ok(rules.iter().map(|rule| format!("{CHAIN} {}", rule.join(" "))).collect())
}

/// What the chain currently holds, for `status`.
pub fn box_chain_rules() -> Vec<String> {
    iptables(&["-S", CHAIN])
        .map(|text| {
            text.lines()
                .filter(|line| line.starts_with("-A "))
                .map(|line| line.trim_start_matches("-A ").to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// True when `DOCKER-USER` still reaches our chain.
pub fn chain_hooked() -> bool {
    has_rule("DOCKER-USER", &["-j", CHAIN])
}


pub fn clean_host(bridge: &str, subnet: &str) {
    let _ = privileged("nft", &["delete", "table", "bridge", ANTI_SPOOF]).output();
    unisolate_all(bridge);
    if chain_hooked() {
        iptables_ignore(&["-D", "DOCKER-USER", "-j", CHAIN]);
    }
    iptables_ignore(&["-F", CHAIN]);
    iptables_ignore(&["-X", CHAIN]);
    if has_rule("INPUT", &["-j", INPUT_CHAIN]) {
        iptables_ignore(&["-D", "INPUT", "-j", INPUT_CHAIN]);
    }
    iptables_ignore(&["-F", INPUT_CHAIN]);
    iptables_ignore(&["-X", INPUT_CHAIN]);
    remove_host_route(bridge, subnet);
}

/// One port of the box bridge, as the host's sysfs shows it (read-only is enough to read it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgePort {
    pub name: String,
    pub ifindex: u32,
    pub isolated: bool,
}

/// The ports of `bridge` and whether each is isolated.
pub fn bridge_ports(bridge: &str) -> Result<Vec<BridgePort>> {
    let dir = format!("/sys/class/net/{bridge}/brif");
    let mut ports = Vec::new();
    for entry in std::fs::read_dir(&dir).with_context(|| format!("cannot list {dir}"))? {
        let name = entry?.file_name().to_string_lossy().to_string();
        let read = |file: &str| std::fs::read_to_string(format!("/sys/class/net/{name}/{file}")).map(|text| text.trim().to_string());
        let ifindex = read("ifindex").with_context(|| format!("cannot read the ifindex of {name}"))?.parse().context("ifindex")?;
        let isolated = read("brport/isolated").map(|value| value == "1").unwrap_or(false);
        ports.push(BridgePort { name, ifindex, isolated });
    }
    ports.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ports)
}

/// Which ports must change so that every box port is isolated and the gateway's is not. Isolated ports cannot reach each
/// other, only a port that is not isolated: with only the gateway's port left open, a box reaches the gateway and no other
/// box. The gateway's port is the one whose ifindex is the peer (`iflink`) of one of the gateway container's interfaces.
///
/// Exactly one such port must be found. With none, or several, nothing is changed: isolating the gateway's own port would
/// cut every box off, which is worse than leaving the boxes able to reach each other until this is looked at.
pub fn plan_isolation(ports: &[BridgePort], gateway_links: &[u32]) -> Result<Vec<(String, bool)>> {
    let gateway: Vec<&BridgePort> = ports.iter().filter(|port| gateway_links.contains(&port.ifindex)).collect();
    if gateway.len() != 1 {
        anyhow::bail!(
            "expected exactly one bridge port belonging to the gateway, found {} (gateway links {:?}); port isolation left as it is",
            gateway.len(),
            gateway_links
        );
    }
    let gateway_index = gateway[0].ifindex;
    Ok(ports
        .iter()
        .filter_map(|port| {
            let want = port.ifindex != gateway_index;
            (port.isolated != want).then(|| (port.name.clone(), want))
        })
        .collect())
}

/// Isolates every box port of `bridge` and keeps the gateway's port open. Done through netlink (`bridge link set`), since
/// sysfs is read-only in the control container. Answers one line per port, as it now is.
pub fn isolate_box_ports(bridge: &str, gateway_links: &[u32]) -> Result<Vec<String>> {
    let ports = bridge_ports(bridge)?;
    for (name, isolated) in plan_isolation(&ports, gateway_links)? {
        sudo("bridge", &["link", "set", "dev", &name, "isolated", if isolated { "on" } else { "off" }])
            .with_context(|| format!("cannot set isolation of {name}"))?;
    }
    Ok(bridge_ports(bridge)?
        .iter()
        .map(|port| format!("{} ifindex={} isolated={}{}", port.name, port.ifindex, if port.isolated { "on" } else { "off" },
            if gateway_links.contains(&port.ifindex) { " (gateway)" } else { "" }))
        .collect())
}

/// Turns isolation off on every port: used when the box network is taken down.
fn unisolate_all(bridge: &str) {
    for port in bridge_ports(bridge).unwrap_or_default() {
        if port.isolated {
            let _ = privileged("bridge", &["link", "set", "dev", &port.name, "isolated", "off"]).output();
        }
    }
}

/// The gateway's interface peers from `cat /sys/class/net/*/iflink` run inside it.
pub fn parse_iflinks(text: &str) -> Vec<u32> {
    text.split_whitespace().filter_map(|word| word.parse().ok()).collect()
}

#[cfg(test)]
mod isolation_tests {
    use super::*;

    #[test]
    fn spoof_filter_allows_only_a_ports_ipv4_and_arp_identity() {
        let box_port = BoxPort { index: 7, name: "vethbox".into(), ip: "172.30.0.5".parse().unwrap(), mac: "02:42:ac:1e:00:05".into() };
        let rules = anti_spoof_rules("br-sa", Some(6), &[box_port]);
        assert!(rules.contains("hook prerouting"));
        assert!(rules.contains("meta iif 6 accept"));
        let allows: Vec<_> = rules.lines().filter(|line| line.contains("meta iif 7")).map(str::trim).collect();
        assert_eq!(allows, [
            r#"meta ibrname "br-sa" meta iif 7 iifname "vethbox" ether saddr 02:42:ac:1e:00:05 ip saddr 172.30.0.5 accept"#,
            r#"meta ibrname "br-sa" meta iif 7 iifname "vethbox" ether saddr 02:42:ac:1e:00:05 arp saddr ether 02:42:ac:1e:00:05 arp saddr ip 172.30.0.5 accept"#,
        ]);
        assert_eq!(rules.lines().rev().nth(2).map(str::trim), Some(r#"meta ibrname "br-sa" drop"#));
    }

    fn port(name: &str, ifindex: u32, isolated: bool) -> BridgePort {
        BridgePort { name: name.into(), ifindex, isolated }
    }

    #[test]
    fn every_box_port_is_isolated_and_the_gateway_port_is_not() {
        let ports = [port("veth-a", 10, false), port("veth-gw", 51, true), port("veth-b", 130, false)];
        // The gateway's interfaces: lo (1), eth0 peer 50, eth1 peer 51, mihomo0 (4).
        let plan = plan_isolation(&ports, &[1, 50, 51, 4]).unwrap();
        assert_eq!(plan, vec![("veth-a".to_string(), true), ("veth-gw".to_string(), false), ("veth-b".to_string(), true)]);
    }

    #[test]
    fn nothing_changes_when_already_right() {
        let ports = [port("veth-a", 10, true), port("veth-gw", 51, false)];
        assert!(plan_isolation(&ports, &[51]).unwrap().is_empty());
    }

    #[test]
    fn without_exactly_one_gateway_port_nothing_is_touched() {
        let ports = [port("veth-a", 10, false), port("veth-b", 11, false)];
        assert!(plan_isolation(&ports, &[50]).is_err(), "no gateway port");
        assert!(plan_isolation(&ports, &[10, 11]).is_err(), "two gateway ports");
        assert!(plan_isolation(&ports, &[]).is_err(), "gateway links unknown");
    }

    #[test]
    fn iflinks_are_parsed() {
        assert_eq!(parse_iflinks("50\n51\n1\n4\n"), vec![50, 51, 1, 4]);
        assert_eq!(parse_iflinks("cat: x: No such file\n51\n"), vec![51]);
    }
}

use anyhow::{ensure, Context, Result};
use bollard::query_parameters::{InspectContainerOptions, InspectNetworkOptions};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use crate::docker::DockerNet;
use crate::firewall::{self, BoxPort};
use crate::policy::GATEWAY_CONTAINER;

pub const NETNS: &str = "/var/run/docker/netns";

fn namespace_id(path: &Path) -> Result<i32> {
    ensure!(path.parent() == Some(Path::new(NETNS)), "unexpected Docker namespace path");
    let namespace = std::fs::File::open(path)?;
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 { return Err(std::io::Error::last_os_error().into()); }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as _;
    let mut request = [0_u8; 28];
    request[..4].copy_from_slice(&28_u32.to_ne_bytes());
    request[4..6].copy_from_slice(&90_u16.to_ne_bytes()); // RTM_GETNSID
    request[6..8].copy_from_slice(&1_u16.to_ne_bytes()); // NLM_F_REQUEST
    request[8..12].copy_from_slice(&1_u32.to_ne_bytes());
    request[20..22].copy_from_slice(&8_u16.to_ne_bytes());
    request[22..24].copy_from_slice(&3_u16.to_ne_bytes()); // NETNSA_FD
    request[24..28].copy_from_slice(&namespace.as_raw_fd().to_ne_bytes());
    let sent = unsafe { libc::sendto(socket.as_raw_fd(), request.as_ptr().cast(), request.len(), 0,
        (&kernel as *const libc::sockaddr_nl).cast(), std::mem::size_of_val(&kernel) as _) };
    if sent < 0 { return Err(std::io::Error::last_os_error().into()); }
    let mut reply = [0_u8; 256];
    let received = unsafe { libc::recv(socket.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
    if received < 0 { return Err(std::io::Error::last_os_error().into()); }
    parse_namespace_id(&reply[..received as usize])
}

fn parse_namespace_id(reply: &[u8]) -> Result<i32> {
    ensure!(reply.len() >= 20 && u16::from_ne_bytes(reply[4..6].try_into()?) == 88, "RTM_GETNSID did not return a namespace ID");
    let mut attrs = &reply[20..];
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes(attrs[..2].try_into()?) as usize;
        let padded = (len + 3) & !3;
        ensure!(len >= 4 && padded <= attrs.len(), "invalid RTM_GETNSID attribute");
        if len == 8 && u16::from_ne_bytes(attrs[2..4].try_into()?) == 1 {
            let id = i32::from_ne_bytes(attrs[4..8].try_into()?);
            ensure!(id >= 0, "namespace does not have a link-netnsid");
            return Ok(id);
        }
        attrs = &attrs[padded..];
    }
    anyhow::bail!("RTM_GETNSID response omitted NETNSA_NSID")
}

fn parse_link(line: &str) -> Option<(u32, &str, i32)> {
    let mut words = line.split_whitespace();
    let index = words.next()?.strip_suffix(':')?.parse().ok()?;
    let (name, _) = words.next()?.strip_suffix(':')?.split_once('@')?;
    let nsid = words.skip_while(|word| *word != "link-netnsid").nth(1)?.parse().ok()?;
    Some((index, name, nsid))
}

fn namespace_port(links: &str, nsid: i32) -> Result<(u32, &str)> {
    let mut candidates = links.lines().filter_map(parse_link).filter(|&(_, _, candidate)| candidate == nsid);
    let (index, name, _) = candidates.next().context("no veth for Docker namespace")?;
    ensure!(candidates.next().is_none(), "multiple veths for Docker namespace");
    Ok((index, name))
}

pub async fn ensure_bridge(net: &DockerNet, network: &str, bridge: &str) -> Result<(Vec<BoxPort>, String)> {
    let links = firewall::bridge_links(bridge)?;
    let bridge_ports = firewall::bridge_ports(bridge)?;
    let snapshot = net.docker.inspect_network(network, None::<InspectNetworkOptions>).await?;
    let mut ports = Vec::new();
    let mut gateway = None;
    for (id, endpoint) in snapshot.containers.unwrap_or_default() {
        let is_gateway = endpoint.name.as_deref() == Some(GATEWAY_CONTAINER);
        let mapped = async {
            let container = net.docker.inspect_container(&id, None::<InspectContainerOptions>).await?;
            let state = container.state.context("missing container state")?;
            ensure!(state.running == Some(true), "container is not running");
            let settings = container.network_settings.context("missing network settings")?;
            let sandbox = settings.sandbox_key.context("missing SandboxKey")?;
            let nsid = namespace_id(Path::new(&sandbox))?;
            let (index, name) = namespace_port(&links, nsid)?;
            if is_gateway {
                ensure!(bridge_ports.iter().any(|port| port.ifindex == index && port.name == name && !port.isolated), "gateway port is not open on {bridge}");
                let started_at = state.started_at.context("missing gateway StartedAt")?;
                gateway = Some((index, started_at));
                return Ok(None);
            }
            ensure!(bridge_ports.iter().any(|port| port.ifindex == index && port.name == name && port.isolated), "box bridge port is not isolated");
            let mac = endpoint.mac_address.context("missing Docker MAC")?;
            ensure!(mac.len() == 17 && mac.split(':').all(|byte| byte.len() == 2 && byte.bytes().all(|ch| ch.is_ascii_hexdigit())), "invalid Docker MAC");
            let address = endpoint.ipv4_address.context("missing Docker IPv4")?;
            let ip = address.split('/').next().unwrap_or_default().parse()?;
            Ok::<_, anyhow::Error>(Some(BoxPort { index, name: name.to_owned(), ip, mac }))
        }.await;
        match mapped {
            Ok(Some(port)) => ports.push(port),
            Ok(None) => {},
            Err(error) if is_gateway => return Err(error.context("cannot map gateway bridge port")),
            Err(error) => eprintln!("anti-spoof: {id} remains blocked: {error:#}"),
        }
    }
    ports.sort_by_key(|port| port.index);
    let (gateway, started_at) = gateway.context("gateway is missing from the box network")?;
    firewall::ensure_anti_spoof(bridge, Some(gateway), &ports)?;
    Ok((ports, started_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_parser_requires_a_peer_namespace() {
        assert_eq!(parse_link("71: vetha@if2: <UP> mtu 1500 master br-sa state UP link-netnsid 0"), Some((71, "vetha", 0)));
        assert_eq!(parse_link("70: eth0: <UP> mtu 1500 master br-sa state UP"), None);
    }

    #[test]
    fn gateway_port_is_selected_by_namespace_on_the_box_bridge() {
        let links = "71: vethbox@if2: <UP> master br-sa link-netnsid 3\n\
                     94: vethgateway@if9: <UP> master br-sa link-netnsid 7";
        assert_eq!(namespace_port(links, 7).unwrap(), (94, "vethgateway"));
        assert!(namespace_port(links, 8).is_err());
        let ambiguous = format!("{links}\n95: vethother@if2: <UP> master br-sa link-netnsid 7");
        assert!(namespace_port(&ambiguous, 7).is_err());
    }

    #[test]
    fn getnsid_requires_an_assigned_namespace() {
        let mut message = [0_u8; 28];
        message[4..6].copy_from_slice(&88_u16.to_ne_bytes());
        message[20..22].copy_from_slice(&8_u16.to_ne_bytes());
        message[22..24].copy_from_slice(&1_u16.to_ne_bytes());
        message[24..28].copy_from_slice(&12_i32.to_ne_bytes());
        assert_eq!(parse_namespace_id(&message).unwrap(), 12);
        message[24..28].copy_from_slice(&(-1_i32).to_ne_bytes());
        assert!(parse_namespace_id(&message).is_err());
        assert!(parse_namespace_id(&message[..23]).is_err());
    }
}

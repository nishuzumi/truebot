//! Per-box DNS gate. Explicit name grants keep mihomo's fake-IP behavior. A wildcard grant
//! can resolve other names through the public resolver without changing mihomo's shared DNS tables.

use anyhow::{Context, Result};
use clap::Parser;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::timeout;

#[allow(dead_code)]
#[path = "../policy.rs"]
mod policy;
#[path = "../public_web.rs"]
mod public_web;
use policy::Policy;
use public_web::PublicWeb;

// ---- minimal DNS wire format ----

const HEADER_LEN: usize = 12;
const FLAG_QR: u16 = 1 << 15;
const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// A DNS question with the end offset of its original wire representation.
struct Query {
    name: String,
    qtype: u16,
    qclass: u16,
    question_end: usize,
}

fn parse_query(packet: &[u8]) -> Option<Query> {
    if packet.len() < HEADER_LEN || packet[2] & 0xf8 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut pos = HEADER_LEN;
    let mut name = String::new();
    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        let end = pos + 1 + len;
        if len > 63 || end > packet.len() || end >= HEADER_LEN + 255 {
            return None;
        }
        if pos != HEADER_LEN {
            name.push('.');
        }
        for &byte in &packet[pos + 1..end] {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                name.push(char::from(byte.to_ascii_lowercase()));
            } else {
                // Keep arbitrary DNS labels distinct from policy hostnames, including literal dots.
                write!(&mut name, "\\{byte:03}").unwrap();
            }
        }
        pos = end;
    }
    // qtype (2) + qclass (2)
    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    Some(Query {
        name,
        qtype,
        qclass,
        question_end: pos + 4,
    })
}

fn answer(request: &[u8], query: Option<&Query>, rcode: u16, addresses: &[Ipv4Addr]) -> Vec<u8> {
    let question_end = query.map_or(HEADER_LEN, |query| query.question_end);
    let count = addresses.len().min((512 - question_end) / 16);
    let mut out = Vec::with_capacity(question_end + count * 16);
    if query.is_some() {
        out.extend_from_slice(&request[..question_end]);
    } else {
        out.resize(HEADER_LEN, 0);
        out[..2].copy_from_slice(&request[..2]);
    }
    let rd = request.get(2).copied().unwrap_or_default() & 1;
    let flags = FLAG_QR | (u16::from(rd) << 8) | 0x80 | rcode;
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[5] = u8::from(query.is_some());
    out[6..8].copy_from_slice(&(count as u16).to_be_bytes());
    out[8..12].fill(0);
    for ip in &addresses[..count] {
        // Compressed question name, A/IN, TTL 1 second, four address bytes.
        out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out
}

// ---- policy / box state ----

#[derive(serde::Deserialize)]
struct BoxEntry {
    ip: IpAddr,
    #[serde(default)]
    allow: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Access {
    Named,
    PublicWeb,
    Denied,
}

fn access(policy: &Policy, boxes: &[BoxEntry], source: IpAddr, host: &str) -> Access {
    let Some(box_entry) = boxes.iter().find(|entry| entry.ip == source) else {
        return Access::Denied;
    };
    let mut public_web = false;
    // The control plane already expands groups and removes denies and expired grants from boxes.json.
    for domain in box_entry.allow.iter().filter_map(|name| policy.domains.get(name)) {
        if domain.hosts.iter().any(|pattern| matches(host, pattern)) {
            return Access::Named;
        }
        public_web |= domain.is_public_web();
    }
    if public_web { Access::PublicWeb } else { Access::Denied }
}

/// Does `name` match `pattern`?  `*.example.com` matches any subdomain of example.com (but not example.com itself);
/// a plain name matches exactly.
fn matches(name: &str, pattern: &str) -> bool {
    if let Some(rest) = pattern.strip_prefix("*.") {
        name.strip_suffix(rest).is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
    } else {
        pattern != "*" && name == pattern
    }
}

// ---- main ----

#[derive(Parser)]
#[command(
    name = "sa-dns",
    version,
    about = "Per-box DNS gate and internal public web relay."
)]
struct Cli {
    /// Where the provisioner keeps boxes.json and the effective policy.json.
    #[arg(long)]
    state_dir: PathBuf,
    /// The address to listen on (the box network's gateway address, port 53).
    #[arg(long)]
    listen: SocketAddr,
    /// Where mihomo's DNS now listens (moved off :53 so this process can take it).
    #[arg(long, default_value = "127.0.0.1:1053")]
    upstream: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let web = Arc::new(PublicWeb::new(cli.state_dir.join("policy.json")));
    let socket = UdpSocket::bind(cli.listen).await
        .with_context(|| format!("cannot listen on {}", cli.listen))?;
    println!("sa-dns listening on {}, upstream {}", cli.listen, cli.upstream);
    tokio::try_join!(serve_dns(socket, cli, Arc::clone(&web)), web.serve())?;
    Ok(())
}

async fn serve_dns(socket: UdpSocket, cli: Cli, web: Arc<PublicWeb>) -> std::io::Result<()> {
    let socket = Arc::new(socket);
    let permits = Arc::new(Semaphore::new(64));
    let dns = Arc::new(Dns {
        boxes_path: cli.state_dir.join("boxes.json"),
        policy_path: cli.state_dir.join("policy.json"),
        upstream: cli.upstream,
        web,
    });
    let mut buf = [0u8; 4096];
    loop {
        let permit = Arc::clone(&permits).acquire_owned().await.expect("DNS semaphore is never closed");
        let (len, source) = socket.recv_from(&mut buf).await?;
        if len < 2 {
            continue;
        }
        let packet = buf[..len].to_vec();
        let socket = Arc::clone(&socket);
        let dns = Arc::clone(&dns);
        tokio::spawn(async move {
            let _permit = permit;
            dns.respond(&socket, &packet, source).await;
        });
    }
}

struct Dns {
    boxes_path: PathBuf,
    policy_path: PathBuf,
    upstream: SocketAddr,
    web: Arc<PublicWeb>,
}

impl Dns {
    async fn respond(&self, socket: &UdpSocket, packet: &[u8], source: SocketAddr) {
        let Some(query) = parse_query(packet) else {
            let _ = socket.send_to(&answer(packet, None, RCODE_FORMERR, &[]), source).await;
            return;
        };
        let policy = Policy::read(&self.policy_path).ok();
        let access = policy.as_ref().and_then(|policy| {
            let data = std::fs::read(&self.boxes_path).ok()?;
            let boxes: Vec<BoxEntry> = serde_json::from_slice(&data).ok()?;
            Some(access(policy, &boxes, source.ip(), &query.name))
        }).unwrap_or(Access::Denied);

        let mut addresses = Vec::new();
        let rcode = match (access, query.qtype, query.qclass) {
            (Access::Denied, _, _) => RCODE_NXDOMAIN,
            (Access::Named, TYPE_A, CLASS_IN) => {
                let mut reply = [0; 4096];
                if let Ok(Ok(len)) = timeout(Duration::from_secs(2), forward(packet, self.upstream, &mut reply)).await {
                    let response = &mut reply[..len];
                    let question = &packet[HEADER_LEN..query.question_end];
                    if response.get(4..6) == Some(&[0, 1])
                        && response.get(HEADER_LEN..query.question_end)
                            .is_some_and(|echo| echo.eq_ignore_ascii_case(question))
                    {
                        response[HEADER_LEN..query.question_end].copy_from_slice(question);
                        let _ = socket.send_to(response, source).await;
                        return;
                    }
                }
                RCODE_NXDOMAIN
            }
            (Access::PublicWeb, TYPE_A, CLASS_IN) => {
                if let Some(policy) = &policy {
                    addresses = self.web.addresses(policy, &query.name).await;
                }
                if addresses.is_empty() { RCODE_NXDOMAIN } else { RCODE_NOERROR }
            }
            _ => RCODE_NOERROR,
        };
        let _ = socket.send_to(&answer(packet, Some(&query), rcode, &addresses), source).await;
    }
}

async fn forward(packet: &[u8], upstream: SocketAddr, reply: &mut [u8]) -> std::io::Result<usize> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect(upstream).await?;
    socket.send(packet).await?;
    socket.recv(reply).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn non_a_and_malformed_replies_arrive_while_another_box_waits_on_upstream() {
        let dir = std::env::temp_dir().join(format!("sa-dns-reply-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let policy_path = dir.join("policy.json");
        std::fs::write(&policy_path, br#"{
            "network": {"name":"sa-net", "subnet":"172.30.0.0/24", "gateway":"172.30.0.1", "bridge":"br-sa"},
            "gateway": {"host":"172.30.0.1", "port":3427},
            "domains": {"named":{"hosts":["example.org"]}}
        }"#).unwrap();
        std::fs::write(dir.join("boxes.json"), br#"[
            {"ip":"127.0.0.1", "allow":["named"]},
            {"ip":"127.0.0.2", "allow":[]}
        ]"#).unwrap();

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen = socket.local_addr().unwrap();
        let cli = Cli { state_dir: dir.clone(), listen, upstream: upstream.local_addr().unwrap() };
        let server = tokio::spawn(serve_dns(socket, cli, Arc::new(PublicWeb::new(policy_path))));
        let granted = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        granted.connect(listen).await.unwrap();
        let denied = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        denied.connect(listen).await.unwrap();

        let mut packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07Example\x03ORG\x00\x00\x01\x00\x01".to_vec();
        granted.send(&packet).await.unwrap();
        let mut buf = [0; 512];
        let wait = Duration::from_secs(1);
        let (len, forwarder) = timeout(wait, upstream.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..len], &packet);

        let question_end = packet.len();
        packet[1] = 0x35;
        packet[question_end - 3] = 28; // AAAA
        packet[11] = 1;
        packet.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"); // OPT
        for (client, rcode) in [(&denied, 3), (&granted, 0)] {
            client.send(&packet).await.unwrap();
            let len = timeout(wait, client.recv(&mut buf)).await.unwrap().unwrap();
            assert_eq!(buf[..2], packet[..2]);
            assert_eq!(buf[3] & 0x0f, rcode);
            assert_eq!(&buf[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(&buf[HEADER_LEN..len], &packet[HEADER_LEN..question_end]);
        }

        denied.send(&packet[..question_end - 1]).await.unwrap();
        let len = timeout(wait, denied.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(len, HEADER_LEN);
        assert_eq!(buf[..2], packet[..2]);
        assert_eq!(buf[3] & 0x0f, 1);
        assert_eq!(&buf[4..12], &[0; 8]);

        // A named A answer still comes from the upstream, with the original question case restored.
        packet.truncate(question_end);
        packet[1] = 0x34;
        packet[question_end - 3] = 1;
        let mut forwarded_reply = packet.clone();
        forwarded_reply[2..4].copy_from_slice(&[0x85, 0x80]);
        forwarded_reply[11] = 0;
        forwarded_reply[HEADER_LEN..].make_ascii_lowercase();
        upstream.send_to(&forwarded_reply, forwarder).await.unwrap();
        let len = timeout(wait, granted.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[HEADER_LEN..len], &packet[HEADER_LEN..]);
        assert_eq!(&buf[2..4], &[0x85, 0x80]);

        server.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wildcard_dns_is_opt_in_and_named_rules_win() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "network": {"name":"sa-net", "subnet":"172.30.0.0/24", "gateway":"172.30.0.1", "bridge":"br-sa"},
            "gateway": {"host":"172.30.0.1", "port":3427},
            "domains": {"public-web":{"hosts":["*"]}, "github-push":{"hosts":["github.com", "*.github.com"]}}
        })).unwrap();
        let boxes: Vec<BoxEntry> = serde_json::from_value(serde_json::json!([
            {"ip":"172.30.0.10", "allow":["public-web", "github-push"]},
            {"ip":"172.30.0.11", "allow":["github-push"]}
        ])).unwrap();
        let granted = "172.30.0.10".parse().unwrap();
        let ungranted = "172.30.0.11".parse().unwrap();
        for host in ["github.com", "docs.github.com"] {
            assert_eq!(access(&policy, &boxes, granted, host), Access::Named);
            assert_eq!(access(&policy, &boxes, ungranted, host), Access::Named);
        }
        for host in ["example.org", "notgithub.com"] {
            assert_eq!(access(&policy, &boxes, granted, host), Access::PublicWeb);
            assert_eq!(access(&policy, &boxes, ungranted, host), Access::Denied);
            assert_eq!(access(&policy, &boxes, "172.30.0.12".parse().unwrap(), host), Access::Denied);
        }
    }
}

//! The public egress relay. Mihomo authorizes the box and port before using this loopback listener.
//! Validate IPv4 answers and dial the resulting socket addresses directly so DNS cannot change the destination.
use crate::policy::{Policy, PRIVATE_RANGES, PUBLIC_WEB_PORT, PUBLIC_WEB_TOKEN};
use axum::http::{header::PROXY_AUTHORIZATION, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use hickory_resolver::{
    config::{NameServerConfigGroup, ResolveHosts, ResolverConfig},
    name_server::TokioConnectionProvider,
    TokioResolver,
};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, Request};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{self as tokio_io, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct PublicWeb {
    policy_path: PathBuf,
    resolver: Mutex<Option<(Vec<String>, TokioResolver)>>,
}

impl PublicWeb {
    pub fn new(policy_path: PathBuf) -> Self {
        Self {
            policy_path,
            resolver: Mutex::new(None),
        }
    }

    fn resolver(&self, servers: &[String]) -> Option<TokioResolver> {
        let mut current = self.resolver.lock().unwrap();
        if let Some((old_servers, resolver)) = current.as_ref() {
            if old_servers == servers {
                return Some(resolver.clone());
            }
        }
        let ips = if servers.is_empty() {
            vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
        } else {
            servers.iter().map(|server| server.parse::<Ipv4Addr>().map(IpAddr::V4)).collect::<Result<Vec<_>, _>>().ok()?
        };
        let nameservers = NameServerConfigGroup::from_ips_clear(&ips, 53, true);
        let config = ResolverConfig::from_parts(None, vec![], nameservers);
        let mut builder = TokioResolver::builder_with_config(config, TokioConnectionProvider::default());
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        let resolver = builder.build();
        *current = Some((servers.to_vec(), resolver.clone()));
        Some(resolver)
    }

    pub async fn addresses(&self, policy: &Policy, host: &str) -> Vec<Ipv4Addr> {
        let Ok(gateway) = policy.network.gateway.parse::<Ipv4Addr>() else { return Vec::new() };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(ip) if is_public(ip, gateway) => vec![ip],
                _ => Vec::new(),
            };
        }
        let name = host.strip_suffix('.').unwrap_or(host);
        if !name.contains('.') || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')) {
            return Vec::new();
        }
        let Some(resolver) = self.resolver(&policy.gateway.upstream_dns) else { return Vec::new() };
        let Ok(Ok(answer)) = timeout(LOOKUP_TIMEOUT, resolver.ipv4_lookup(name)).await else { return Vec::new() };
        answer.iter().map(|address| address.0).filter(|ip| is_public(*ip, gateway)).collect()
    }

    pub async fn serve(self: Arc<Self>) -> io::Result<()> {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PUBLIC_WEB_PORT);
        let listener = TcpListener::bind(addr).await?;
        loop {
            let (socket, _) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    eprintln!("public web relay accept failed: {error}");
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let web = Arc::clone(&self);
            tokio::spawn(async move {
                let service = service_fn(move |request| {
                    let web = Arc::clone(&web);
                    async move { Ok::<_, Infallible>(web.connect(request).await) }
                });
                let _ = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(LOOKUP_TIMEOUT)
                    .serve_connection(TokioIo::new(socket), service)
                    .with_upgrades()
                    .await;
            });
        }
    }

    async fn connect(&self, mut request: Request<Incoming>) -> Response {
        if request.method() != Method::CONNECT {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        let authorization = request.headers().get(PROXY_AUTHORIZATION)
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "));
        if authorization != Some(PUBLIC_WEB_TOKEN.as_bytes()) {
            return StatusCode::PROXY_AUTHENTICATION_REQUIRED.into_response();
        }
        let Some(authority) = request.uri().authority() else { return StatusCode::BAD_REQUEST.into_response() };
        let Some(port) = authority.port_u16() else { return StatusCode::BAD_REQUEST.into_response() };
        let Ok(policy) = Policy::read(&self.policy_path) else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
        let ips = self.addresses(&policy, authority.host()).await;
        if ips.is_empty() {
            return StatusCode::FORBIDDEN.into_response();
        }
        let addresses: Vec<_> = ips.into_iter().map(|ip| std::net::SocketAddr::from((ip, port))).collect();
        let Ok(Ok(mut remote)) = timeout(LOOKUP_TIMEOUT, TcpStream::connect(addresses.as_slice())).await else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            if let Ok(upgraded) = upgrade.await {
                relay(TokioIo::new(upgraded), &mut remote, HALF_CLOSE_TIMEOUT).await;
            }
        });
        StatusCode::OK.into_response()
    }
}

async fn relay(client: impl AsyncRead + AsyncWrite + Unpin, remote: &mut TcpStream, grace: Duration) {
    let (client_reader, client_writer) = tokio_io::split(client);
    let (remote_reader, remote_writer) = remote.split();
    let to_remote = copy_and_shutdown(client_reader, remote_writer);
    let to_client = copy_and_shutdown(remote_reader, client_writer);
    tokio::pin!(to_remote, to_client);
    tokio::select! {
        result = &mut to_remote => {
            if result.is_ok() {
                let _ = timeout(grace, to_client).await;
            }
        }
        result = &mut to_client => {
            if result.is_ok() {
                let _ = timeout(grace, to_remote).await;
            }
        }
    }
}

async fn copy_and_shutdown(mut reader: impl AsyncRead + Unpin, mut writer: impl AsyncWrite + Unpin) -> io::Result<()> {
    tokio_io::copy(&mut reader, &mut writer).await?;
    writer.shutdown().await
}

fn is_public(ip: Ipv4Addr, gateway: Ipv4Addr) -> bool {
    const NON_PUBLIC: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(192, 0, 2, 0), 24),
        (Ipv4Addr::new(192, 88, 99, 0), 24),
        (Ipv4Addr::new(198, 51, 100, 0), 24),
        (Ipv4Addr::new(203, 0, 113, 0), 24),
    ];
    // Policy::read requires a /24 with its gateway at .1.
    ip.octets()[..3] != gateway.octets()[..3]
        && PRIVATE_RANGES.iter().chain(NON_PUBLIC).all(|(start, bits)| {
            let shift = 32 - bits;
            u32::from(ip) >> shift != u32::from(*start) >> shift
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        op::{Message, MessageType},
        rr::{rdata::A, RData, Record},
    };
    use tokio::net::UdpSocket;

    fn policy() -> Policy {
        serde_json::from_value(serde_json::json!({
            "network": {"name":"sa-net", "subnet":"11.12.13.0/24", "gateway":"11.12.13.1", "bridge":"br-sa"},
            "gateway": {"host":"11.12.13.1", "port":3427, "upstreamDns":["127.0.0.1"]}
        })).unwrap()
    }

    #[tokio::test]
    async fn a_half_closed_tunnel_closes_when_the_other_peer_stays_open() {
        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut remote, (mut backend, _)) =
            tokio::try_join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept()).unwrap();
        let (mut client, proxy) = tokio_io::duplex(64);
        let tunnel = tokio::spawn(async move {
            relay(proxy, &mut remote, Duration::from_millis(20)).await;
        });
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        timeout(LOOKUP_TIMEOUT, backend.read_to_end(&mut received)).await.unwrap().unwrap();
        assert_eq!(received, b"request");
        timeout(Duration::from_secs(1), tunnel).await.unwrap().unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn rejects_private_literals_and_ipv6() {
        let web = PublicWeb::new(PathBuf::new());
        let policy = policy();
        for (ip, _) in PRIVATE_RANGES {
            assert!(web.addresses(&policy, &ip.to_string()).await.is_empty(), "{ip}");
        }
        for host in ["127.0.0.1", "127.255.255.254", "[::1]", "[::ffff:127.0.0.1]", "11.12.13.254"] {
            assert!(web.addresses(&policy, host).await.is_empty(), "{host}");
        }
        assert_eq!(web.addresses(&policy, "8.8.4.4").await, [Ipv4Addr::new(8, 8, 4, 4)]);
    }

    #[tokio::test]
    async fn filters_mixed_dns_answers_and_rejects_rebinding_to_private_addresses() {
        let policy = policy();
        let web = PublicWeb::new(PathBuf::new());
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let nameservers = NameServerConfigGroup::from_ips_clear(
            &[Ipv4Addr::LOCALHOST.into()], server.local_addr().unwrap().port(), true,
        );
        let config = ResolverConfig::from_parts(None, vec![], nameservers);
        let mut builder = TokioResolver::builder_with_config(config, TokioConnectionProvider::default());
        builder.options_mut().cache_size = 0;
        *web.resolver.lock().unwrap() = Some((policy.gateway.upstream_dns.clone(), builder.build()));

        let public = Ipv4Addr::new(8, 8, 4, 4);
        let server_task = tokio::spawn(async move {
            for include_public in [true, false] {
                let mut packet = [0; 512];
                let (size, from) = server.recv_from(&mut packet).await.unwrap();
                let query = Message::from_vec(&packet[..size]).unwrap();
                let name = query.queries()[0].name();
                let mut reply = Message::new();
                reply.set_id(query.id()).set_message_type(MessageType::Response)
                    .set_recursion_available(true).add_queries(query.queries().iter().cloned());
                let private = [Ipv4Addr::LOCALHOST, Ipv4Addr::new(11, 12, 13, 10)];
                for ip in private.into_iter().chain(include_public.then_some(public)) {
                    reply.add_answer(Record::from_rdata(name.clone(), 0, RData::A(A(ip))));
                }
                server.send_to(&reply.to_vec().unwrap(), from).await.unwrap();
            }
        });
        assert_eq!(web.addresses(&policy, "docs.example.org").await, [public]);
        assert!(web.addresses(&policy, "docs.example.org").await.is_empty());
        timeout(LOOKUP_TIMEOUT, server_task).await.unwrap().unwrap();
    }
}

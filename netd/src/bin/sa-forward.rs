//! The gateway's port forwarder: a box's service, reachable on the host's own address.
//!
//! A box sits on a network the host deliberately keeps no address on, so Docker's own port publishing cannot reach it
//! (the proxy would have to send from a host address on the box network, and the box's reply to it is what the host
//! drops). The gateway container is different: it also joins an ordinary Docker network with NAT, so publishing *its*
//! ports works normally and needs nothing from the host but a route.
//!
//! So the box's port is published here instead: this program listens on the published port inside the gateway container
//! and relays each connection to the box, and Docker publishes that port on the host — `127.0.0.1:3101` and
//! `203.0.113.128:3101` (using the host’s actual address) are entry points.
//!
//! The forward table is read from disk and re-read every second: a box created or removed takes effect without
//! restarting the gateway. A port whose box has gone is closed rather than left accepting connections that cannot work,
//! and a port that now belongs to another box (another address or box port) is closed and opened again for it.
use anyhow::Result;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};

/// One published port: the port to listen on here, and the box port behind it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct Forward {
    host: u16,
    address: String,
    port: u16,
}

/// How often the forward table is re-read.
const POLL: Duration = Duration::from_secs(1);

/// What has to change so the running forwards match the table: the host ports to close (gone, or now pointing
/// elsewhere) and the forwards to open. A forward is the same only when its host port, address and box port all are.
fn plan(running: &HashMap<u16, Forward>, wanted: &[Forward]) -> (Vec<u16>, Vec<Forward>) {
    let mut stop: Vec<u16> = running
        .iter()
        .filter(|(port, current)| !wanted.iter().any(|forward| forward.host == **port && forward == *current))
        .map(|(port, _)| *port)
        .collect();
    stop.sort_unstable();
    let mut start: Vec<Forward> = Vec::new();
    for forward in wanted {
        let unchanged = running.get(&forward.host) == Some(forward);
        if !unchanged && !start.iter().any(|seen: &Forward| seen.host == forward.host) {
            start.push(forward.clone());
        }
    }
    (stop, start)
}

fn load(path: &PathBuf) -> Vec<Forward> {
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    serde_json::from_str(&text).unwrap_or_default()
}

/// What one published port may hold, so one port that leaks connections cannot take the others down with it (11-13: a
/// client that never closed its connections used up every file descriptor, and every port stopped listening).
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// Connections open at once on one port; a connection over the limit is closed at once.
    max_conns: usize,
    /// A connection that moves no byte either way for this long is closed.
    idle: Duration,
}

impl Limits {
    fn from_env() -> Self {
        let number = |name: &str, fallback: u64| std::env::var(name).ok().and_then(|value| value.parse().ok()).unwrap_or(fallback);
        Limits { max_conns: number("FORWARD_MAX_CONNS", 256) as usize, idle: Duration::from_secs(number("FORWARD_IDLE_SECS", 7200)) }
    }
}

/// Raises the soft open-files limit to the hard one. The default soft limit (1024) is what ran out; the hard one is
/// what the container allows. Answers the soft limit now in force.
fn raise_nofile() -> u64 {
    // SAFETY: getrlimit/setrlimit only read and write the struct passed to them.
    unsafe {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return 0;
        }
        if limit.rlim_cur < limit.rlim_max {
            let raised = libc::rlimit { rlim_cur: limit.rlim_max, rlim_max: limit.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                return raised.rlim_cur as u64;
            }
        }
        limit.rlim_cur as u64
    }
}

/// The wait before the next listen attempt: 1, 2, 4 … seconds, at most 30.
fn backoff(attempt: u32) -> Duration {
    Duration::from_secs(1u64 << attempt.min(5)).min(Duration::from_secs(30))
}

/// Accepts connections on one published port and relays each to the box. A port that cannot be listened on is tried
/// again with a growing wait, never given up; a failing accept waits a moment instead of spinning. A box that refuses or
/// hangs affects only its own connection.
async fn serve(forward: Forward, limits: Limits) -> Result<()> {
    let mut attempt = 0;
    let listener = loop {
        match TcpListener::bind(("0.0.0.0", forward.host)).await {
            Ok(listener) => break listener,
            Err(error) => {
                let wait = backoff(attempt);
                log(&format!("cannot listen on port {}: {error}; trying again in {}s", forward.host, wait.as_secs()));
                tokio::time::sleep(wait).await;
                attempt += 1;
            }
        }
    };
    let target = format!("{}:{}", forward.address, forward.port);
    log(&format!("forwarding :{} -> {target}", forward.host));
    let slots = Arc::new(Semaphore::new(limits.max_conns));
    let mut refused: u64 = 0;
    // The connections belong to this forward: when it is stopped (its box gone, its port given to another box) the set is
    // dropped and every relay in it is aborted, instead of each waiting out its idle timeout on a box that will not answer.
    let mut connections: JoinSet<()> = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let (inbound, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error) => {
                log(&format!("accept on :{}: {error}", forward.host));
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            refused += 1;
            if refused.is_power_of_two() {
                log(&format!(":{} has {} connections open, its limit; {refused} refused so far", forward.host, limits.max_conns));
            }
            drop(inbound);
            continue;
        };
        let target = target.clone();
        connections.spawn(async move {
            let _slot = slot;
            let Ok(outbound) = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target)).await else { return };
            let Ok(outbound) = outbound else { return };
            relay(inbound, outbound, limits.idle).await;
        });
    }
}

/// How long the other direction may stay open once one side has closed: long enough for a reply still on its way, short
/// enough that a peer that never closes does not hold the connection for the whole idle timeout.
const HALF_CLOSED: Duration = Duration::from_secs(60);

/// Copies both ways until both sides are done or nothing moves for `idle` (`HALF_CLOSED` once one side has ended).
async fn relay(a: TcpStream, b: TcpStream, idle: Duration) {
    relay_with(a, b, idle, HALF_CLOSED).await
}

async fn relay_with(a: TcpStream, b: TcpStream, idle: Duration, half_closed: Duration) {
    let (mut a_read, mut a_write) = a.into_split();
    let (mut b_read, mut b_write) = b.into_split();
    let (mut a_buf, mut b_buf) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let (mut a_open, mut b_open) = (true, true);
    while a_open || b_open {
        tokio::select! {
            read = a_read.read(&mut a_buf), if a_open => match read {
                Ok(0) | Err(_) => { a_open = false; let _ = b_write.shutdown().await; }
                Ok(n) => if b_write.write_all(&a_buf[..n]).await.is_err() { return },
            },
            read = b_read.read(&mut b_buf), if b_open => match read {
                Ok(0) | Err(_) => { b_open = false; let _ = a_write.shutdown().await; }
                Ok(n) => if a_write.write_all(&b_buf[..n]).await.is_err() { return },
            },
            _ = tokio::time::sleep(if a_open && b_open { idle } else { idle.min(half_closed) }) => return,
        }
    }
}

const HEADER_LIMIT: usize = 512;
const RELAY_TIMEOUT: Duration = Duration::from_secs(5);

struct RelayConfig {
    prefix: [u8; 3],
    secrets_file: PathBuf,
    secret: Mutex<Option<(std::time::SystemTime, ring::hmac::Tag)>>,
    comparison_key: ring::hmac::Key,
}

impl RelayConfig {
    fn new(prefix: [u8; 3], secrets_file: PathBuf) -> Self {
        let mut key = [0; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut key)
            .expect("system randomness for relay authentication");
        Self { prefix, secrets_file, secret: Mutex::new(None), comparison_key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key) }
    }

    fn authenticate(&self, token: &str) -> bool {
        #[derive(Deserialize)]
        struct Secrets {
            #[serde(rename = "control-key")]
            control: ControlKey,
        }
        #[derive(Deserialize)]
        struct ControlKey { value: String }

        let Ok(mut cached) = self.secret.lock() else { return false };
        let mtime = std::fs::metadata(&self.secrets_file).and_then(|m| m.modified()).ok();
        if let Some((time, tag)) = &*cached {
            if Some(*time) == mtime && ring::hmac::verify(&self.comparison_key, token.as_bytes(), tag.as_ref()).is_ok() {
                return true;
            }
        }
        *cached = mtime.zip(std::fs::read(&self.secrets_file).ok())
            .and_then(|(time, bytes)| {
                let value = serde_json::from_slice::<Secrets>(&bytes).ok()?.control.value;
                if value.is_empty() { return None }
                Some((time, ring::hmac::sign(&self.comparison_key, value.as_bytes())))
            });
        cached.as_ref().is_some_and(|(_, tag)| ring::hmac::verify(&self.comparison_key, token.as_bytes(), tag.as_ref()).is_ok())
    }
}

async fn read_connect<R: AsyncRead + Unpin>(input: &mut R, prefix: [u8; 3]) -> Result<(SocketAddrV4, String), &'static str> {
    let mut line = [0; HEADER_LIMIT];
    let mut end = 0;
    loop {
        if end == line.len() { return Err("header-too-long") }
        let byte = input.read_u8().await.map_err(|_| "bad-header")?;
        if byte == b'\n' { break }
        line[end] = byte;
        end += 1;
    }
    let line = std::str::from_utf8(&line[..end]).map_err(|_| "bad-header")?;
    let (target, token) = line.strip_prefix("CONNECT ").and_then(|line| line.split_once(' ')).ok_or("bad-header")?;
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) { return Err("bad-header") }
    let target = target.parse::<SocketAddrV4>().map_err(|_| "bad-target")?;
    let ip = target.ip().octets();
    if ip[..3] != prefix || !(3..=254).contains(&ip[3]) || target.port() == 0 { return Err("bad-target") }
    Ok((target, token.to_owned()))
}

async fn relay_connection(inbound: TcpStream, config: Arc<RelayConfig>, idle: Duration) -> Result<(), &'static str> {
    let mut input = BufReader::with_capacity(HEADER_LIMIT, inbound);
    let result = async {
        let (target, token) = tokio::time::timeout(RELAY_TIMEOUT, read_connect(&mut input, config.prefix))
            .await.map_err(|_| "header-timeout")??;
        let authorized = tokio::task::spawn_blocking(move || config.authenticate(&token)).await.unwrap_or(false);
        if !authorized { return Err("unauthorized") }
        match tokio::time::timeout(RELAY_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(socket)) => Ok(socket),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => Err("connection-refused"),
            Ok(Err(_)) => Err("connect-failed"),
            Err(_) => Err("connect-timeout"),
        }
    }.await;
    let mut outbound = match result {
        Ok(socket) => socket,
        Err(reason) => {
            let _ = tokio::time::timeout(RELAY_TIMEOUT, input.write_all(format!("ERR {reason}\n").as_bytes())).await;
            let _ = input.shutdown().await;
            return Err(reason);
        }
    };
    tokio::time::timeout(RELAY_TIMEOUT, input.write_all(b"OK\n"))
        .await.map_err(|_| "reply-timeout")?.map_err(|_| "reply-failed")?;
    let activity = Activity { start: tokio::time::Instant::now(), last_ms: AtomicU64::new(0) };
    let mut inbound = TrackWrites(&mut input, &activity);
    let mut outbound = TrackWrites(&mut outbound, &activity);
    let copy = tokio::io::copy_bidirectional(&mut inbound, &mut outbound);
    tokio::select! {
        _ = copy => {},
        _ = activity.until_idle(idle) => {},
    }
    Ok(())
}

struct Activity {
    start: tokio::time::Instant,
    last_ms: AtomicU64,
}

impl Activity {
    async fn until_idle(&self, idle: Duration) {
        loop {
            let deadline = self.start + Duration::from_millis(self.last_ms.load(Ordering::Relaxed)) + idle;
            if tokio::time::Instant::now() >= deadline { return }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

struct TrackWrites<'a, T>(&'a mut T, &'a Activity);

impl<T: AsyncRead + Unpin> AsyncRead for TrackWrites<'_, T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TrackWrites<'_, T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut *self.0).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.1.last_ms.store(self.1.start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

async fn serve_internal(address: SocketAddrV4, config: RelayConfig, limits: Limits) {
    let mut attempt = 0;
    let listener = loop {
        match TcpListener::bind(address).await {
            Ok(listener) => break listener,
            Err(error) => {
                log(&format!("cannot listen for internal relay on {address}: {error}"));
                tokio::time::sleep(backoff(attempt)).await;
                attempt = attempt.saturating_add(1);
            }
        }
    };
    let config = Arc::new(config);
    let slots = Arc::new(Semaphore::new(limits.max_conns.min(256)));
    loop {
        match listener.accept().await {
            Ok((inbound, _)) => {
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    let _ = inbound.try_write(b"ERR busy\n");
                    continue;
                };
                let config = config.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let _ = relay_connection(inbound, config, limits.idle).await;
                });
            }
            Err(error) => {
                log(&format!("internal relay accept failed: {error}"));
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

fn start_internal(limits: Limits) {
    let Ok(listen) = std::env::var("RELAY_LISTEN") else { return };
    if listen.is_empty() { return }
    let address = listen.parse::<SocketAddrV4>().ok().filter(|a| !a.ip().is_unspecified() && a.port() != 0);
    let prefix = std::env::var("RELAY_INNER_PREFIX").ok()
        .and_then(|prefix| format!("{prefix}0").parse::<Ipv4Addr>().ok())
        .map(|ip| { let [a, b, c, _] = ip.octets(); [a, b, c] });
    if let (Some(address), Some(prefix), Some(file)) = (address, prefix, std::env::var_os("RELAY_SECRETS_FILE")) {
        tokio::spawn(serve_internal(address, RelayConfig::new(prefix, file.into()), limits));
    } else {
        log("invalid internal relay configuration");
    }
}

fn log(message: &str) {
    println!("{} {message}", now());
}

/// An RFC 3339 timestamp, so these lines sit beside the kernel's and the route server's in one log.
fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    let rest = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[tokio::main]
async fn main() -> Result<()> {
    let path = PathBuf::from(
        std::env::var("FORWARDS_FILE").unwrap_or_else(|_| "/etc/mihomo/forwards.json".to_string()),
    );
    let limits = Limits::from_env();
    let nofile = raise_nofile();
    log(&format!("port forwarder watching {} (open files {nofile}, per port {} connections, idle {}s)", path.display(), limits.max_conns, limits.idle.as_secs()));
    start_internal(limits);

    let mut running: HashMap<u16, (Forward, JoinHandle<()>)> = HashMap::new();
    loop {
        let wanted = load(&path);
        let current: HashMap<u16, Forward> = running.iter().map(|(port, (forward, _))| (*port, forward.clone())).collect();
        let (stop, start) = plan(&current, &wanted);

        // Closed first, and waited for: the listener is dropped only once the task has really ended, so a port that is
        // re-opened for a new target below can bind it again.
        for port in stop {
            if let Some((_, task)) = running.remove(&port) {
                task.abort();
                let _ = task.await;
                log(&format!("stopped forwarding :{port}"));
            }
        }

        for forward in start {
            let task = tokio::spawn({
                let forward = forward.clone();
                async move {
                    if let Err(error) = serve(forward, limits).await {
                        log(&format!("{error:#}"));
                    }
                }
            });
            running.insert(forward.host, (forward, task));
        }

        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn attempt(header: &[u8], prefix: [u8; 3]) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let suffix = ring::rand::generate::<[u8; 16]>(&ring::rand::SystemRandom::new()).unwrap().expose();
        let file = std::env::temp_dir().join(format!("sa-forward-test-{suffix:x?}"));
        std::fs::write(&file, r#"{"control-key":{"value":"relay-test-key"}}"#).unwrap();
        let config = Arc::new(RelayConfig::new(prefix, file.clone()));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = relay_connection(socket, config, Duration::from_secs(1)).await;
            std::fs::remove_file(file).unwrap();
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(header).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        server.await.unwrap();
        response
    }

    #[tokio::test]
    async fn internal_relay_authenticates_and_preserves_pipelined_bytes() {
        let upstream = TcpListener::bind("127.0.0.3:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut payload = Vec::new();
            socket.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"\0hello");
            socket.write_all(b"\xffworld").await.unwrap();
        });
        let header = format!("CONNECT {address} relay-test-key\n\0hello");
        assert_eq!(attempt(header.as_bytes(), [127, 0, 0]).await, b"OK\n\xffworld");
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn internal_relay_refuses_bad_token() {
        assert_eq!(attempt(b"CONNECT 127.0.0.3:80 wrong\n", [127, 0, 0]).await, b"ERR unauthorized\n");
    }

    #[tokio::test]
    async fn internal_relay_refuses_non_inner_address() {
        assert_eq!(attempt(b"CONNECT 127.0.1.3:80 relay-test-key\n", [127, 0, 0]).await, b"ERR bad-target\n");
    }

    #[tokio::test]
    async fn internal_relay_refuses_reserved_addresses_and_zero_port() {
        for target in ["127.0.0.0:80", "127.0.0.1:80", "127.0.0.2:80", "127.0.0.255:80", "127.0.0.3:0"] {
            let header = format!("CONNECT {target} relay-test-key\n");
            assert_eq!(attempt(header.as_bytes(), [127, 0, 0]).await, b"ERR bad-target\n");
        }
    }

    #[tokio::test]
    async fn internal_relay_refuses_oversized_header() {
        let header = [b'x'; HEADER_LIMIT + 1];
        assert_eq!(attempt(&header, [127, 0, 0]).await, b"ERR header-too-long\n");
    }

    fn fw(host: u16, address: &str, port: u16) -> Forward {
        Forward { host, address: address.to_string(), port }
    }

    fn running(list: &[Forward]) -> HashMap<u16, Forward> {
        list.iter().map(|forward| (forward.host, forward.clone())).collect()
    }

    #[test]
    fn an_unchanged_table_changes_nothing() {
        let table = [fw(3100, "172.30.0.11", 3082), fw(3101, "172.30.0.12", 3082)];
        assert_eq!(plan(&running(&table), &table), (vec![], vec![]));
    }

    #[test]
    fn a_new_port_opens_and_a_removed_one_closes() {
        let now = [fw(3100, "172.30.0.11", 3082)];
        let next = [fw(3101, "172.30.0.12", 3082)];
        assert_eq!(plan(&running(&now), &next), (vec![3100], vec![fw(3101, "172.30.0.12", 3082)]));
    }

    #[test]
    fn a_port_given_to_another_address_is_reopened_for_it() {
        let now = [fw(3105, "172.30.0.16", 3082)];
        let next = [fw(3105, "172.30.0.18", 3082)];
        assert_eq!(plan(&running(&now), &next), (vec![3105], vec![fw(3105, "172.30.0.18", 3082)]));
    }

    #[test]
    fn a_port_pointing_at_another_box_port_is_reopened() {
        let now = [fw(3105, "172.30.0.16", 3082)];
        let next = [fw(3105, "172.30.0.16", 8080)];
        assert_eq!(plan(&running(&now), &next), (vec![3105], vec![fw(3105, "172.30.0.16", 8080)]));
    }

    #[test]
    fn a_duplicated_host_port_in_the_table_opens_once() {
        let next = [fw(3105, "172.30.0.16", 3082), fw(3105, "172.30.0.17", 3082)];
        assert_eq!(plan(&HashMap::new(), &next), (vec![], vec![fw(3105, "172.30.0.16", 3082)]));
    }

    #[test]
    fn the_soft_open_files_limit_is_raised_to_the_hard_one() {
        let now = raise_nofile();
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
        assert_eq!(limit.rlim_cur, limit.rlim_max);
        assert_eq!(now, limit.rlim_cur as u64);
    }

    #[test]
    fn listen_retries_back_off_to_thirty_seconds() {
        let waits: Vec<u64> = (0..8).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(waits, vec![1, 2, 4, 8, 16, 30, 30, 30]);
    }

    async fn echo() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = socket.read(&mut buf).await {
                        if n == 0 || socket.write_all(&buf[..n]).await.is_err() { break }
                    }
                });
            }
        });
        port
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
    }

    async fn ping(stream: &mut TcpStream) -> bool {
        let mut buf = [0u8; 4];
        stream.write_all(b"ping").await.is_ok()
            && matches!(tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await, Ok(Ok(_)))
            && &buf == b"ping"
    }

    #[tokio::test]
    async fn a_port_that_cannot_be_listened_on_is_tried_again() {
        let target = echo().await;
        let port = free_port();
        let blocker = std::net::TcpListener::bind(("0.0.0.0", port)).unwrap();
        let limits = Limits { max_conns: 4, idle: Duration::from_secs(30) };
        tokio::spawn(serve(Forward { host: port, address: "127.0.0.1".into(), port: target }, limits));
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(blocker);
        let mut connected = None;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
                if ping(&mut stream).await { connected = Some(stream); break }
            }
        }
        assert!(connected.is_some(), "the forward listened once the port was free");
    }

    #[tokio::test]
    async fn connections_over_the_port_limit_are_closed_and_others_keep_working() {
        let target = echo().await;
        let port = free_port();
        tokio::spawn(serve(Forward { host: port, address: "127.0.0.1".into(), port: target }, Limits { max_conns: 2, idle: Duration::from_secs(30) }));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(ping(&mut first).await && ping(&mut second).await);
        let mut third = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(!ping(&mut third).await, "the third connection is over the limit");
        assert!(ping(&mut first).await, "the first two still work");
        drop(second);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut fourth = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(ping(&mut fourth).await, "a freed slot is used again");
    }

    #[tokio::test]
    async fn an_idle_connection_is_closed_and_a_busy_one_is_not() {
        let target = echo().await;
        let port = free_port();
        tokio::spawn(serve(Forward { host: port, address: "127.0.0.1".into(), port: target }, Limits { max_conns: 8, idle: Duration::from_millis(400) }));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut idle = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut busy = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(ping(&mut idle).await && ping(&mut busy).await);
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(ping(&mut busy).await, "traffic keeps it open");
        }
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), idle.read(&mut buf)).await;
        assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "the idle one was closed: {read:?}");
    }

    #[tokio::test]
    async fn stopping_a_forward_closes_its_open_connections() {
        // A target that accepts and then never answers or closes: the relays would otherwise wait out the idle timeout.
        let silent = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target = silent.local_addr().unwrap().port();
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        let keep = held.clone();
        tokio::spawn(async move { loop { let (s, _) = silent.accept().await.unwrap(); keep.lock().unwrap().push(s); } });
        let port = free_port();
        let task = tokio::spawn(serve(Forward { host: port, address: "127.0.0.1".into(), port: target }, Limits { max_conns: 8, idle: Duration::from_secs(3600) }));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        task.abort();
        let _ = task.await;
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "the client's connection was closed with the forward: {read:?}");
    }

    #[tokio::test]
    async fn a_half_closed_connection_is_dropped_after_the_grace_period() {
        let silent = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = silent.local_addr().unwrap();
        let keep = tokio::spawn(async move { let (s, _) = silent.accept().await.unwrap(); tokio::time::sleep(Duration::from_secs(30)).await; drop(s) });
        let left = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let left_addr = left.local_addr().unwrap();
        let client = TcpStream::connect(left_addr).await.unwrap();
        let (inbound, _) = left.accept().await.unwrap();
        let outbound = TcpStream::connect(addr).await.unwrap();
        drop(client); // the client goes away; the box side never closes
        let started = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(3), relay_with(inbound, outbound, Duration::from_secs(3600), Duration::from_millis(300)))
            .await
            .expect("the relay ended after the half-closed grace, not the idle timeout");
        assert!(started.elapsed() < Duration::from_secs(2));
        keep.abort();
    }

    #[tokio::test]
    async fn an_aborted_listener_frees_its_port_for_the_next_bind() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let _keep = listener;
            std::future::pending::<()>().await;
        });
        task.abort();
        let _ = task.await;
        TcpListener::bind(("127.0.0.1", port)).await.expect("the port is free again once the task has ended");
    }
}

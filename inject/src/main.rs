//! sa-inject: adds a stored secret to the requests a box sends to a host its rules allow.
//!
//! mihomo (in the same gateway container) hands it the connections that match an injecting rule, as an HTTP proxy: `CONNECT host:port` with
//! `Proxy-Authorization: Basic <box ip>:<token>`. It then
//!  - looks up the box's injecting rule for host:port (none: 403, the connection ends);
//!  - for TLS, answers with a certificate for `host` signed by the local CA the boxes trust, reads each HTTP/1.1 request, drops the box's own
//!    copy of the header, sets the header from the secret, and sends the request on to host:port over TLS with normal certificate checks;
//!  - for plain http (only when the rule says `plain`), does the same without TLS.
//! A missing secret fails the request (502); nothing is ever sent without the key. Secrets are read from the provisioner's secrets file on
//! each request, so a changed secret applies at once, and the rule file is re-read when it changes.
//!
//! Usage: `sa-inject init-ca <dir>` writes ca.crt and ca.key there if missing. `sa-inject` serves, configured by INJECT_LISTEN (default
//! 127.0.0.1:7895), INJECT_CONFIG (the rule file) and INJECT_CA_DIR.
use std::{collections::HashMap, convert::Infallible, env, error::Error, fs, pin::Pin, sync::{Arc, Mutex}, task::{Context, Poll}, time::{Duration, SystemTime}};

use base64::Engine;
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{body::{Frame, Incoming, SizeHint}, header::{HeaderName, HeaderValue, HOST}, service::service_fn, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::Deserialize;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, time::timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

mod deflate;
mod git_pack;
mod outbound;
#[path = "../../netd/src/redaction.rs"]
mod redaction;

type BoxErr = Box<dyn Error + Send + Sync>;
type Body = BoxBody<Bytes, hyper::Error>;

#[derive(Deserialize, Clone, Debug)]
struct Rule {
    rule: String,
    hosts: Vec<String>,
    ports: Vec<u16>,
    #[serde(default)]
    header: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    plain: bool,
    #[serde(default, rename = "redactOnly")]
    redact_only: bool,
    #[serde(default, rename = "publicWeb")]
    public_web: bool,
}

#[derive(Deserialize, Debug)]
struct Config {
    token: String,
    #[serde(rename = "secretsFile")]
    secrets_file: String,
    #[serde(default, rename = "publicRelayPort")]
    public_relay_port: Option<u16>,
    #[serde(default, rename = "publicRelayToken")]
    public_relay_token: String,
    boxes: HashMap<String, Vec<Rule>>,
}

/// `github.com` matches that name; `*.github.com` matches every name below it, not github.com itself (as the provisioner's rules mean it).
fn host_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(rest) => name.len() > rest.len() + 1 && name.ends_with(rest) && name.as_bytes()[name.len() - rest.len() - 1] == b'.',
        None => name == pattern,
    }
}

/// Finds the rule that lets `ip` reach host:port with an injected secret.
fn find_rule<'a>(config: &'a Config, ip: &str, host: &str, port: u16) -> Option<&'a Rule> {
    config.boxes.get(ip)?.iter().find(|rule| rule.ports.contains(&port) && (rule.public_web || rule.hosts.iter().any(|pattern| host_matches(pattern, host))))
}

struct Connect {
    host: String,
    port: u16,
    user: String,
    password: String,
}

/// Parses the proxy request mihomo sends: `CONNECT host:port HTTP/1.1` and a Basic Proxy-Authorization.
fn parse_connect(head: &str) -> Result<Connect, String> {
    let mut lines = head.split("\r\n");
    let first: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
    if first.len() != 3 || first[0] != "CONNECT" { return Err("not a CONNECT request".into()) }
    let (host, port) = first[1].rsplit_once(':').ok_or("CONNECT target has no port")?;
    let port: u16 = port.parse().map_err(|_| "bad port")?;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') { return Err("bad host".into()) }
    let auth = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case("proxy-authorization").then(|| value.trim().to_string())
    }).ok_or("no Proxy-Authorization")?;
    let encoded = auth.strip_prefix("Basic ").ok_or("Proxy-Authorization is not Basic")?;
    let decoded = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|_| "bad base64")?).map_err(|_| "bad utf-8")?;
    let (user, password) = decoded.split_once(':').ok_or("no password")?;
    Ok(Connect { host, port, user: user.into(), password: password.into() })
}

struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

fn validity(params: &mut CertificateParams, days: i64) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(days);
}

/// Writes a new CA to `dir` unless one is there. The key file is readable by its owner only.
fn init_ca(dir: &str) -> Result<(), BoxErr> {
    let (cert_path, key_path) = (format!("{dir}/ca.crt"), format!("{dir}/ca.key"));
    if fs::metadata(&cert_path).is_ok() && fs::metadata(&key_path).is_ok() { println!("CA exists in {dir}"); return Ok(()) }
    fs::create_dir_all(dir)?;
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "sa-gateway inject CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    validity(&mut params, 3650);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let tmp = format!("{key_path}.tmp");
    fs::write(&tmp, key.serialize_pem())?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?; }
    fs::rename(&tmp, &key_path)?;
    fs::write(&cert_path, cert.pem())?;
    println!("CA written to {dir}");
    Ok(())
}

fn load_ca(dir: &str) -> Result<Ca, BoxErr> {
    let key = KeyPair::from_pem(&fs::read_to_string(format!("{dir}/ca.key"))?)?;
    // Re-signing the stored parameters with the stored key gives the same subject and key identifier, which is all issuing needs.
    let cert = CertificateParams::from_ca_cert_pem(&fs::read_to_string(format!("{dir}/ca.crt"))?)?.self_signed(&key)?;
    Ok(Ca { cert, key })
}

/// One JSON line per request sa-inject handled for a box: who, what, how big, which secret, what came back. Never a header
/// value. The file is opened before anything is forwarded, so a request that cannot be recorded is not sent at all.
struct Audit {
    path: String,
    lock: Mutex<()>,
}

/// Past this size the file moves to `<path>.1` (replacing the previous one) and a new one starts.
const AUDIT_MAX_BYTES: u64 = 64 * 1024 * 1024;

impl Audit {
    fn open(&self) -> std::io::Result<fs::File> {
        let mut options = fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
        options.open(&self.path)
    }

    fn check(&self) -> std::io::Result<()> { self.open().map(|_| ()) }

    fn write(&self, record: &serde_json::Value) {
        use std::io::Write;
        let _guard = self.lock.lock().unwrap();
        if fs::metadata(&self.path).map(|meta| meta.len() > AUDIT_MAX_BYTES).unwrap_or(false) {
            let _ = fs::rename(&self.path, format!("{}.1", self.path));
        }
        if let Err(error) = self.open().and_then(|mut file| file.write_all(format!("{record}\n").as_bytes())) {
            println!("audit: cannot write {}: {error}", self.path);
        }
    }
}

/// What went through a request body: its size and SHA-256, and whether it was read to its end.
struct BodySeen {
    bytes: u64,
    done: bool,
    hasher: ring::digest::Context,
}

impl BodySeen {
    fn new() -> Self { BodySeen { bytes: 0, done: false, hasher: ring::digest::Context::new(&ring::digest::SHA256) } }
    fn sha256(&self) -> String { self.hasher.clone().finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect() }
}

/// The box's request body on its way upstream, counted and hashed as it passes; nothing is buffered.
struct HashingBody {
    inner: Incoming,
    seen: Arc<Mutex<BodySeen>>,
}

impl hyper::body::Body for HashingBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let mut seen = self.seen.lock().unwrap();
                    seen.bytes += data.len() as u64;
                    seen.hasher.update(data);
                }
            }
            Poll::Ready(None) => self.seen.lock().unwrap().done = true,
            _ => {}
        }
        polled
    }

    // The client stops polling once this says the body is over (an empty body, or the last byte of a sized one), so the
    // end is noted here too.
    fn is_end_stream(&self) -> bool {
        let end = self.inner.is_end_stream();
        if end { self.seen.lock().unwrap().done = true }
        end
    }

    fn size_hint(&self) -> SizeHint { self.inner.size_hint() }
}

/// Formats an audit timestamp in UTC with millisecond precision.
fn utc(at: SystemTime) -> String {
    let since = at.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let utc = time::OffsetDateTime::from_unix_timestamp_nanos(since.as_nanos() as i128)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let (year, month, day) = utc.to_calendar_date();
    let (hour, minute, second, millis) = utc.to_hms_milli();
    let month = u8::from(month);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[derive(Deserialize)]
struct BoxEntry {
    name: String,
    ip: Option<String>,
}

struct State {
    config_path: String,
    audit: Audit,
    redaction: redaction::StateFile<redaction::Redaction>,
    /// The provisioner's state, read-only: its boxes file names the box behind an address.
    state_dir: Option<String>,
    config: Mutex<(Option<SystemTime>, Arc<Config>)>,
    ca: Ca,
    server_configs: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
    client: Arc<rustls::ClientConfig>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl State {
    /// The rule file, re-read when its modification time changes.
    fn config(&self) -> Result<Arc<Config>, BoxErr> {
        let mtime = fs::metadata(&self.config_path)?.modified().ok();
        let mut slot = self.config.lock().unwrap();
        if slot.0 != mtime || slot.0.is_none() {
            let parsed: Config = serde_json::from_str(&fs::read_to_string(&self.config_path)?)?;
            *slot = (mtime, Arc::new(parsed));
        }
        Ok(slot.1.clone())
    }

    /// A TLS server configuration with a certificate for `host`, made once per host.
    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, BoxErr> {
        if let Some(found) = self.server_configs.lock().unwrap().get(host) { return Ok(found.clone()) }
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        validity(&mut params, 30);
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.ca.cert, &self.ca.key)?;
        let mut config = rustls::ServerConfig::builder_with_provider(self.provider.clone()).with_safe_default_protocol_versions()?.with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))?;
        // Only HTTP/1.1, so every request can be read and changed; the client falls back from h2 by itself.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        self.server_configs.lock().unwrap().insert(host.to_string(), config.clone());
        Ok(config)
    }

    /// The box's name, as the provisioner lists it now; None when the file is unreadable or does not list the address.
    fn box_name(&self, ip: &str) -> Option<String> {
        let text = fs::read_to_string(format!("{}/boxes.json", self.state_dir.as_deref()?)).ok()?;
        serde_json::from_str::<Vec<BoxEntry>>(&text).ok()?.into_iter().find(|entry| entry.ip.as_deref() == Some(ip)).map(|entry| entry.name)
    }
}

fn secret(path: &str, name: &str) -> Option<String> {
    let all: serde_json::Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    all.get(name)?.get("value")?.as_str().filter(|value| !value.is_empty()).map(str::to_string)
}

struct Ctx {
    state: Arc<State>,
    box_ip: String,
    host: String,
    port: u16,
    rule: Rule,
    tls: bool,
}

fn text(status: StatusCode, message: String) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(format!("{{\"error\":{}}}", serde_json::Value::String(message)))).map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert("content-type", HeaderValue::from_static("application/json"));
    response
}

async fn send<I>(io: I, request: Request<Body>) -> Result<Response<Incoming>, BoxErr>
where I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move { let _ = connection.await; });
    Ok(sender.send_request(request).await?)
}

async fn forward(request: Request<HashingBody>, ctx: &Ctx, config: &Config, rule: &Rule, policy: &redaction::Redaction) -> Result<Response<Body>, (StatusCode, String)> {
    if !ctx.tls && !rule.plain { return Err((StatusCode::FORBIDDEN, "rule requires HTTPS".into())); }
    let env = policy.env(&ctx.box_ip);
    let mut request = if env.is_empty() { request.map(BodyExt::boxed) } else { outbound::sanitize(request, env).await? };
    let headers = request.headers_mut();
    for name in ["proxy-authorization", "proxy-connection"] { headers.remove(name); }
    if !rule.redact_only {
        let value = secret(&config.secrets_file, &rule.secret).ok_or((StatusCode::BAD_GATEWAY, "upstream secret is not configured".into()))?;
        for name in ["authorization", "x-api-key", "api-key", "x-goog-api-key"] { headers.remove(name); }
        outbound::inject_header(headers, rule, &value)?;
    }
    // The request goes to the host the rule allowed, whatever Host the box wrote.
    let default_port = if ctx.tls { 443 } else { 80 };
    let authority = if ctx.port == default_port { ctx.host.clone() } else { format!("{}:{}", ctx.host, ctx.port) };
    headers.insert(HOST, HeaderValue::from_str(&authority).map_err(|_| (StatusCode::BAD_REQUEST, "bad host".to_string()))?);
    let upstream_error = |_: BoxErr| (StatusCode::BAD_GATEWAY, "upstream unreachable".into());
    let tcp = if rule.redact_only {
        outbound::dial_public(ctx, config).await?
    } else {
        timeout(Duration::from_secs(15), TcpStream::connect((ctx.host.as_str(), ctx.port))).await
            .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "upstream connect timed out".into()))?.map_err(|error| upstream_error(error.into()))?
    };
    let response = if ctx.tls {
        let name = ServerName::try_from(ctx.host.clone()).map_err(|error| upstream_error(error.into()))?;
        let stream = TlsConnector::from(ctx.state.client.clone()).connect(name, tcp).await.map_err(|error| upstream_error(error.into()))?;
        send(TokioIo::new(stream), request).await
    } else {
        send(TokioIo::new(tcp), request).await
    }.map_err(upstream_error)?;
    Ok(response.map(|body| body.boxed()))
}

async fn serve<I>(io: I, ctx: Arc<Ctx>) -> Result<(), BoxErr>
where I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static {
    let service = service_fn(move |request: Request<Incoming>| {
        let ctx = ctx.clone();
        async move {
            let started = SystemTime::now();
            let method = request.method().to_string();
            let config = ctx.state.config();
            let policy = ctx.state.redaction.read();
            let private_egress = policy.as_ref().map(|policy| policy.by_box.contains_key(&ctx.box_ip)).unwrap_or(true);
            let target = if private_egress { "/".into() } else { request.uri().path().to_owned() };
            let seen = Arc::new(Mutex::new(BodySeen::new()));
            let request = request.map(|inner| HashingBody { inner, seen: seen.clone() });
            let outcome = match (&config, &policy) {
                (Ok(config), Ok(policy)) => match find_rule(config, &ctx.box_ip, &ctx.host, ctx.port) {
                    Some(rule) if ctx.state.audit.check().is_ok() => forward(request, &ctx, config, rule, policy).await,
                    Some(_) => Err((StatusCode::SERVICE_UNAVAILABLE, "audit log unavailable".into())),
                    None => Err((StatusCode::FORBIDDEN, "destination is no longer granted".into())),
                },
                _ => Err((StatusCode::SERVICE_UNAVAILABLE, "gateway configuration unavailable".into())),
            };
            let (response, error) = match outcome {
                Ok(response) => (response, None),
                Err((status, message)) => (text(status, message.clone()), Some(message)),
            };
            let record = {
                let seen = seen.lock().unwrap();
                serde_json::json!({
                    "at": utc(started),
                    "box": ctx.state.box_name(&ctx.box_ip),
                    "ip": ctx.box_ip,
                    "method": method,
                    "host": ctx.host,
                    "port": ctx.port,
                    "target": target,
                    "rule": ctx.rule.rule,
                    "secret": ctx.rule.secret,
                    "header": ctx.rule.header,
                    "reqBytes": seen.bytes,
                    "reqSha256": if private_egress { None } else { Some(seen.sha256()) },
                    "reqComplete": seen.done,
                    "status": response.status().as_u16(),
                    "sent": error.is_none(),
                    "error": error,
                    "ms": started.elapsed().map(|taken| taken.as_millis() as u64).unwrap_or(0),
                })
            };
            ctx.state.audit.write(&record);
            Ok::<_, Infallible>(response)
        }
    });
    hyper::server::conn::http1::Builder::new().serve_connection(io, service).await?;
    Ok(())
}

async fn reply(stream: &mut TcpStream, status: &str) { let _ = stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await; }

async fn handle(mut stream: TcpStream, state: Arc<State>) -> Result<(), BoxErr> {
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let end = loop {
        let n = timeout(Duration::from_secs(10), stream.read(&mut chunk)).await??;
        if n == 0 { return Ok(()) }
        head.extend_from_slice(&chunk[..n]);
        if let Some(at) = head.windows(4).position(|window| window == b"\r\n\r\n") { break at + 4 }
        if head.len() > 8192 { return Err("proxy request too large".into()) }
    };
    // mihomo waits for our answer before it sends anything else.
    if head.len() != end { reply(&mut stream, "400 Bad Request").await; return Err("data after the CONNECT request".into()) }
    let connect = match parse_connect(std::str::from_utf8(&head[..end])?) { Ok(c) => c, Err(error) => { reply(&mut stream, "400 Bad Request").await; return Err(error.into()) } };
    let config = state.config()?;
    if connect.password != config.token { reply(&mut stream, "407 Proxy Authentication Required").await; return Err("wrong proxy token".into()) }
    let Some(rule) = find_rule(&config, &connect.user, &connect.host, connect.port).cloned() else {
        println!("deny {}: no injecting rule", connect.user);
        reply(&mut stream, "403 Forbidden").await;
        return Ok(())
    };
    stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
    let mut first = [0u8; 1];
    if timeout(Duration::from_secs(30), stream.peek(&mut first)).await?? == 0 { return Ok(()) }
    let tls = first[0] == 0x16;
    if !tls && !rule.plain {
        println!("deny {}: rule {} requires HTTPS", connect.user, rule.rule);
        return Ok(())
    }
    let ctx = Arc::new(Ctx { state: state.clone(), box_ip: connect.user, host: connect.host, port: connect.port, rule, tls });
    if tls {
        let server = state.server_config(&ctx.host)?;
        let stream = TlsAcceptor::from(server).accept(stream).await?;
        serve(TokioIo::new(stream), ctx).await
    } else {
        serve(TokioIo::new(stream), ctx).await
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxErr> {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("init-ca") {
        return init_ca(args.get(2).ok_or("usage: sa-inject init-ca <dir>")?);
    }
    let listen = env::var("INJECT_LISTEN").unwrap_or_else(|_| "127.0.0.1:7895".into());
    let config_path = env::var("INJECT_CONFIG").map_err(|_| "INJECT_CONFIG is not set")?;
    let ca_dir = env::var("INJECT_CA_DIR").map_err(|_| "INJECT_CA_DIR is not set")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let audit = Audit { path: env::var("INJECT_AUDIT").unwrap_or_else(|_| "/var/lib/sa-egress/inject-audit.jsonl".into()), lock: Mutex::new(()) };
    println!("sa-inject audit log: {}", audit.path);
    let state_dir = env::var("PROVISIONER_STATE_DIR").unwrap_or_else(|_| "/var/lib/sa-state".into());
    let state = Arc::new(State {
        config_path, audit, state_dir: Some(state_dir.clone()),
        config: Mutex::new((None, Arc::new(Config { token: String::new(), secrets_file: String::new(), boxes: HashMap::new(), public_relay_port: None, public_relay_token: String::new() }))),
        redaction: redaction::StateFile::new(std::path::Path::new(&state_dir).join("redaction.json")),
        ca: load_ca(&ca_dir)?, server_configs: Mutex::new(HashMap::new()), client: Arc::new(client), provider,
    });
    state.config()?;
    let listener = TcpListener::bind(&listen).await?;
    println!("sa-inject listening on {listen}");
    loop {
        let (stream, _) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move { if let Err(error) = handle(stream, state).await { println!("connection error: {error}") } });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_formats_known_moments() {
        assert_eq!(utc(SystemTime::UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc(SystemTime::UNIX_EPOCH + Duration::from_secs(951_782_400)), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc(SystemTime::UNIX_EPOCH + Duration::from_millis(1_794_489_348_007)), "2026-11-12T13:15:48.007Z");
    }

    #[test]
    fn body_digest_is_sha256() {
        let mut seen = BodySeen::new();
        assert_eq!(seen.sha256(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        seen.hasher.update(b"abc");
        assert_eq!(seen.sha256(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn audit_appends_one_line_per_record() {
        let path = env::temp_dir().join(format!("sa-inject-audit-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&path);
        let audit = Audit { path: path.to_string_lossy().into(), lock: Mutex::new(()) };
        audit.check().unwrap();
        audit.write(&serde_json::json!({"n": 1}));
        audit.write(&serde_json::json!({"n": 2}));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"n\":1}\n{\"n\":2}\n");
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600); }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn wildcards_cover_names_below_but_not_the_name_itself() {
        assert!(host_matches("example.com", "example.com"));
        assert!(!host_matches("example.com", "a.example.com"));
        assert!(host_matches("*.example.org", "a.example.org"));
        assert!(host_matches("*.example.org", "a.b.example.org"));
        assert!(!host_matches("*.example.org", "example.org"));
        assert!(!host_matches("*.example.org", "badexample.org"));
    }

    #[test]
    fn connect_requests_are_parsed_and_checked() {
        let auth = base64::engine::general_purpose::STANDARD.encode("172.30.0.10:tok");
        let c = parse_connect(&format!("CONNECT API.Example.com.:443 HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic {auth}\r\n\r\n")).unwrap();
        assert_eq!((c.host.as_str(), c.port, c.user.as_str(), c.password.as_str()), ("api.example.com", 443, "172.30.0.10", "tok"));
        assert!(parse_connect("GET / HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect("CONNECT a.com:443 HTTP/1.1\r\n\r\n").is_err(), "no auth");
        assert!(parse_connect(&format!("CONNECT a b:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n")).is_err());
    }

    #[test]
    fn rules_are_per_box_host_and_port() {
        let rule = Rule { rule: "k".into(), hosts: vec!["api.example.com".into(), "*.example.org".into()], ports: vec![443], header: "authorization".into(), prefix: String::new(), secret: "s".into(), plain: false, redact_only: false, public_web: false };
        let config = Config { token: "t".into(), secrets_file: String::new(), boxes: HashMap::from([("172.30.0.10".to_string(), vec![rule])]), public_relay_port: None, public_relay_token: String::new() };
        assert!(find_rule(&config, "172.30.0.10", "api.example.com", 443).is_some());
        assert!(find_rule(&config, "172.30.0.10", "x.example.org", 443).is_some());
        assert!(find_rule(&config, "172.30.0.10", "api.example.com", 80).is_none());
        assert!(find_rule(&config, "172.30.0.11", "api.example.com", 443).is_none());
        assert!(find_rule(&config, "172.30.0.10", "evil.com", 443).is_none());
    }
}

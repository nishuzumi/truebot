//! The gateway's route server, in Rust: the slow half of the gateway's job (the fast half is the kernel, which decides
//! what a box may reach).
//!
//! A box calls `http://<gateway>:<port>/<route>/<path>`. The first path segment names a route; the request is forwarded to
//! that route's upstream with its stored secret added and the caller's own credentials dropped. A request for a route the
//! box has no grant for is refused, and a route whose secret is missing fails rather than being sent without the key.
//!
//! Everything it needs it reads from the provisioner's state directory, on every request: a grant that was revoked, or an
//! expiry that has passed, takes effect without a restart. A file that is unreadable means nothing is allowed — fail
//! closed, never open.

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[path = "../redaction.rs"]
mod redaction;
include!("../llm_routing.inc.rs");

/// What the policy says about one route: where it goes, and the header the gateway puts the secret in.
#[derive(Debug, Clone, Deserialize)]
pub struct Route {
    pub upstream: String,
    pub header: String,
    #[serde(default)]
    pub prefix: String,
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayOptions {
    pub host: String,
    pub port: u16,
}

/// The part of the policy the route server reads. The rest belongs to sa-netd.
#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    pub gateway: GatewayOptions,
    #[serde(default)]
    pub routes: HashMap<String, Route>,
}

/// A box, as the provisioner keeps it: its address on the box network and the names of the rules it may use.
#[derive(Debug, Clone, Deserialize)]
pub struct BoxEntry {
    pub name: String,
    pub ip: String,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub repo: Option<String>,
}

/// A stored secret. The value never leaves the gateway: it is added to the upstream request and nothing else.
#[derive(Debug, Clone, Deserialize)]
pub struct Secret {
    pub value: String,
}

/// The largest request body this server relays. A routed request carries a JSON command or a small payload; a larger one
/// is refused rather than buffered.
const MAX_BODY: usize = 64 * 1024 * 1024;

/// The headers a caller may not set on a routed request: they carry credentials, and the route supplies its own. Passing
/// the caller's along would either leak them upstream or let the caller override the gateway's.
const DROPPED: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "keep-alive",
    "upgrade",
    "proxy-connection",
    // Other credential headers a client library may set on its own (OpenAI-, Anthropic-, Azure- and Google-style). A
    // route sets its own header below, after these are gone, so a route whose header is one of them still gets the
    // gateway's value and never the caller's.
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    BOX_HEADER,
];

/// The box a routed request came from, as the gateway saw it (its source address on the box network). The caller's own
/// header of this name is dropped above, so an upstream that receives it can trust it as far as it trusts the gateway —
/// sa-api uses it to keep one box from claiming, listing or releasing another box's ports.
pub const BOX_HEADER: &str = "x-truebot-box";

struct Gateway {
    /// The policy file, read again whenever it changes: its routes are not fixed at start.
    policy_path: PathBuf,
    state_dir: PathBuf,
    http: reqwest::Client,
    policy_routes: RouteFile,
    live_routes: RouteFile,
    llm: redaction::StateFile<LlmConfig>,
    redaction: redaction::StateFile<redaction::Redaction>,
}

/// The routes a file names, cached by the file's identity (inode, size, mtime) and read again only when that changes.
///
/// A file that cannot be read or does not parse keeps the last table that did, and says so once per broken version —
/// never an empty table, which for the policy would silently drop the built-in routes and for the runtime rules would
/// silently undo an override. `missing_is_empty` is for the runtime rules: no file there means no runtime routes, a
/// legitimate state; a missing policy file is treated as broken.
struct RouteFile {
    label: &'static str,
    missing_is_empty: bool,
    state: std::sync::Mutex<RouteFileState>,
}

struct RouteFileState {
    stamp: Option<(u64, u64, std::time::SystemTime)>,
    routes: HashMap<String, Route>,
}

#[derive(Deserialize)]
struct RouteTable {
    #[serde(default)]
    routes: HashMap<String, Route>,
}

impl RouteFile {
    fn new(label: &'static str, missing_is_empty: bool, initial: HashMap<String, Route>) -> Self {
        Self { label, missing_is_empty, state: std::sync::Mutex::new(RouteFileState { stamp: None, routes: initial }) }
    }

    fn routes(&self, path: &Path) -> HashMap<String, Route> {
        use std::os::unix::fs::MetadataExt;
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && self.missing_is_empty => {
                if state.stamp.is_some() || !state.routes.is_empty() {
                    state.stamp = None;
                    state.routes.clear();
                }
                return HashMap::new();
            }
            Err(error) => {
                if state.stamp.is_some() {
                    log(&format!("{}: cannot stat {} ({error}); keeping the {} route(s) last read", self.label, path.display(), state.routes.len()));
                    state.stamp = None;
                }
                return state.routes.clone();
            }
        };
        let stamp = (meta.ino(), meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH));
        if state.stamp == Some(stamp) {
            return state.routes.clone();
        }
        state.stamp = Some(stamp);
        match std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|text| serde_json::from_str::<RouteTable>(&text).map_err(|e| e.to_string())) {
            Ok(table) => state.routes = table.routes,
            Err(error) => log(&format!("{}: {} is unreadable or not valid ({error}); keeping the {} route(s) last read", self.label, path.display(), state.routes.len())),
        }
        state.routes.clone()
    }
}

impl Gateway {
    fn state_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }

    /// Every read goes to disk: a revoked grant or a new secret applies to the next request without a restart.
    fn read<T: for<'de> Deserialize<'de>>(&self, name: &str, fallback: T) -> T {
        std::fs::read_to_string(self.state_file(name))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(fallback)
    }

    /// The boxes the provisioner knows. A box the file does not list cannot use any route.
    fn boxes(&self) -> Vec<BoxEntry> {
        self.read::<Vec<BoxEntry>>("boxes.json", Vec::new())
    }

    /// A route by name, as of this request. A runtime rule (rules.json) wins over the policy's route of the same name —
    /// that is how a built-in route is overridden — and removing the runtime rule brings the policy's version back.
    /// Both files are re-read when they change, so an edited route applies to the next request without a restart.
    fn route(&self, name: &str) -> Option<Route> {
        if let Some(route) = self.live_routes.routes(&self.state_file("rules.json")).get(name) {
            return Some(route.clone());
        }
        self.policy_routes.routes(&self.policy_path).get(name).cloned()
    }

    fn secret(&self, name: &str) -> Option<String> {
        let secrets: HashMap<String, Secret> = self.read("secrets.json", HashMap::new());
        secrets.get(name).map(|secret| secret.value.clone())
    }

    /// The box that owns `source`, if the provisioner listed it.
    fn box_of<'a>(&self, boxes: &'a [BoxEntry], source: &str) -> Option<&'a BoxEntry> {
        boxes.iter().find(|entry| entry.ip == source)
    }
}

fn refuse(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({ "error": message }).to_string();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// The headers to send upstream: the caller's, minus the ones that carry credentials, plus the route's own.
fn upstream_headers(caller: &HeaderMap, route: &Route, secret: &str, box_name: &str) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in caller.iter() {
        if DROPPED.contains(&name.as_str()) {
            continue;
        }
        out.insert(name.clone(), value.clone());
    }
    if let (Ok(name), Ok(value)) = (
        HeaderName::from_bytes(route.header.as_bytes()),
        HeaderValue::from_str(&format!("{}{}", route.prefix, secret)),
    ) {
        out.insert(name, value);
    }
    if let Ok(value) = HeaderValue::from_str(box_name) {
        out.insert(HeaderName::from_static(BOX_HEADER), value);
    }
    out
}

/// Why the request path, exactly as it was sent, is refused; None when it is fine. The same rule as the control plane's.
///
/// The route is the first segment, and the rest is appended to the upstream URL, whose parser then resolves `.` and `..`
/// (also `%2e%2e`): `/model/../x` would pass as the model route and reach `/x` on its host, outside the upstream's own path
/// prefix, with the route's secret attached. So no such path is forwarded at all: no `.` or `..` segment, plain or
/// percent-encoded, no empty segment (one trailing slash is allowed), no backslash, `#`, control character or encoded
/// slash. The query string is data and is not looked at.
fn raw_path_problem(path: &str) -> Option<&'static str> {
    if !path.starts_with('/') {
        return Some("the request path must start with /");
    }
    if path == "/" {
        return None;
    }
    if path.bytes().any(|b| b == b'\\' || b == b'#' || b <= 0x20 || b == 0x7f) {
        return Some("the request path contains a forbidden character");
    }
    let mut segments: Vec<&str> = path[1..].split('/').collect();
    if segments.len() > 1 && segments.last() == Some(&"") {
        segments.pop();
    }
    for segment in segments {
        if segment.is_empty() {
            return Some("the request path has an empty segment");
        }
        let Some(decoded) = percent_decode(segment) else {
            return Some("the request path has a bad percent-encoding");
        };
        if decoded == "." || decoded == ".." {
            return Some("the request path has a . or .. segment");
        }
        if decoded.bytes().any(|b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f) {
            return Some("the request path has an encoded slash or control character");
        }
    }
    None
}

/// `%XX` decoding that, like `decodeURIComponent`, refuses a malformed escape or a result that is not UTF-8.
fn percent_decode(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = segment.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Splits `/route/rest/of/path` into the route's name and the rest.
fn split_route(path: &str) -> (&str, &str) {
    let trimmed = path.trim_start_matches('/');
    match trimmed.split_once('/') {
        Some((name, rest)) => (name, rest),
        None => (trimmed, ""),
    }
}

async fn handle(State(gateway): State<Arc<Gateway>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request) -> Response {
    let source = peer.ip().to_string();
    let boxes = gateway.boxes();
    let owner = gateway.box_of(&boxes, &source);
    relay(&gateway, owner, &source, request).await
}

async fn relay(gateway: &Gateway, owner: Option<&BoxEntry>, source: &str, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    if let Some(problem) = raw_path_problem(&path) { return refuse(StatusCode::BAD_REQUEST, problem); }
    let (route_name, rest) = split_route(&path);
    if route_name.is_empty() { return refuse(StatusCode::NOT_FOUND, "no route named in the request path"); }
    let Some(owner) = owner else { return refuse(StatusCode::FORBIDDEN, "unknown box"); };
    let mut rest = rest.to_owned();
    let mut prefix = "";
    let mut route_id = route_name;
    let mut credential = None;
    let llm_config;
    if route_name == "llm" {
        let (id, path) = split_route(&rest);
        let id = id.to_owned();
        let path = path.to_owned();
        let Ok(config) = gateway.llm.read() else { return refuse(StatusCode::SERVICE_UNAVAILABLE, "LLM configuration unavailable"); };
        llm_config = config;
        let Some(key) = repo_key(&llm_config, request.headers()) else { return refuse(StatusCode::FORBIDDEN, "invalid repo key"); };
        if !key.allows(owner.repo.as_deref(), &id, &now()) { return refuse(StatusCode::FORBIDDEN, "repo key not authorized"); }
        match llm_config.upstreams.get(&id) {
            Some(upstream) if upstream.enabled => { route_id = &upstream.route_name; prefix = &upstream.path_prefix; }
            Some(_) => return refuse(StatusCode::FORBIDDEN, "upstream disabled"),
            None if id.starts_with("model-") => route_id = &key.upstream_id,
            None => return refuse(StatusCode::NOT_FOUND, "unknown upstream"),
        }
        // Generated SDK endpoints include the prefix. A direct caller may omit it.
        rest = path.strip_prefix(prefix.trim_start_matches('/')).and_then(|tail| tail.strip_prefix('/').or_else(|| tail.is_empty().then_some(tail)))
            .unwrap_or(&path).to_owned();
        credential = Some(key);
    } else if !owner.allow.iter().any(|name| name == route_name) {
        return refuse(StatusCode::FORBIDDEN, "box has no grant for route");
    }
    let Some(route) = gateway.route(route_id) else { return refuse(StatusCode::NOT_FOUND, "unknown route"); };
    let Some(secret) = gateway.secret(&route.secret) else { return refuse(StatusCode::BAD_GATEWAY, "upstream secret is not configured"); };
    let Ok(snapshot) = gateway.redaction.read() else { return refuse(StatusCode::SERVICE_UNAVAILABLE, "redaction configuration unavailable"); };
    let env = snapshot.env(source);
    let (mut parts, body) = request.into_parts();
    if credential.is_some() {
        for name in ["authorization", "x-api-key", "x-goog-api-key"] { parts.headers.remove(name); }
    }
    let max = if env.is_empty() { MAX_BODY } else { 4 * 1024 * 1024 };
    let Ok(body) = axum::body::to_bytes(body, max).await else { return refuse(StatusCode::PAYLOAD_TOO_LARGE, "request body could not be buffered"); };
    let mut json = if credential.is_some() || !env.is_empty() { serde_json::from_slice::<serde_json::Value>(&body).ok() } else { None };
    let model = json.as_ref().and_then(|value| value.get("model")).and_then(|value| value.as_str()).unwrap_or("");
    if credential.is_some_and(|key| !key.allows_model(model)) { return refuse(StatusCode::FORBIDDEN, "model not authorized"); }
    let mut query = parts.uri.query().map(str::to_owned);
    let mut new_body = None;
    if !env.is_empty() {
        if parts.headers.get_all("content-encoding").iter().any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity")) {
            return refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "compressed bodies cannot be inspected");
        }
        redact_headers(&mut parts.headers, env);
        redaction::encoded_env(&mut rest, env, false);
        if let Some(query) = query.as_mut() {
            redaction::encoded_env(query, env, true);
            redaction::encoded_env(query, env, false);
        }
        let apply = &mut |text: &mut String| redaction::env_text(text, env);
        if let Some(json) = json.as_mut() {
            redaction::json_strings(json, apply);
            let rewritten = json.to_string();
            if redaction::contains_env(rewritten.as_bytes(), env) {
                return refuse(StatusCode::FORBIDDEN, "outbound request blocked by redaction policy");
            }
            let model = json.get("model").and_then(|value| value.as_str()).unwrap_or("");
            if credential.is_some_and(|key| !key.allows_model(model)) {
                return refuse(StatusCode::FORBIDDEN, "model not authorized after redaction");
            }
            new_body = Some(rewritten.into());
        } else if !body.is_empty() {
            let Ok(text) = std::str::from_utf8(&body) else { return refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "body is not UTF-8"); };
            let mut text = text.to_owned();
            apply(&mut text);
            if parts.headers.get("content-type").and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.split(';').next().is_some_and(|value| value.eq_ignore_ascii_case("application/x-www-form-urlencoded"))) {
                redaction::encoded_env(&mut text, env, true);
                redaction::encoded_env(&mut text, env, false);
            }
            if redaction::contains_env(text.as_bytes(), env) {
                return refuse(StatusCode::FORBIDDEN, "outbound request blocked by redaction policy");
            }
            if text.as_bytes() != body.as_ref() { new_body = Some(text.into()); }
        }
    }
    if new_body.is_none() && credential.is_some_and(|key| !key.allowed_models.is_empty()) {
        if let Some(json) = json { new_body = Some(json.to_string().into()); }
    }

    let suffix = query.map(|q| format!("?{q}")).unwrap_or_default();
    let url = format!("{}{prefix}/{}{}", route.upstream.trim_end_matches('/'), rest, suffix);
    let headers = upstream_headers(&parts.headers, &route, &secret, &owner.name);
    let upstream = gateway.http.request(to_reqwest(&parts.method), &url).headers(to_reqwest_headers(&headers))
        .body(new_body.unwrap_or(body)).send().await;
    match upstream {
        Ok(response) => {
            let destination = response.url().origin().ascii_serialization();
            log(&format!("{} {source} route {route_id} -> {destination}/ {}", parts.method, response.status()));
            let mut out = Response::builder().status(to_axum_status(response.status()));
            for (name, value) in response.headers().iter() {
                if !matches!(name.as_str(), "connection" | "transfer-encoding" | "keep-alive") { out = out.header(name.as_str(), value.as_bytes()); }
            }
            out.body(Body::from_stream(response.bytes_stream())).unwrap_or_else(|_| refuse(StatusCode::BAD_GATEWAY, "cannot relay upstream response"))
        }
        Err(_) => {
            log(&format!("{} {source} route {route_id}: upstream error", parts.method));
            refuse(StatusCode::BAD_GATEWAY, "upstream unreachable")
        }
    }
}

fn to_reqwest(method: &axum::http::Method) -> reqwest::Method {
    reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET)
}

fn to_reqwest_headers(headers: &HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (name, value) in headers.iter() {
        if let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out.insert(name, value);
        }
    }
    out
}

fn to_axum_status(status: reqwest::StatusCode) -> StatusCode {
    StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
}

fn log(message: &str) {
    println!("{} {message}", now());
}

/// An RFC 3339 timestamp, so the provisioner's log reader can line the gateway's own lines up with the kernel's.
fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = seconds / 86_400;
    let time_of_day = seconds % 86_400;
    // A civil-from-days conversion, so the timestamp needs no date library.
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        time_of_day / 3600,
        (time_of_day % 3600) / 60,
        time_of_day % 60,
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_millis(),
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

fn read_policy(path: &Path) -> anyhow::Result<Policy> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let policy_path = std::env::var("PROVISIONER_POLICY").unwrap_or_else(|_| "/etc/mihomo/policy.json".to_string());
    let policy = read_policy(Path::new(&policy_path))?;
    let state_dir = std::env::var("PROVISIONER_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("PROVISIONER_POLICY").map(|_| PathBuf::from("/var/lib/sa-state")))
        .unwrap_or_else(|_| PathBuf::from("/var/lib/sa-state"));

    let address = format!("{}:{}", policy.gateway.host, policy.gateway.port);
    let gateway = Arc::new(Gateway {
        policy_routes: RouteFile::new("policy routes", false, policy.routes.clone()),
        live_routes: RouteFile::new("runtime routes", true, HashMap::new()),
        policy_path: PathBuf::from(&policy_path),
        llm: redaction::StateFile::new(state_dir.join("llm-gateway.json")),
        redaction: redaction::StateFile::new(state_dir.join("redaction.json")),
        state_dir,
        http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build()?,
    });

    let app = Router::new().fallback(handle).with_state(gateway);
    let listener = tokio::net::TcpListener::bind(&address).await?;
    log(&format!("route server listening on {address}"));
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch state directory and policy file for one test.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("sa-routes-test-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        /// Writes through a temporary name and a rename, the way sa-netd and the control plane write.
        fn put(&self, name: &str, text: &str) {
            let tmp = self.0.join(format!("{name}.tmp"));
            std::fs::write(&tmp, text).unwrap();
            std::fs::rename(&tmp, self.0.join(name)).unwrap();
        }
        fn gateway(&self) -> Gateway {
            let policy: Policy = serde_json::from_str(&std::fs::read_to_string(self.0.join("policy.json")).unwrap()).unwrap();
            Gateway {
                policy_routes: RouteFile::new("policy routes", false, policy.routes.clone()),
                live_routes: RouteFile::new("runtime routes", true, HashMap::new()),
                policy_path: self.0.join("policy.json"),
                llm: redaction::StateFile::new(self.0.join("llm-gateway.json")),
                redaction: redaction::StateFile::new(self.0.join("redaction.json")),
                state_dir: self.0.clone(),
                http: reqwest::Client::new(),
            }
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn policy_with(upstream: &str) -> String {
        format!(r#"{{"gateway":{{"host":"127.0.0.1","port":1}},"routes":{{"model":{{"upstream":"{upstream}","header":"authorization","prefix":"Bearer ","secret":"k"}}}}}}"#)
    }
    fn rules_with(upstream: &str) -> String {
        format!(r#"{{"routes":{{"model":{{"upstream":"{upstream}","header":"authorization","prefix":"Bearer ","secret":"k"}}}}}}"#)
    }
    fn upstream(gateway: &Gateway) -> Option<String> {
        gateway.route("model").map(|route| route.upstream)
    }

    #[test]
    fn an_edited_route_applies_to_the_next_request() {
        let s = Scratch::new("edit");
        s.put("policy.json", &policy_with("http://old:1"));
        let g = s.gateway();
        assert_eq!(upstream(&g).as_deref(), Some("http://old:1"));
        s.put("policy.json", &policy_with("http://new:2"));
        assert_eq!(upstream(&g).as_deref(), Some("http://new:2"));
        s.put("rules.json", &rules_with("http://live:3"));
        assert_eq!(upstream(&g).as_deref(), Some("http://live:3"));
        s.put("rules.json", &rules_with("http://live:4"));
        assert_eq!(upstream(&g).as_deref(), Some("http://live:4"));
    }

    #[test]
    fn a_runtime_rule_wins_and_removing_it_restores_the_policy() {
        let s = Scratch::new("override");
        s.put("policy.json", &policy_with("http://policy:1"));
        s.put("rules.json", &rules_with("http://runtime:2"));
        let g = s.gateway();
        assert_eq!(upstream(&g).as_deref(), Some("http://runtime:2"));
        // Removing the override (the control plane rewrites rules.json without it) brings the policy's route back.
        s.put("rules.json", r#"{"routes":{}}"#);
        assert_eq!(upstream(&g).as_deref(), Some("http://policy:1"));
        // So does the file being absent: no runtime rules at all.
        s.put("rules.json", &rules_with("http://runtime:2"));
        assert_eq!(upstream(&g).as_deref(), Some("http://runtime:2"));
        std::fs::remove_file(s.0.join("rules.json")).unwrap();
        assert_eq!(upstream(&g).as_deref(), Some("http://policy:1"));
    }

    #[test]
    fn a_broken_file_keeps_the_last_good_routes() {
        let s = Scratch::new("broken");
        s.put("policy.json", &policy_with("http://good:1"));
        let g = s.gateway();
        assert_eq!(upstream(&g).as_deref(), Some("http://good:1"));
        s.put("policy.json", "{ this is not json");
        assert_eq!(upstream(&g).as_deref(), Some("http://good:1"), "a broken policy must not drop the route");
        assert_eq!(upstream(&g).as_deref(), Some("http://good:1"));
        std::fs::remove_file(s.0.join("policy.json")).unwrap();
        assert_eq!(upstream(&g).as_deref(), Some("http://good:1"), "a missing policy must not drop the route");
        s.put("policy.json", &policy_with("http://fixed:2"));
        assert_eq!(upstream(&g).as_deref(), Some("http://fixed:2"));
        // A broken runtime file keeps the override instead of silently undoing it.
        s.put("rules.json", &rules_with("http://runtime:3"));
        assert_eq!(upstream(&g).as_deref(), Some("http://runtime:3"));
        s.put("rules.json", "not json either");
        assert_eq!(upstream(&g).as_deref(), Some("http://runtime:3"));
    }

    #[test]
    fn paths_that_a_url_parser_would_rewrite_are_refused() {
        for bad in ["/model/../x", "/model/%2e%2e/x", "/model/%2E%2e/x", "/model/./x", "/model/%2e/x", "/model//x", "//model",
            "/model/.%2e/x", "/model/a%2fb", "/model/a%5Cb", "/model/a\\b", "/model/%zz", "/model/%c3", "/model/a%00"] {
            assert!(raw_path_problem(bad).is_some(), "{bad} should be refused");
        }
        for good in ["/", "/model", "/model/", "/model/v1/chat/completions", "/model/v1/models/", "/model/a.b/..c/%41", "/model/v1%20x"] {
            assert_eq!(raw_path_problem(good), None, "{good} should pass");
        }
    }

    #[test]
    fn caller_credentials_are_dropped_and_the_route_header_is_the_gateways() {
        let mut caller = HeaderMap::new();
        for (name, value) in [("x-api-key", "box"), ("api-key", "box"), ("x-goog-api-key", "box"), ("authorization", "Bearer box"), ("x-other", "kept")] {
            caller.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        let route = |header: &str, prefix: &str| Route { upstream: "http://u".into(), header: header.into(), prefix: prefix.into(), secret: "s".into() };
        let out = upstream_headers(&caller, &route("authorization", "Bearer "), "GW", "b1");
        assert_eq!(out.get("authorization").unwrap(), "Bearer GW");
        for name in ["x-api-key", "api-key", "x-goog-api-key"] {
            assert!(out.get(name).is_none(), "{name} leaked");
        }
        assert_eq!(out.get("x-other").unwrap(), "kept");
        let out = upstream_headers(&caller, &route("x-api-key", ""), "GW", "b1");
        assert_eq!(out.get("x-api-key").unwrap(), "GW");
        assert!(out.get("authorization").is_none() && out.get("api-key").is_none());
    }
}

#[cfg(test)]
mod outbound_tests {
    use super::*;

    #[test]
    fn repo_key_requires_matching_repo_upstream_model_and_live_expiry() {
        let raw = format!("tbk_{}", "r".repeat(43));
        let hash: String = ring::digest::digest(&ring::digest::SHA256, raw.as_bytes()).as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
        let config = LlmConfig { upstreams: HashMap::new(), keys: vec![RepoKey {
            key_hash: hash, repo: "owner/project".into(), upstream_id: "model-test".into(), enabled: true,
            expires_at: Some("2027-01-04T00:00:00.000Z".into()), allowed_models: vec!["approved".into()],
        }] };
        let mut headers = HeaderMap::new();
        headers.insert("x-goog-api-key", HeaderValue::from_str(&raw).unwrap());
        let key = repo_key(&config, &headers).unwrap();
        let now = "2027-01-03T00:00:00.000Z";
        assert!(key.allows(Some("owner/project"), "model-test", now));
        assert!(!key.allows(Some("other/project"), "model-test", now));
        assert!(!key.allows(Some("owner/project"), "model-other", now));
        assert!(!key.allows(Some("owner/project"), "model-test", "2027-01-04T00:00:00.000Z"));
        assert!(key.allows_model("approved"));
        assert!(!key.allows_model("other"));
        assert!(!key.allows_model(""));
    }

    #[test]
    fn mask_then_inject_preserves_upstream_credentials_and_rewrites_caller_fields() {
        let secret = "fixture-credential";
        let env = [redaction::Env { key: "FIXTURE".into(), value: secret.into(), _repo: "owner/project".into() }];
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static(secret));
        headers.insert("x-metadata", HeaderValue::from_static(secret));
        let mut query = "q=fixture%2Dcredential".to_owned();
        let mut body = serde_json::json!({ "content": secret });
        redact_headers(&mut headers, &env);
        redaction::encoded_env(&mut query, &env, true);
        redaction::json_strings(&mut body, &mut |text| redaction::env_text(text, &env));
        let route = Route { upstream: "https://example.test".into(), header: "authorization".into(), prefix: "Bearer ".into(), secret: "fixture".into() };
        let headers = upstream_headers(&headers, &route, secret, "vm-fixture");
        assert_eq!(headers["authorization"], "Bearer fixture-credential");
        assert_eq!(headers["x-metadata"], "[REDACTED:ENV_FIXTURE]");
        assert_eq!(body["content"], "[REDACTED:ENV_FIXTURE]");
        assert_eq!(query, "q=%5BREDACTED%3AENV_FIXTURE%5D");
    }

    #[test]
    fn env_masks_bare_and_full_evm_variants_in_headers_paths_and_json() {
        let hex = "ab1c234d".repeat(8);
        let upper = hex.to_ascii_uppercase();
        let env = [redaction::Env { key: "WALLET".into(), value: hex, _repo: "owner/project".into() }];
        let mut headers = HeaderMap::new();
        headers.insert("x-wallet", HeaderValue::from_str(&format!("0X{upper}")).unwrap());
        let mut path = format!("/send/%30%58{upper}/{upper}");
        let mut body = serde_json::json!({"value": upper});
        redact_headers(&mut headers, &env);
        redaction::encoded_env(&mut path, &env, false);
        redaction::json_strings(&mut body, &mut |text| redaction::env_text(text, &env));
        assert_eq!(headers["x-wallet"], "[REDACTED:ENV_WALLET]");
        assert_eq!(body["value"], "[REDACTED:ENV_WALLET]");
        assert_eq!(path, "/send/%5BREDACTED%3AENV_WALLET%5D/%5BREDACTED%3AENV_WALLET%5D");
    }
}

#[cfg(test)]
#[tokio::test]
async fn llm_request_authenticates_before_redaction_and_prioritizes_injected_header() {
    let directory = std::env::temp_dir().join(format!("truebot-route-fixture-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&directory).unwrap();
    let (sent, mut seen) = tokio::sync::mpsc::channel(3);
    let app = Router::new().fallback(move |request: Request| {
        let sent = sent.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, 4096).await.unwrap();
            sent.send((parts, body)).await.unwrap();
            ([ ("content-type", "text/event-stream") ], "data: reply\n\n")
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let route = serde_json::json!({"upstream": format!("http://{addr}"), "header": "authorization", "prefix": "Bearer ", "secret": "fixture"});
    let policy = serde_json::json!({ "gateway": {"host": "127.0.0.1", "port": 3427}, "routes": {"model-fixture": route} });
    let write = |name: &str, value: serde_json::Value| std::fs::write(directory.join(name), value.to_string()).unwrap();
    write("policy.json", policy);
    write("boxes.json", serde_json::json!([
        {"name": "fixture", "ip": "172.30.0.20", "repo": "owner/repo"},
        {"name": "other", "ip": "172.30.0.21", "repo": "owner/other"}
    ]));
    write("secrets.json", serde_json::json!({"fixture": {"value": "fixture-upstream-value"}}));
    let plaintext = format!("tbk_{}", "a".repeat(43));
    let key_hash: String = ring::digest::digest(&ring::digest::SHA256, plaintext.as_bytes()).as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    write("llm-gateway.json", serde_json::json!({"keys": [{"keyHash": key_hash, "keyPrefix": &plaintext[..12], "repo": "owner/repo",
        "upstreamId": "model-fixture", "enabled": true, "allowedModels": ["approved"], "redactionEnabled": true }]}));
    let redaction = serde_json::json!({"byBox": {
        "172.30.0.20": [{"key": "UPSTREAM", "value": "fixture-upstream-value", "repo": "owner/repo"}, {"key": "TB_TOKEN", "value": plaintext, "repo": "owner/repo"}]
    }});
    write("redaction.json", redaction);
    let gateway = Arc::new(Gateway {
        policy_path: directory.join("policy.json"), state_dir: directory.clone(), http: reqwest::Client::new(),
        policy_routes: RouteFile::new("policy", false, HashMap::new()), live_routes: RouteFile::new("routes", true, HashMap::new()),
        llm: redaction::StateFile::new(directory.join("llm-gateway.json")), redaction: redaction::StateFile::new(directory.join("redaction.json")),
    });
    let request = |model: &str, leak: bool| {
        let (query, text) = if leak { ("?q=fixture%2Dupstream-value", "fixture-upstream-value") } else { ("", "clean") };
        Request::builder().method("POST").uri(format!("/llm/model-fixture/v1/sample{query}"))
            .header("authorization", format!("Bearer {plaintext}")).header("x-metadata", text).header("content-type", "application/json")
            .body(Body::from(serde_json::json!({"model": model, "text": text}).to_string())).unwrap()
    };
    let worker = ConnectInfo::<SocketAddr>("172.30.0.20:1234".parse().unwrap());
    let other = ConnectInfo("172.30.0.21:1234".parse().unwrap());
    let result = handle(State(gateway.clone()), worker.clone(), request("approved", true)).await;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(result.headers()["content-type"], "text/event-stream");
    assert_eq!(axum::body::to_bytes(result.into_body(), 4096).await.unwrap(), "data: reply\n\n");
    let (parts, body) = seen.recv().await.unwrap();
    assert_eq!(parts.headers["authorization"], "Bearer fixture-upstream-value");
    assert_eq!(parts.headers["x-metadata"], "[REDACTED:ENV_UPSTREAM]");
    assert_eq!(parts.uri.query(), Some("q=%5BREDACTED%3AENV_UPSTREAM%5D"));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["text"], "[REDACTED:ENV_UPSTREAM]");
    assert_eq!(handle(State(gateway.clone()), other, request("approved", false)).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(handle(State(gateway.clone()), worker.clone(), request("other", false)).await.status(), StatusCode::FORBIDDEN);
    upstream.abort();
    std::fs::remove_dir_all(&directory).unwrap();
}

//! The control API: what a box's agent calls to publish a port, and what a human or another program calls to see them.
//!
//! A box cannot reach this API directly — the host deliberately has no address on the box network, and the box may not
//! open connections to the host (that is what stops a box from reaching sshd). So the request arrives through the
//! gateway's route server, which forwards it to the address the API listens on. The API therefore trusts nothing about the
//! caller beyond the box name it is asked about, and the gateway is what proves which box a request came from.
//!
//! Every change is written to the claims file and then to the forward table the gateway's forwarder watches, so a claimed
//! port is reachable within a few seconds and needs no restart of anything.
use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::Router;
use serde::Serialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::policy::Policy;
use crate::ports::{self, ClaimRequest, ClaimResponse};

struct Control {
    policy: Policy,
    state_dir: PathBuf,
    config_dir: PathBuf,
    /// How a caller outside the host reaches a published port: an address, or a name, that can be dialled.
    public_host: String,
    /// The stored secret a caller must present as `Authorization: Bearer <value>`. The gateway's route server adds it on
    /// the way here (the control route names it), so holding it is what makes the caller the gateway.
    secret_name: String,
}

/// The header sa-routes sets to the box a request came from; the box's own header of that name is dropped there.
pub const BOX_HEADER: &str = "x-truebot-box";

/// Who is calling, once the caller has proved it is the gateway (or an operator holding the same secret).
struct Caller {
    /// The box the gateway says the request came from. None for a direct call that names no box.
    box_name: Option<String>,
}

impl Control {
    /// Rewrites the forward table the gateway's forwarder watches. Called after every change, so a claim takes effect at
    /// once; the forwarder re-reads it every few seconds and opens or closes the port itself.
    fn publish(&self) -> Result<()> {
        let claims = ports::read(&self.state_dir);
        let boxes = ports::read_boxes(&self.state_dir);
        let forwards = ports::forwards(&claims, &boxes);
        let path = self.config_dir.join("forwards.json");
        let text = serde_json::to_string_pretty(&forwards)? + "\n";
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn pool(&self) -> [u16; 2] {
        self.policy.host_ports.unwrap_or([31_000, 31_999])
    }

    fn url(&self, host: u16) -> String {
        format!("http://{}:{}", self.public_host, host)
    }

    /// The control secret's value, read on every call so a rotated secret applies at once. None when unset: then
    /// nothing is accepted (fail closed).
    fn secret(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.state_dir.join("secrets.json")).ok()?;
        let all: serde_json::Value = serde_json::from_str(&text).ok()?;
        all.get(&self.secret_name)?.get("value")?.as_str().map(str::to_string)
    }

    /// Checks the bearer secret and reads the box identity the gateway attached.
    fn caller(&self, headers: &HeaderMap) -> Result<Caller, Response> {
        let Some(secret) = self.secret() else {
            return Err(fail(StatusCode::SERVICE_UNAVAILABLE, &format!("secret {} is not set; refusing every call", self.secret_name)));
        };
        let given = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer ").or_else(|| value.strip_prefix("bearer ")))
            .unwrap_or("");
        if !same(given.as_bytes(), secret.as_bytes()) {
            return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        let box_name = headers.get(BOX_HEADER).and_then(|value| value.to_str().ok()).map(str::to_string);
        Ok(Caller { box_name })
    }

    /// The caller, who must be the box named in the path: one box cannot claim, list or release another box's ports.
    fn caller_is(&self, headers: &HeaderMap, name: &str) -> Result<(), Response> {
        let caller = self.caller(headers)?;
        match caller.box_name.as_deref() {
            Some(own) if own == name => Ok(()),
            Some(own) => {
                println!("{} refused: box {own} asked about box {name}'s ports", timestamp());
                Err(fail(StatusCode::FORBIDDEN, &format!("box {own} may only manage its own ports, not {name}'s")))
            }
            None => Err(fail(StatusCode::FORBIDDEN, "the request names no box; only a box's own calls through the gateway may manage its ports")),
        }
    }
}

/// Compares in time that does not depend on where the first difference is.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        value.to_string(),
    )
        .into_response()
}

fn fail(status: StatusCode, message: &str) -> Response {
    json_response(status, serde_json::json!({ "error": message }))
}

/// `POST /boxes/<name>/ports {"port": 8080}` — claim a host port for a box port.
async fn claim(State(control): State<Arc<Control>>, Path(name): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(refused) = control.caller_is(&headers, &name) {
        return refused;
    }
    let Ok(request) = serde_json::from_slice::<ClaimRequest>(&body) else {
        return fail(StatusCode::BAD_REQUEST, "expected a body of the form {\"port\": 8080}");
    };
    if request.port == 0 {
        return fail(StatusCode::BAD_REQUEST, "port must not be zero");
    }
    let mut claims = ports::read(&control.state_dir);
    let Some(host) = ports::claim(&mut claims, &name, request.port, control.pool()) else {
        return fail(
            StatusCode::CONFLICT,
            &format!(
                "no free host port left in {}-{}",
                control.pool()[0],
                control.pool()[1]
            ),
        );
    };
    if let Err(error) = ports::write(&control.state_dir, &claims).and_then(|_| control.publish()) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{error:#}"));
    }
    println!("{} claimed {} -> {} for {name}", timestamp(), request.port, host);
    json_response(StatusCode::OK, serde_json::to_value(ClaimResponse { port: request.port, host, url: control.url(host) }).unwrap_or_default())
}

/// `DELETE /boxes/<name>/ports/<box port>` — give a host port back.
async fn release(State(control): State<Arc<Control>>, Path((name, port)): Path<(String, u16)>, headers: HeaderMap) -> Response {
    if let Err(refused) = control.caller_is(&headers, &name) {
        return refused;
    }
    let mut claims = ports::read(&control.state_dir);
    if !ports::release(&mut claims, &name, port) {
        return fail(StatusCode::NOT_FOUND, "no such claim");
    }
    if let Err(error) = ports::write(&control.state_dir, &claims).and_then(|_| control.publish()) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("{error:#}"));
    }
    println!("{} released {port} for {name}", timestamp());
    json_response(StatusCode::OK, serde_json::json!({ "released": port }))
}

/// `GET /boxes/<name>/ports` — what this box has published.
async fn list_claims(State(control): State<Arc<Control>>, Path(name): Path<String>, headers: HeaderMap) -> Response {
    if let Err(refused) = control.caller_is(&headers, &name) {
        return refused;
    }
    let claims = ports::read(&control.state_dir);
    let entry = claims.get(&name).cloned().unwrap_or_default();
    let list: Vec<_> = entry
        .iter()
        .map(|(port, host)| {
            serde_json::json!({ "port": port, "host": host, "url": control.url(*host) })
        })
        .collect();
    json_response(StatusCode::OK, serde_json::json!({ "box": name, "ports": list }))
}

/// Everything published, for a dashboard or a debugging look.
async fn all_claims(State(control): State<Arc<Control>>, headers: HeaderMap) -> Response {
    let caller = match control.caller(&headers) {
        Ok(caller) => caller,
        Err(refused) => return refused,
    };
    let mut claims = ports::read(&control.state_dir);
    // A box sees only its own claims; a direct call without a box (an operator with the secret) sees all of them.
    if let Some(own) = caller.box_name {
        claims.retain(|name, _| name == &own);
    }
    json_response(StatusCode::OK, serde_json::json!({ "claims": claims }))
}

#[derive(Serialize)]
struct Health {
    ok: bool,
    pool: [u16; 2],
}

async fn health(State(control): State<Arc<Control>>) -> Response {
    json_response(StatusCode::OK, serde_json::to_value(Health { ok: true, pool: control.pool() }).unwrap_or_default())
}

pub struct Settings {
    pub policy: Policy,
    pub state_dir: PathBuf,
    pub config_dir: PathBuf,
    /// The address a caller outside this host uses, e.g. `203.0.113.128`. Published URLs are built from it.
    pub public_host: String,
    pub listen: SocketAddr,
    /// The stored secret callers must present (the control route's secret).
    pub secret_name: String,
}

pub async fn serve(settings: Settings) -> Result<()> {
    let control = Arc::new(Control {
        policy: settings.policy.clone(),
        state_dir: settings.state_dir,
        config_dir: settings.config_dir,
        public_host: settings.public_host,
        secret_name: settings.secret_name,
    });

    // A claim made while the API was down is still in the file; publishing once at start makes the forwarder agree.
    if let Err(error) = control.publish() {
        println!("{} cannot publish the forward table yet: {error:#}", timestamp());
    }

    let app = Router::new()
        .route("/health", get(health))
        .route("/ports", get(all_claims))
        .route("/boxes/:name/ports", get(list_claims).post(claim))
        .route("/boxes/:name/ports/:port", delete(release))
        .with_state(control);

    let listener = tokio::net::TcpListener::bind(settings.listen)
        .await
        .with_context(|| format!("cannot listen on {}", settings.listen))?;
    println!("{} control API listening on {}", timestamp(), settings.listen);
    axum::serve(listener, app).await?;
    Ok(())
}

/// The config directory holding the forward table, which the gateway mounts.
pub fn config_dir(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join("gateway")
}

fn timestamp() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{seconds}")
}



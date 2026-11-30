//! The provisioner's control API, in Rust.
//!
//! A box's agent calls this to publish a port it started listening on. The call arrives through the gateway's route
//! server (a box cannot reach this process directly — the host holds no address on the box network), and the answer is a
//! host port the world can dial.
//!
//! Usage: `sa-api --policy <policy.json> --state-dir <dir> [--listen <addr>] [--public-host <name>]`.
use anyhow::{Context, Result};
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;

#[path = "../api.rs"]
mod api;
// The policy and the claims machinery carry more than this binary uses: the network half belongs to `sa-netd`. Sharing
// the files keeps one definition of the policy rather than two that drift apart.
#[allow(dead_code)]
#[path = "../policy.rs"]
mod policy;
#[allow(dead_code)]
#[path = "../ports.rs"]
mod ports;

#[derive(Parser)]
#[command(
    name = "sa-api",
    version,
    about = "Publishes a box's ports on the host: the box asks, the gateway forwards, the host serves."
)]
struct Cli {
    /// The policy JSON.
    #[arg(long)]
    policy: PathBuf,
    /// Where the provisioner keeps its state (the claims live beside it).
    #[arg(long)]
    state_dir: PathBuf,
    /// Where to listen. Defaults to the policy's gateway address and the route server's port plus one.
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// The address a caller outside the host uses when it dials a published port.
    #[arg(long)]
    public_host: Option<String>,
    /// The stored secret (in `<state-dir>/secrets.json`) every caller must present as a bearer token. The gateway's control
    /// route adds it, so only calls through the gateway — which also say which box they came from — are accepted.
    #[arg(long, default_value = "control-key")]
    secret: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let policy = policy::Policy::read(&cli.policy)?;
    let config_dir = api::config_dir(&cli.state_dir);

    // This process runs on the host, so it cannot bind the gateway address — that one belongs to the gateway container.
    // It listens on every address of the host, and only the gateway container is meant to call it: a box reaches it
    // through the route server, which is what tells the API which box a request is about.
    let listen = cli.listen.unwrap_or_else(|| {
        let address = format!("0.0.0.0:{}", policy.gateway.port + 1);
        address.parse().expect("the port forms an address")
    });
    let public_host = cli.public_host.unwrap_or_else(|| "127.0.0.1".to_string());

    api::serve(api::Settings {
        policy,
        state_dir: cli.state_dir,
        config_dir,
        public_host,
        listen,
        secret_name: cli.secret,
    })
    .await
    .context("the control API stopped")
}

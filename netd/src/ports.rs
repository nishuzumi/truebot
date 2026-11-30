//! Which host port serves which box port.
//!
//! A box's agent starts programs on ports nobody chose in advance — a dev server picks 3000, a tool picks 8000, some pick
//! a random free port. So the mapping is not configured, it is *claimed*: the agent asks for a port and gets one from a
//! pool, and the pairing is remembered so the same box port keeps the same host port across restarts.
//!
//! The pool is published on the gateway container once, at creation, so a new claim never needs the gateway rebuilt. The
//! record is a file, because the forwarder and the API are separate processes and a claim made through one has to be
//! visible to the other.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// box name -> (box port -> host port). Sorted, so the file stays stable and diff-able.
pub type PortMap = BTreeMap<String, BTreeMap<u16, u16>>;

/// The file the claims live in, beside the other provisioner state.
pub const PORTS_FILE: &str = "box-ports.json";
pub const INTERNAL_RELAY_PORT: u16 = 3429;

pub fn read(state_dir: &Path) -> PortMap {
    std::fs::read_to_string(state_dir.join(PORTS_FILE))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn write(state_dir: &Path, map: &PortMap) -> Result<()> {
    let path = state_dir.join(PORTS_FILE);
    let text = serde_json::to_string_pretty(map)? + "\n";
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("cannot replace {}", path.display()))?;
    Ok(())
}

/// Every host port already spoken for.
pub fn taken(map: &PortMap) -> HashSet<u16> {
    map.values().flat_map(|ports| ports.values().copied()).collect()
}

/// Claims a host port for `box`'s `port`, or returns the one it already has.
///
/// The pool is walked from its start each time, so the numbers stay low and predictable instead of drifting upward as
/// boxes come and go.
pub fn claim(map: &mut PortMap, box_name: &str, port: u16, pool: [u16; 2]) -> Option<u16> {
    let entry = map.entry(box_name.to_string()).or_default();
    if let Some(existing) = entry.get(&port).filter(|&&host| host != INTERNAL_RELAY_PORT) {
        return Some(*existing);
    }
    let used = taken(map);
    let [first, last] = pool;
    let free = (first..=last).find(|candidate| *candidate != INTERNAL_RELAY_PORT && !used.contains(candidate))?;
    map.get_mut(box_name).expect("the entry was just created").insert(port, free);
    Some(free)
}

/// Gives a host port back. Returns whether anything was released.
pub fn release(map: &mut PortMap, box_name: &str, port: u16) -> bool {
    let Some(entry) = map.get_mut(box_name) else { return false };
    let released = entry.remove(&port).is_some();
    if entry.is_empty() {
        map.remove(box_name);
    }
    released
}

/// The forward table the gateway's forwarder reads: one entry per claim, with the box's address resolved from the boxes
/// the provisioner knows.
pub fn forwards(map: &PortMap, boxes: &serde_json::Value) -> serde_json::Value {
    let mut out = Vec::new();
    for (name, ports) in map {
        let Some(address) = boxes
            .as_array()
            .and_then(|list| list.iter().find(|entry| entry.get("name").and_then(|v| v.as_str()) == Some(name.as_str())))
            .and_then(|entry| entry.get("ip"))
            .and_then(|value| value.as_str())
        else {
            // A claim whose box is no longer known forwards nowhere: leaving it would publish a port into the void.
            continue;
        };
        for (port, host) in ports {
            if *host == INTERNAL_RELAY_PORT { continue }
            out.push(serde_json::json!({ "host": host, "address": address, "port": port }));
        }
    }
    serde_json::Value::Array(out)
}

/// Reads the boxes the provisioner keeps.
pub fn read_boxes(state_dir: &Path) -> serde_json::Value {
    std::fs::read_to_string(state_dir.join("boxes.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| serde_json::Value::Array(Vec::new()))
}

/// What a caller asked for: a box port to publish.
#[derive(Debug, Deserialize, Serialize)]
pub struct ClaimRequest {
    pub port: u16,
}

/// What the caller gets back.
#[derive(Debug, Serialize)]
pub struct ClaimResponse {
    pub port: u16,
    pub host: u16,
    /// The URL that reaches the box port from the host, so the caller does not have to build it.
    pub url: String,
}

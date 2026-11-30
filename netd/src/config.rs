// What the gateway container runs with: its mihomo configuration and the network script that decides what a box's packets
// do once they reach the container.
//
// TUN, not REDIRECT/TPROXY. One device carries every protocol — TCP, UDP, ICMP — and, above all, the source address
// survives into mihomo, so the rules can tell one box from another. The redirect approach needs a second mechanism for
// UDP, cannot see ICMP at all, and hands mihomo a destination it has to recover from the socket.
//
// Three facts this file encodes:
//
//  1. Routing decides, not NAT. A policy rule sends the box subnet to a table whose default route is the TUN device; the
//     gateway's own address and the box subnet itself are matched earlier and kept on the main table. That is what stops
//     the gateway's own traffic — and its DNS replies — from being swallowed by its own TUN.
//
//  2. The fake-IP range is never given to the container. A box reaches 198.18.x.x by sending to this container's MAC, so
//     nothing here answers for it; holding the range would turn those addresses local and break the routing above.
//
//  3. The gateway's DNS must answer from the gateway address. Listening on 0.0.0.0 makes the reply leave by the outer
//     address, which a box drops.
//
// The kernel is mihomo, which reads YAML: a JSON document is refused outright ("cannot unmarshal !!str").
use anyhow::Result;
use serde_json::{json, Map, Value};
use std::net::Ipv4Addr;

use crate::policy::{Policy, PRIVATE_RANGES, PUBLIC_WEB_PORT, PUBLIC_WEB_TOKEN};

/// The TUN device mihomo creates inside the gateway container.
pub const TUN_DEVICE: &str = "mihomo0";

/// The routing table the box subnet is sent to.
pub const TUN_TABLE: u32 = 100;

/// The explicit HTTP/HTTPS proxy on the box side of the gateway.
pub const HTTP_PROXY_PORT: u16 = 7890;

/// A name that exists only so the fake-IP filter is never empty: mihomo treats an empty whitelist as "skip nothing",
/// which hands every name a fake address. `.invalid` never resolves, so a box gains nothing from it.
pub const SENTINEL_NAME: &str = "sa-gateway.invalid";

const DEFAULT_PORTS: [u16; 2] = [443, 80];

/// Where sa-inject listens inside the gateway container. mihomo sends it the connections whose rules carry a secret, as a
/// plain HTTP proxy that it authenticates with the box's address.
pub const INJECT_PORT: u16 = 7895;

const PUBLIC_WEB_PROXY: &str = "public-web";

/// The token mihomo presents to sa-inject. It stays inside the container, which is what makes it enough: the only client
/// that can reach the port is the kernel beside it.
pub const INJECT_TOKEN: &str = "sa-gateway-inject";

/// `github.com` matches that name only; `*.github.com` matches every name below it at any depth, but not github.com itself.
fn host_term(host: &str) -> String {
    match host.strip_prefix("*.") {
        Some(rest) => format!("(DOMAIN-REGEX,^.+\\.{}$)", rest.replace('.', "\\.")),
        None => format!("(DOMAIN,{host})"),
    }
}

/// The entry the fake-IP whitelist needs. `+.x` also covers `x` itself.
fn filter_entry(host: &str) -> String {
    match host.strip_prefix("*.") {
        Some(rest) => format!("+.{rest}"),
        None => host.to_string(),
    }
}

fn port_term(ports: &[u16]) -> String {
    match ports {
        [one] => format!("(DST-PORT,{one})"),
        many => format!(
            "(OR,({}))",
            many.iter().map(|port| format!("(DST-PORT,{port})")).collect::<Vec<_>>().join(",")
        ),
    }
}

/// The upstream's address and port, when a route names an address rather than a host (a name is dialled through DNS,
/// which the output filter already governs).
fn route_address(upstream: &str) -> Option<(String, u16)> {
    let rest = upstream.split("://").nth(1)?;
    let authority = rest.split('/').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, if upstream.starts_with("https") { 443 } else { 80 }),
    };
    host.parse::<Ipv4Addr>().ok()?;
    Some((host.to_string(), port))
}

/// The mihomo configuration for the boxes' current rules. `boxes` are `(address, allowed rule names)`; a name the policy
/// does not define is ignored. Every rule is source-address + port + name, so one box's grant never widens another's.
fn mihomo_config(policy: &Policy, boxes: &[(String, Vec<String>)], redact_boxes: &std::collections::HashSet<String>) -> Value {
    let mut filter: Vec<String> = Vec::new();
    let mut rules: Vec<String> = Vec::new();
    let mut proxies: Vec<Value> = Vec::new();
    let mut injecting: Vec<String> = Vec::new();
    let mut has_public_web = false;

    let mut sorted = boxes.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    for (address, allow) in &sorted {
        let source = format!("(SRC-IP-CIDR,{address}/32)");
        let redact = redact_boxes.contains(address);
        let web_ports: Vec<_> = DEFAULT_PORTS.into_iter().filter(|port| {
            allow.iter().filter_map(|name| policy.domains.get(name)).any(|domain| {
                domain.is_public_web() && domain.ports.as_ref().is_none_or(|ports| ports.contains(port))
            })
        }).collect();
        let mut ordered: Vec<_> = allow.iter().collect();
        ordered.sort_by_key(|&name| !policy.domains.get(name).is_some_and(|domain| domain.inject.is_some()));
        for name in ordered {
            if let Some(domain) = policy.domains.get(name) {
                // Bare wildcards are handled after the explicit rules and never enter mihomo's shared DNS tables.
                if domain.hosts.iter().any(|host| host == "*") {
                    continue;
                }
                for host in &domain.hosts {
                    let entry = filter_entry(host);
                    if !filter.contains(&entry) {
                        filter.push(entry);
                    }
                }
                let hosts = match domain.hosts.as_slice() {
                    [one] => host_term(one),
                    many => format!(
                        "(OR,({}))",
                        many.iter().map(|host| host_term(host)).collect::<Vec<_>>().join(",")
                    ),
                };
                let ports = domain.ports.as_deref().unwrap_or(&DEFAULT_PORTS);
                // A rule that carries a secret goes to sa-inject instead of straight out: the connection is decrypted
                // there, the header is set, and it is re-encrypted to the server. The box never sees the value.
                let target = if domain.inject.is_some() || redact {
                    let name = format!("inject-{address}");
                    if !injecting.contains(address) {
                        injecting.push(address.clone());
                        proxies.push(json!({
                            "name": name,
                            "type": "http",
                            "server": "127.0.0.1",
                            "port": INJECT_PORT,
                            // mihomo authenticates as the box whose grant it is acting on, so sa-inject knows whose
                            // rules apply; the token keeps anything else in the container out.
                            "username": address,
                            "password": INJECT_TOKEN
                        }));
                    }
                    name
                } else {
                    has_public_web = true;
                    PUBLIC_WEB_PROXY.to_owned()
                };
                rules.push(format!("AND,({source},(NETWORK,tcp),{},{}),{target}", port_term(ports), hosts));
            }
            if let Some(destination) = policy.destinations.get(name) {
                // This grant is for the address itself. A hostname must not resolve into a destination exception.
                rules.push(format!(
                    "AND,({source},(NETWORK,tcp),(DST-PORT,{}),(IP-CIDR,{}/32,no-resolve)),DIRECT",
                    destination.port, destination.ip
                ));
            }
        }
        if !web_ports.is_empty() {
            let target = if redact {
                let name = format!("inject-{address}");
                if !injecting.contains(address) {
                    injecting.push(address.clone());
                    proxies.push(json!({"name": name, "type": "http", "server": "127.0.0.1", "port": INJECT_PORT,
                        "username": address, "password": INJECT_TOKEN}));
                }
                name
            } else {
                has_public_web = true;
                PUBLIC_WEB_PROXY.to_owned()
            };
            rules.push(format!("AND,({source},(NETWORK,tcp),{}),{target}", port_term(&web_ports)));
        }
    }

    if has_public_web {
        proxies.push(json!({
            "name": PUBLIC_WEB_PROXY,
            "type": "http",
            "server": "127.0.0.1",
            "port": PUBLIC_WEB_PORT,
            "headers": { "Proxy-Authorization": format!("Bearer {PUBLIC_WEB_TOKEN}") }
        }));
    }

    filter.sort();
    if filter.is_empty() {
        filter.push(SENTINEL_NAME.to_string());
    }

    let upstream: Vec<String> = if policy.gateway.upstream_dns.is_empty() {
        vec!["8.8.8.8".to_string()]
    } else {
        policy.gateway.upstream_dns.clone()
    };
    let mut nameserver_policy = Map::new();
    for name in &filter {
        if name == SENTINEL_NAME {
            continue;
        }
        nameserver_policy.insert(
            name.clone(),
            Value::Array(upstream.iter().map(|server| json!(server)).collect()),
        );
    }

    // Every rule is listed, then everything else is refused: a connection no rule describes does not pass.
    rules.push("MATCH,REJECT".to_string());

    let mut config = json!({
        "mode": "rule",
        "log-level": "info",
        "allow-lan": true,
        "bind-address": "*",
        "ipv6": false,
        "external-controller": "127.0.0.1:9090",
        // A rule mihomo cannot parse is refused at load time instead of being dropped, so a mistake cannot silently
        // widen what the boxes reach.
        "strict": true,
        "listeners": [{
            "name": "box-http",
            "type": "http",
            "port": HTTP_PROXY_PORT.to_string(),
            "listen": policy.network.gateway
        }],
        "tun": {
            "enable": true,
            // The userspace stack: it needs no kernel module beyond tun itself, and a gateway that mishandles packets is
            // worse than one that is slightly slower.
            "stack": "gvisor",
            "device": TUN_DEVICE,
            "mtu": 1500,
            // The routes are the network script's business. mihomo's own auto-route rewrites the main table, which would
            // take the gateway's own traffic with it.
            "auto-route": false,
            "auto-detect-interface": false,
            // A box's DNS is addressed to the gateway, not routed into the TUN, so nothing needs hijacking here.
            "dns-hijack": []
        },
        "dns": {
            "enable": true,
            "listen": "127.0.0.1:1053",
            "ipv6": false,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter-mode": "whitelist",
            "fake-ip-filter": filter,
            // A name keeps the same fake address across a restart, so a box that cached one does not break.
            "store-fake-ip": true,
            "default-nameserver": upstream,
            // Listed names get a made-up address; the gateway looks the real one up upstream when it connects. Every
            // other name falls through to this answer: NXDOMAIN.
            "nameserver": ["rcode://name_error"],
            "nameserver-policy": nameserver_policy
        },
        "rules": rules
    });
    config["sniffer"] = sniffer(policy, &filter);
    // An empty proxy table is a different thing from none.
    if !proxies.is_empty() {
        config["proxies"] = Value::Array(proxies);
    }
    config
}

/// The sniffer: rules must match the name the box actually asks the server for, not the name its fake address stands for.
///
/// Without it a box granted `registry.npmjs.org` can dial that name's fake address and put any other name in the TLS
/// SNI (or the HTTP Host): the rule matches on the fake address's name, and the CDN behind that name can answer for
/// whatever the SNI named, bypassing the domain allowlist.
///
/// - `force-domain` lists every name that can have a fake address. mihomo does not sniff a fake-ip connection unless its
///   name is in this list, so leaving it out turns the sniffer off for exactly the traffic that matters.
/// - `parse-pure-ip` sniffs connections made straight to an address, so naming a server by IP does not skip the check.
/// - `override-destination` makes the sniffed name the one the rules match *and* the one dialled.
/// - Both TLS and HTTP are sniffed on every port a domain rule allows, so plain HTTP on a TLS port is read too.
fn sniffer(policy: &Policy, filter: &[String]) -> Value {
    let mut ports: Vec<u16> = DEFAULT_PORTS.to_vec();
    for domain in policy.domains.values() {
        ports.extend(domain.ports.clone().unwrap_or_else(|| DEFAULT_PORTS.to_vec()));
    }
    ports.sort();
    ports.dedup();
    let ports: Vec<Value> = ports.into_iter().map(|port| json!(port)).collect();
    json!({
        "enable": true,
        "force-dns-mapping": true,
        "parse-pure-ip": true,
        "override-destination": true,
        "force-domain": filter,
        "sniff": {
            "TLS": { "ports": ports.clone(), "override-destination": true },
            "HTTP": { "ports": ports, "override-destination": true }
        }
    })
}

/// sa-inject's rule file: which box may have which secret added to which names. It is written beside the mihomo
/// configuration and re-read by sa-inject whenever it changes, so a new grant applies without a restart.
fn inject_config(policy: &Policy, boxes: &[(String, Vec<String>)], secrets_file: &str, redact_boxes: &std::collections::HashSet<String>) -> Value {
    let mut per_box = Map::new();
    let mut sorted = boxes.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (address, allow) in &sorted {
        let redact = redact_boxes.contains(address);
        let mut entries: Vec<Value> = Vec::new();
        let mut ordered: Vec<_> = allow.iter().collect();
        ordered.sort_by_key(|name| {
            let domain = policy.domains.get(*name);
            if domain.is_some_and(|domain| domain.inject.is_some()) { 0 }
            else if domain.is_some_and(|domain| domain.is_public_web()) { 2 }
            else { 1 }
        });
        for name in ordered {
            let Some(domain) = policy.domains.get(name) else { continue };
            let Some(inject) = &domain.inject else {
                if redact {
                    entries.push(json!({"rule": name, "hosts": domain.hosts, "ports": domain.ports.as_deref().unwrap_or(&DEFAULT_PORTS),
                        "redactOnly": true, "publicWeb": domain.is_public_web(), "plain": true}));
                }
                continue;
            };
            entries.push(json!({
                "rule": name,
                "hosts": domain.hosts,
                "ports": domain.ports.clone().unwrap_or_else(|| DEFAULT_PORTS.to_vec()),
                "header": inject.header.to_lowercase(),
                "prefix": inject.prefix.clone().unwrap_or_default(),
                "secret": inject.secret,
                "plain": inject.plain.unwrap_or(false)
            }));
        }
        if !entries.is_empty() {
            per_box.insert(address.clone(), Value::Array(entries));
        }
    }
    json!({
        "token": INJECT_TOKEN,
        "secretsFile": secrets_file,
        "publicRelayPort": PUBLIC_WEB_PORT,
        "publicRelayToken": PUBLIC_WEB_TOKEN,
        "boxes": Value::Object(per_box)
    })
}


/// The shell script the gateway container runs at start, after its TUN device exists, and that sa-netd runs again in a
/// running gateway whenever the script changed (a route or destination added an address the gateway may dial).
///
/// Running it again must never open a gap, so nothing is deleted and re-added:
/// - a policy rule is added only when it is missing (deleting first would, for a moment, send box packets by the main
///   table — past the TUN and past mihomo);
/// - the TUN route is `replace`d, which never removes it;
/// - the gateway's own output filter is swapped in one `iptables-restore --noflush` transaction, so there is no moment
///   with an empty chain; a transaction that fails leaves the previous chain in place.
pub fn network_script(policy: &Policy) -> String {
    let subnet = &policy.network.subnet;
    let gateway = &policy.network.gateway;
    let container = &policy.addresses().gateway_container;

    let mut lines: Vec<String> = vec![
        "#!/bin/sh".into(),
        "# Written by sa-netd. Run on every gateway start, and again in a running gateway when it changes; running it twice".into(),
        "# changes nothing.".into(),
        "set -e".into(),
        format!("SUBNET={subnet}"),
        format!("GATEWAY={gateway}"),
        format!("CONTAINER={container}"),
        format!("TUN={TUN_DEVICE}"),
        String::new(),
        "# The three exceptions, matched before the TUN rule below, in this order:".into(),
        "#  - anything addressed to the box subnet (the gateway's own DNS, another box) stays on the main table, so the".into(),
        "#    gateway answers its own DNS instead of routing the reply into its own TUN;".into(),
        "#  - anything the gateway itself sends keeps the main table too, whatever its source;".into(),
        "#  - everything else from the box subnet goes to the TUN.".into(),
        "# Each is added only when missing: never deleted and re-added, so a re-run opens no window.".into(),
        "have_rule() { ip rule list pref \"$1\" | grep -qF -- \"$2\"; }".into(),
        "have_rule 800 \"to $SUBNET lookup main\" || ip rule add to $SUBNET lookup main pref 800".into(),
        "have_rule 900 \"from $GATEWAY lookup main\" || ip rule add from $GATEWAY lookup main pref 900".into(),
        "have_rule 900 \"from $CONTAINER lookup main\" || ip rule add from $CONTAINER lookup main pref 900".into(),
        format!("have_rule 1000 \"from $SUBNET lookup {TUN_TABLE}\" || ip rule add from $SUBNET lookup {TUN_TABLE} pref 1000"),
        format!("ip route replace default dev $TUN table {TUN_TABLE}"),
        String::new(),
        "# The gateway itself dials only public addresses, plus the upstream DNS servers and what a rule names. The whole".into(),
        "# chain is replaced in one transaction (--noflush keeps every other chain; `:SA_OUT` creates or empties this one).".into(),
        "iptables-restore --noflush <<'SA_OUT_RULES'".into(),
        "*filter".into(),
        ":SA_OUT - [0:0]".into(),
        "-A SA_OUT -o lo -j ACCEPT".into(),
        format!("-A SA_OUT -o {TUN_DEVICE} -j ACCEPT"),
        "-A SA_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT".into(),
        format!("-A SA_OUT -d {subnet} -j ACCEPT"),
    ];

    let upstream: Vec<String> = if policy.gateway.upstream_dns.is_empty() {
        vec!["8.8.8.8".to_string()]
    } else {
        policy.gateway.upstream_dns.clone()
    };
    for server in &upstream {
        for proto in ["udp", "tcp"] {
            lines.push(format!("-A SA_OUT -d {server} -p {proto} --dport 53 -j ACCEPT"));
        }
    }

    let mut allowed: Vec<String> = policy
        .destinations
        .values()
        .map(|destination| format!("{} {}", destination.ip, destination.port))
        .collect();
    for route in policy.routes.values() {
        if let Some((host, port)) = route_address(&route.upstream) {
            allowed.push(format!("{host} {port}"));
        }
    }
    allowed.sort();
    allowed.dedup();
    for entry in &allowed {
        if let Some((ip, port)) = entry.split_once(' ') {
            lines.push(format!("-A SA_OUT -d {ip} -p tcp --dport {port} -j ACCEPT"));
        }
    }
    for (address, bits) in PRIVATE_RANGES {
        lines.push(format!("-A SA_OUT -d {address}/{bits} -j REJECT"));
    }
    lines.push("COMMIT".into());
    lines.push("SA_OUT_RULES".into());
    lines.push("iptables -C OUTPUT -j SA_OUT 2>/dev/null || iptables -I OUTPUT 1 -j SA_OUT".into());
    lines.push(String::new());
    lines.extend(input_rules(policy));
    lines.push(String::new());
    lines.join("\n")
}

/// A box may reach the gateway's route server, DNS and HTTP proxy. The port forwarder's listeners are for the host.
/// Restrict the HTTP proxy's listening address to box sources even if another network can route to that address.
/// Box traffic addressed elsewhere normally reaches the TUN before any input filtering.
/// Swapped in one transaction like SA_OUT, so a re-run opens no gap.
fn input_rules(policy: &Policy) -> Vec<String> {
    let subnet = &policy.network.subnet;
    let gateway = &policy.network.gateway;
    vec![
        "# Only box sources can use the explicit HTTP proxy.".into(),
        "iptables-restore --noflush <<'SA_IN_RULES'".into(),
        "*filter".into(),
        ":SA_IN - [0:0]".into(),
        format!("-A SA_IN -s {subnet} -d {gateway} -p tcp --dport {HTTP_PROXY_PORT} -j ACCEPT"),
        format!("-A SA_IN -d {gateway} -p tcp --dport {HTTP_PROXY_PORT} -j REJECT"),
        "-A SA_IN -i lo -j ACCEPT".into(),
        "-A SA_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT".into(),
        format!("-A SA_IN -s {subnet} -d {gateway} -p tcp --dport {} -j ACCEPT", policy.gateway.port),
        format!("-A SA_IN -s {subnet} -d {gateway} -p udp --dport 53 -j ACCEPT"),
        format!("-A SA_IN -s {subnet} -d {gateway} -p tcp --dport 53 -j ACCEPT"),
        format!("-A SA_IN -s {subnet} -j REJECT"),
        "COMMIT".into(),
        "SA_IN_RULES".into(),
        "iptables -C INPUT -j SA_IN 2>/dev/null || iptables -I INPUT 1 -j SA_IN".into(),
    ]
}

#[cfg(test)]
mod input_tests {
    use super::*;

    fn policy() -> Policy {
        serde_json::from_str(r#"{"network":{"name":"sa-net","subnet":"172.30.0.0/24","gateway":"172.30.0.1","bridge":"br-sa"},"gateway":{"host":"172.30.0.1","port":3427}}"#).unwrap()
    }

    #[test]
    fn boxes_reach_only_the_route_server_dns_and_http_proxy_on_the_gateway() {
        let script = network_script(&policy());
        let rules: Vec<&str> = script.lines().filter(|line| line.starts_with("-A SA_IN")).collect();
        assert_eq!(rules, vec![
            "-A SA_IN -s 172.30.0.0/24 -d 172.30.0.1 -p tcp --dport 7890 -j ACCEPT",
            "-A SA_IN -d 172.30.0.1 -p tcp --dport 7890 -j REJECT",
            "-A SA_IN -i lo -j ACCEPT",
            "-A SA_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "-A SA_IN -s 172.30.0.0/24 -d 172.30.0.1 -p tcp --dport 3427 -j ACCEPT",
            "-A SA_IN -s 172.30.0.0/24 -d 172.30.0.1 -p udp --dport 53 -j ACCEPT",
            "-A SA_IN -s 172.30.0.0/24 -d 172.30.0.1 -p tcp --dport 53 -j ACCEPT",
            "-A SA_IN -s 172.30.0.0/24 -j REJECT",
        ]);
        assert!(script.contains("iptables -C INPUT -j SA_IN 2>/dev/null || iptables -I INPUT 1 -j SA_IN"));
        assert!(script.contains(":SA_IN - [0:0]"));
    }

    #[test]
    fn the_output_chain_is_unchanged() {
        let script = network_script(&policy());
        assert!(script.contains("-A SA_OUT -d 172.30.0.0/24 -j ACCEPT"));
        assert!(script.find("SA_OUT_RULES\niptables -C OUTPUT").unwrap() < script.find("SA_IN_RULES").unwrap());
    }

    #[test]
    fn public_web_is_source_scoped_and_follows_explicit_rules() {
        let mut raw = policy();
        raw.network.subnet = "11.12.13.0/24".into();
        raw.network.gateway = "11.12.13.1".into();
        raw.domains = serde_json::from_value(json!({
            "public-web": {"hosts": ["*"]},
            "github": {"hosts": ["github.com"], "ports": [443]},
            "named": {"hosts": ["example.org"], "ports": [8443]},
            "github-push": {"hosts": ["github.com"], "ports": [443],
                "inject": {"header": "authorization", "secret": "github"}}
        })).unwrap();
        raw.destinations = serde_json::from_value(json!({"internal": {"ip": "10.0.0.2", "port": 443}})).unwrap();
        let config = mihomo_config(&raw, &[
            ("11.12.13.10".into(), vec!["public-web".into(), "github".into(), "github-push".into(), "internal".into()]),
            ("11.12.13.11".into(), vec!["named".into()]),
        ], &Default::default());
        assert_eq!(config["listeners"], json!([
            {"name": "box-http", "type": "http", "port": "7890", "listen": "11.12.13.1"}
        ]));
        assert_eq!(config["dns"]["fake-ip-filter"], json!(["example.org", "github.com"]));
        assert_eq!(config["rules"], json!([
            "AND,((SRC-IP-CIDR,11.12.13.10/32),(NETWORK,tcp),(DST-PORT,443),(DOMAIN,github.com)),inject-11.12.13.10",
            "AND,((SRC-IP-CIDR,11.12.13.10/32),(NETWORK,tcp),(DST-PORT,443),(DOMAIN,github.com)),public-web",
            "AND,((SRC-IP-CIDR,11.12.13.10/32),(NETWORK,tcp),(DST-PORT,443),(IP-CIDR,10.0.0.2/32,no-resolve)),DIRECT",
            "AND,((SRC-IP-CIDR,11.12.13.10/32),(NETWORK,tcp),(OR,((DST-PORT,443),(DST-PORT,80)))),public-web",
            "AND,((SRC-IP-CIDR,11.12.13.11/32),(NETWORK,tcp),(DST-PORT,8443),(DOMAIN,example.org)),public-web",
            "MATCH,REJECT"
        ]));
        let named_only = mihomo_config(&raw, &[("11.12.13.11".into(), vec!["named".into()])], &Default::default());
        assert_eq!(named_only["proxies"][0]["name"], PUBLIC_WEB_PROXY);
        assert!(mihomo_config(&raw, &[("11.12.13.11".into(), vec![])], &Default::default())["proxies"].is_null());
    }

    #[test]
    fn only_flagged_boxes_send_named_and_public_web_through_inject_and_keep_secret_precedence() {
        let mut raw = policy();
        raw.domains = serde_json::from_value(json!({
            "public-web": {"hosts": ["*"]},
            "github": {"hosts": ["github.com"], "ports": [443]},
            "github-push": {"hosts": ["github.com"], "ports": [443], "inject": {"header": "authorization", "secret": "github"}}
        })).unwrap();
        let grants = vec!["public-web".into(), "github".into(), "github-push".into()];
        let boxes = [("11.12.13.10".into(), grants.clone()), ("11.12.13.11".into(), grants)];
        let flagged = std::collections::HashSet::from(["11.12.13.10".into()]);
        let mihomo = mihomo_config(&raw, &boxes, &flagged);
        let rules = mihomo["rules"].as_array().unwrap();
        assert!(rules[1].as_str().unwrap().ends_with(",inject-11.12.13.10"));
        assert!(rules[2].as_str().unwrap().ends_with(",inject-11.12.13.10"));
        assert!(rules[4].as_str().unwrap().ends_with(",public-web"));
        let config = inject_config(&raw, &boxes, "/state/secrets.json", &flagged);
        let entries = config["boxes"]["11.12.13.10"].as_array().unwrap();
        assert_eq!(entries[0]["secret"], "github");
        assert_eq!(entries[1]["redactOnly"], true);
        assert!(entries[1].get("secret").is_none());
        assert_eq!(entries[2]["publicWeb"], true);
        assert_eq!(config["boxes"]["11.12.13.11"].as_array().unwrap().len(), 1);
    }
}

/// Writes `config.yaml`, `network.sh` and the policy copy the route server reads, through a temporary name so a reader
/// never sees half a file. Returns which of them actually changed.
pub fn write_gateway_files(
    config_dir: &std::path::Path,
    policy: &Policy,
    boxes: &[(String, Vec<String>)],
    secrets_file: &std::path::Path,
    forwards: &serde_json::Value,
    state_dir: &std::path::Path,
) -> Result<Written> {
    anyhow::ensure!(policy.gateway.port != HTTP_PROXY_PORT, "gateway.port {HTTP_PROXY_PORT} is reserved for the HTTP proxy");
    std::fs::create_dir_all(config_dir)?;
    #[derive(serde::Deserialize)]
    struct RedactionIndex {
        #[serde(default, rename = "byBox")]
        by_box: std::collections::HashMap<String, Vec<serde::de::IgnoredAny>>,
    }
    let redact_boxes = match std::fs::File::open(state_dir.join("redaction.json")) {
        Ok(file) => serde_json::from_reader::<_, RedactionIndex>(file)?.by_box.into_iter()
            .filter(|(_, entries)| !entries.is_empty()).map(|(address, _)| address).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Default::default(),
        Err(error) => return Err(error.into()),
    };
    let config = serde_yaml::to_string(&mihomo_config(policy, boxes, &redact_boxes))?;
    let config_changed = put(&config_dir.join("config.yaml"), &config)?;
    let script_changed = put(&config_dir.join("network.sh"), &network_script(policy))?;
    // sa-inject watches this file: written only when it changed, so a grant that did not move does not restart anything.
    let inject_text = serde_json::to_string_pretty(&inject_config(
        policy,
        boxes,
        &secrets_file.to_string_lossy(),
        &redact_boxes,
    ))? + "\n";
    put(&config_dir.join("inject.json"), &inject_text)?;
    // What the port forwarder listens on, and where each port leads. It re-reads this file, so a box created or removed
    // needs no restart.
    put(&config_dir.join("forwards.json"), &(serde_json::to_string_pretty(forwards)? + "\n"))?;
    // The route server inside the gateway reads the policy verbatim: fields this program does not model (its listen
    // address, the token file, runtime and limits) have to survive the copy.
    let policy_text = serde_json::to_string_pretty(&policy.raw)? + "\n";
    put(&config_dir.join("policy.json"), &policy_text)?;
    Ok(Written { config_changed, script_changed })
}

fn put(path: &std::path::Path, text: &str) -> Result<bool> {
    let old = std::fs::read_to_string(path).unwrap_or_default();
    if old == text {
        return Ok(false);
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

pub struct Written {
    pub config_changed: bool,
    pub script_changed: bool,
}

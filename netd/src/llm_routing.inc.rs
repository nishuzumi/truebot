#[derive(Default, Deserialize)]
struct LlmConfig {
    #[serde(default)]
    upstreams: HashMap<String, RegisteredUpstream>,
    #[serde(default)]
    keys: Vec<RepoKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisteredUpstream {
    route_name: String,
    path_prefix: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RepoKey {
    key_hash: String,
    repo: String,
    upstream_id: String,
    enabled: bool,
    expires_at: Option<String>,
    #[serde(default)]
    allowed_models: Vec<String>,
}

fn repo_key<'a>(config: &'a LlmConfig, headers: &HeaderMap) -> Option<&'a RepoKey> {
    let bearer = headers.get("authorization").and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' ')).filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer")).map(|(_, token)| token);
    let token = bearer.or_else(|| headers.get("x-api-key").and_then(|value| value.to_str().ok()))
        .or_else(|| headers.get("x-goog-api-key").and_then(|value| value.to_str().ok()))?;
    if token.len() != 47 || !token.starts_with("tbk_") { return None; }
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref() { let _ = write!(hex, "{byte:02x}"); }
    config.keys.iter().find(|key| key.key_hash == hex)
}

impl RepoKey {
    fn allows(&self, repo: Option<&str>, upstream: &str, at: &str) -> bool {
        self.enabled && repo.is_some_and(|r| r.eq_ignore_ascii_case(&self.repo)) && self.upstream_id == upstream
            && self.expires_at.as_deref().is_none_or(|expiry| expiry > at)
    }

    fn allows_model(&self, model: &str) -> bool {
        self.allowed_models.is_empty() || self.allowed_models.iter().any(|allowed| allowed == model)
    }
}

fn redact_headers(headers: &mut HeaderMap, env: &[redaction::Env]) {
    if env.is_empty() { return; }
    let mut sanitized = HeaderMap::with_capacity(headers.len());
    let mut name = None;
    for (key, value) in std::mem::take(headers) {
        if key.is_some() { name = key; }
        let Some(key) = &name else { continue };
        let mut value = value;
        // Header values may contain opaque bytes. Match valid UTF-8 normally and reject any opaque value that contains a secret.
        if let Ok(text) = std::str::from_utf8(value.as_bytes()) {
            let mut text = text.to_owned();
            redaction::env_text(&mut text, env);
            let Ok(rewritten) = HeaderValue::from_str(&text) else { continue };
            value = rewritten;
        } else if redaction::contains_env(value.as_bytes(), env) {
            continue;
        }
        let mut key_text = key.as_str().to_owned();
        redaction::env_text(&mut key_text, env);
        if key_text != key.as_str() { continue; }
        sanitized.append(key.clone(), value);
    }
    *headers = sanitized;
}

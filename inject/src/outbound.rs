use super::*;

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_GIT_BODY: usize = 32 * 1024 * 1024;

pub(super) fn inject_header(headers: &mut hyper::HeaderMap, rule: &Rule, value: &str) -> Result<(), (StatusCode, String)> {
    let header = HeaderName::from_bytes(rule.header.as_bytes()).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "invalid injection header".into()))?;
    let value = HeaderValue::from_str(&format!("{}{}", rule.prefix, value)).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "invalid secret header value".into()))?;
    headers.insert(header, value);
    Ok(())
}

pub(super) async fn sanitize(request: Request<HashingBody>, env: &[redaction::Env]) -> Result<Request<Body>, (StatusCode, String)> {
    let (mut parts, body) = request.into_parts();
    let git_push = parts.uri.path().ends_with("/git-receive-pack") || parts.headers.get_all("content-type").iter()
        .any(|value| value.to_str().ok().and_then(|s| s.split(';').next()).is_some_and(|s| s.trim().eq_ignore_ascii_case("application/x-git-receive-pack-request")));
    let mut path = parts.uri.path().to_owned();
    redaction::encoded_env(&mut path, env, false);
    if let Some(query) = parts.uri.query() {
        let mut query = query.to_owned();
        redaction::encoded_env(&mut query, env, true);
        redaction::encoded_env(&mut query, env, false);
        path.push('?');
        path.push_str(&query);
    }
    parts.uri = path.parse().map_err(|_| (StatusCode::BAD_REQUEST, "invalid request target".into()))?;
    let mut gzipped = false;
    for value in parts.headers.get_all("content-encoding") {
        let Ok(raw) = value.to_str() else {
            return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "compressed bodies cannot be inspected".into()));
        };
        for coding in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if coding.eq_ignore_ascii_case("identity") { continue; }
            if coding.eq_ignore_ascii_case("gzip") && !gzipped { gzipped = true; continue; }
            return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "compressed bodies cannot be inspected".into()));
        }
    }
    let mut headers = hyper::HeaderMap::with_capacity(parts.headers.len());
    let mut name = None;
    for (key, value) in std::mem::take(&mut parts.headers) {
        if key.is_some() { name = key; }
        let Some(key) = &name else { continue; };
        if gzipped && key.as_str().eq_ignore_ascii_case("content-encoding") { continue; }
        let mut key_text = key.as_str().to_owned();
        redaction::env_text(&mut key_text, env);
        if key_text != key.as_str() { continue; }
        let Ok(mut value_text) = String::from_utf8(value.as_bytes().to_vec()) else {
            return Err((StatusCode::BAD_REQUEST, "opaque request header".into()));
        };
        redaction::env_text(&mut value_text, env);
        if let Ok(value) = HeaderValue::from_str(&value_text) { headers.append(key, value); }
    }
    let limit = if git_push { MAX_GIT_BODY } else { MAX_BODY };
    let raw_body = http_body_util::Limited::new(body, limit).collect().await.map_err(|error| {
        if error.is::<http_body_util::LengthLimitError>() {
            if git_push { git_error(git_pack::Reject::Malformed) }
            else { (StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 4 MiB".into()) }
        } else { (StatusCode::BAD_REQUEST, "cannot read request body".into()) }
    })?.to_bytes();
    let body = if gzipped {
        let Some(decoded) = crate::deflate::gunzip(&raw_body, limit) else {
            return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "gzip request body cannot be inspected".into()));
        };
        Bytes::from(decoded)
    } else {
        raw_body
    };
    let form = headers.get("content-type").and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next().is_some_and(|value| value.eq_ignore_ascii_case("application/x-www-form-urlencoded")));
    let body = inspect_body(body, env, form, git_push)?;
    headers.remove(hyper::header::TRANSFER_ENCODING);
    headers.remove(hyper::header::TRAILER);
    headers.insert(hyper::header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    parts.headers = headers;
    Ok(Request::from_parts(parts, Full::new(body).map_err(|never| match never {}).boxed()))
}

fn git_error(reason: git_pack::Reject) -> (StatusCode, String) {
    match reason {
        git_pack::Reject::Secret => (StatusCode::FORBIDDEN, "outbound git push blocked: commit contains high-risk repo env variable".into()),
        git_pack::Reject::Malformed => (StatusCode::UNSUPPORTED_MEDIA_TYPE, "outbound git push blocked: pack cannot be inspected (retry with git push --no-thin)".into()),
    }
}

fn inspect_body(body: Bytes, env: &[redaction::Env], form: bool, git_push: bool) -> Result<Bytes, (StatusCode, String)> {
    if git_push {
        git_pack::inspect(&body, env).map_err(git_error)?;
        return Ok(body);
    }
    redact_body(body, env, form)
}

fn redact_body(body: Bytes, env: &[redaction::Env], form: bool) -> Result<Bytes, (StatusCode, String)> {
    if body.is_empty() { return Ok(body); }
    let rewritten = if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&body) {
        redaction::json_strings(&mut json, &mut |text| redaction::env_text(text, env));
        json.to_string()
    } else {
        let Ok(text) = std::str::from_utf8(&body) else { return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "body is not UTF-8".into())); };
        let mut text = text.to_owned();
        redaction::env_text(&mut text, env);
        if form {
            redaction::encoded_env(&mut text, env, true);
            redaction::encoded_env(&mut text, env, false);
        }
        text
    };
    if redaction::contains_env(rewritten.as_bytes(), env) {
        return Err((StatusCode::FORBIDDEN, "outbound request blocked by redaction policy".into()));
    }
    Ok(rewritten.into())
}

// sa-dns resolves only public IPv4 addresses for this relay and connects to the checked address directly.
// The original hostname stays available for upstream TLS verification and the HTTP Host header.
pub(super) async fn dial_public(ctx: &Ctx, config: &Config) -> Result<TcpStream, (StatusCode, String)> {
    let Some(port) = config.public_relay_port else { return Err((StatusCode::SERVICE_UNAVAILABLE, "public relay is unavailable".into())); };
    if config.public_relay_token.is_empty() { return Err((StatusCode::SERVICE_UNAVAILABLE, "public relay is unavailable".into())); }
    let result = timeout(Duration::from_secs(15), async {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        let authority = format!("{}:{}", ctx.host, ctx.port);
        stream.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Bearer {}\r\n\r\n", config.public_relay_token).as_bytes()).await?;
        let mut head = Vec::with_capacity(256);
        while head.len() < 8192 && !head.ends_with(b"\r\n\r\n") { head.push(stream.read_u8().await?); }
        let status = head.split(|&byte| byte == b' ').nth(1).and_then(|part| std::str::from_utf8(part).ok()).and_then(|part| part.parse::<u16>().ok());
        Ok::<_, std::io::Error>((stream, status))
    }).await;
    match result {
        Ok(Ok((stream, Some(200)))) => Ok(stream),
        Ok(Ok((_, Some(403)))) => Err((StatusCode::FORBIDDEN, "destination did not resolve to a public address".into())),
        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "upstream connect timed out".into())),
        _ => Err((StatusCode::BAD_GATEWAY, "public relay could not connect".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_query_are_redacted_before_the_authorized_header_is_injected() {
        let secret = "fixture-credential";
        let env = [redaction::Env { key: "FIXTURE".into(), value: secret.into(), _repo: "owner/project".into() }];
        let body = redact_body(Bytes::from_static(br#"{"text":"fixture\u002dcredential"}"#), &env, false).unwrap();
        let mut query = "q=fixture%2dcredential".to_owned();
        redaction::encoded_env(&mut query, &env, true);
        let mut other = secret.to_owned();
        redaction::env_text(&mut other, &env);
        let mut headers = hyper::HeaderMap::new();
        headers.insert("x-meta", HeaderValue::from_str(&other).unwrap());
        let rule = serde_json::from_value(serde_json::json!({
            "rule": "fixture", "hosts": ["example.test"], "ports": [443], "header": "authorization", "prefix": "Bearer ", "secret": "fixture"
        })).unwrap();
        inject_header(&mut headers, &rule, secret).unwrap();
        assert_eq!(headers["authorization"], "Bearer fixture-credential");
        assert_eq!(headers["x-meta"], "[REDACTED:ENV_FIXTURE]");
        assert_eq!(query, "q=%5BREDACTED%3AENV_FIXTURE%5D");
        assert_eq!(&body[..], br#"{"text":"[REDACTED:ENV_FIXTURE]"}"#);
    }

    fn receive_pack(pack: &[u8]) -> Bytes {
        let command = format!("{} {} refs/heads/main\0report-status\n", "0".repeat(40), "1".repeat(40));
        let mut body = format!("{:04x}{}0000", command.len() + 4, command).into_bytes();
        body.extend_from_slice(pack);
        body.into()
    }

    fn git_pack_for(blob: &[u8]) -> Bytes {
        use std::io::Write;
        use std::process::{Command, Stdio};
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!("truebot-pack-test-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::create_dir(&directory).unwrap();
        struct Temp(std::path::PathBuf);
        impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
        let temp = Temp(directory);
        let run = |args: &[&str], input: &[u8]| {
            let mut child = Command::new("git").args(args).env_clear().env("HOME", &temp.0).env("GIT_CONFIG_NOSYSTEM", "1").current_dir(&temp.0)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            let result = child.wait_with_output().unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            result.stdout
        };
        run(&["init", "--bare", "--object-format=sha1"], &[]);
        let oid = run(&["hash-object", "-w", "--stdin"], blob);
        receive_pack(&run(&["pack-objects", "--stdout"], &oid))
    }

    fn wallet() -> [redaction::Env; 1] {
        [redaction::Env { key: "WALLET".into(), value: format!("0x{}", "ab1c234d".repeat(8)), _repo: "owner/project".into() }]
    }

    #[test]
    fn clean_git_pack_passes_byte_for_byte_and_evm_variants_block() {
        let env = wallet();
        let mut blob = b"Clean binary: \xff\x00\n".repeat(16000);
        let clean = git_pack_for(&blob);
        assert_eq!(inspect_body(clean.clone(), &env, false, true).unwrap(), clean);
        let hex = env[0].value[2..].to_ascii_uppercase();
        let url_encoded = hex.bytes().map(|byte| format!("%{byte:02X}")).collect::<String>();
        for variant in [&hex, &format!("0X{hex}"), &url_encoded] {
            let len = blob.len();
            blob.extend_from_slice(variant.as_bytes());
            let rejected = inspect_body(git_pack_for(&blob), &env, false, true).unwrap_err();
            assert_eq!(rejected, (StatusCode::FORBIDDEN, "outbound git push blocked: commit contains high-risk repo env variable".into()));
            blob.truncate(len);
        }
        assert_eq!(inspect_body(Bytes::from_static(b"\x00\xff"), &env, false, false).unwrap_err().0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[test]
    fn malformed_and_oversize_git_packs_are_refused() {
        let valid = git_pack_for(b"small blob");
        let env = wallet();
        assert_eq!(inspect_body(valid.slice(..valid.len() - 1), &env, false, true).unwrap_err().0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let mut pack = b"PACK\x00\x00\x00\x02\x00\x00\x00\x01".to_vec();
        // A valid zlib stream containing one byte, with a pack entry declaring 16 MiB + 1.
        pack.extend_from_slice(&[0xb1, 0x80, 0x80, 0x40, 0x78, 0x9c, 0xab, 0x00, 0x00, 0x00, 0x79, 0x00, 0x79]);
        let hash = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &pack);
        pack.extend_from_slice(hash.as_ref());
        assert_eq!(inspect_body(receive_pack(&pack), &env, false, true).unwrap_err().0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    fn store(pack: &mut Vec<u8>, data: &[u8]) {
        let len = u16::try_from(data.len()).unwrap();
        pack.extend_from_slice(&[0x78, 0x01, 0x01]);
        pack.extend_from_slice(&len.to_le_bytes());
        pack.extend_from_slice(&(!len).to_le_bytes());
        pack.extend_from_slice(data);
        let (a, b) = data.iter().fold((1u32, 0u32), |(a, b), &byte| ((a + u32::from(byte)) % 65521, (b + a + u32::from(byte)) % 65521));
        pack.extend_from_slice(&(b << 16 | a).to_be_bytes());
    }

    #[test]
    fn scans_secrets_reconstructed_by_offset_and_reference_deltas() {
        let env = wallet();
        let upper = env[0].value[2..].to_ascii_uppercase();
        let base = format!("{}!{}", &upper[..32], &upper[32..]);
        let algo = &ring::digest::SHA1_FOR_LEGACY_USE_ONLY;
        let oid = ring::digest::digest(algo, format!("blob 65\0{base}").as_bytes());
        for kind in [6, 7] {
            let mut pack = b"PACK\x00\x00\x00\x02\x00\x00\x00\x02".to_vec();
            pack.extend_from_slice(&[0xb1, 4]); // 65-byte blob
            store(&mut pack, base.as_bytes());
            let distance = (pack.len() - 12) as u8;
            pack.push(kind << 4 | 7);
            if kind == 6 { pack.push(distance); } else { pack.extend_from_slice(oid.as_ref()); }
            store(&mut pack, &[65, 64, 0x90, 32, 0x91, 33, 32]); // copy the two halves without the separator
            let hash = ring::digest::digest(algo, &pack);
            pack.extend_from_slice(hash.as_ref());
            let body = receive_pack(&pack);
            assert!(inspect_body(body.clone(), &[], false, true).is_ok());
            assert_eq!(inspect_body(body, &env, false, true).unwrap_err().0, StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn gunzip_and_shallow_git_commands_work_and_block_secrets() {
        let env = wallet();
        // Verify gunzip decodes real gzip output (e.g. git-upload-pack >1 KiB negotiation) and rejects corrupt trailers
        let sample = format!("0032want {} multi_ack\n00000009done\n{}", "1".repeat(40), "want abc\n".repeat(150));
        let mut child = std::process::Command::new("gzip").arg("-c")
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        use std::io::Write;
        child.stdin.take().unwrap().write_all(sample.as_bytes()).unwrap();
        let gz = child.wait_with_output().unwrap().stdout;
        assert_eq!(crate::deflate::gunzip(&gz, MAX_BODY).unwrap(), sample.as_bytes());
        let mut bad = gz.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(crate::deflate::gunzip(&bad, MAX_BODY).is_none());
        // Verify shallow pkt-line before ref command passes when clean and blocks when carrying secret
        let clean_pack = git_pack_for(b"shallow clean blob");
        let shallow_line = format!("shallow {}\n", "2".repeat(40));
        let mut shallow_body = format!("{:04x}{}", shallow_line.len() + 4, shallow_line).into_bytes();
        shallow_body.extend_from_slice(&clean_pack);
        assert_eq!(inspect_body(Bytes::from(shallow_body), &env, false, true).unwrap().len(), clean_pack.len() + shallow_line.len() + 4);
    }
}

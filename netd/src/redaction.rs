use serde::Deserialize;
use std::{collections::HashMap, fs, io, os::unix::fs::MetadataExt, path::PathBuf, sync::{Arc, Mutex}, time::SystemTime};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Redaction {
    pub by_box: HashMap<String, Vec<Env>>,
}

#[derive(Deserialize)]
pub struct Env {
    pub key: String,
    pub value: String,
    #[serde(rename = "repo")]
    pub _repo: String,
}

impl Redaction {
    pub fn env(&self, ip: &str) -> &[Env] {
        self.by_box.get(ip).map(Vec::as_slice).unwrap_or_default()
    }
}

impl Env {
    fn pattern(&self) -> (&[u8], bool) {
        let value = self.value.as_bytes();
        let hex = if value.get(..2).is_some_and(|p| p.eq_ignore_ascii_case(b"0x")) { &value[2..] } else { value };
        if hex.len() == 64 && hex.iter().all(u8::is_ascii_hexdigit) { (hex, true) } else { (value, false) }
    }
}

fn matches<'a>(bytes: &[u8], env: &'a [Env], mut found: impl FnMut(usize, usize, &'a Env) -> bool) -> bool {
    for entry in env {
        let (needle, evm) = entry.pattern();
        if needle.len() < 6 { continue; }
        let mut end = 0;
        for (i, window) in bytes.windows(needle.len()).enumerate() {
            if i < end { continue; }
            if if evm { window.eq_ignore_ascii_case(needle) } else { window == needle } {
                let start = if evm && i >= 2 && i - 2 >= end && bytes[i - 2..i].eq_ignore_ascii_case(b"0x") { i - 2 } else { i };
                end = i + needle.len();
                if found(start, end, entry) { return true; }
            }
        }
    }
    false
}

pub fn contains_env(bytes: &[u8], env: &[Env]) -> bool {
    matches(bytes, env, |_, _, _| true)
}

fn rewrite(text: &mut String, bytes: Option<&[u8]>, env: &[Env], offsets: Option<&[usize]>) {
    let mut ranges = Vec::new();
    matches(bytes.unwrap_or_else(|| text.as_bytes()), env, |start, end, entry| {
        let start = offsets.map_or(start, |offsets| offsets[start]);
        let end = offsets.map_or(end, |offsets| offsets[end]);
        ranges.push((start, end, entry));
        false
    });
    if ranges.is_empty() { return; }
    ranges.sort_by_key(|&(start, end, _)| (start, std::cmp::Reverse(end)));
    let mut output = String::with_capacity(text.len());
    let mut end = 0;
    for (start, next_end, entry) in ranges {
        if start >= end {
            output.push_str(&text[end..start]);
            let (prefix, suffix) = if offsets.is_some() { ("%5BREDACTED%3AENV_", "%5D") } else { ("[REDACTED:ENV_", "]") };
            output.push_str(prefix);
            output.push_str(&entry.key);
            output.push_str(suffix);
        }
        end = end.max(next_end);
    }
    output.push_str(&text[end..]);
    *text = output;
}

pub fn env_text(text: &mut String, env: &[Env]) {
    rewrite(text, None, env, None);
}

fn decoded(bytes: &[u8], plus_is_space: bool, mut push: impl FnMut(usize, u8)) {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16)) {
                push(i, (a * 16 + b) as u8);
                i += 3;
                continue;
            }
        }
        push(i, if bytes[i] == b'+' && plus_is_space { b' ' } else { bytes[i] });
        i += 1;
    }
}

#[allow(dead_code)]
pub fn contains_encoded_env(bytes: &[u8], env: &[Env]) -> bool {
    if env.is_empty() || !bytes.iter().any(|&byte| matches!(byte, b'%' | b'+')) { return false; }
    let mut unescaped = Vec::with_capacity(bytes.len());
    decoded(bytes, false, |_, byte| unescaped.push(byte));
    if contains_env(&unescaped, env) { return true; }
    if !bytes.contains(&b'+') { return false; }
    unescaped.clear();
    decoded(bytes, true, |_, byte| unescaped.push(byte));
    contains_env(&unescaped, env)
}

pub fn encoded_env(text: &mut String, env: &[Env], plus_is_space: bool) {
    if env.is_empty() { return; }
    let mut bytes = Vec::with_capacity(text.len());
    let mut offsets = Vec::with_capacity(text.len() + 1);
    decoded(text.as_bytes(), plus_is_space, |offset, byte| { offsets.push(offset); bytes.push(byte); });
    offsets.push(text.len());
    rewrite(text, Some(&bytes), env, Some(&offsets));
}

pub fn json_strings(value: &mut serde_json::Value, redact: &mut impl FnMut(&mut String)) {
    match value {
        serde_json::Value::String(value) => redact(value),
        serde_json::Value::Array(values) => values.iter_mut().for_each(|value| json_strings(value, redact)),
        serde_json::Value::Object(values) => {
            for (mut key, mut value) in std::mem::take(values) {
                redact(&mut key);
                json_strings(&mut value, redact);
                values.insert(key, value);
            }
        }
        _ => {}
    }
}

type Stamp = (u64, u64, u64, SystemTime);
type Cached<T> = Option<(Stamp, Arc<T>)>;

pub struct StateFile<T> {
    path: PathBuf,
    cached: Mutex<Cached<T>>,
}

impl<T: for<'de> Deserialize<'de> + Default> StateFile<T> {
    pub fn new(path: PathBuf) -> Self { Self { path, cached: Mutex::new(None) } }

    pub fn read(&self) -> io::Result<Arc<T>> {
        let mut guard = self.cached.lock().unwrap_or_else(|error| error.into_inner());
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                *guard = None;
                return Ok(Arc::new(T::default()));
            }
            Err(error) => return Err(error),
        };
        let meta = file.metadata()?;
        let stamp = (meta.dev(), meta.ino(), meta.len(), meta.modified()?);
        if let Some((current, data)) = guard.as_ref() {
            if *current == stamp { return Ok(Arc::clone(data)); }
        }
        let data = Arc::new(serde_json::from_reader(file)?);
        *guard = Some((stamp, Arc::clone(&data)));
        Ok(data)
    }
}

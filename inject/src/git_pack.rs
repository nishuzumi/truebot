//! Inspect the receive-pack command list and all objects in a self-contained Git pack.
use std::collections::{HashMap, VecDeque};

use ring::digest::{self, Algorithm, Context};

use super::{deflate, redaction};

const MAX_OBJECT: usize = 16 * 1024 * 1024;
const MAX_TOTAL: usize = 32 * 1024 * 1024;
// Bound object metadata separately from the decompressed byte budget.
const MAX_OBJECTS: usize = 65536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reject { Malformed, Secret }

#[derive(Clone, Copy)]
enum Base<'a> { None(u8), Offset(usize), Id(&'a [u8]) }

struct Entry<'a> {
    offset: usize,
    base: Base<'a>,
    data: Vec<u8>,
    kind: u8,
}

fn read_byte(input: &mut &[u8]) -> Option<u8> {
    let (&byte, rest) = input.split_first()?;
    *input = rest;
    Some(byte)
}

fn take<'a>(input: &mut &'a [u8], bytes: usize) -> Option<&'a [u8]> {
    let (head, tail) = input.split_at_checked(bytes)?;
    *input = tail;
    Some(head)
}

fn pkt<'a>(input: &mut &'a [u8]) -> Option<Option<&'a [u8]>> {
    let header = std::str::from_utf8(take(input, 4)?).ok()?;
    if !header.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    let len = usize::from_str_radix(header, 16).ok()?;
    if len == 0 { return Some(None); }
    Some(Some(take(input, len.checked_sub(4)?)?))
}

fn commands(input: &mut &[u8], env: &[redaction::Env]) -> Result<(&'static Algorithm, bool), Reject> {
    let mut hash_size = None;
    let mut seen_cmd = false;
    let mut needs_pack = false;
    let mut options = false;
    while let Some(line) = pkt(input).ok_or(Reject::Malformed)? {
        scan(line, env)?;
        if !seen_cmd {
            if let Some(rest) = line.strip_prefix(b"shallow ") {
                let oid = rest.strip_suffix(b"\n").unwrap_or(rest);
                if !matches!(oid.len(), 40 | 64) || hash_size.is_some_and(|n| n != oid.len())
                    || !oid.iter().all(u8::is_ascii_hexdigit) { return Err(Reject::Malformed); }
                hash_size = Some(oid.len());
                continue;
            }
        }
        let (command, caps) = line.iter().position(|&b| b == 0).map_or((line, &[][..]), |i| (&line[..i], &line[i + 1..]));
        if !seen_cmd {
            options = caps.split(|b| b.is_ascii_whitespace()).any(|cap| cap == b"push-options");
        } else if !caps.is_empty() { return Err(Reject::Malformed); }
        let mut fields = command.splitn(3, |&b| b == b' ');
        let old = fields.next().ok_or(Reject::Malformed)?;
        let new = fields.next().ok_or(Reject::Malformed)?;
        if !matches!(old.len(), 40 | 64) || new.len() != old.len() || hash_size.is_some_and(|n| n != old.len())
            || !old.iter().chain(new).all(u8::is_ascii_hexdigit)
            || fields.next().is_none_or(|name| !name.starts_with(b"refs/")) { return Err(Reject::Malformed); }
        hash_size = Some(old.len());
        seen_cmd = true;
        needs_pack |= new.iter().any(|&b| b != b'0');
    }
    if !seen_cmd { return Err(Reject::Malformed); }
    if options {
        while let Some(line) = pkt(input).ok_or(Reject::Malformed)? { scan(line, env)?; }
    }
    let algo = match hash_size {
        Some(40) => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        Some(64) => &digest::SHA256,
        _ => return Err(Reject::Malformed),
    };
    Ok((algo, needs_pack))
}

fn scan(bytes: &[u8], env: &[redaction::Env]) -> Result<(), Reject> {
    if redaction::contains_env(bytes, env) || redaction::contains_encoded_env(bytes, env) {
        return Err(Reject::Secret);
    }
    Ok(())
}

fn varint(input: &mut &[u8], mut value: usize, start: usize) -> Option<usize> {
    for shift in (start..usize::BITS as usize).step_by(7) {
        let byte = read_byte(input)?;
        let part = usize::from(byte & 127);
        if part > usize::MAX >> shift { return None; }
        value |= part << shift;
        if byte & 128 == 0 { return Some(value); }
    }
    None
}

fn unpack_entry<'a>(input: &mut &'a [u8], offset: usize, oid_len: usize, budget: &mut usize) -> Option<Entry<'a>> {
    let head = read_byte(input)?;
    let kind = (head >> 4) & 7;
    let size = usize::from(head & 15);
    let size = if head & 128 == 0 { size } else { varint(input, size, 4)? };
    if size > MAX_OBJECT { return None; }
    *budget = budget.checked_sub(size)?;
    let base = match kind {
        1..=4 => Base::None(kind),
        6 => {
            let mut byte = read_byte(input)?;
            let mut distance = usize::from(byte & 127);
            while byte & 128 != 0 {
                byte = read_byte(input)?;
                distance = distance.checked_add(1)?.checked_mul(128)?.checked_add(usize::from(byte & 127))?;
            }
            if distance == 0 { return None; }
            Base::Offset(offset.checked_sub(distance)?)
        }
        7 => Base::Id(take(input, oid_len)?),
        _ => return None,
    };
    let (data, consumed) = deflate::inflate(input, size)?;
    take(input, consumed)?;
    Some(Entry { offset, base, data, kind: 0 })
}

fn apply_delta(mut delta: &[u8], base: &[u8], budget: &mut usize) -> Option<Vec<u8>> {
    if varint(&mut delta, 0, 0)? != base.len() { return None; }
    let size = varint(&mut delta, 0, 0)?;
    if size > MAX_OBJECT { return None; }
    *budget = budget.checked_sub(size)?;
    let mut output = Vec::with_capacity(size.min(65536));
    while !delta.is_empty() {
        let cmd = read_byte(&mut delta)?;
        let chunk = if cmd & 128 != 0 {
            let mut operands = [0; 7];
            for (bit, value) in operands.iter_mut().enumerate() {
                if cmd & (1 << bit) != 0 { *value = read_byte(&mut delta)?; }
            }
            let offset = u32::from_le_bytes(operands[..4].try_into().ok()?) as usize;
            let len = u32::from_le_bytes([operands[4], operands[5], operands[6], 0]) as usize;
            let len = if len == 0 { 65536 } else { len };
            base.get(offset..offset.checked_add(len)?)?
        } else {
            if cmd == 0 { return None; }
            take(&mut delta, usize::from(cmd))?
        };
        if chunk.len() > size - output.len() { return None; }
        output.extend_from_slice(chunk);
    }
    (output.len() == size).then_some(output)
}

fn resolve(entries: &mut [Entry<'_>], algo: &'static Algorithm, env: &[redaction::Env], budget: &mut usize) -> Result<(), Reject> {
    let mut by_offset: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut by_id: HashMap<&[u8], Vec<usize>> = HashMap::new();
    let mut ready = VecDeque::new();
    for (i, entry) in entries.iter_mut().enumerate() {
        match entry.base {
            Base::None(kind) => { entry.kind = kind; ready.push_back(i); }
            Base::Offset(offset) => by_offset.entry(offset).or_default().push(i),
            Base::Id(id) => by_id.entry(id).or_default().push(i),
        }
    }
    while let Some(i) = ready.pop_front() {
        let entry = &entries[i];
        let mut dependents = by_offset.remove(&entry.offset).unwrap_or_default();
        if !by_id.is_empty() {
            let kind = ["", "commit", "tree", "blob", "tag"][entry.kind as usize];
            let mut hash = Context::new(algo);
            hash.update(format!("{kind} {}\0", entry.data.len()).as_bytes());
            hash.update(&entry.data);
            if let Some(mut refs) = by_id.remove(hash.finish().as_ref()) { dependents.append(&mut refs); }
        }
        for child in dependents {
            let result = apply_delta(&entries[child].data, &entries[i].data, budget).ok_or(Reject::Malformed)?;
            scan(&result, env)?;
            entries[child].data = result;
            entries[child].kind = entries[i].kind;
            ready.push_back(child);
        }
    }
    // Thin packs with external bases cannot be inspected before forwarding.
    if !by_offset.is_empty() || !by_id.is_empty() { return Err(Reject::Malformed); }
    Ok(())
}

pub(super) fn inspect(mut input: &[u8], env: &[redaction::Env]) -> Result<(), Reject> {
    let (algo, needs_pack) = commands(&mut input, env)?;
    if !needs_pack && input.is_empty() { return Ok(()); }
    let oid_len = algo.output_len();
    let (pack, checksum) = input.split_at_checked(input.len().checked_sub(oid_len).ok_or(Reject::Malformed)?).ok_or(Reject::Malformed)?;
    let mut remaining = pack;
    if take(&mut remaining, 4) != Some(b"PACK") { return Err(Reject::Malformed); }
    let read_u32 = |input: &mut &[u8]| -> Option<u32> { Some(u32::from_be_bytes(take(input, 4)?.try_into().ok()?)) };
    if !matches!(read_u32(&mut remaining), Some(2 | 3)) { return Err(Reject::Malformed); }
    let count = read_u32(&mut remaining).ok_or(Reject::Malformed)? as usize;
    if count > MAX_OBJECTS || count > remaining.len() / 9 || digest::digest(algo, pack).as_ref() != checksum {
        return Err(Reject::Malformed);
    }
    let mut entries = Vec::with_capacity(count);
    let mut budget = MAX_TOTAL;
    for _ in 0..count {
        let offset = pack.len() - remaining.len();
        let entry = unpack_entry(&mut remaining, offset, oid_len, &mut budget).ok_or(Reject::Malformed)?;
        scan(&entry.data, env)?;
        entries.push(entry);
    }
    if !remaining.is_empty() { return Err(Reject::Malformed); }
    resolve(&mut entries, algo, env, &mut budget)
}

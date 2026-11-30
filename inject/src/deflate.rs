//! Bounded RFC 1950/1951 decoder for individual Git PACK streams.

struct Bits<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl Bits<'_> {
    fn take(&mut self, count: usize) -> Option<usize> {
        let mut value = 0;
        for i in 0..count {
            value |= usize::from((self.bytes.get(self.bit / 8)? >> (self.bit % 8)) & 1) << i;
            self.bit += 1;
        }
        Some(value)
    }

    fn align(&mut self) { self.bit = self.bit.div_ceil(8) * 8; }
}

struct Huffman {
    counts: [usize; 16],
    symbols: Vec<usize>,
    max: usize,
}

impl Huffman {
    fn new(lengths: &[usize], incomplete: bool) -> Option<Self> {
        let mut counts = [0; 16];
        for &length in lengths { *counts.get_mut(length)? += 1; }
        counts[0] = 0;
        let max = counts.iter().rposition(|&n| n != 0).unwrap_or(0);
        let mut remaining = 1usize;
        let mut offsets = [0; 16];
        for len in 1..=15 {
            remaining = (remaining * 2).checked_sub(counts[len])?;
            if len < 15 { offsets[len + 1] = offsets[len] + counts[len]; }
        }
        if remaining != 0 && !(incomplete && max <= 1) { return None; }
        let mut symbols = vec![0; counts.iter().sum()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len]] = symbol;
                offsets[len] += 1;
            }
        }
        Some(Self { counts, symbols, max })
    }

    fn read(&self, bits: &mut Bits<'_>) -> Option<usize> {
        let (mut code, mut first, mut offset) = (0, 0, 0);
        for len in 1..=self.max {
            code = (code << 1) | bits.take(1)?;
            let count = self.counts[len];
            if code < first + count { return self.symbols.get(offset + code.checked_sub(first)?).copied(); }
            offset += count;
            first = (first + count) << 1;
        }
        None
    }
}

fn dynamic(bits: &mut Bits<'_>) -> Option<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let literals = bits.take(5)? + 257;
    if literals > 286 { return None; }
    let distances = bits.take(5)? + 1;
    let n = bits.take(4)? + 4;
    let mut lengths = [0; 19];
    for &symbol in &ORDER[..n] { lengths[symbol] = bits.take(3)?; }
    let codes = Huffman::new(&lengths, false)?;
    let count = literals + distances;
    let mut lengths = Vec::with_capacity(count);
    while lengths.len() < count {
        let (length, repeat) = match codes.read(bits)? {
            16 => (*lengths.last()?, bits.take(2)? + 3),
            17 => (0, bits.take(3)? + 3),
            18 => (0, bits.take(7)? + 11),
            length => (length, 1),
        };
        if lengths.len() + repeat > count { return None; }
        lengths.resize(lengths.len() + repeat, length);
    }
    if lengths[256] == 0 { return None; }
    Some((Huffman::new(&lengths[..literals], true)?, Huffman::new(&lengths[literals..], true)?))
}

fn compressed(bits: &mut Bits<'_>, codes: &(Huffman, Huffman), out: &mut Vec<u8>, size: usize, window: usize) -> Option<()> {
    const BASE: [usize; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    loop {
        match codes.0.read(bits)? {
            value @ 0..=255 if out.len() < size => out.push(value as u8),
            256 => return Some(()),
            value @ 257..=285 => {
                let extra = if value < 265 || value == 285 { 0 } else { (value - 261) / 4 };
                let length = BASE[value - 257] + bits.take(extra)?;
                let code = codes.1.read(bits)?;
                let distance = match code {
                    0..=3 => code + 1,
                    4..=29 => {
                        let extra = (code - 2) / 2;
                        ((2 + (code & 1)) << extra) + 1 + bits.take(extra)?
                    }
                    _ => return None,
                };
                if distance > out.len() || distance > window || out.len() + length > size { return None; }
                for _ in 0..length { out.push(out[out.len() - distance]); }
            }
            _ => return None,
        }
    }
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for byte in chunk { a += u32::from(*byte); b += a; }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::LazyLock<[u32; 256]> = std::sync::LazyLock::new(|| {
        let mut table = [0u32; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 { c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 }; }
            *slot = c;
        }
        table
    });
    let table = &*TABLE;
    let mut crc = 0xffff_ffffu32;
    for &b in data { crc = table[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8); }
    !crc
}

fn inflate_blocks(bits: &mut Bits<'_>, limit: usize, window: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(limit.min(65536));
    loop {
        let last = bits.take(1)? != 0;
        match bits.take(2)? {
            0 => {
                bits.align();
                let n = bits.take(16)?;
                if n ^ bits.take(16)? != 65535 || out.len() + n > limit { return None; }
                let start = bits.bit / 8;
                out.extend_from_slice(bits.bytes.get(start..start + n)?);
                bits.bit += n * 8;
            }
            1 => {
                static FIXED: std::sync::LazyLock<(Huffman, Huffman)> = std::sync::LazyLock::new(|| {
                    let mut lengths = [8; 288];
                    lengths[144..256].fill(9);
                    lengths[256..280].fill(7);
                    (Huffman::new(&lengths, false).unwrap(), Huffman::new(&[5; 32], false).unwrap())
                });
                compressed(bits, &FIXED, &mut out, limit, window)?;
            }
            2 => {
                let codes = dynamic(bits)?;
                compressed(bits, &codes, &mut out, limit, window)?;
            }
            _ => return None,
        }
        if last { break; }
    }
    bits.align();
    Some(out)
}

pub(super) fn inflate(input: &[u8], size: usize) -> Option<(Vec<u8>, usize)> {
    let header = u16::from_be_bytes(input.get(..2)?.try_into().ok()?);
    let cmf = input[0];
    let cinfo = cmf >> 4;
    if cmf & 15 != 8 || cinfo > 7 || !header.is_multiple_of(31) || input[1] & 32 != 0 { return None; }
    let window = 1 << (cinfo + 8);
    let mut bits = Bits { bytes: input, bit: 16 };
    let out = inflate_blocks(&mut bits, size, window)?;
    let end = bits.bit / 8 + 4;
    let checksum = u32::from_be_bytes(input.get(end - 4..end)?.try_into().ok()?);
    if out.len() != size || adler32(&out) != checksum { return None; }
    Some((out, end))
}

/// Bounded RFC 1952 gzip decompression (single member, CRC32 + ISIZE verified).
pub(super) fn gunzip(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 8 { return None; }
    let flg = input[3];
    if flg & 0xe0 != 0 { return None; }
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        let xlen = usize::from(u16::from_le_bytes(input.get(pos..pos + 2)?.try_into().ok()?));
        pos = pos.checked_add(2)?.checked_add(xlen)?;
    }
    if flg & 0x08 != 0 {
        pos = pos.checked_add(input.get(pos..)?.iter().position(|&b| b == 0)? + 1)?;
    }
    if flg & 0x10 != 0 {
        pos = pos.checked_add(input.get(pos..)?.iter().position(|&b| b == 0)? + 1)?;
    }
    if flg & 0x02 != 0 {
        pos = pos.checked_add(2)?;
    }
    if pos + 8 > input.len() { return None; }
    let mut bits = Bits { bytes: input, bit: pos * 8 };
    let out = inflate_blocks(&mut bits, limit, 32768)?;
    let trailer = bits.bit / 8;
    if trailer + 8 != input.len() { return None; }
    let expected_crc = u32::from_le_bytes(input.get(trailer..trailer + 4)?.try_into().ok()?);
    let expected_size = u32::from_le_bytes(input.get(trailer + 4..trailer + 8)?.try_into().ok()?);
    if crc32(&out) != expected_crc || (out.len() as u32) != expected_size { return None; }
    Some(out)
}
